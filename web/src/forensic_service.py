"""Run the reviewed standalone checks in bounded child processes on local inputs."""
import hashlib
import json
from pathlib import Path
import subprocess
from functools import lru_cache
import sys
import threading
import time

CHECKS = {
    'code': 'kernel_analyzer.forensics.code',
    'memfd': 'kernel_analyzer.forensics.memfd',
    'isolation': 'kernel_analyzer.forensics.isolation',
    'peek': 'kernel_analyzer.forensics.process_peek',
}

STAGE_LABELS = {
    'code': '실행 페이지와 수집된 파일 캐시 비교',
    'memfd': '메모리 파일의 FD·매핑 참조 확인',
    'isolation': 'namespace·root·cwd·FD·권한 경계 확인',
    'peek': '커널 포인터 기반 프로세스 메모리·실행 문맥 확인',
}


def sha256(path):
    value = hashlib.sha256()
    with path.open('rb') as source:
        for block in iter(lambda: source.read(4 * 1024 * 1024), b''):
            value.update(block)
    return value.hexdigest()


@lru_cache(maxsize=512)
def _cached_digest(path, fingerprint):
    return sha256(Path(path))


def cached_sha256(path):
    stat = Path(path).stat()
    return _cached_digest(str(Path(path).resolve()), (stat.st_dev, stat.st_ino, stat.st_size,
        stat.st_mtime_ns, stat.st_ctime_ns))


class ForensicService:
    def __init__(self, analyzer_root, symbols, storage):
        self.analyzer_root = Path(analyzer_root)
        self.symbols = Path(symbols)
        self.storage = Path(storage)
        self.records = {}
        self.lock = threading.Lock()
        self.guard = threading.Lock()

    def update(self, result, **fields):
        with self.guard:
            result.update(fields)

    def sources(self, verify=False):
        package = self.analyzer_root / 'kernel_analyzer'
        paths = sorted([
            package / '__init__.py',
            Path(__file__),
            *(
                path
                for folder in ('forensics', 'relations', 'common')
                if (package / folder).is_dir()
                for path in (package / folder).rglob('*')
                if path.is_file() and path.suffix in ('.py', '.json')
            ),
        ])
        return {str(path.relative_to(self.analyzer_root)): (sha256(path) if verify else cached_sha256(path)) for path in paths if path.is_file()}

    def _discover_core_dirs(self, case: Path, record: dict) -> list[str]:
        candidates = []
        if record.get('poddump'):
            for item in (record['poddump'] if isinstance(record['poddump'], list) else [record['poddump']]):
                p = Path(item)
                if p.exists():
                    candidates.append(str(p.resolve()))
        for sibling in (case / 'poddump', case.parent / 'poddump', case / 'core', case.parent / 'core'):
            if sibling.is_dir():
                resolved = str(sibling.resolve())
                if resolved not in candidates:
                    candidates.append(resolved)
        return candidates

    def core_inputs(self, paths):
        """Track Core files as well as the manifests that control their coverage."""
        from kernel_analyzer.common.core_reader import CoreIndex
        index = CoreIndex.from_paths([Path(p) for p in paths], auto_discover_sibling=False)
        files = {entry.core_path for entries in index.by_pid.values() for entry in entries}
        files.update(Path(item['path']) for item in index.manifests)
        files.update(Path(p) for p in paths if Path(p).is_file())
        result = {}
        for path in sorted(files):
            stat = path.stat()
            result[str(path.resolve())] = {'bytes': stat.st_size, 'mtime_ns': stat.st_mtime_ns}
            if path.suffix == '.json':
                result[str(path.resolve())]['sha256'] = sha256(path)
        return result

    def identity(self, record, pid):
        if record.get('status') != 'finished':
            raise ValueError('전체 분석이 끝난 수집본에서 실행해 주세요.')
        if type(pid) is not int or pid not in record['pids']:
            raise ValueError('현재 수집본의 선택 대상 PID만 검사할 수 있습니다.')
        case = Path(record['case']).resolve(strict=True)
        manifest = json.loads((case / 'manifest.json').read_bytes())
        artifact = manifest.get('artifact')
        if artifact not in ['memory.lime', 'memory.lime.partial']:
            raise ValueError('지원하지 않는 덤프 파일 이름입니다.')
        dump = case / artifact
        if dump.resolve(strict=True).parent != case:
            raise ValueError('덤프 경로가 수집 폴더 밖을 가리킵니다.')
        stat = dump.stat()
        core_dirs = self._discover_core_dirs(case, record)
        identity = {
            'dump': str(dump),
            'bytes': stat.st_size,
            'mtime_ns': stat.st_mtime_ns,
            'pid': pid,
            'expected_sha256': manifest['lime_sha256'],
            'manifest_sha256': sha256(case / 'manifest.json'),
            'core_dirs': core_dirs,
            'core_inputs': self.core_inputs(core_dirs),
            'sources': self.sources(),
            'symbols_sha256': cached_sha256(self.symbols),
        }
        key = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
        return key, dump, identity

    def status(self, record, pid):
        key, _, identity = self.identity(record, pid)
        return self.cached(key, pid)

    def cached(self, key, pid):
        with self.guard:
            current = self.records.get(key)
            if current:
                return json.loads(json.dumps(current))
        path = self.storage / key / 'result.json'
        if path.exists():
            return json.loads(path.read_bytes())
        return {'status': 'not_run', 'pid': pid, 'source_signature': key}

    def start(self, record, pid):
        key, dump, identity = self.identity(record, pid)
        existing = self.status(record, pid)
        if existing['status'] == 'running' or (existing['status'] == 'finished' and
                all(item.get('status') == 'complete' for item in existing.get('checks', {}).values())
                and set(existing.get('checks', {})) == set(CHECKS)):
            return existing
        if not self.lock.acquire(blocking=False):
            raise ValueError('다른 심층 검사가 실행 중입니다. 완료 후 다시 눌러 주세요.')
        result = {
            'status': 'running',
            'pid': pid,
            'stage': '입력 해시 확인',
            'started_unix': time.time(),
            'source_signature': key,
            'checks': {},
        }
        with self.guard:
            self.records[key] = result
        threading.Thread(target=self.run, args=(key, dump, identity, result), daemon=True).start()
        return dict(result)

    def run(self, key, dump, identity, result):
        directory = self.storage / key
        try:
            directory.mkdir(parents=True, exist_ok=True)
            if sha256(dump) != identity['expected_sha256']:
                raise ValueError('덤프 SHA-256이 수집 기록과 다릅니다.')
            core_hashes = {path: sha256(Path(path)) for path in identity['core_inputs']
                           if Path(path).suffix == '.core'}
            for kind, name in CHECKS.items():
                self.update(result, stage=STAGE_LABELS[kind])
                command = [
                    sys.executable, '-X', 'utf8', '-m', name,
                    '-f', str(dump),
                    '-s', str(self.symbols),
                    '-p', str(identity['pid']),
                    '--json',
                ]
                if kind in ('code', 'peek', 'memfd'):
                    for core_dir in identity.get('core_dirs', []):
                        command.extend(['--core-dir', core_dir])
                try:
                    process = subprocess.run(command, cwd=self.analyzer_root, capture_output=True, timeout=180)
                    (directory / (kind + '.stdout.json')).write_bytes(process.stdout)
                    (directory / (kind + '.stderr.log')).write_bytes(process.stderr)
                    data = json.loads(process.stdout)
                    if process.returncode not in [0, 2]:
                        raise ValueError('검사 실행 실패: ' + str(process.returncode))
                    if data.get('pid') != identity['pid']:
                        raise ValueError('결과 PID가 요청 대상과 다릅니다.')
                    item = {
                        'status': 'complete' if data.get('analysis_complete') else 'partial',
                        'exit_code': process.returncode,
                        'data': data,
                    }
                except (ValueError, subprocess.TimeoutExpired) as error:
                    item = {'status': 'failed', 'error': str(error)}
                with self.guard:
                    result['checks'][kind] = item
            self.update(result, stage='분석 후 입력·소스 확인')
            if (sha256(dump) != identity['expected_sha256'] or self.sources(verify=True) != identity['sources']
                    or sha256(self.symbols) != identity['symbols_sha256']
                    or sha256(dump.parent / 'manifest.json') != identity['manifest_sha256']
                    or self.core_inputs(identity['core_dirs']) != identity['core_inputs']
                    or any(sha256(Path(path)) != digest for path, digest in core_hashes.items())):
                raise ValueError('분석 중 입력 또는 분석 소스가 바뀌었습니다.')
            self.update(
                result,
                status='finished',
                stage='검사 종료',
                analysis_status='complete' if all(item['status'] == 'complete' for item in result['checks'].values()) else 'partial',
                retry_available=any(item['status'] != 'complete' for item in result['checks'].values()),
                identity=identity,
                core_sha256=core_hashes,
                post_analysis_hash_verified=True,
                finished_unix=time.time(),
            )
        except Exception as error:
            self.update(result, status='failed', error=str(error), finished_unix=time.time())
        finally:
            try:
                (directory / 'result.json').write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding='utf-8')
            finally:
                self.lock.release()
