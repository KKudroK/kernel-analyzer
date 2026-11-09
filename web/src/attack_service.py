"""Coordinate the existing checks and expose process-centred investigation views."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import threading
import time

from attack_model import build_investigation
from forensic_service import sha256


def decoder_sources():
    # Resolve the installed decoder on each OS, including its actual native library.
    try:
        from memfd_code import capstone, ELFFile, SymbolTableSection, HAS_CAPSTONE_ELFTOOLS
        if not HAS_CAPSTONE_ELFTOOLS:
            return {'decoder': 'unavailable', 'metadata_parser': 'stdlib', 'version': '1.0'}
        import elftools
        import inspect
        paths = {'capstone': Path(capstone.__file__),
                 'capstone_library': Path(capstone._cs._name),
                 'elf_file': Path(inspect.getfile(ELFFile)),
                 'elf_sections': Path(inspect.getfile(SymbolTableSection))}
        return {'capstone_version': capstone.__version__, 'elftools_version': elftools.__version__,
                'files': {name: sha256(path) for name, path in paths.items()}}
    except (ImportError, OSError):
        return {'decoder': 'unavailable', 'metadata_parser': 'stdlib', 'version': '1.0'}


class AttackService:
    def __init__(self, forensics, storage):
        self.forensics = forensics
        self.storage = Path(storage)
        self.records = {}
        self.guard = threading.Lock()
        self.active = threading.Lock()
        self.source = Path(__file__).resolve().parent

    def identity(self, record):
        if not record.get('pids') or len(record['pids']) > 128:
            raise ValueError('선택한 프로세스 1~128개 범위에서 분석할 수 있습니다.')
        _, image, identity = self.forensics.identity(record, record['pids'][0])
        identity = {k: v for k, v in identity.items() if k != 'pid'}
        signature = {**identity, 'pids': record['pids'],
                     'investigation_sources': {name: sha256(self.source / name) for name in
                                              ['attack_context.py', 'attack_model.py', 'attack_service.py','memfd_code.py','memfd_findings.py']},
                     'code_dependencies':sha256(self.source.parent/'requirements_code.txt'),
                     'decoder_sources':decoder_sources()}
        key = hashlib.sha256(json.dumps(signature, sort_keys=True).encode()).hexdigest()
        return key, image, identity

    def saved(self, key):
        with self.guard:
            if key in self.records:
                return json.loads(json.dumps(self.records[key]))
        path = self.storage / key / 'state.json'
        return json.loads(path.read_bytes()) if path.is_file() else {'status': 'not_run', 'context': {}}

    def checks(self, record, identity):
        results = {}
        for pid in record['pids']:
            signature = {**identity, 'pid': pid}
            key = hashlib.sha256(json.dumps(signature, sort_keys=True).encode()).hexdigest()
            results[pid] = self.forensics.cached(key, pid)
        return results

    def snapshot(self, record, model, pid=None):
        key, image, identity = self.identity(record)
        saved = self.saved(key)
        results = self.checks(record, identity)
        if pid is not None and pid not in record['pids']:
            raise ValueError('선택한 프로세스의 분석만 열 수 있습니다.')
        view = build_investigation(model.rel, results, saved.get('context', {}), image, pid)
        view.update(status=saved['status'], stage=saved.get('stage', '분석 준비'),
                    completed=sum(r.get('status') == 'finished' for r in results.values()),
                    total=len(record['pids']), error=saved.get('error'),
                    analysis_status=saved.get('analysis_status', 'unavailable'),
                    process_errors=saved.get('process_errors', []),
                    retry_available=saved.get('status') != 'running' and saved.get('analysis_status') != 'complete',
                    context_status=saved.get('context', {}).get('status', 'not_run'))
        return view

    def start(self, record):
        key, image, identity = self.identity(record)
        current = self.saved(key)
        results = self.checks(record, identity)
        if current['status'] == 'running' or (current['status'] == 'finished' and
                current.get('analysis_status') == 'complete' and
                all(r.get('status') == 'finished' and r.get('analysis_status') == 'complete' for r in results.values())):
            return {'status': current['status']}
        if not self.active.acquire(blocking=False):
            return {'status': 'waiting'}
        state = {'status': 'running', 'stage': '프로세스 메모리 접근 연결 확인',
                 'context': {}, 'started_unix': time.time()}
        with self.guard:
            self.records[key] = state
        threading.Thread(target=self.run, args=(record, key, image, identity, state), daemon=True).start()
        return {'status': 'running'}

    def update(self, state, **fields):
        with self.guard:
            state.update(fields)

    def run(self, record, key, image, identity, state):
        directory = self.storage / key
        try:
            directory.mkdir(parents=True, exist_ok=True)
            if sha256(image) != identity['expected_sha256']:
                raise ValueError('덤프 SHA-256이 수집 기록과 다릅니다.')
            command = [sys.executable, '-X', 'utf8', str(self.source / 'attack_context.py'),
                       '--dump', str(image),
                       '--symbols', str(self.forensics.symbols), '--pids', *map(str, record['pids'])]
            cwd = getattr(self.forensics, 'analyzer_root', getattr(self.forensics, 'tools', None))
            try:
                process = subprocess.run(command, cwd=cwd, capture_output=True, timeout=180)
                (directory / 'context.stdout.json').write_bytes(process.stdout)
                (directory / 'context.stderr.log').write_bytes(process.stderr)
                if process.returncode not in (0, 2):
                    raise ValueError('프로세스 메모리 접근 연결을 읽지 못했습니다.')
                context = json.loads(process.stdout)
            except (ValueError, subprocess.TimeoutExpired) as error:
                context = {'status':'partial','analysis_complete':False,'processes':[],
                    'memory_access':[],'ptrace_links':[],'errors':[{'stage':'context','error':str(error)}]}
            if sha256(image) != identity['expected_sha256']:
                raise ValueError('참조 분석 중 입력이 바뀌었습니다.')
            context['post_analysis_hash_verified'] = True
            self.update(state, context=context)
            process_errors = []
            for index, pid in enumerate(record['pids']):
                self.update(state, stage=f'프로세스 {index+1}/{len(record["pids"])} · PID {pid} 흔적 분석')
                deadline = time.monotonic() + 720
                try:
                    while True:
                        try:
                            result = self.forensics.start(record, pid)
                            break
                        except ValueError:
                            if not self.forensics.lock.locked():
                                raise
                            if time.monotonic() > deadline:
                                raise ValueError('기존 검사 작업을 기다리는 시간이 초과되었습니다.')
                            time.sleep(.25)
                    while result['status'] == 'running':
                        if time.monotonic() > deadline:
                            raise ValueError(f'PID {pid} 검사 대기 시간이 초과되었습니다.')
                        time.sleep(.25)
                        result = self.forensics.status(record, pid)
                except Exception as error:
                    process_errors.append({'pid': pid, 'error': str(error), 'error_type': type(error).__name__})
                    self.update(state, process_errors=list(process_errors))
            final_key, _, _ = self.identity(record)
            if final_key != key or sha256(image) != identity['expected_sha256']:
                raise ValueError('분석 중 입력 또는 분석 소스가 바뀌었습니다.')
            incomplete = [pid for pid, result in self.checks(record, identity).items()
                          if result.get('status') != 'finished' or result.get('analysis_status') != 'complete']
            partial = process_errors or incomplete or not context.get('analysis_complete')
            self.update(state, status='finished', analysis_status='partial' if partial else 'complete',
                        process_errors=process_errors, incomplete_pids=incomplete,
                        stage='공격 흔적 분석 완료', finished_unix=time.time())
        except Exception as error:
            self.update(state, status='failed', stage='분석 중단', error=str(error))
        finally:
            try:
                (directory / 'state.json').write_text(json.dumps(state, ensure_ascii=False, indent=2), encoding='utf-8')
            finally:
                self.active.release()
