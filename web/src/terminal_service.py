"""Recover selected-process terminal evidence in a bounded offline child."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import threading

from forensic_service import sha256


class TerminalService:
    def __init__(self, forensic_service, storage):
        self.validator = forensic_service
        self.storage = Path(storage)
        self.records = {}
        self.guard = threading.Lock()
        self.worker = threading.Lock()

    def identity(self, record, pid):
        _, dump, identity = self.validator.identity(record, pid)
        package = self.validator.analyzer_root / 'kernel_analyzer' / 'terminal'
        identity['terminal_sources'] = {p.name: sha256(p) for p in sorted(package.glob('*.py'))}
        identity['terminal_service_sha256'] = sha256(Path(__file__))
        key = hashlib.sha256(json.dumps(identity, sort_keys=True).encode()).hexdigest()
        return key, dump, identity

    def status(self, record, pid):
        key, _, _ = self.identity(record, pid)
        with self.guard:
            if key in self.records:
                return json.loads(json.dumps(self.records[key]))
        saved = self.storage / key / 'result.json'
        if saved.is_file():
            return json.loads(saved.read_bytes())
        return {'status': 'not_run', 'pid': pid}

    def start(self, record, pid):
        key, dump, identity = self.identity(record, pid)
        previous = self.status(record, pid)
        if previous['status'] in ('running', 'finished'):
            return previous
        if not self.worker.acquire(blocking=False):
            raise ValueError('다른 터미널 복구가 실행 중입니다.')
        result = {'status': 'running', 'pid': pid}
        with self.guard:
            self.records[key] = result
        threading.Thread(target=self.run, args=(record.copy(), key, dump, identity, result), daemon=True).start()
        return dict(result)

    def run(self, record, key, dump, identity, result):
        folder = self.storage / key
        update = {}
        try:
            folder.mkdir(parents=True, exist_ok=True)
            if sha256(dump) != identity['expected_sha256']:
                raise ValueError('덤프 해시가 수집 기록과 다릅니다.')
            # A failed run keeps its evidence. A new directory avoids overwrites.
            import uuid
            output = folder / ('run_' + uuid.uuid4().hex)
            command = [sys.executable, '-X', 'utf8', '-m', 'kernel_analyzer.terminal',
                       '-f', str(dump), '-s', str(self.validator.symbols),
                       '--pid', str(identity['pid']), '--output', str(output)]
            completed = subprocess.run(command, cwd=self.validator.analyzer_root, capture_output=True, timeout=240)
            (output.parent / (output.name + '.stdout.log')).write_bytes(completed.stdout)
            (output.parent / (output.name + '.stderr.log')).write_bytes(completed.stderr)
            if completed.returncode not in (0, 2):
                raise ValueError('터미널 분석 실패. 실행 기록을 확인해 주세요.')
            data = json.loads((output / 'analysis.json').read_bytes())
            if data['scope']['requested_pids'] != [identity['pid']]:
                raise ValueError('결과의 대상 프로세스가 다릅니다.')
            if (data['source']['dump_sha256_before'] != identity['expected_sha256'] or
                    data['source']['dump_sha256_after'] != identity['expected_sha256']):
                raise ValueError('복구에 사용한 덤프가 수집 기록의 해시와 다릅니다.')
            if self.identity(record, identity['pid'])[0] != key or not data['source']['input_unchanged']:
                raise ValueError('분석 중 입력 또는 분석 코드가 바뀌었습니다.')
            update = {'status': 'finished', 'data': data, 'exit_code': completed.returncode}
        except Exception as error:
            update = {'status': 'failed', 'error': str(error)}
        finally:
            with self.guard:
                result.update(update)
                saved = json.dumps(result, ensure_ascii=False, indent=2)
            try:
                (folder / 'result.json').write_text(saved, encoding='utf-8')
            finally:
                self.worker.release()
