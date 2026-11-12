"""Read portable component results without reopening the captured memory."""
import argparse
import hashlib
import json
import sys
from pathlib import Path

from .common.capture import EvidenceError, require
from .components import INVENTORY_PATH, NETWORK_PATH, REPORT_PATH, ROLES


def query_components(results, *, pid=None, component=None, offset=0, limit=50, detail=False):
    require(pid is None or (type(pid) is int and pid > 0), 'PID must be positive')
    require(component is None or component in ROLES, 'Unknown component role')
    require(type(offset) is int and offset >= 0 and type(limit) is int and limit > 0,
            'Offset must be nonnegative and limit must be positive')
    root = Path(results).resolve(strict=True)
    envelope = json.loads((root / 'result.json').read_text(encoding='utf-8'))
    require(envelope.get('schema_version') == 1 and envelope.get('tool') == 'kernel_analyzer',
            'Unsupported result envelope')
    module = envelope.get('modules', {}).get('components')
    if not module or not module.get('report'):
        return {'status': 'failed' if module or envelope.get('mode') == 'components' else 'not_requested',
                'records': [], 'total': None, 'errors': [module or 'Component analysis was not saved']}
    require(module['report'] == REPORT_PATH, 'Unsupported component report path')
    artifacts = module.get('artifacts', {})
    require(INVENTORY_PATH in artifacts and REPORT_PATH in artifacts, 'Missing component integrity metadata')
    documents = {}
    for relative, metadata in artifacts.items():
        require(relative in (INVENTORY_PATH, NETWORK_PATH, REPORT_PATH), 'Unexpected component artifact')
        path = (root / relative).resolve(strict=True)
        require(path.is_relative_to(root), 'Component artifact points outside the result directory')
        data = path.read_bytes()
        require(len(data) == metadata['size_bytes'] and hashlib.sha256(data).hexdigest() == metadata['sha256'],
                'Component artifact integrity mismatch: ' + relative)
        documents[relative] = json.loads(data)
    report = documents[REPORT_PATH]
    require(report.get('schema_version') == 1 and report.get('rule_version') == 1
            and isinstance(report.get('records'), list) and report.get('status') in ('complete', 'partial', 'failed'),
            'Unsupported component report')
    selected = [(i, row) for i, row in enumerate(report['records'])
                if (pid is None or row['host_pid'] == pid) and (component is None or row['role'] == component)]
    records = []
    for index, row in selected[offset:offset + limit]:
        value = dict(row) if detail else {k: row.get(k) for k in (
            'host_pid', 'role', 'category', 'classification', 'comm', 'executable',
            'kubernetes_context', 'process_instance', 'source_refs')}
        value['detail_ref'] = {'report_path': REPORT_PATH, 'json_pointer': f'/records/{index}'}
        records.append(value)
    return {**{k: v for k, v in report.items() if k != 'records'},
            'status': 'failed' if envelope['status'] == 'failed' else report['status'],
            'analysis_errors': envelope.get('errors', []), 'records': records,
            'total': len(selected), 'offset': offset, 'limit': limit}


def main(argv=None):
    parser = argparse.ArgumentParser(description='저장한 관리 컴포넌트 식별 결과와 근거를 조회합니다.')
    parser.add_argument('--results', type=Path, required=True, help='result.json이 있는 결과 폴더')
    parser.add_argument('--pid', type=int)
    parser.add_argument('--component', choices=tuple(ROLES))
    parser.add_argument('--offset', type=int, default=0)
    parser.add_argument('--limit', type=int, default=50)
    parser.add_argument('--detail', action='store_true', help='누락·충돌·지원 근거 및 관찰 원문 포함')
    parser.add_argument('--json', action='store_true')
    args = parser.parse_args(argv)
    try:
        result = query_components(args.results, pid=args.pid, component=args.component,
                                  offset=args.offset, limit=args.limit, detail=args.detail)
        if args.json or args.detail:
            print(json.dumps(result, ensure_ascii=False, indent=2))
        else:
            print(f"status={result['status']} total={result['total']} offset={args.offset} limit={args.limit}")
            print('PID\tCOMPONENT\tKIND\tIDENTIFICATION\tEXECUTABLE')
            for row in result['records']:
                print('\t'.join(json.dumps(row.get(k), ensure_ascii=False) for k in (
                    'host_pid', 'role', 'category', 'classification', 'executable')))
        return 1 if result['status'] in ('failed', 'not_requested') else 2 if result['status'] == 'partial' else 0
    except (EvidenceError, OSError, ValueError, KeyError, TypeError) as exc:
        print(str(exc), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
