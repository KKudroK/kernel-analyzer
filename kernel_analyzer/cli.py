"""Common offline entry point with explicit analysis scopes and result envelopes."""
import argparse
import contextlib
import json
from pathlib import Path
import sys
import traceback

from .common.capture import DumpCase, EvidenceError, require, sha256_file
from .common.provenance import source_hashes


def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(encoding='utf-8', errors='backslashreplace')
    parser = argparse.ArgumentParser(description='프로세스 관계·네트워크 증거·파일 복구를 모듈별로 분석합니다.')
    parser.add_argument('mode', choices=('relations', 'network', 'files', 'all'))
    parser.add_argument('--case', type=Path, help='KernelDump schema 2 수집 폴더')
    parser.add_argument('-f', '--file', type=Path, help='LiME 파일 (relations 모드만)')
    parser.add_argument('-s', '--symbols', type=Path, required=True)
    parser.add_argument('-m', '--manifest', type=Path, nargs='+', help='PodDump 수집 기록 (relations 대상)')
    parser.add_argument('--pid', type=int, nargs='+', help='관계·네트워크 대상의 노드 PID; 파일 복구 목록은 전역')
    parser.add_argument('-o', '--output', type=Path, required=True, help='아직 없는 새 결과 폴더')
    parser.add_argument('--feature', choices=('all','identity','network','files','memory','activity','pending','execution'), default='all')
    parser.add_argument('--carve-tls', action='store_true', help='구조 참조에 더해 물리 메모리의 TLS 후보도 탐색')
    parser.add_argument('--max-carve-bytes', type=int, default=4*1024**3)
    parser.add_argument('--no-contents', action='store_true', help='관계 분석의 내용 읽기만 생략')
    parser.add_argument('--max-mapped-file-bytes', type=int, default=256*1024**2)
    parser.add_argument('--max-mapped-bytes', type=int, default=2*1024**3)
    args = parser.parse_args(argv)
    if args.mode in ('relations','all') and not (args.pid or args.manifest):
        parser.error('relations/all에는 --pid 또는 --manifest가 필요합니다.')
    if args.pid and any(p <= 0 for p in args.pid):
        parser.error('PID는 양수여야 합니다.')
    if args.max_carve_bytes <= 0:
        parser.error('--max-carve-bytes는 양수여야 합니다.')
    if min(args.max_mapped_file_bytes,args.max_mapped_bytes) <= 0:
        parser.error('매핑 읽기 한도는 양수여야 합니다.')
    if args.mode != 'relations' and (not args.case or args.file):
        parser.error('network/files/all에는 --case를 사용합니다.')
    if args.mode == 'relations' and bool(args.case) == bool(args.file):
        parser.error('relations에는 --case 또는 --file 중 하나를 지정합니다.')
    if args.mode != 'relations' and args.feature != 'all':
        parser.error('--feature는 relations 모드에 사용합니다.')
    if args.mode in ('network','files') and args.manifest:
        parser.error('--manifest는 relations/all 모드에 사용합니다.')
    if args.mode == 'files' and args.pid:
        parser.error('files는 전역 목록입니다. 프로세스별 파일은 relations --feature files를 사용합니다.')
    if args.no_contents and args.mode not in ('relations', 'all'):
        parser.error('--no-contents는 relations/all의 관계 분석에 사용합니다.')
    if args.carve_tls and args.mode not in ('network', 'all'):
        parser.error('--carve-tls는 network/all 모드에 사용합니다.')
    try:
        out = args.output.resolve()
        require(not out.exists(), 'Output directory already exists')
        symbols = args.symbols.resolve(strict=True)
        inputs = [symbols if symbols.is_dir() else symbols.parent]
        if args.case:
            case = DumpCase(args.case)
            image = case.image
            inputs.append(case.directory)
            capture = case.provenance()
        else:
            image = args.file.resolve(strict=True)
            inputs.append(image.parent)
            capture = {'image': str(image), 'lime_sha256': sha256_file(image), 'atomic': False}
        for path in args.manifest or []:
            inputs.append(path.resolve() if path.is_dir() else path.resolve().parent)
        require(not any(out == p or out.is_relative_to(p) for p in inputs), 'Output must be outside input directories')
        out.mkdir(parents=True)
        modes = ('relations','network','files') if args.mode == 'all' else (args.mode,)
        envelope = {'schema_version': 1, 'tool': 'kernel_analyzer', 'mode': args.mode,
                    'capture': capture, 'status': 'complete', 'modules': {}, 'errors': [],
                    'source_sha256': source_hashes()}
        for mode in modes:
            try:
                with (out/(mode+'.log')).open('w', encoding='utf-8') as log, \
                        contextlib.redirect_stdout(log), contextlib.redirect_stderr(log):
                    if mode == 'relations':
                        from .relations.process_relations import main as run
                        options = ['-f',str(image),'-s',str(symbols),'-o',str(out/'relations.json'),
                                   '--cache-dir',str(out/'cache'),'--feature',args.feature]
                        if args.pid: options += ['--pid', *map(str,args.pid)]
                        if args.manifest: options += ['-m', *map(str,args.manifest)]
                        if args.no_contents: options += ['--no-contents']
                        code = run(options)
                        report = 'relations.json'
                    elif mode == 'network':
                        from .network.output import main as run
                        selected_pids = args.pid
                        if args.mode == 'all' and args.manifest:
                            require((out/'relations.json').is_file(), 'Cannot select manifest targets without relationship results')
                            targets = json.loads((out/'relations.json').read_text(encoding='utf-8'))
                            excluded = set(targets.get('coverage',{}).get('identity_rejected_pids',[]))
                            excluded.update(targets.get('coverage',{}).get('missing_pids',[]))
                            selected_pids = [pid for pid in targets.get('target_pids',[]) if pid not in excluded]
                            require(bool(selected_pids), 'No verified manifest targets; network scope was not expanded')
                        options = ['--case',str(args.case),'--symbols',str(symbols),'--output',str(out/'network'),
                                   '--cache-dir',str(out/'cache'),'--max-carve-bytes',str(args.max_carve_bytes),'--limit','1','--body-lines','1']
                        if not args.carve_tls: options += ['--no-carve']
                        for pid in selected_pids or []: options += ['--pid',str(pid)]
                        code = run(options)
                        report = 'network/evidence.json'
                    else:
                        from .recovery.file_selection import cli as run
                        code = run(['--case',str(args.case),'--symbols',str(symbols),'--output',str(out/'files'),
                                    '--cache-dir',str(out/'cache'),'--no-interactive',
                                    '--max-mapped-file-bytes',str(args.max_mapped_file_bytes),
                                    '--max-mapped-bytes',str(args.max_mapped_bytes)])
                        report = 'files/report.json'
                require(code in (0,1,2), 'Unexpected module exit code')
                require(code == 1 or (out/report).is_file(), 'Module returned without its required report')
                envelope['modules'][mode] = {'status': {0:'complete',1:'failed',2:'partial'}[code],
                    'report': report if (out/report).is_file() else None,
                    'log': mode+'.log',
                    'scope': 'global_file_catalog' if mode == 'files' else 'selected_processes' if args.pid or args.manifest or mode == 'relations' else 'reachable_processes'}
            except Exception as exc:
                with (out/(mode+'.log')).open('a', encoding='utf-8') as log:
                    traceback.print_exc(file=log)
                envelope['modules'][mode] = {'status':'failed','report':None,'error':str(exc),
                                            'error_type':type(exc).__name__,'log':mode+'.log'}
        if args.mode == 'all' and (out/'relations.json').is_file():
            from .links import join_results
            try:
                relations = json.loads((out/'relations.json').read_text(encoding='utf-8'))
                network = json.loads((out/'network/evidence.json').read_text(encoding='utf-8')) if (out/'network/evidence.json').is_file() else None
                catalog = [json.loads(line) for line in (out/'files/files.jsonl').read_text(encoding='utf-8').splitlines() if line] if (out/'files/files.jsonl').is_file() else []
                save(out/'links.json',join_results(relations,network,catalog,capture['lime_sha256']))
                envelope['links'] = 'links.json'
            except Exception as exc:
                envelope['errors'].append({'stage':'resource_links','error':str(exc)})
        input_valid = False
        try:
            require(sha256_file(image) == capture['lime_sha256'], 'Input dump changed during analysis')
            input_valid = True
        except (EvidenceError, OSError) as exc:
            envelope['errors'].append({'stage':'input_integrity','error':str(exc)})
        capture['post_analysis_hash_verified'] = input_valid
        states = [item['status'] for item in envelope['modules'].values()]
        envelope['status'] = 'failed' if not input_valid or all(s == 'failed' for s in states) else 'partial' if envelope['errors'] or any(s != 'complete' for s in states) else 'complete'
        save(out/'result.json',envelope)
        print(json.dumps({'status':envelope['status'],'result':str(out/'result.json')},ensure_ascii=False))
        return {'complete':0,'partial':2,'failed':1}[envelope['status']]
    except (EvidenceError,OSError,ValueError,KeyError) as exc:
        print(str(exc),file=sys.stderr)
        return 1
