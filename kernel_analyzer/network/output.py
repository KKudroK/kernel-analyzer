from __future__ import annotations
from kernel_analyzer.common.provenance import source_hashes, cache_directory
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
import logging
from pathlib import Path, PurePosixPath
import sys
import unicodedata

from kernel_analyzer.common.capture import EvidenceError, require, sha256_file
from kernel_analyzer.network.application import application_runs, http_messages, text_view
from kernel_analyzer.network.scan import BASE, analyze_network, build_parser, nonnegative, positive, save_json
from kernel_analyzer.network.text import decode_text
from kernel_analyzer.network.tls import TLSInspector, TLSRecovery, digest

LABELS = {'decrypted': '복호화 성공', 'plaintext': '평문 후보', 'ciphertext': '미복호화 TLS 후보'}


def make_item(identifier, kind, title, data, file, sources, **extra):
    return {'id': identifier, 'kind': kind, 'title': title, 'bytes': len(data),
            'sha256': digest(data), 'file': file, 'view': text_view(data),
            'http': http_messages(data), 'sources': sources, **extra}


def build_evidence(probe, report, args):
    print('Inspecting kTLS contexts and retained TLS records...', file=sys.stderr, flush=True)
    output, case = args.output, probe.b.case
    (output / 'tls').mkdir()
    (output / 'readable').mkdir()
    inspector, contexts, keys = TLSInspector(probe), [], []
    for socket in report['sockets']:
        if socket.get('protocol') == 6 and socket.get('sock_address'):
            row, found = inspector.inspect(socket)
            contexts.append(row)
            keys.extend(found)
    recovery = TLSRecovery(case, output, keys, args.max_tls_candidates,
                           args.max_crypto_attempts, args.max_tls_records)
    items, references = [], defaultdict(list)
    for socket in report['sockets']:
        for queue in socket['queues']:
            for skb in queue['buffers']:
                references[skb].append({'kind': 'socket_queue', 'socket': socket.get('sock_address'),
                                         'queue': queue['name'], 'queue_status': queue['status'], 'skb': skb})
        stream = socket.get('receive_stream', {})
        if stream.get('status') == 'complete' and stream.get('payload'):
            file = stream['payload']['file']
            data = (output / file).read_bytes()
            source = {'kind': 'tcp_receive_suffix', 'socket': socket['sock_address'],
                      'file': file, 'copied_seq': stream['copied_seq'],
                      'sequence_records': stream['sequence_records']}
            recovery.source(data, source)
            # Stream plain text has an established ordering but remains an
            # observed suffix, not a complete historical connection.
            if decode_text(data[:8192])['status'] == 'decoded':
                items.append(make_item('plain-' + str(len(items)+1), 'plaintext', 'TCP 수신 버퍼의 평문 후보',
                                       data, file, [source], socket=socket['sock_address'],
                                       interpretation='수신 큐에서 재구성한 연속 구간입니다. 전체 통신 기록은 아닙니다.'))
    for skb, data in probe.payloads.items():
        source = {'kind': 'skb_payload', 'skb': skb, 'references': references[skb],
                  'segments': probe.buffers[skb].get('segments', [])}
        recovery.source(data, source)
        # Preserve useful individual buffers even if queue traversal failed.
        if data and decode_text(data[:8192])['status'] == 'decoded':
            file = probe.buffers[skb]['payload']['file']
            items.append(make_item('plain-' + str(len(items)+1), 'plaintext', '개별 네트워크 버퍼의 평문 후보',
                                   data, file, [source],
                                   socket=references[skb][0].get('socket') if references[skb] else None,
                                   interpretation='개별 버퍼입니다. 수신 스트림과 중복될 수 있으며 버퍼 간 순서는 추정하지 않습니다.'))
    if not args.no_carve:
        print('Scanning selected physical ranges for complete TLS record candidates...', file=sys.stderr, flush=True)
        recovery.carve(args.max_carve_bytes)
    tls = recovery.result()
    tls['carving_enabled'] = not args.no_carve
    for key, run_records in application_runs(tls['records']):
        data = b''.join((output / r['plaintext_file']).read_bytes() for r in run_records)
        ident = 'decrypted-' + str(sum(x['kind'] == 'decrypted' for x in items) + 1)
        file = 'readable/' + ident + '.bin'
        (output / file).write_bytes(data)
        view = text_view(data, limit=min(len(data), 4 * 1024 * 1024))
        text_file = None
        if view['text'] is not None and not view['preview_truncated']:
            text_file = 'readable/' + ident + '.txt'
            (output / text_file).write_text(view['text'], encoding='utf-8', newline='\n')
        items.append(make_item(ident, 'decrypted', '인증 검증을 통과한 복호화 내용', data, file,
                               [s for r in run_records for s in r['sources']][:32],
                               socket=run_records[0]['key_socket'], key_id=key, authentication='passed',
                               sequence_start=run_records[0]['sequence'], sequence_end=run_records[-1]['sequence'],
                               record_files=[r['ciphertext_file'] for r in run_records], text_file=text_file,
                               interpretation='동일 키의 연속 TLS 레코드만 결합했습니다. 빠진 순서 번호를 넘어 연결하지 않습니다.'))
    for i, candidate in enumerate(tls['candidates'], 1):
        if not candidate.get('network_context_present'):
            continue
        items.append({'id': 'cipher-' + str(i), 'kind': 'ciphertext',
                      'title': 'TCP 패킷에서 확인한 TLS 후보' if candidate.get('packet') else '소켓 버퍼의 TLS 후보',
                      'bytes': candidate['bytes'], 'sha256': candidate['sha256'], 'file': candidate['file'],
                      'sources': candidate['sources'], 'http': [], 'reason': candidate['reason'],
                      'packet': candidate.get('packet'),
                      'interpretation': '소켓 버퍼 또는 체크섬이 유효한 TCP 패킷과 연결된 TLS 형식 후보입니다. 복호화 성공을 의미하지 않습니다.'})
    items.sort(key=lambda item: ({'decrypted': 0, 'plaintext': 1, 'ciphertext': 2}[item['kind']],
                                  not bool(item.get('http'))))
    result = {'schema': 1, 'tool': 'network_evidence', 'created_utc': datetime.now(timezone.utc).isoformat(),
              'case_name': args.label or case.directory.name, 'input': report['input'], 'decoder': report['decoder'],
              'capture': {'policy': case.manifest.get('filter'), 'scope': case.manifest['scope'],
                          'strict_kernel_only': case.manifest.get('strict_kernel_only'), 'atomic': False},
              'network_summary': report['summary'], 'tls': tls, 'ktls_contexts': contexts,
              'sockets': report['sockets'], 'items': items,
              'options': {k: str(v) if isinstance(v, Path) else v for k,v in vars(args).items()},
              'script_sha256': source_hashes(),
              'limits': ['한 번의 비원자적 메모리 수집 결과이며 전체 통신 이력이 아닙니다.',
                         '헤더 모양만 같은 원시 TLS 후보는 통신 목록에서 제외합니다. 상세 후보와 생략 개수는 evidence.json에 기록합니다.',
                         '평문 후보와 인증 복호화 성공을 구분합니다. 문자열만으로 실제 송수신을 확정하지 않습니다.',
                         '호스트 PID와 FD 기준입니다. Pod 이름이나 컨테이너 소속은 자동 확정하지 않습니다.',
                         '원시 메모리에서 찾은 암호문은 현재 커널 버퍼 소유 관계가 확인된 것으로 표시하지 않습니다.',
                         'HTTP/1의 명시적 길이만 해석합니다. chunked, 압축 해제, HTTP/2, HTTP/3은 미지원입니다.',
                         'HTTP 본문 길이 충족은 요청과 응답 전체 거래의 복원을 뜻하지 않습니다. HEAD와 CONNECT 문맥은 확인하지 않습니다.',
                         '암호화 키는 화면이나 파일에 내보내지 않습니다. 주소와 해시로 출처를 기록합니다.']}
    tls_incomplete = bool(tls.get('issues') or any(
        value for key, value in tls.get('statistics', {}).items() if key.endswith('_limit_reached'))
        or any(context.get('errors') or any(d.get('status') == 'unreadable'
               for d in context.get('directions', [])) for context in contexts))
    result['status'] = 'partial' if tls_incomplete or report['summary']['status'] == 'partial' else 'complete_within_scope'
    save_json(output / 'evidence.json', result)
    print_plain_report(result, args, (output / 'evidence.json').resolve(), save_plain=output / 'output.txt')
    return result


def safe_text(value, multiline=False):
    """Never let evidence issue terminal commands or overwrite displayed lines."""
    result = []
    for char in str(value if value is not None else ''):
        code = ord(char)
        if char == '\n' and multiline:
            result.append('\n')
        elif char == '\t' and multiline:
            result.append('    ')
        elif code in (0x60, 0xb7) or unicodedata.category(char) in ('Cc', 'Cf', 'Cs', 'Zl', 'Zp'):
            result.append('\\u' + format(code, '04x'))
        else:
            result.append(char)
    return ''.join(result)


def endpoint(row, side):
    return f'[{row.get(side + "_ip", "?")}]:{row.get(side + "_port", "?")}'


def owners(socket):
    return ', '.join(f'{o.get("comm", "?")} / PID {o.get("pid", "?")} / FD {o.get("fd", "?")}'
                     for o in socket.get('owners', [])) or '소유 프로세스 미확정'


def socket_addresses(item):
    addresses = {item.get('socket')}
    for source in item.get('sources', []):
        addresses.add(source.get('socket'))
        addresses.update(ref.get('socket') for ref in source.get('references', []))
    return addresses - {None}


def load_report(path):
    path = path / 'evidence.json' if path.is_dir() else path
    require(path.stat().st_size <= 256 * 1024**2, 'Evidence report exceeds 256 MiB')
    report = json.loads(path.read_text(encoding='utf-8'))
    require(isinstance(report, dict) and report.get('tool') == 'network_evidence'
            and report.get('schema') == 1, 'network_evidence schema 1 required')
    for field in ('tls', 'network_summary', 'input'):
        require(isinstance(report.get(field), dict), 'Missing report field: ' + field)
    for field in ('items', 'sockets', 'ktls_contexts'):
        require(isinstance(report.get(field), list), 'Missing report field: ' + field)
    return report, path.resolve()


def select_items(report, args):
    sockets = {s.get('sock_address'): s for s in report['sockets'] if s.get('protocol_name')}
    items = report['items']
    if args.detail:
        require(any(i.get('id') == args.detail for i in items), 'Unknown evidence ID: ' + args.detail)
    def matches(item):
        if args.detail and item.get('id') != args.detail:
            return False
        if args.kind != 'all' and item.get('kind') != args.kind:
            return False
        haystack = [item.get('id'), item.get('title'), item.get('view', {}).get('text'), item.get('packet')]
        for address in socket_addresses(item):
            socket = sockets.get(address, {})
            haystack.extend([owners(socket), endpoint(socket,'local'), endpoint(socket,'remote')])
        for http in item.get('http', []):
            haystack.extend([http.get('start_line'), http.get('headers'), http.get('body', {}).get('text')])
        return args.search.casefold() in ' '.join(str(x) for x in haystack).casefold()
    return [i for i in items if matches(i)]


def read_recovered_text(item, report_path, encoding='auto', max_bytes=16*1024**2):
    require(item.get('kind') in ('plaintext', 'decrypted'), 'Ciphertext is not plaintext')
    name = item.get('file')
    require(isinstance(name, str) and name and '\\' not in name and ':' not in name,
            'Invalid recovered artifact path')
    relative = PurePosixPath(name)
    require(not relative.is_absolute() and '..' not in relative.parts, 'Artifact path escapes result directory')
    root = Path(report_path).resolve(strict=True).parent
    path = (root / name).resolve(strict=True)
    require(path.is_relative_to(root) and path.is_file(), 'Artifact must be a file inside result directory')
    length = item.get('bytes')
    require(type(length) is int and 0 <= length <= max_bytes, 'Recovered payload exceeds text byte limit')
    require(path.stat().st_size == length, 'Recovered payload size mismatch')
    with path.open('rb') as stream:
        data = stream.read(max_bytes + 1)
    require(len(data) == length and hashlib.sha256(data).hexdigest() == item.get('sha256'),
            'Recovered payload hash mismatch')
    decoded = decode_text(data, encoding)
    return {'file':name, 'bytes':len(data), 'sha256':item['sha256'], **decoded}


def add_output_arguments(parser):
    parser.add_argument('--show', type=Path, help='기존 evidence.json 또는 결과 디렉터리')
    parser.add_argument('--strings', action='store_true', help='검증한 평문 문자열만 출력')
    parser.add_argument('--kind', choices=('all', 'decrypted', 'plaintext', 'ciphertext'), default='all')
    parser.add_argument('--detail', help='증거 ID 하나 선택')
    parser.add_argument('--search', default='', help='저장된 주소, PID, 헤더와 미리보기 검색')
    parser.add_argument('--limit', type=nonnegative, default=5, help='표시할 항목 수, 0이면 전체')
    parser.add_argument('--body-lines', type=nonnegative, default=12, help='문자열 표시 줄 수, 0이면 전체')
    parser.add_argument('--text-max-bytes', type=nonnegative, default=16*1024**2, help='항목별 문자열 읽기 한도')
    parser.add_argument('--evidence', action='store_true', help='원본 SHA256과 덤프 출처 추가 표시')


def render_plain_report(report, args, report_path):
    require(not (args.strings and args.kind == 'ciphertext'), '--strings requires plaintext or decrypted records')
    selected = select_items(report, args)
    if args.strings:
        selected = [item for item in selected if item['kind'] in ('plaintext', 'decrypted')]
    visible = selected[:args.limit] if args.limit else selected
    chunks, notes = [], []
    sockets = {s.get('sock_address'): s for s in report['sockets'] if s.get('protocol_name')}
    if not args.strings:
        summary, tls = report['network_summary'], report['tls']
        chunks.extend([
            '수집본: ' + safe_text(report.get('case_name', '?')) + '\n',
            '분석 상태: ' + safe_text(summary.get('status', '?')) + '\n',
            f'프로세스 {summary.get("processes_examined", 0)} / 소켓 {summary.get("ip_socket_count", 0)}\n',
            f'인증 복호화 {tls.get("authenticated_records", 0)} 레코드 / 평문 {tls.get("authenticated_plaintext_bytes", 0)} bytes\n',
            f'항목 {len(visible)}/{len(selected)}개 표시\n'])
        if not tls.get('crypto_available', True):
            chunks.append('복호화 미실행: 암호 연산 엔진 비활성\n')
        for name in ('scan_byte_limit_reached','candidate_limit_reached','authentication_limit_reached','record_output_limit_reached'):
            if tls.get('statistics', {}).get(name):
                chunks.append('분석 제한 도달: ' + name + '\n')
    for item in visible:
        kind = item['kind']
        if args.strings:
            if len(visible) > 1:
                chunks.append('\n[' + safe_text(item['id']) + ']\n')
        else:
            chunks.append('\n[' + safe_text(item['id']) + '] ' + LABELS[kind] + f' / {item["bytes"]} bytes\n')
            socket = sockets.get(item.get('socket')) or next(
                (sockets[a] for a in sorted(socket_addresses(item)) if a in sockets), None)
            if socket:
                chunks.append('소켓: ' + safe_text(owners(socket)) + '\n')
                chunks.append('로컬 ' + safe_text(endpoint(socket, 'local')) + ' / 원격 '
                              + safe_text(endpoint(socket, 'remote')) + '\n')
            if kind == 'decrypted':
                chunks.append('TLS 순서 ' + safe_text(item.get('sequence_start', '?')) + ' ~ '
                              + safe_text(item.get('sequence_end', '?')) + ' / AES-GCM 인증 통과\n')
            if any(s.get('kind') == 'physical_carve' for s in item.get('sources', [])):
                chunks.append('원시 수집 영역에서 추출 / 현재 버퍼 소유 관계 미확정\n')
            for http in item.get('http', []):
                if http.get('expected_body_bytes') is not None:
                    chunks.append(f'HTTP 본문 {http.get("recovered_body_bytes", 0)}/{http["expected_body_bytes"]} bytes / '
                                  + ('선언 길이 충족' if http.get('framing_complete') else '일부 복구') + '\n')
            chunks.append('원본: ' + safe_text(item.get('file', '?')) + '\n')
            if args.evidence:
                chunks.append('SHA256: ' + safe_text(item.get('sha256', '?')) + '\n')
                chunks.append('출처: ' + safe_text(json.dumps(item.get('sources', []), ensure_ascii=False)) + '\n')
        if kind == 'ciphertext':
            chunks.append('복호화되지 않았습니다. 원본 암호문 후보를 보존합니다.\n')
            continue
        payload = read_recovered_text(item, report_path, args.encoding, args.text_max_bytes)
        if payload['status'] not in ('decoded', 'empty'):
            notes.append(item['id'] + ': 전체 내용을 텍스트로 판별하지 못했습니다. 원본을 유지합니다.')
            continue
        info = item['id'] + ': 크기와 SHA256 확인 / 인코딩 ' + str(payload.get('encoding'))
        if payload.get('ambiguous') or len(payload.get('compatible_encodings', [])) > 1:
            info += ' / 원래 인코딩 미확정: ' + ', '.join(payload.get('compatible_encodings', []))
        if args.strings:
            notes.append(info)
        else:
            chunks.append(safe_text(info) + '\n\n')
        text = safe_text((payload.get('text') or '').replace('\r\n', '\n'), multiline=True)
        if not args.strings and args.body_lines:
            lines = text.splitlines(keepends=True)
            if len(lines) > args.body_lines:
                text = ''.join(lines[:args.body_lines]).rstrip('\n') + '\n[표시 생략: --body-lines 0 또는 --strings]\n'
        chunks.append(text)
        if not text.endswith('\n'):
            chunks.append('\n')
    if not visible:
        notes.append('조건에 맞는 항목이 없습니다. 과거 통신의 부재를 뜻하지 않습니다.')
    if not args.strings:
        chunks.append('\n전체 통신 기록이 아닌 수집 시점의 복구 가능한 구간입니다.\n')
        chunks.append('보고서: ' + safe_text(report_path) + '\n')
    return ''.join(chunks), notes


def print_plain_report(report, args, report_path, save_plain=None):
    content, notes = render_plain_report(report, args, report_path)
    if save_plain:
        with save_plain.open('x', encoding='utf8', newline='\n') as stream:
            stream.write(content)
    for note in notes:
        print(safe_text(note), file=sys.stderr)
    sys.stdout.write(content)
    sys.stdout.flush()


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, 'reconfigure'):
            stream.reconfigure(encoding='utf-8', errors='backslashreplace', newline='\n')
    parser = build_parser(required_inputs=False)
    parser.description = 'KernelDump 네트워크 증거 분석과 조건부 TLS 복호화. 일반 텍스트 출력.'
    parser.set_defaults(cache_dir=None)
    add_output_arguments(parser)
    parser.add_argument('--label', help='수집본 표시 이름')
    parser.add_argument('--no-carve', action='store_true', help='원시 물리 메모리의 TLS 후보 스캔 생략')
    parser.add_argument('--max-carve-bytes', type=positive, default=4*1024**3)
    parser.add_argument('--max-tls-candidates', type=positive, default=100000)
    parser.add_argument('--max-crypto-attempts', type=positive, default=200000)
    parser.add_argument('--max-tls-records', type=positive, default=10000)
    args = parser.parse_args(argv)
    if args.show:
        if any((args.case, args.symbols, args.output, args.pid, args.fd, args.all)):
            parser.error('--show는 기존 결과 조회이며 분석 입력과 함께 사용할 수 없습니다.')
    elif not all((args.case, args.symbols, args.output)):
        parser.error('새 분석에는 --case, --symbols, --output이 필요합니다. 기존 결과는 --show로 엽니다.')
    if args.strings and args.kind == 'ciphertext':
        parser.error('--strings는 평문 또는 복호화 성공 항목에만 사용할 수 있습니다.')
    logging.basicConfig(level=logging.WARNING, stream=sys.stderr)
    try:
        if args.show:
            report, path = load_report(args.show)
            print_plain_report(report, args, path)
            return 0
        if args.cache_dir is None:
            identity = str(args.symbols.resolve()).encode('utf8')
            args.cache_dir = cache_directory() / ('network-evidence-' + digest(identity)[:20])
        return analyze_network(args, postprocess=lambda probe, report: build_evidence(probe, report, args),
                               console_summary=False, progress_stream=sys.stderr)
    except (EvidenceError, OSError, ValueError, KeyError, TypeError) as exc:
        print(safe_text(type(exc).__name__ + ': ' + str(exc)), file=sys.stderr)
        return 1
