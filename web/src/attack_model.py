"""Build process-centred attack hypotheses and kernel-guided process peek views from verified observations."""
import copy
import hashlib
from pathlib import Path
from memfd_findings import add_memfd_findings

PEEK_EXECUTION_KINDS = {
    'loader_or_runtime_hijack_env', 'entrypoint_outside_exe',
    'unlinked_executable', 'memfd_executable',
    # Read previously saved check results without rewriting their observations.
    'HIJACK_OR_LOADER_ENV_VARS', 'AUXV_ENTRY_OUTSIDE_EXE_FILE',
    'UNLINKED_EXECUTABLE_BINARY', 'MEMFD_EXECUTABLE_BINARY',
}


def trusted_checks(result, process):
    if result.get('status') != 'finished' or not result.get('post_analysis_hash_verified'):
        return {}
    valid = {}
    for kind, entry in result.get('checks', {}).items():
        data = entry.get('data', {})
        if entry.get('status') not in ('complete', 'partial'):
            continue
        if data.get('pid') != process['host_pid']:
            continue
        if not process.get('task_address') or data.get('task_address') != process['task_address']:
            continue
        valid[kind] = data
    return valid


def region_permission(process, address, mm_address=None):
    point = int(address, 16)
    for space in process.get('address_spaces') or []:
        if mm_address is not None and space.get('mm_address') != mm_address:
            continue
        for mapping in space.get('mappings') or []:
            if int(mapping['start'], 16) <= point < int(mapping['end'], 16):
                perms = mapping.get('permissions', {})
                return ''.join(letter if perms.get(name) else '-' for name, letter in
                               [('read', 'r'), ('write', 'w'), ('execute', 'x')])
    return None


def page_context(image, page):
    comparison = page.get('comparison', {})
    ranges = comparison.get('changed_ranges', [])
    if not ranges:
        return None
    sources = [comparison.get('cache_source') or page.get('cache_source', {}), page.get('memory_source', {})]
    raw_pages = []
    try:
        for source in sources:
            from_core = source.get('source') == 'poddump_core'
            path = image
            if from_core:
                from forensic_service import sha256
                path = Path(source['core_path'])
                if sha256(path) != source['core_sha256']:
                    raise ValueError('Core evidence hash mismatch')
            offset = source['core_file_offset'] if from_core else source['dump_file_offset']
            if type(offset) is not int or offset < 0:
                raise ValueError('Invalid evidence offset')
            with path.open('rb') as stream:
                stream.seek(offset)
                raw = stream.read(4096)
            if len(raw) != 4096 or hashlib.sha256(raw).hexdigest() != source['sha256']:
                raise ValueError('Page evidence hash mismatch')
            raw_pages.append(raw)
        first = ranges[0]['start']
        start = max(0, first - 8) // 8 * 8
        end = min(4096, start + 32)
        return {'offset': start, 'length': end-start,
                'before_hex': raw_pages[0][start:end].hex(),
                'after_hex': raw_pages[1][start:end].hex(),
                'source': 'captured file cache and process page; full page SHA-256 verified',
                'sources': ['poddump_core' if s.get('source') == 'poddump_core' else 'kernel_dump' for s in sources],
                'non_atomic_with_kernel_dump': any(s.get('source') == 'poddump_core' for s in sources)}
    except (OSError, KeyError, TypeError, ValueError) as error:
        return {'error': str(error)}


def _build_process_peek_view(process, checked):
    peek = checked.get('peek', {})
    isolation = checked.get('isolation', {})
    exec_id = peek.get('execution_identity') or {}
    exec_from_rel = process.get('execution') or {}
    return {
        'available': bool(peek or isolation.get('credentials') or exec_from_rel),
        'core_attachment': peek.get('core_attachment'),
        'execution_identity': {
            'comm': exec_id.get('comm') or process.get('process_name'),
            'exe_file': exec_id.get('exe_file') or exec_from_rel.get('executable'),
            'execfn': exec_id.get('execfn'),
            'cmdline': exec_id.get('cmdline') or exec_from_rel.get('argument_vector'),
            'environment': exec_id.get('environment'),
            'auxv': exec_id.get('auxv'),
            'address_layout': exec_id.get('address_layout'),
            'heap_bytes': exec_id.get('heap_bytes'),
            'identity_observations': exec_id.get('identity_observations') or [],
        },
        'credentials': isolation.get('credentials'),
        'namespace_comparisons': isolation.get('namespace_comparisons'),
        'thread_peeks': peek.get('thread_peeks') or [],
    }


def build_investigation(relations, results, context, image=None, detail_pid=None):
    processes = {int(pid): p for pid, p in relations.get('processes', {}).items()}
    nodes = {}
    for pid, process in processes.items():
        result = results.get(pid, {'status': 'not_run'})
        checked = trusted_checks(result, process)
        base_checks = [k for k in ('code', 'memfd', 'isolation', 'peek') if k in checked]
        nodes[pid] = {
            'pid': pid, 'name': process.get('process_name'), 'parent': process.get('host_ppid'),
            'task_address': process.get('task_address'), 'start_time': process.get('start_boottime_ns'),
            'container_pid': process.get('namespace_pid'),
            'status': result.get('status', 'not_run'), 'priority': 'unknown',
            'findings': [], 'code_pages': [], 'code_same_pages': 0, 'review_pages': 0,
            'checked': list(checked),
            'partial': len(base_checks) < 4 or any(not checked[k].get('analysis_complete') for k in base_checks),
        }
        node = nodes[pid]
        code_data = checked.get('code', {})
        for region in code_data.get('tampered_regions', []):
            for page in region.get('anomalous_pages', []):
                comparison = page.get('comparison', {})
                if comparison.get('status') in ('different_from_captured_cache', 'different') and comparison.get('changed_bytes', 0) > 0:
                    item = {**copy.deepcopy(page), 'file_path': region.get('file_path'),
                            'vma_start': region.get('vma_start'), 'vma_end': region.get('vma_end'),
                            'mm_address': region.get('mm_address', code_data.get('mm_address')),
                            'permissions': region_permission(process, page['virtual_address'], region.get('mm_address', code_data.get('mm_address')))}
                    if detail_pid == pid and image:
                        item['byte_context'] = page_context(image, page)
                    node['code_pages'].append(item)
                elif comparison.get('status') in ('same_as_captured_cache', 'identical'):
                    node['code_same_pages'] += 1
                else:
                    node['review_pages'] += 1
            if region.get('vma_writable_wx_violation'):
                node['review_pages'] += 1
        if node['code_pages']:
            node['findings'].append({
                'kind': 'code_change', 'priority': 'high', 'title': '실행 코드 변경',
                'summary': f"파일과 연결된 실행 페이지 {len(node['code_pages'])}개의 내용이 수집된 파일 캐시와 다릅니다.",
                'changed_bytes': sum(p['comparison']['changed_bytes'] for p in node['code_pages']),
                'regions': node['code_pages'][:32], 'region_count': len(node['code_pages']),
                'sources': [], 'unconfirmed': '최초 원본, 변경 주체와 쓰기 완료 시각은 이 차이만으로 확정되지 않습니다.',
            })
        elif node['review_pages']:
            node['findings'].append({'kind': 'executable_review', 'priority': 'review',
                                     'title': '실행 메모리 추가 확인',
                                     'summary': '쓰기·실행 권한 또는 비교하지 못한 코드 후보가 있습니다.',
                                     'data': code_data})

        anon_exec = []
        for region in code_data.get('anonymous_exec_regions', []):
            if (region.get('present_pages') or 0) <= 0:
                continue
            size = region.get('size_bytes')
            total_pages = region.get('total_pages')
            if total_pages is None and type(size) is int and size >= 0:
                total_pages = (size + 4095) // 4096
            preview = region.get('first_present_page_preview')
            if not preview:
                preview = next((page for page in region.get('sample_pages', []) if page.get('preview_hex')), None)
            anon_exec.append({**region, 'is_rwx': region.get('is_rwx', region.get('is_rwx_vma')),
                              'total_pages': total_pages, 'first_present_page_preview': preview})
        if anon_exec:
            has_rwx = any(r.get('is_rwx') for r in anon_exec)
            node['findings'].append({
                'kind': 'anon_exec_code',
                'priority': 'high' if has_rwx else 'review',
                'title': '파일 없는 익명 실행 메모리 (RWX)' if has_rwx else '파일 없는 익명 실행 메모리',
                'summary': f"파일에 연결되지 않은 실행 가능한 익명 메모리 영역 {len(anon_exec)}개(상주 페이지 {sum(r.get('present_pages', 0) for r in anon_exec)}개)가 관측됩니다.",
                'regions': anon_exec[:16],
                'unconfirmed': 'JIT 런타임(V8·JVM·PyPy 등) 코드 캐시일 수 있으며, 셸코드 인젝션 여부는 실행 문맥과 함께 판단합니다.',
            })

        isolation = checked.get('isolation', {})
        host_refs = []
        mnt_differs = isolation.get('mount_namespace_differs_from_host')
        if mnt_differs is None:
            mnt_match = isolation.get('namespace_comparisons', {}).get('mnt_namespace', {}).get('matches_host')
            mnt_differs = (not mnt_match) if mnt_match is not None else None
        if mnt_differs is True:
            roots = isolation.get('filesystem_roots') or isolation.get('filesystem_boundaries') or {}
            for kind, item in roots.items():
                if item.get('same_as_host_mount_namespace') is True or item.get('same_as_host_pid1_mount_ns') is True:
                    host_refs.append({'reference': kind, **item})
            fds_list = isolation.get('cross_namespace_fds') or isolation.get('host_file_descriptors') or []
            for item in fds_list:
                if item.get('same_as_host_mount_namespace') is True or item.get('same_as_host_pid1_mount_ns') is True:
                    host_refs.append({'reference': 'fd', **item})
        if host_refs:
            node['findings'].append({
                'kind': 'host_boundary', 'priority': 'high', 'title': '호스트 영역 접근 의심',
                'summary': '프로세스의 마운트 namespace 밖에 있는 호스트 파일·폴더 참조가 관측됩니다.',
                'references': host_refs,
                'unconfirmed': '허용된 FD 전달이나 설정 공유일 수 있으며, 탈출 경로와 악용 여부는 미확정입니다.',
            })

        creds = isolation.get('credentials') or {}
        if creds.get('cred_pointer_mismatch') is True:
            node['findings'].append({
                'kind': 'cred_anomaly', 'priority': 'high', 'title': '커널 자격 증명 포인터 불일치',
                'summary': f"task_struct의 real_cred({creds.get('real_cred_address')})와 cred({creds.get('cred_address')})가 서로 다릅니다.",
                'data': creds,
                'unconfirmed': '커널 자격 증명 오버라이드(override_creds) 중이거나 비정상 권한 변경일 수 있습니다.',
            })

        peek = checked.get('peek', {})
        peek_obs = (peek.get('execution_identity') or {}).get('identity_observations') or []
        hijack_obs = [
            o for o in peek_obs
            if o.get('kind') in PEEK_EXECUTION_KINDS
        ]
        if hijack_obs:
            is_high = any(o.get('severity') == 'high' for o in hijack_obs)
            node['findings'].append({
                'kind': 'execution_hijack',
                'priority': 'high' if is_high else 'review',
                'title': '로더·실행 경로 변조 징후',
                'summary': ' / '.join(o.get('summary', '') for o in hijack_obs),
                'observations': hijack_obs,
                'unconfirmed': '의도된 디버깅·라이브러리 주입 설정일 수 있으므로 실제 로드된 모듈과 대조합니다.',
            })

        memfd = checked.get('memfd', {})
        discoveries = memfd.get('discoveries') if 'discoveries' in memfd else memfd.get('memfd_objects', [])
        shared = [obj for obj in discoveries if (obj.get('sharing_processes_count') or 0) > 1]
        if shared:
            executable = any('EXEC' in p.get('permissions', []) for obj in shared for p in (obj.get('peers') or obj.get('sharing_peers') or []))
            node['findings'].append({
                'kind': 'shared_memory', 'priority': 'review' if executable else 'information',
                'title': '메모리 파일을 통한 코드 공유' if executable else '공유 메모리 연결',
                'summary': '같은 메모리 파일을 참조하는 프로세스들이 있습니다. PRIVATE 매핑의 내용은 다를 수 있습니다.',
                'objects': shared[:16], 'unconfirmed': '공유 관계와 FD 부재만으로 인젝션을 판정하지 않습니다.',
            })

        if detail_pid == pid:
            node['process_peek'] = _build_process_peek_view(process, checked)

    edges = []
    context_trusted = context.get('post_analysis_hash_verified') is True
    if context_trusted:
        actual_mms = {p['pid']: {p.get('mm_address')} | {space.get('mm_address') for space in p.get('thread_address_spaces', [])}
                      for p in context.get('processes', [])
                      if p['pid'] in nodes and p.get('task_address') == nodes[p['pid']]['task_address']}
        for access in context.get('memory_access', []):
            source = access.get('source_pid')
            if source not in nodes or access.get('operations_symbol') != 'proc_mem_operations':
                continue
            source_tasks = {nodes[source]['task_address']} | {thread.get('task_address') for thread in processes[source].get('threads', [])}
            if access.get('source_task_address') not in source_tasks:
                continue
            for target in access.get('target_pids', []):
                if target not in nodes or target == source:
                    continue
                if not access.get('target_mm_address') or access['target_mm_address'] not in actual_mms.get(target, set()):
                    continue
                known_mms = {s.get('mm_address') for s in processes[target].get('address_spaces', [])}
                if access.get('target_mm_address') not in known_mms:
                    continue
                edge = {**access, 'source': source, 'target': target,
                        'kind': 'process_memory_fd', 'label': f"쓰기 가능한 메모리 FD {access['fd']}" if access.get('writable') else f"메모리 읽기 FD {access['fd']}"}
                edges.append(edge)
                changed_in_mm = [page for page in nodes[target]['code_pages']
                                 if page.get('mm_address') == access.get('target_mm_address')]
                if not access.get('writable') or not changed_in_mm:
                    continue
                code = next(f for f in nodes[target]['findings'] if f['kind'] == 'code_change')
                code.update(title='코드 인젝션 의심',
                            summary='실행 코드의 바이트 차이와, 다른 프로세스의 쓰기 가능한 메모리 FD가 같은 대상 주소 공간에 연결됩니다.')
                code['sources'].append(edge)
                nodes[source]['findings'].append({
                    'kind': 'process_memory_access', 'priority': 'high', 'title': '다른 프로세스 코드 접근 의심',
                    'summary': f"실행 코드가 달라진 PID {target}의 주소 공간을 쓰기 가능한 FD {access['fd']}로 열고 있습니다.",
                    'target_pid': target, 'reference': edge,
                    'unconfirmed': '현재 열린 참조이며 이 FD로 실제 쓰기를 완료했는지는 미확정입니다.',
                })
    edges.extend(add_memfd_findings(nodes, processes, context, detail_pid))
    for pid, node in nodes.items():
        node['findings'].sort(key=lambda f: ({'high': 0, 'review': 1, 'information': 2}[f['priority']],
                                           {'memfd_code': 0, 'code_change': 1, 'memfd_code_relation': 2}.get(f['kind'], 3)))
        node['priority'] = node['findings'][0]['priority'] if node['findings'] else 'none' if node['checked'] else 'unknown'
        node['headline'] = node['findings'][0]['title'] if node['findings'] else '분석 대기' if node['status'] in ('not_run', 'running') else '분석 실패 · 근거 확인 필요' if node['status'] == 'failed' else '코드 사본 · 바이트 차이 없음' if node['code_same_pages'] else '현재 근거로 판단 보류' if node['partial'] else '추가 의심 근거 없음' if node['checked'] else '분석 대기'
        node['injection_target'] = any(f['kind'] == 'code_change' and f.get('sources') for f in node['findings'])
        node['execution_observed'] = any(f['kind'] == 'memfd_code' and f.get('execution_proofs') for f in node['findings'])
        if detail_pid != pid:
            node['findings'] = [{k: v for k, v in f.items() if k not in ('regions', 'data', 'references', 'objects', 'reference', 'observations')} for f in node['findings']]
        node.pop('code_pages')
    ordered = sorted(nodes.values(), key=lambda n: (not (n['injection_target'] or n['execution_observed']), {'high': 0, 'review': 1, 'information': 2, 'none': 3, 'unknown': 4}[n['priority']], n['pid']))
    if detail_pid is not None:
        return {'process': nodes[detail_pid], 'raw': results.get(detail_pid), 'context': context,
                'edges': [e for e in edges if e['source'] == detail_pid or e['target'] == detail_pid]}
    return {'nodes': ordered, 'edges': edges,
            'default_pid': ordered[0]['pid'] if ordered else None,
            'suspicious_count': sum(n['priority'] == 'high' for n in ordered)}
