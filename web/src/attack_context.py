"""Read authoritative /proc/PID/mem -> mm links and ptrace relations from one offline kernel dump."""
import argparse
import json
from pathlib import Path
import sys


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--dump', type=Path, required=True)
    parser.add_argument('--symbols', type=Path, required=True)
    parser.add_argument('--pids', type=int, nargs='+', required=True)
    args = parser.parse_args()
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from kernel_analyzer.forensics.shared import (
        Issues, fds, find_task, merge_fields, open_capture, path_name,
        source_metadata, task_threads, tasks,
    )
    from kernel_analyzer.relations.kernel_io import AnalysisError
    from kernel_analyzer.forensics.memfd import MEMFD_FIELDS
    from memfd_code import inspect_memfd_code

    memory, base, layout, reader = open_capture(
        args.dump,
        args.symbols,
        merge_fields(MEMFD_FIELDS, {
            'file': 'f_op private_data',
            'task_struct': 'ptrace parent real_parent',
        }),
    )
    issues = Issues()
    result = {
        'status': 'partial',
        'processes': [],
        'memory_access': [],
        'ptrace_links': [],
        'scope': 'Selected process and node-wide FD tables; current proc_mem_operations/private_data -> mm references and active ptrace links, not write history.',
    }
    try:
        from kernel_analyzer.common.linux import read_isf
        symbols = read_isf(args.symbols)['symbols']
        symbol = symbols.get('proc_mem_operations')
        if not symbol:
            issues.issue('capability', 'ISF lacks proc_mem_operations; no pathname/PID guessing is used')
        expected_fops = symbol['address'] + reader.base.slide if symbol else None
        targets = {}
        selected_set = set(args.pids)
        for pid in args.pids:
            task = find_task(reader, base, pid, issues)
            if not task:
                issues.issue('target', 'Target task not observed', pid=pid)
                continue
            mm = reader.value(task, 'task_struct', 'mm')
            result['processes'].append({
                'pid': pid,
                'task_address': hex(task),
                'mm_address': hex(mm) if mm else None,
            })
            thread_spaces = []
            for thread, tid in task_threads(reader, layout, task, pid, issues):
                try:
                    thread_mm = reader.value(thread, 'task_struct', 'mm')
                    thread_spaces.append({'tid': tid, 'task_address': hex(thread), 'mm_address': hex(thread_mm) if thread_mm else None})
                    if thread_mm and pid not in targets.setdefault(thread_mm, []):
                        targets[thread_mm].append(pid)
                except AnalysisError as error:
                    issues.issue('thread_mm', error, pid=pid, tid=tid)
                try:
                    if layout.has('task_struct', 'ptrace') and layout.has('task_struct', 'parent'):
                        pt_flags = reader.value(thread, 'task_struct', 'ptrace')
                        if pt_flags:
                            tracer_task = reader.value(thread, 'task_struct', 'parent')
                            if tracer_task:
                                tracer_tid = reader.base.i32(tracer_task + base.off('task_struct', 'pid'))
                                tracer_pid = (
                                    reader.base.i32(tracer_task + base.off('task_struct', 'tgid'))
                                    if base.has('task_struct', 'tgid')
                                    else reader.value(tracer_task, 'task_struct', 'tgid')
                                )
                                tracer_comm = reader.base.comm(tracer_task)
                                result['ptrace_links'].append({
                                    'tracer_pid': tracer_pid,
                                    'tracer_tid': tracer_tid,
                                    'tracer_comm': tracer_comm,
                                    'tracer_task_address': hex(tracer_task),
                                    'target_pid': pid,
                                    'target_tid': tid,
                                    'target_task_address': hex(thread),
                                    'ptrace_flags': hex(pt_flags),
                                })
                except AnalysisError as error:
                    issues.issue('ptrace_check', error, pid=pid, tid=tid)
            result['processes'][-1]['thread_address_spaces'] = thread_spaces

        if expected_fops:
            seen_files_structs = {}
            all_tasks = list(tasks(reader, base, issues))
            # Inspect selected processes first, then other node tasks that might hold /proc/PID/mem to a target mm
            ordered_tasks = [
                (t, p) for t, p in all_tasks if p in selected_set
            ] + [
                (t, p) for t, p in all_tasks if p not in selected_set
            ]
            for leader_task, pid in ordered_tasks:
                is_selected = pid in selected_set
                for thread_addr, tid in task_threads(reader, layout, leader_task, pid, issues):
                    try:
                        files_ptr = reader.value(thread_addr, 'task_struct', 'files')
                    except AnalysisError as error:
                        if is_selected:
                            issues.issue('memory_thread_files', error, pid=pid, tid=tid)
                        continue
                    if not files_ptr:
                        continue
                    if files_ptr in seen_files_structs:
                        for previous in seen_files_structs[files_ptr]:
                            if is_selected or previous['target_pids']:
                                result['memory_access'].append(dict(previous, source_pid=pid, source_tid=tid,
                                    source_task_address=hex(thread_addr), source_comm=reader.base.comm(leader_task)))
                        continue
                    seen_files_structs[files_ptr] = []
                    for fd, file in fds(reader, layout, thread_addr, issues if is_selected else Issues()):
                        try:
                            operations = reader.value(file, 'file', 'f_op')
                            if operations != expected_fops:
                                continue
                            inode = reader.value(file, 'file', 'f_inode')
                            sb = reader.value(inode, 'inode', 'i_sb')
                            if reader.value(sb, 'super_block', 's_magic') != 0x9FA0:
                                raise AnalysisError('proc_mem_operations has a non-procfs inode')
                            target_mm = reader.value(file, 'file', 'private_data')
                            target_pids = targets.get(target_mm, [])
                            mode = reader.value(file, 'file', 'f_mode')
                            try:
                                path = path_name(reader, layout, file + layout.off('file', 'f_path'))
                            except AnalysisError as error:
                                path = None
                                if is_selected:
                                    issues.issue('memory_file_path', error, pid=pid, fd=fd)
                            observed = {
                                'source_pid': pid,
                                'source_tid': tid,
                                'source_comm': reader.base.comm(leader_task),
                                'source_task_address': hex(thread_addr),
                                'path_context_task_address': hex(thread_addr),
                                'fd': fd,
                                'file_address': hex(file),
                                'path': path,
                                'operations_address': hex(operations),
                                'operations_symbol': 'proc_mem_operations',
                                'private_data_address': hex(file + layout.off('file', 'private_data')),
                                'target_mm_address': hex(target_mm) if target_mm else None,
                                'target_pids': target_pids,
                                'readable': bool(mode & 1),
                                'writable': bool(mode & 2),
                                'link_basis': 'file.f_op == proc_mem_operations; file.private_data == target task.mm',
                                'write_completed': None,
                            }
                            seen_files_structs[files_ptr].append(observed)
                            if is_selected or target_pids:
                                result['memory_access'].append(observed)
                        except AnalysisError as error:
                            if is_selected:
                                issues.issue('memory_file', error, pid=pid, fd=fd)
        result['memfd_code'] = inspect_memfd_code(reader, layout, result['processes'], issues)
        result.update(
            status='complete' if not issues.error_count else 'partial',
            analysis_complete=not issues.error_count,
            errors=issues.errors,
            error_count=issues.error_count,
            source=source_metadata(args.dump, args.symbols, reader, __file__),
        )
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if not issues.error_count else 2
    finally:
        memory.close()


if __name__ == '__main__':
    sys.exit(main())
