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
        symbols = json.loads(args.symbols.read_bytes())['symbols']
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
            if mm:
                targets.setdefault(mm, []).append(pid)
            try:
                if layout.has('task_struct', 'ptrace') and layout.has('task_struct', 'parent'):
                    pt_flags = reader.value(task, 'task_struct', 'ptrace')
                    if pt_flags:
                        tracer_task = reader.value(task, 'task_struct', 'parent')
                        if tracer_task:
                            tracer_pid = reader.base.i32(tracer_task + base.off('task_struct', 'pid'))
                            tracer_comm = reader.base.comm(tracer_task)
                            result['ptrace_links'].append({
                                'tracer_pid': tracer_pid,
                                'tracer_comm': tracer_comm,
                                'tracer_task_address': hex(tracer_task),
                                'target_pid': pid,
                                'target_task_address': hex(task),
                                'ptrace_flags': hex(pt_flags),
                            })
            except AnalysisError as error:
                issues.issue('ptrace_check', error, pid=pid)

        if expected_fops:
            seen_files_structs = set()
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
                    if not files_ptr or files_ptr in seen_files_structs:
                        continue
                    seen_files_structs.add(files_ptr)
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
                            if not is_selected and not target_pids:
                                continue
                            mode = reader.value(file, 'file', 'f_mode')
                            try:
                                path = path_name(reader, layout, file + layout.off('file', 'f_path'))
                            except AnalysisError as error:
                                path = None
                                if is_selected:
                                    issues.issue('memory_file_path', error, pid=pid, fd=fd)
                            result['memory_access'].append({
                                'source_pid': pid,
                                'source_tid': tid,
                                'source_comm': reader.base.comm(leader_task),
                                'source_task_address': hex(leader_task),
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
                            })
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
