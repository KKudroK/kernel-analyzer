"""Recovery must preserve diagnostics from the tolerant native task walker."""
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace as NS
import unittest

from kernel_analyzer.common.capture import EvidenceError
from kernel_analyzer.common.linux import LinuxBackend
from kernel_analyzer.recovery.mapped_file_recovery import recover_all


class RecoveryTaskWalkTests(unittest.TestCase):
    def backend(self, broken=False, empty=False):
        b = object.__new__(LinuxBackend)
        b.layer = NS(address_mask=(1 << 48) - 1)
        b.issues = [{'stage': 'earlier_route', 'detail': 'unrelated'}]
        b.errors = (EvidenceError, KeyError, ValueError)
        init = NS(vol=NS(offset=0xf00), tasks=NS(
            next=0 if empty else 0x2000, prev=0 if empty else 0x4000))
        objects = {}
        for address, pid, forward, backward in (
            (0x1f00, 11, 0 if broken else 0x3000, 0x1000),
            (0x2f00, 12, 0x4000, 0x2000),
            (0x3f00, 13, 0x1000, 0x3000),
        ):
            objects[address] = NS(pid=pid, tgid=pid, mm=0,
                vol=NS(offset=address), tasks=NS(next=forward, prev=backward),
                comm=NS(vol=NS(offset=0, size=16)), member=lambda name: 0)
        b.init_task = lambda: init
        b.kernel = NS(get_type=lambda kind: NS(relative_child_offset=lambda name: 0x100))
        b.obj = lambda kind, address: objects[address]
        b.iter_threads = lambda leader, limit: iter([leader])
        b.evidence = lambda value: {}
        b.bytes_at = lambda address, size: b'test\0'
        b.case = NS(manifest={'status': 'complete_for_policy'}, provenance=lambda: {})
        b.provenance = lambda: {}
        return b

    def run_report(self, backend, max_tasks=100):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'recovery'
            result = recover_all(backend, output, max_tasks=max_tasks, scan_only=True)
            self.assertEqual(result, json.loads((output / 'report.json').read_text()))
            return result

    def test_reverse_walk_keeps_tasks_and_marks_recovery_partial(self):
        result = self.run_report(self.backend(broken=True))
        self.assertEqual([p['host_pid'] for p in result['processes']], [11, 13, 12])
        self.assertEqual(result['status'], 'partial_scan')
        self.assertFalse(result['traversal']['task_walk_completed'])
        self.assertEqual([i['stage'] for i in result['traversal']['task_walk_issues']],
                         ['task_list_next', 'task_list_prev'])

    def test_intact_list_ignores_errors_from_an_earlier_route(self):
        result = self.run_report(self.backend())
        self.assertEqual(result['status'], 'scan_completed')
        self.assertTrue(result['traversal']['task_walk_completed'])
        self.assertEqual(result['traversal']['task_walk_issues'], [])

    def test_traversal_limit_is_not_reported_as_complete(self):
        result = self.run_report(self.backend(), max_tasks=1)
        self.assertEqual(result['process_count'], 1)
        self.assertEqual(result['status'], 'partial_scan')
        self.assertFalse(result['traversal']['task_walk_completed'])
        self.assertTrue(any('limit' in i['detail'].lower()
                            for i in result['traversal']['task_walk_issues']))

    def test_broken_list_with_no_tasks_still_reports_partial(self):
        result = self.run_report(self.backend(empty=True))
        self.assertEqual(result['process_count'], 0)
        self.assertEqual(result['status'], 'partial_scan')
        self.assertFalse(result['traversal']['task_walk_completed'])


if __name__ == '__main__':
    unittest.main()
