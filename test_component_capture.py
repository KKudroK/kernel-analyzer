"""Optional recorded K3s regression; this is not a standard-worker positive test."""
import os
import tempfile
import unittest
from pathlib import Path


class ComponentCaptureTests(unittest.TestCase):
    def test_real_node_inventory_does_not_depend_on_poddump(self):
        capture = os.environ.get('KERNEL_ANALYZER_COMPONENT_CAPTURE')
        symbols = os.environ.get('KERNEL_ANALYZER_COMPONENT_ISF')
        if not capture or not symbols:
            self.skipTest('Set KernelDump and ISF paths for the recorded K3s regression snapshot')
        from kernel_analyzer.components import identify_components
        from kernel_analyzer.relations.process_inventory import analyze_dump

        with tempfile.TemporaryDirectory() as cache:
            data = analyze_dump(Path(capture), Path(symbols), cache_dir=Path(cache))
        by_pid = {p['host_pid']: p for p in data['processes']}
        self.assertTrue(data['capture']['sha256_verified'])
        self.assertTrue(data['task_list_closed'])
        self.assertEqual(len(by_pid), 150)
        self.assertTrue(by_pid[780]['executable']['path'].endswith('/bin/k3s'))
        self.assertEqual(by_pid[952]['process_name'], 'containerd')
        self.assertTrue(by_pid[952]['executable']['path'].endswith('/bin/k3s'))
        self.assertTrue(by_pid[952]['executable']['evidence']['exe_file']['physical_spans'])
        rows = identify_components(data)['records']
        self.assertFalse(any(r['role'] in ('kubelet', 'kube-proxy') for r in rows))
        self.assertEqual(next(r for r in rows if r['host_pid'] == 952)['classification'], 'conflicting')


if __name__ == '__main__':
    unittest.main()
