"""Standalone CLI, saved evidence and partial decoder failure contracts."""
import contextlib
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from kernel_analyzer.cli import main
from kernel_analyzer.common.capture import EvidenceError
from test_components import CAPTURE, inventory, network, process, socket
from test_integration_contracts import case_fixture


class ComponentIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.case = self.root / 'capture'
        manifest, _ = case_fixture(self.case)
        manifest['source'] = {'node': CAPTURE['node'], 'boot_id': CAPTURE['boot_id']}
        (self.case / 'manifest.json').write_text(json.dumps(manifest))
        symbols = self.root / 'symbols'
        symbols.mkdir()
        self.symbols = symbols / 'kernel.json'
        self.symbols.write_text('{}')
        self.output = self.root / 'result'
        p = process()
        self.inv, self.net = inventory(p), network((p, [socket()]))
        for capture in (self.inv['capture'], self.net['input']['capture']):
            capture['sha256'] = manifest['lime_sha256']
        self.inv['input']['path'] = str(self.case / 'memory.lime')

    def run_analysis(self, *, network_error=None, mutate_input=False):
        def decoded(*args, **kwargs):
            if mutate_input:
                with (self.case / 'memory.lime').open('ab') as stream:
                    stream.write(b'changed')
            if network_error:
                raise ValueError(network_error)
            return self.net

        with patch('kernel_analyzer.relations.process_inventory.analyze_dump', return_value=self.inv), \
                patch('kernel_analyzer.relations.analysis_pipeline.analyze_dump', side_effect=decoded), \
                contextlib.redirect_stdout(io.StringIO()):
            return main(['components', '--case', str(self.case), '-s', str(self.symbols), '-o', str(self.output)])

    def query(self, **kwargs):
        from kernel_analyzer.components_output import query_components
        return query_components(self.output, **kwargs)

    def test_native_cli_requires_no_poddump_and_saved_view_survives_input_removal(self):
        self.assertEqual(self.run_analysis(), 0)
        shutil.rmtree(self.case)
        shutil.rmtree(self.symbols.parent)
        moved = self.root / 'moved'
        self.output.rename(moved)
        self.output = moved
        result = self.query(pid=100, component='kubelet', detail=True)
        self.assertEqual(result['status'], 'complete')
        self.assertEqual(result['total'], 1)
        self.assertEqual(result['records'][0]['classification'], 'supported')
        self.assertTrue(result['records'][0]['supporting_evidence'][0]['source_refs'])
        self.assertEqual(self.query(pid=999)['records'], [])
        self.assertEqual(self.query(offset=1)['records'], [])

    def test_partial_socket_failure_preserves_inventory_and_cause(self):
        self.assertEqual(self.run_analysis(network_error='FD page unavailable'), 2)
        result = self.query(detail=True)
        self.assertEqual(result['status'], 'partial')
        self.assertEqual(result['records'][0]['classification'], 'candidate')
        self.assertIn('FD page unavailable', str(result['coverage']['network_errors']))
        self.assertTrue((self.output / 'components/inventory.json').is_file())

    def test_all_saved_evidence_is_checked_for_changes(self):
        self.assertEqual(self.run_analysis(), 0)
        for name in ('inventory.json', 'network.json', 'components.json'):
            with self.subTest(name=name):
                path = self.output / 'components' / name
                original = path.read_bytes()
                path.write_bytes(original + b' ')
                with self.assertRaisesRegex(EvidenceError, 'integrity'):
                    self.query()
                path.write_bytes(original)

    def test_input_mutation_cannot_be_presented_as_complete(self):
        self.assertEqual(self.run_analysis(mutate_input=True), 1)
        self.assertEqual(self.query()['status'], 'failed')

    def test_saved_reference_symlink_cannot_escape_result_directory(self):
        self.assertEqual(self.run_analysis(), 0)
        path = self.output / 'components/inventory.json'
        external = self.root / 'external.json'
        path.rename(external)
        path.symlink_to(external)
        with self.assertRaisesRegex(EvidenceError, 'outside'):
            self.query()

    def test_missing_component_report_is_not_reported_as_zero_candidates(self):
        from kernel_analyzer.components_output import query_components
        self.output.mkdir()
        envelope = {'schema_version': 1, 'tool': 'kernel_analyzer', 'mode': 'relations',
                    'status': 'complete', 'modules': {}}
        path = self.output / 'result.json'
        path.write_text(json.dumps(envelope))
        self.assertEqual(query_components(self.output)['status'], 'not_requested')
        envelope['mode'] = 'components'
        path.write_text(json.dumps(envelope))
        self.assertEqual(query_components(self.output)['status'], 'failed')

    def test_components_rejects_pod_or_pid_scoping(self):
        base = ['components', '--case', str(self.case), '-s', str(self.symbols), '-o', str(self.output)]
        for flags in (['--pid', '100'], ['--manifest', 'pod.json'], ['--core-dir', 'cores']):
            with self.subTest(flags=flags), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                main(base + flags)
        self.assertFalse(self.output.exists())


if __name__ == '__main__':
    unittest.main()
