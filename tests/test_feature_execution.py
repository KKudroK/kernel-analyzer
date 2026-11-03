"""Feature selection, reference preservation and optional-reader isolation."""
import contextlib
import copy
import io
import json
from pathlib import Path
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools/lib/process_relations'))
import analysis_pipeline as pipeline
import process_relations as cli
from process_output import build_data, resolve_pointer, render_tree


class FeatureExecution(unittest.TestCase):
    def fixture(self, feature=None):
        record = {'file_address': '0x100', 'kind': 'socket', 'sk_address': '0x200',
                  'descriptors': [{'pid': 10, 'files_struct': '0x300', 'fds': [4], 'tids': [10]}]}
        result = {'schema_version': 1, 'status': 'analyzed_in_supported_scope',
                  'scope': {'target_pids': [10]}, 'input': {},
                  'process_index': {'10': {'host_pid': 10, 'process_name': 'worker'}},
                  'processes': {'10': {'host_pid': 10, 'status': 'analyzed',
                                      'network': [record], 'files': [], 'ipc': []}}}
        if feature:
            result['analysis_feature'] = feature
        return result

    def test_cli_routes_selection_without_changing_legacy_call(self):
        for feature in cli.FEATURES:
            with self.subTest(feature=feature):
                analyzer = Mock(return_value=self.fixture(None if feature == 'all' else feature))
                stream = io.StringIO()
                with contextlib.redirect_stdout(stream):
                    status = cli._run_cli(['-s', 'symbols', '-f', 'memory', '--pid', '10',
                                           '--feature', feature], analyze=analyzer)
                self.assertEqual(status, 0)
                expected = {} if feature == 'all' else {'feature': feature}
                self.assertEqual(analyzer.call_args.kwargs, expected)
                self.assertEqual(json.loads(stream.getvalue()).get('analysis_feature'),
                                 None if feature == 'all' else feature)

    def test_single_module_cannot_override_feature(self):
        analyzer = Mock()
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            cli._run_cli(['-s', 's', '-f', 'f', '--pid', '10', '--feature', 'files'],
                         analyze=analyzer, feature='network')
        analyzer.assert_not_called()

    def test_rejects_disabling_selected_feature_or_unrelated_physical_walk(self):
        for feature, flag in [('activity', '--no-activity'), ('memory', '--no-memory'),
                              ('pending', '--no-pending'), ('execution', '--no-execution'),
                              ('network', '--physical-sharing')]:
            with self.subTest(feature=feature), contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit):
                cli._run_cli(['-s', 's', '-f', 'f', '--pid', '10', flag],
                             analyze=Mock(), feature=feature)

    def test_projected_network_keeps_fd_references_valid(self):
        raw = self.fixture('network')
        before = copy.deepcopy(raw)
        data = build_data(raw)
        self.assertEqual(raw, before)
        process = data['processes']['10']
        self.assertIn('network', process)
        for key in ('files', 'ipc', 'threads', 'address_spaces', 'shared_memory', 'ptrace', 'pending_resources'):
            self.assertNotIn(key, process)
        binding = process['network'][0]
        self.assertEqual(resolve_pointer(data, binding['fd_refs'][0])['fds'], [4])
        tree = render_tree(data)
        self.assertIn('[Networks]', tree)
        self.assertNotIn('[Memory]', tree)
        self.assertNotIn('[Kernel calls]', tree)

    def test_identity_has_no_resource_sections(self):
        raw = self.fixture('identity')
        raw['processes']['10']['network'] = []
        data = build_data(raw)
        self.assertEqual(set(data['processes']['10']), {'host_pid', 'process_name', 'children'})
        self.assertEqual(data['files'], {})
        self.assertNotIn('[Networks]', render_tree(data))

    def test_network_content_does_not_load_file_or_io_layouts(self):
        with patch.object(pipeline.FileContents, 'layout', side_effect=AssertionError('file reader ran')), \
                patch.object(pipeline.IOContents, 'layout', side_effect=AssertionError('IO reader ran')), \
                patch.object(pipeline.SocketContents, 'layout', return_value={}), \
                patch.object(pipeline, 'SocketContents') as sockets:
            result = pipeline.recover_contents(None, None, None, {}, [], 1024, 4096, 32,
                                               groups=('sockets',))
        self.assertEqual(set(result), {'sockets', 'limits'})

    def test_each_function_module_has_an_executable_entry(self):
        modules = {'process_identity': 'identity', 'process_network': 'network', 'process_files': 'files',
                   'memory_context': 'memory', 'process_activity': 'activity', 'process_pending': 'pending',
                   'process_execution': 'execution'}
        for module, feature in modules.items():
            with self.subTest(module=module):
                completed = subprocess.run([sys.executable, '-B', str(ROOT / 'tools/lib/process_relations' /
                    (module + '.py')), '--help'], capture_output=True, text=True)
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertIn(f'KernelDump {feature} analysis only', completed.stdout)


if __name__ == '__main__':
    unittest.main()
