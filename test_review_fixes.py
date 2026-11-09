"""Small adversarial inputs for evidence identity, sparse reads, and partial output."""
import gzip
import json
import lzma
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace as NS
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).parent / 'web' / 'src'))
from kernel_analyzer.common.core_reader import CoreIndex, ELF_HEADER, PHDR64
from kernel_analyzer.common.output import write_text_new
from kernel_analyzer.forensics import shared, isolation, process_peek
from kernel_analyzer.network.socket_queues import FragmentInspector
from kernel_analyzer.relations.kernel_io import AnalysisError
from result_model import ResultModel
from attack_model import region_permission
from memfd_code import _fallback_disasm


def sparse_probe(size, pages):
    base = 0x100000
    class Case:
        def spans(self, address, count):
            if address // 4096 not in pages:
                raise ValueError('physical page was not collected')
            return [{'physical_address': hex(address), 'bytes': count, 'status': 'selected'}]
    class Layer:
        def mapping(self, address, count):
            yield address, count, address - base, count, None
        def read(self, address, count, pad=False):
            if (address - base) // 4096 not in pages:
                raise ValueError('uncaptured page')
            return bytes([65 + (address - base) // 4096 % 26]) * count
    p = object.__new__(FragmentInspector)
    p.b = NS(layer=Layer(), case=Case())
    p.buffers, p.payloads, p.visiting = {}, {}, set()
    p.max_buffers = 10
    p.max_buffer_bytes = p.max_total_bytes = 16 * 1024 * 1024
    p.attempted_bytes = 0
    values = dict(len=size, data_len=0, head=base, data=base, tail=size, end=size)
    p.field = lambda kind, address, name: values[name]
    p.evidence = lambda *a: {}
    return p


class SparseNetworkTests(unittest.TestCase):
    def test_linear_segment_keeps_64k_prefix_of_96k(self):
        probe = sparse_probe(96 * 1024, set(range(16)))
        key = probe.buffer(0x200000)
        self.assertEqual(len(probe.payloads[key]), 65536)
        self.assertEqual(probe.buffers[key]['status'], 'partial_prefix')
        self.assertEqual(probe.buffers[key]['recovered_bytes'], 65536)
        self.assertEqual(probe.attempted_bytes, 65536)
        self.assertEqual(sum(g['bytes'] for g in probe.buffers[key]['missing_ranges']), 32768)

    def test_hole_does_not_discard_later_pages_or_join_them_to_prefix(self):
        probe = sparse_probe(12288, {0, 2})
        key = probe.buffer(0x200000)
        self.assertEqual(probe.payloads[key], b'A' * 4096)
        self.assertEqual([(p['offset'], len(p['data'])) for p in probe.payload_parts[key]], [(0, 4096), (8192, 4096)])
        self.assertEqual(probe.buffers[key]['recovered_bytes'], 8192)

    def test_read_budget_preserves_available_prefix_and_reports_remaining(self):
        probe = sparse_probe(12288, {0, 1, 2})
        probe.max_total_bytes = 5000
        key = probe.buffer(0x200000)
        self.assertEqual(len(probe.payloads[key]), 5000)
        self.assertEqual(probe.attempted_bytes, 5000)
        self.assertEqual(probe.buffers[key]['missing_ranges'][0]['reason'], 'payload_read_budget')


class EvidenceIdentityTests(unittest.TestCase):
    def register_probe(self, geometry):
        p = object.__new__(process_peek.ProcessPeeker)
        p.issues = shared.Issues()
        p.rel = NS(data={'stack_geometry': geometry}, sizes={'pt_regs': 168})
        values = {'stack': 0x100000, 'orig_ax': 0, 'ip': 0x400020,
                  'sp': 0x800000, 'cs': 0x33, 'di': 4, 'si': 0, 'dx': 8,
                  'r10': 0, 'r8': 0, 'r9': 0}
        p.r = NS(value=Mock(side_effect=lambda address, kind, name: values[name]))
        return p

    def test_unknown_stack_boundary_never_reads_guessed_registers(self):
        for geometry in ({}, {'stack_size': 16384, 'register_offset': 16384}):
            p = self.register_probe(geometry)
            self.assertEqual(p._extract_thread_registers(0x1000, 17, None)['register_source'], 'unavailable')
            self.assertEqual(p.r.value.call_count, 1)
            self.assertTrue(p.issues.errors)

    def test_verified_stack_boundary_reads_exact_register_address(self):
        p = self.register_probe({'stack_size': 16384, 'register_offset': 16216, 'basis': 'fixture'})
        result = p._extract_thread_registers(0x1000, 17, None)
        self.assertEqual(result['register_source'], 'kernel_stack_pt_regs')
        self.assertEqual(result['stack_boundary_basis'], 'fixture')
        self.assertEqual(p.r.value.call_args_list[1].args, (0x100000 + 16216, 'pt_regs', 'orig_ax'))

    def test_core_compat_or_unknown_abi_keeps_registers_without_native_syscall_claim(self):
        for cs in (None, '0x23'):
            p = self.register_probe({})
            regs = {'ip': '0x400020', 'sp': '0x800000', 'orig_ax': '0x0'}
            if cs: regs['cs'] = cs
            result = p._extract_thread_registers(0x1000, 17, {'threads': [{'tid': 17, 'registers': regs}]})
            self.assertEqual(result['ip'], 0x400020)
            self.assertIsNone(result['syscall_name'])
            self.assertEqual(result['syscall_status'], 'core_registers_abi_unverified')

    def test_other_tid_never_supplies_registers(self):
        p = object.__new__(process_peek.ProcessPeeker)
        p.limits = dict(process_peek.PEEK_LIMITS)
        p.issues = shared.Issues()
        p.r = NS(value=Mock(side_effect=AnalysisError('missing kernel stack')))
        notes = {'threads': [{'tid': 17, 'registers': {'ip': '0x400020', 'sp': '0x800000', 'orig_ax': '0xffff'}}]}
        self.assertEqual(p._extract_thread_registers(0x1000, 18, notes)['register_source'], 'unavailable')
        self.assertEqual(p._extract_thread_registers(0x1000, 17, notes)['ip'], 0x400020)

    def test_unknown_host_cannot_be_reported_as_isolated(self):
        reader = NS(base=NS(comm=lambda a: 'sample'), value=lambda *a: 0)
        with patch.object(isolation, 'find_task', return_value=None):
            verifier = isolation.ContainerEscapeVerifier(reader, None, NS(has=lambda *a: False))
        fields = ('mnt_ns_inum', 'pid_ns_inum', 'pid_ns_for_children_inum', 'net_ns_inum', 'uts_ns_inum', 'ipc_ns_inum', 'cgroup_ns_inum')
        verifier._read_task_namespaces = lambda *a: dict.fromkeys(fields, 123)
        verifier._read_credentials_and_seccomp = lambda *a: {}
        with patch.object(isolation, 'task_threads', return_value=[]):
            result = verifier.verify_process(0x1000, 17)
        self.assertFalse(result['analysis_complete'])
        self.assertEqual(result['status'], 'INCOMPLETE_COMPARISON')
        self.assertEqual(len(result['missing_namespace_comparisons']), 7)

    def test_thread_cycle_excluding_head_terminates(self):
        class Reader:
            reads = 0
            def value(self, address, kind, name):
                return {'signal': 100, 'pid': address, 'tgid': 17}[name]
            def uint(self, address):
                self.reads += 1
                if self.reads > 80:
                    raise RuntimeError('nontermination guard in test')
                return {100: 200, 200: 300, 208: 300, 300: 200, 308: 200}[address]
        reader, issues = Reader(), shared.Issues()
        result = list(shared.task_threads(reader, NS(has=lambda *a: True, off=lambda *a: 0), 17, 17, issues, limit=10))
        self.assertEqual(len(result), 3)
        self.assertLess(reader.reads, 20)
        self.assertEqual(issues.error_count, 1)
        self.assertIn('cycle', issues.errors[0]['error'])


class PresentationSafetyTests(unittest.TestCase):
    def test_secrets_in_headers_options_urls_and_safe_env_names(self):
        for text in ['Authorization: Bearer SAMPLE_TOKEN', '--password SAMPLE_PASSWORD',
                     'https://sample_user:SAMPLE_PASSWORD@example.invalid']:
            self.assertNotIn('SAMPLE_', process_peek.mask_inline_secrets(text))
        value = 'https://sample_user:SAMPLE_PASSWORD@example.invalid'
        self.assertTrue(process_peek.mask_env_value('PATH', value)[1])
        self.assertEqual(process_peek.mask_env_value('PATH', '/usr/bin'), ('/usr/bin', False))
        self.assertNotIn('SAMPLE_PASSWORD', str(process_peek.mask_argv(['app', '--password', 'SAMPLE_PASSWORD'])))

    def test_all_129_parsed_arguments_are_preserved(self):
        raw = b'\0'.join(('a' + str(i)).encode() for i in range(129)) + b'\0'
        p = object.__new__(process_peek.ProcessPeeker)
        p.limits = dict(process_peek.PEEK_LIMITS)
        p.r = NS(value=lambda mm, kind, name: 0x1000 if name == 'arg_start' else 0x1000 + len(raw))
        p._read_user_bytes = lambda *a, **kw: dict(data=raw, contiguous_prefix_bytes=len(raw), recovered_bytes=len(raw), source='synthetic', extents=[], missing_ranges=[])
        result = p._read_argv(1, 2, None)
        self.assertEqual((result['status'], len(result['argv'])), ('complete', 129))

    def test_missing_decoder_does_not_invent_syscall_in_immediate(self):
        self.assertEqual(_fallback_disasm(bytes.fromhex('b80f050000c3'), 0x400000), [])

    def test_new_output_refuses_existing_input_and_publishes_complete_text(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'input.bin'
            path.write_bytes(b'ORIGINAL')
            with self.assertRaises(FileExistsError): write_text_new(path, 'replacement')
            self.assertEqual(path.read_bytes(), b'ORIGINAL')
            other = Path(directory) / 'result.json'
            write_text_new(other, '{"ok":true}\n')
            self.assertEqual(json.loads(other.read_text()), {'ok': True})
            self.assertEqual(len(list(Path(directory).iterdir())), 2)

    def test_null_optional_features_remain_viewable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'relations.json').write_text(json.dumps({'schema_version': 7, 'processes': {'17': {'threads': None, 'address_spaces': None}}, 'resources': {}, 'fd_bindings': []}))
            model = ResultModel(root)
            self.assertEqual(model.rows['processes'][0]['threads'], 0)
            self.assertIsNone(region_permission({'address_spaces': None}, '0x400000'))


class PartialInputTests(unittest.TestCase):
    def test_durable_partial_core_keeps_valid_segments_and_rejects_unfinished(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ident = b'\x7fELF' + bytes([2, 1, 1]) + bytes(9)
            raw = ELF_HEADER.pack(ident, 4, 62, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
            raw += PHDR64.pack(1, 4, 120, 0x400000, 0, 4, 4, 4096) + b'DATA'
            core = root / '17_100.core.partial'; core.write_bytes(raw)
            row = {'status': 'partial', 'partial_file': core.name, 'identity': {'pid': 17, 'starttime': 100},
                   'details': {'durable_ns': 10, 'partial_retained_ns': 11,
                               'coverage': {'complete': False, 'captured_runs': [{'start': 0x400000, 'end': 0x400004, 'file_offset': 120}]}}}
            manifest = root / 'manifest.json'
            def save(): manifest.write_text(json.dumps({'tool': 'PodDump', 'schema': 2, 'boot_id': 'synthetic', 'processes': [row]}))
            save()
            index = CoreIndex.from_paths([manifest], auto_discover_sibling=False)
            entry = index.by_pid[17][0]
            self.assertEqual(entry.open_core().read_contiguous_prefix(0x400000, 8)[0], b'DATA')
            self.assertFalse(entry.provenance()['coverage_complete'])
            row['details'].pop('durable_ns'); save()
            rejected = CoreIndex.from_paths([manifest], auto_discover_sibling=False)
            self.assertEqual(rejected.by_pid, {})
            self.assertTrue(rejected.issues)

    def test_compressed_isf_is_used_by_both_loaders(self):
        for suffix, compress in [('.gz', gzip.compress), ('.xz', lzma.compress)]:
            with self.subTest(suffix=suffix), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / ('isf.json' + suffix)
                path.write_bytes(compress(b'{"marker":42}'))
                dump = Path(directory) / 'synthetic.lime'
                dump.write_bytes(b'synthetic')
                with patch.object(shared.Layout, 'load', return_value=(None, None)), \
                     patch.object(shared.RelationLayout, 'compile', return_value=None) as compile_layout, \
                     patch.object(shared, 'SparseLime', return_value=NS(close=lambda: None)), \
                     patch.object(shared, 'bootstrap', return_value=(None, None)), \
                     patch.object(shared, 'Reader', return_value=None):
                    shared.open_capture(dump, path, {})
                    self.assertEqual(compile_layout.call_args.args[0], {'marker': 42})

    def test_file_process_link_normalizes_file_address(self):
        from kernel_analyzer.recovery import file_process_links
        backend = NS(
            issues=[],
            obj=lambda kind, addr: NS(member=lambda name: f'{kind}.{name}'),
            evidence=lambda field: {'field': field},
        )
        fake_report = {
            'process': {'task_address': '0xffff888000003100', 'comm': 'worker'},
            'fds': [{
                'fd': 3,
                'slot_state': 'installed',
                'open_bit': True,
                'file': {
                    'file_address': '0xffff888000005000',
                    'inode_address': '0xffff888000006000',
                },
            }],
            'table': {},
            'issues': [],
        }
        fake_identity = {
            'image_sha256': 'abc',
            'inode_address': '0x008000006000',
            'superblock_address': '0x008000007000',
            'inode_number': 99,
            'mapping_address': '0x008000008000',
        }
        with patch.object(file_process_links, 'inspect_identity', return_value=fake_identity):
            link = file_process_links.validate_reference(
                backend,
                {'host_pid': 42, 'kind': 'fd', 'fd': 3, 'task_address': '0xffff888000003100'},
                {(42, 'fd'): fake_report},
            )
            thread_link = file_process_links.validate_reference(
                backend,
                {'host_pid': 42, 'tid': 43, 'kind': 'fd', 'fd': 3, 'task_address': '0xffff888000003100'},
                {(42, 'fd', 43): fake_report},
            )
        self.assertEqual(thread_link['tid'], 43)
        self.assertEqual(link['file_address'], '0x888000005000')
        self.assertEqual(link['task_address'], '0x888000003100')

    def test_xarray_sibling_of_value_entry_preserves_tree_completeness(self):
        import struct
        from kernel_analyzer.relations.process_files import FileContents
        fc = object.__new__(FileContents)
        fc.budget = NS(nodes=64)
        node_addr = 0xffff888000002000
        mapping_addr = 0xffff888000001000
        slots = [0] * 64
        slots[0] = 0x101  # multi-index value/shadow entry (bit 0 set)
        slots[1] = (0 << 2) | 2  # sibling entry pointing to slot 0
        slots[2] = 0xffff888000004000  # resident folio pointer
        slot_bytes = struct.pack('<64Q', *slots)
        fc.l = NS(
            off=lambda s, f: 0 if f in ('i_pages', 'xa_head') else 8,
            field=lambda s, f: {'size': 512},
        )
        def fake_value(addr, struct_name, field_name):
            if (addr, struct_name, field_name) == (mapping_addr, 'xarray', 'xa_head'):
                return node_addr | 2
            if (addr, struct_name, field_name) == (node_addr, 'xa_node', 'shift'):
                return 0
            if (addr, struct_name, field_name) == (node_addr, 'xa_node', 'array'):
                return mapping_addr
            if (addr, struct_name, field_name) == (node_addr, 'xa_node', 'parent'):
                return 0
            raise AssertionError((addr, struct_name, field_name))
        fc.a = NS(value=fake_value)
        fc.r = NS(read=lambda addr, n: slot_bytes)
        for value in (1, 3, 5, 7, 0x101, 0x103):
            with self.subTest(value=value):
                slots[0] = value
                slot_bytes = struct.pack('<64Q', *slots)
                items = list(fc.entries(mapping_addr))
                self.assertEqual([(idx, pages, page) for idx, pages, page, _ in items], [
                    (0, 1, None),
                    (1, 1, None),
                    (2, 1, 0xffff888000004000),
                ])

    def test_memfd_preview_falls_back_to_verified_poddump_core_for_leader_only(self):
        import struct
        from kernel_analyzer.common.core_reader import NOTE_HDR, NT_PRSTATUS
        from kernel_analyzer.forensics import memfd
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ident = b'\x7fELF' + bytes([2, 1, 1]) + bytes(9)
            prstatus_desc = bytearray(336)
            struct.pack_into('<i', prstatus_desc, 32, 42)
            note_blob = NOTE_HDR.pack(5, len(prstatus_desc), NT_PRSTATUS) + b'CORE\0\0\0\0' + bytes(prstatus_desc)
            payload = b'\x7fELF' + b'MEMFD_CORE_FALLBACK_PAYLOAD'.ljust(60, b'!')
            note_off = 64 + 2 * 56
            load_off = note_off + len(note_blob)
            raw = ELF_HEADER.pack(ident, 4, 62, 1, 0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
            raw += PHDR64.pack(4, 0, note_off, 0, 0, len(note_blob), 0, 4)
            raw += PHDR64.pack(1, 4, load_off, 0x7f0000, 0, len(payload), len(payload), 4096)
            raw += note_blob + payload
            core = root / '42_100.core'
            core.write_bytes(raw)
            manifest = root / 'manifest.json'
            manifest.write_text(json.dumps({
                'tool': 'PodDump',
                'schema': 2,
                'boot_id': 'synthetic',
                'processes': [{
                    'status': 'complete',
                    'core_file': core.name,
                    'identity': {'pid': 42, 'starttime': 100},
                    'details': {
                        'durable_ns': 10,
                        'coverage': {
                            'complete': True,
                            'captured_runs': [{'start': 0x7f0000, 'end': 0x7f0000 + len(payload), 'file_offset': load_off}],
                        },
                    },
                }],
            }))
            index = CoreIndex.from_paths([manifest], auto_discover_sibling=False, expected_boot_id='synthetic')
            tracker = object.__new__(memfd.MemfdTracker)
            tracker.issues = shared.Issues()
            tracker.core_index = index
            tracker.base = NS(has=lambda s, f: True, off=lambda s, f: 64)
            tracker.rel = NS()
            tracker.r = NS(
                base=NS(
                    u64=lambda addr: 100 * 10_000_000,
                    translate_kernel=lambda v: 0x1000,
                ),
                value=lambda addr, s, f: 0xffff888000001000,
                memory=NS(
                    read=lambda pa, n: (_ for _ in ()).throw(AnalysisError('page omitted from kernel-focused dump')),
                ),
            )
            leader_entry = tracker._core_entry_for_peer(42, [{'tid': 42, 'task_address': '0xffff888000003100'}])
            self.assertIsNotNone(leader_entry)
            worker_only_entry = tracker._core_entry_for_peer(42, [{'tid': 43, 'task_address': '0xffff888000003200'}])
            self.assertIsNone(worker_only_entry)
            with patch.object(memfd, 'walk_user_pages', return_value=[('page', 0x7f0000, 0x200000, 64, {})]), \
                 patch.object(memfd, 'cache_page', side_effect=AnalysisError('no cache page')):
                preview = tracker._preview(0x9000, 0x7f0000, 0, 0x8000, 0x7000, 64, core_entry=leader_entry)
            self.assertEqual(preview['mapping_memory']['status'], 'collected')
            self.assertEqual(preview['mapping_memory']['source'], 'poddump_core')
            self.assertEqual(preview['mapping_memory']['data_hex'], payload.hex())
            self.assertEqual(tracker.issues.error_count, 0)

    def test_attack_context_ptrace_checks_worker_threads_and_uses_tracer_tgid(self):
        import io
        import attack_context
        leader_task = 0xffff888000003100
        worker_task = 0xffff888000003200
        tracer_thread_task = 0xffff888000009900
        fake_base = NS(
            has=lambda s, f: True,
            off=lambda s, f: 0 if f == 'pid' else 4,
        )
        fake_layout = NS(has=lambda s, f: True)
        def fake_i32(addr):
            if addr == tracer_thread_task:
                return 7001  # tracer thread TID
            if addr == tracer_thread_task + 4:
                return 7000  # tracer process leader PID (TGID)
            raise AssertionError(addr)
        def fake_value(addr, s, f):
            if (addr, s, f) == (leader_task, 'task_struct', 'mm'):
                return 0xffff888000004000
            if (addr, s, f) == (worker_task, 'task_struct', 'mm'):
                return 0xffff888000004000
            if (addr, s, f) == (leader_task, 'task_struct', 'ptrace'):
                return 0
            if (addr, s, f) == (worker_task, 'task_struct', 'ptrace'):
                return 1
            if (addr, s, f) == (worker_task, 'task_struct', 'parent'):
                return tracer_thread_task
            if f == 'files':
                return 0
            return 0
        fake_reader = NS(
            base=NS(slide=0, i32=fake_i32, comm=lambda addr: 'gdb-worker'),
            value=fake_value,
        )
        stdout = io.StringIO()
        with patch.object(sys, 'argv', ['attack_context.py', '--dump', 'fake.lime', '--symbols', 'fake.json', '--pids', '42']), \
             patch('kernel_analyzer.forensics.shared.open_capture', return_value=(NS(close=lambda: None), fake_base, fake_layout, fake_reader)), \
             patch('kernel_analyzer.common.linux.read_isf', return_value={'symbols': {}}), \
             patch('kernel_analyzer.forensics.shared.find_task', return_value=leader_task), \
             patch('kernel_analyzer.forensics.shared.task_threads', return_value=[(leader_task, 42), (worker_task, 43)]), \
             patch('kernel_analyzer.forensics.shared.source_metadata', return_value={}), \
             patch('memfd_code.inspect_memfd_code', return_value={}), \
             patch('sys.stdout', stdout):
            attack_context.main()
        payload = json.loads(stdout.getvalue())
        self.assertEqual(len(payload['ptrace_links']), 1)
        link = payload['ptrace_links'][0]
        self.assertEqual(link['tracer_pid'], 7000)
        self.assertEqual(link['tracer_tid'], 7001)
        self.assertEqual(link['target_pid'], 42)
        self.assertEqual(link['target_tid'], 43)
        self.assertEqual(link['target_task_address'], hex(worker_task))


if __name__ == '__main__': unittest.main()
