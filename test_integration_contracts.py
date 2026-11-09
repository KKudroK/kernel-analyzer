"""Small contracts shared by the collectors and the offline analyzer."""

import hashlib
import json
import struct
import tempfile
import unittest
from pathlib import Path

from kernel_analyzer.common.capture import DumpCase, EvidenceError
from kernel_analyzer.common.core_reader import CoreIndex, CoreFormatError, ParsedCore, ELF_HEADER, PHDR64
from kernel_analyzer.common.linux import file_mode_profile
from kernel_analyzer.network.socket_queues import FragmentInspector, receive_stream
from kernel_analyzer.recovery.mapped_file_recovery import recover_group


def case_fixture(root, *, padding=0, flags=True, policy=None):
    root.mkdir()
    body = b'A' * 4096
    image = struct.pack('<IIQQQ', 0x4C694D45, 1, 4096, 8191, 0) + body
    (root / 'memory.lime').write_bytes(image)
    row = {'physical_start': 4096, 'bytes': 4096, 'status': 'selected',
           'file_offset': 0, 'sha256': hashlib.sha256(body).hexdigest()}
    if padding:
        row['padding'] = 'x' * padding
    if flags:
        row['flags_rle_pages_u64'] = [[1, 128]]
        row['flags_sha256'] = hashlib.sha256(struct.pack('<Q', 128)).hexdigest()
    ledger = (json.dumps(row, separators=(',', ':')) + '\n').encode()
    (root / 'ranges.jsonl').write_bytes(ledger)
    manifest = {'schema': 2, 'tool': 'kerneldump', 'scope': 'kernel-focused',
                'status': 'complete_for_policy', 'artifact': 'memory.lime', 'errors': [],
                'chunk_bytes': 4096, 'ram_ranges': [[4096, 8192]],
                'file_bytes': len(image), 'payload_bytes': 4096,
                'policy_excluded_bytes': 0, 'unavailable_bytes': 0, 'ranges': 1,
                'expected_ram_bytes': 4096, 'accounted_bytes': 4096,
                'unprocessed_bytes': 0, 'unprocessed_ranges': [],
                'lime_sha256': hashlib.sha256(image).hexdigest(),
                'ranges_sha256': hashlib.sha256(ledger).hexdigest(),
                'filter': {'policy': policy} if policy else {},
                'read_stages': {}, 'source': {}}
    (root / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
    return manifest, row


class CaptureContractTests(unittest.TestCase):
    def test_collector_eight_mib_ledger_limit_is_accepted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'case'
            case_fixture(root, padding=1_100_000)
            self.assertEqual(DumpCase(root).read_physical(4096, 4), b'AAAA')

    def test_corrupt_pfn_flag_witness_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'case'
            manifest, row = case_fixture(root)
            row['flags_sha256'] = '0' * 64
            ledger = (json.dumps(row) + '\n').encode()
            (root / 'ranges.jsonl').write_bytes(ledger)
            manifest['ranges_sha256'] = hashlib.sha256(ledger).hexdigest()
            (root / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
            with self.assertRaises(EvidenceError):
                DumpCase(root)

    def test_v9_complete_requires_retention_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'case'
            case_fixture(root, policy='kernel-focused-v9')
            with self.assertRaises(EvidenceError):
                DumpCase(root)

    def test_v9_complete_accepts_consistent_retention_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / 'case'
            manifest, _ = case_fixture(root, policy='kernel-focused-v9')
            report = {'complete': True, 'candidate_pages': 0, 'read_candidate_pages': 0,
                      'unread_candidate_pages': 0, 'issue_count': 0, 'issues': []}
            manifest['read_stages'] = {'code_page_retention': report,
                                       'resource_retention': report}
            (root / 'manifest.json').write_text(json.dumps(manifest), encoding='utf-8')
            self.assertEqual(DumpCase(root).manifest['status'], 'complete_for_policy')

    def test_unknown_file_mode_profile_keeps_other_analysis_available(self):
        profile = file_mode_profile('Linux version 7.0.1-example #1')
        self.assertIsNone(profile['fmode_backing'])
        self.assertEqual(profile['basis'], 'unreviewed_release')
        self.assertEqual(file_mode_profile('Linux version 7.0.0-42-generic #42')['fmode_backing'], 1 << 24)

    def test_exact_aws_file_mode_profile_does_not_enable_unknown_builds(self):
        profile = file_mode_profile('Linux version 7.0.0-1014-aws #14~24.04.1-Ubuntu')
        self.assertEqual(profile['fmode_backing'], 1 << 24)
        self.assertEqual(profile['basis'], 'exact_vendor_header_review')
        self.assertIn('2eba02bd3e49190b', profile['reference'])
        self.assertIsNone(file_mode_profile('Linux version 7.0.0-1015-aws #15')['fmode_backing'])

    def test_file_mode_stable_backport_boundary_and_reviewed_absent_flag(self):
        for release in ('6.12.104', '6.12.104-example'):
            self.assertEqual(file_mode_profile('Linux version '+release+' #1')['fmode_backing'], 1 << 25)
        for release in ('6.12.105', '6.12.107+deb13-cloud-amd64', '6.12.113-138.209.amzn2023.x86_64'):
            profile = file_mode_profile('Linux version '+release+' #1')
            self.assertEqual(profile['fmode_backing'], 1 << 24)
            self.assertEqual(profile['basis'], 'upstream_stable_backport_rule')
        self.assertEqual(file_mode_profile('Linux version 6.1.189-236.400.amzn2023.x86_64 #1')['fmode_backing'], 0)

    def test_poddump_core_requires_complete_row_and_coverage(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / '17_100.core').write_bytes(b'candidate')
            manifest = {'tool': 'PodDump', 'schema': 2, 'boot_id': 'same-boot',
                        'processes': [{'status': 'partial', 'file': '17_100.core',
                                       'identity': {'pid': 17, 'starttime': 100},
                                       'details': {'coverage': {'complete': True, 'captured_runs': []}}}]}
            path = root / 'manifest.json'
            path.write_text(json.dumps(manifest), encoding='utf-8')
            self.assertEqual(CoreIndex.from_paths([path], auto_discover_sibling=False).by_pid, {})
            manifest['processes'][0]['status'] = 'complete'
            manifest['processes'][0]['details']['coverage']['complete'] = False
            path.write_text(json.dumps(manifest), encoding='utf-8')
            self.assertEqual(CoreIndex.from_paths([path], auto_discover_sibling=False).by_pid, {})
            manifest['processes'][0]['details']['coverage']['complete'] = True
            path.write_text(json.dumps(manifest), encoding='utf-8')
            index = CoreIndex.from_paths([path], expected_boot_id='same-boot', auto_discover_sibling=False)
            self.assertEqual(list(index.by_pid), [17])
            self.assertEqual(index.match_process(17, 1_000_000_000)[1],
                             'core_header_or_capture_ledger_mismatch')

    def test_poddump_run_offsets_must_match_core_headers(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / '17_100.core'
            ident = bytes([127]) + b'ELF' + bytes([2, 1, 1]) + bytes(9)
            header = ELF_HEADER.pack(ident, 4, 62, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
            program = PHDR64.pack(1, 4, 120, 0x400000, 0, 4, 4, 4096)
            path.write_bytes(header + program + b'DATA')
            self.assertEqual(len(ParsedCore(path, [(0x400000, 0x400004)],
                                            [(0x400000, 0x400004, 120)]).segments), 1)
            with self.assertRaises(CoreFormatError):
                ParsedCore(path, [(0x400000, 0x400004)], [(0x400000, 0x400004, 121)])


class BufferContractTests(unittest.TestCase):
    def test_missing_skb_tail_keeps_verified_prefix_only(self):
        class Layer:
            def read(self, address, size, pad=False):
                return b'A' * size

            def mapping(self, address, size):
                yield address, size, 4096, size, None

        class Case:
            def spans(self, address, size):
                return [{'physical_address': hex(address), 'bytes': size, 'status': 'selected'}]

        class Backend:
            layer = Layer()
            case = Case()

        probe = object.__new__(FragmentInspector)
        probe.b = Backend()
        probe.buffers, probe.payloads, probe.visiting = {}, {}, set()
        probe.max_buffers, probe.max_buffer_bytes = 10, 16 * 1024 * 1024
        probe.max_total_bytes, probe.attempted_bytes = 16 * 1024 * 1024, 0
        values = {'len': 96 * 1024, 'data_len': 32 * 1024,
                  'head': 0x100000, 'data': 0x100000, 'tail': 64 * 1024,
                  'end': 128 * 1024}
        def field(kind, address, name):
            if kind == 'sk_buff':
                return values[name]
            if kind == 'tcp_sock' and name == 'copied_seq':
                return 0
            raise ValueError('Fragment metadata was not collected')
        probe.field = field
        probe.evidence = lambda kind, address, name: {}
        key = probe.buffer(0x200000)
        self.assertEqual(probe.buffers[key]['status'], 'partial_prefix')
        self.assertEqual(probe.payloads[key], b'A' * (64 * 1024))
        result = receive_stream(probe, 0x300000, {'status': 'traversed', 'buffers': [key]},
                                Path('.'), 'unused')
        self.assertEqual(result['status'], 'partial')
        self.assertIn('Incomplete skb', result['errors'][0])


class MappingContractTests(unittest.TestCase):
    def test_large_file_keeps_available_mapped_page(self):
        class Case:
            def spans(self, address, size):
                return [{'physical_address': hex(address), 'bytes': size, 'status': 'selected'}]

            def read_physical(self, address, size):
                return b'B' * size

        class Walker:
            case = Case()

            def walk(self, root, virtual):
                return 0x4000 + virtual, []

        group = {'size': 8192, 'paths': ['large.bin'], 'page_table_root_physical': 0x1000,
                 'mappings': [{'start': '0x0', 'end': '0x2000', 'file_offset_bytes': 0,
                               'vma_address': '0x3000'}]}
        budget = {'read_remaining': 8192, 'output_remaining': 8192}
        recover_group(group, Walker(), Path('.'), Path('unused'), budget, 4096, scan_only=True)
        self.assertEqual(group['recovered_bytes'], 4096)
        self.assertEqual(group['status'], 'partial_mapped_content')
        self.assertTrue(group['per_file_read_limit_reached'])


if __name__ == '__main__':
    unittest.main()
