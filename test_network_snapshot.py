"""Evidence boundaries for communication present in a saved KernelDump."""

import unittest
import io
import tempfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from kernel_analyzer.network.application import (HTTP2_PREFACE, application_observations,
                                                 dns_message, http2_frames)
from kernel_analyzer.network.socket_queues import Inspector
from kernel_analyzer.network.output import print_plain_report


class SnapshotProtocolTests(unittest.TestCase):
    def test_dns_query_and_tcp_length_boundary(self):
        question = b'\x03www\x07example\x03org\x00\x00\x01\x00\x01'
        message = b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + question
        udp = dns_message(message, 'UDP')
        self.assertEqual(udp['questions'][0]['name'], 'www.example.org.')
        self.assertEqual(udp['kind'], 'query')
        tcp = dns_message(len(message).to_bytes(2, 'big') + message, 'TCP')
        self.assertEqual(tcp['status'], 'record_boundaries_decoded')
        self.assertEqual(tcp['payload_offset'], 2)
        partial = dns_message(len(message).to_bytes(2, 'big') + message[:-2], 'TCP')
        self.assertIsNone(partial)
        self.assertIsNone(dns_message(b'not a DNS message', 'UDP'))

    def test_dns_compressed_answer_is_decoded_without_guessing_missing_records(self):
        question = b'\x03www\x07example\x03org\x00\x00\x01\x00\x01'
        header = b'\x12\x34\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00'
        answer = b'\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x01\x02\x03\x04'
        complete = dns_message(header + question + answer, 'UDP')
        self.assertEqual(complete['records'][0]['value'], '1.2.3.4')
        self.assertEqual(complete['status'], 'record_boundaries_decoded')
        partial = dns_message(header + question + answer[:-2], 'UDP')
        self.assertEqual(partial['status'], 'records_partial')
        self.assertEqual(partial['records'], [])

    def test_dns_udp_header_offset_is_recorded(self):
        question = b'\x04kube\x05local\x00\x00\x01\x00\x01'
        message = b'\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00' + question
        header = (12345).to_bytes(2, 'big') + (53).to_bytes(2, 'big')
        header += (8 + len(message)).to_bytes(2, 'big') + b'\x00\x00'
        self.assertEqual(dns_message(header + message, 'UDP')['payload_offset'], 8)

    def test_http2_requires_preface_or_complete_initial_settings(self):
        settings = b'\x00\x00\x00\x04\x00\x00\x00\x00\x00'
        payload = b'hello'
        data_frame = len(payload).to_bytes(3, 'big') + b'\x00\x01\x00\x00\x00\x01' + payload
        data = HTTP2_PREFACE + settings + data_frame
        result = http2_frames(data)
        self.assertEqual(result['frames'][0]['type'], 'SETTINGS')
        self.assertEqual(result['frames'][1]['text_preview'], 'hello')
        self.assertEqual(result['status'], 'captured_frames_complete')
        self.assertIsNone(http2_frames(b'\x00\x00\x01\x00\x00\x00\x00\x00\x01x'))
        self.assertEqual(application_observations(data, 'TCP')[0]['protocol'], 'HTTP/2')


class QueueOwnershipTests(unittest.TestCase):
    def test_broken_backlink_keeps_unattributed_candidate(self):
        probe = object.__new__(Inspector)
        probe.b = type('Backend', (), {'evidence_at': lambda *args: {}})()
        probe.unverified_references = {}
        probe.buffer = lambda address: hex(address)
        probe.evidence = lambda *args: {'bytes': 8}

        def field(kind, address, member):
            if kind == 'sk_buff_head':
                return {'qlen': 1, 'next': 0x2000, 'prev': 0x2000}[member]
            if kind == 'sk_buff' and member == 'prev':
                return 0x3000
            raise AssertionError((kind, address, member))

        probe.field = field
        result = probe.queue('sk_receive_queue', 0x1000)
        self.assertEqual(result['status'], 'partial')
        self.assertEqual(result['buffers'], [])
        self.assertEqual(result['unverified_buffers'], ['0x2000'])
        self.assertEqual(probe.unverified_references['0x2000'][0]['reason'],
                         'queue_reverse_link_mismatch')


class TerminalReportTests(unittest.TestCase):
    def test_snapshot_status_and_socket_details_are_visible_without_ansi_in_saved_report(self):
        report = {
            'case_name': 'case-1', 'status': 'partial',
            'input': {'capture_status': 'partial', 'source': {'kernel_release': 'test-kernel'}},
            'network_summary': {'status': 'partial', 'processes_examined': 1,
                                'thread_fd_tables_examined': 1, 'socket_file_candidates': 2,
                                'ip_socket_count': 1, 'unix_socket_count': 1,
                                'unverified_forward_skb_count': 0},
            'tls': {'authenticated_records': 0, 'authenticated_plaintext_bytes': 0,
                    'statistics': {'unverified_candidates': 0}},
            'items': [],
            'sockets': [
                {'family': 2, 'protocol_name': 'TCP', 'local_ip': '10.0.0.1',
                 'local_port': 1234, 'remote_ip': '10.0.0.2', 'remote_port': 443,
                 'state_name': 'ESTABLISHED', 'status': 'partial',
                 'owners': [{'pid': 17, 'fd': 4}]},
                {'family': 1, 'protocol_name': 'UNIX', 'unix_name': '/run/service.sock',
                 'status': 'decoded', 'owners': [{'pid': 17, 'fd': 5}]},
            ],
        }
        args = SimpleNamespace(strings=False, kind='all', detail=None, search='',
                               limit=5, socket_limit=6, evidence=False, body_lines=2,
                               encoding='auto', text_max_bytes=1024, color='always')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            saved = root / 'output.txt'
            stream = io.StringIO()
            with patch('sys.stdout', stream):
                print_plain_report(report, args, root / 'evidence.json', save_plain=saved)
            display = stream.getvalue()
            plain = saved.read_text(encoding='utf-8')
        self.assertIn('\x1b[', display)
        self.assertNotIn('\x1b[', plain)
        self.assertIn('수집 partial  /  분석 partial', plain)
        self.assertIn('10.0.0.1', plain)
        self.assertIn('/run/service.sock', plain)


if __name__ == '__main__':
    unittest.main()
