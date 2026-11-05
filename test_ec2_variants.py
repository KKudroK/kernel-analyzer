"""Different kernel stack formats and damaged frame chains remain distinguishable."""
from types import SimpleNamespace as NS
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import Mock, patch

from kernel_analyzer.relations.kernel_io import AnalysisError, KernelReader, KERNEL_IMAGE_BASE
from kernel_analyzer.relations.process_activity import KernelUnwinder, decode_orc_entry, orc_entry_format, stack_geometry
from kernel_analyzer.relations.process_pending import PendingResources
from kernel_analyzer.relations.process_files import FileContents
from kernel_analyzer.forensics.shared import Issues, find_task, tasks
from kernel_analyzer.common.fd_records import list_process_thread_fds
from kernel_analyzer.common.capture import EvidenceError
from kernel_analyzer.common.socket_payload import PayloadLayoutError, tcp_window, udp_window, unix_window
from kernel_analyzer.network.socket_queues import queue_payload_view, Inspector
from kernel_analyzer.relations.process_network import SocketContents
from kernel_analyzer.network.application import dns_message
from kernel_analyzer.relations.process_output import KernelData
from kernel_analyzer.common.linux import LinuxBackend, file_mode_profile


class KernelRelocationVariants(unittest.TestCase):
    def reader(self, displacement):
        virtual = KERNEL_IMAGE_BASE + 0x16004000
        physical = virtual - KERNEL_IMAGE_BASE + displacement
        symbols = {'init_task': virtual, 'phys_base': virtual + 0x1000,
                   'page_offset_base': virtual + 0x1008, 'linux_banner': virtual + 0x2000}
        offsets = {'comm': 0x100, 'pid': 0x200, 'tgid': 0x204, 'tasks': 0x300}
        head = virtual + offsets['tasks']
        values = {physical + 0x1000: struct.pack('<Q', displacement & ((1 << 64)-1)),
                  physical + 0x1008: struct.pack('<Q', 0xffff888000000000),
                  physical + 0x2000: b'Linux version synthetic\n',
                  physical + 0x100: b'swapper/0' + b'\0'*7,
                  physical + 0x200: struct.pack('<i', 0),
                  physical + 0x204: struct.pack('<i', 0),
                  physical + 0x300: struct.pack('<QQ', head, head),
                  physical + 0x308: struct.pack('<Q', head)}
        def read(address, size):
            return values[address][:size]
        memory = NS(read=read, unpack=lambda address, fmt: fmt.unpack(read(address, fmt.size)))
        layout = NS(symbols=symbols, banner=values[physical + 0x2000],
                    off=lambda typ, name: offsets[name])
        return KernelReader(memory, layout, physical), physical, virtual

    def test_negative_wrapped_displacement_matches_independent_kaslr(self):
        reader, physical, virtual = self.reader(-0x9000000)
        self.assertEqual(reader.init_virtual, virtual)
        self.assertEqual(reader.physical(virtual), physical)
        self.assertEqual(reader.phys_base, -0x9000000)

    def test_positive_displacement_still_validates(self):
        reader, physical, virtual = self.reader(0x1000000)
        self.assertEqual(reader.physical(virtual), physical)

    def test_misaligned_or_impossible_negative_displacement_is_rejected(self):
        for displacement in (-0x9000001, -(1 << 31)):
            with self.subTest(displacement=displacement), self.assertRaisesRegex(AnalysisError, 'phys_base'):
                self.reader(displacement)


class LegacyKernelVariants(unittest.TestCase):
    def stack_symbols(self, banner):
        import base64
        return {'symbols':{'init_stack':{'address':0x1000,'type':{'kind':'array','count':2048,
                    'subtype':{'kind':'base','name':'long'}}},
                'linux_banner':{'constant_data':base64.b64encode(banner.encode()).decode()}},
                'base_types':{'long':{'size':8}}}

    def test_missing_stack_top_requires_exact_verified_build(self):
        for release in ('6.1.189-236.400.amzn2023.x86_64','6.8.0-1067-aws'):
            raw=self.stack_symbols('Linux version '+release+' test')
            self.assertEqual(stack_geometry(raw,NS(sizes={'pt_regs':168}))[:2],(16384,16216))
            self.assertIsNone(stack_geometry(raw,NS(sizes={'pt_regs':176}))[1])
        raw=self.stack_symbols('Linux version 6.1.999-unknown test')
        self.assertIsNone(stack_geometry(raw,NS(sizes={'pt_regs':168}))[1])
        raw['symbols']['__top_init_kernel_stack']={'address':0x1000+16200}
        self.assertEqual(stack_geometry(raw,NS(sizes={'pt_regs':168}))[:2],(16384,16200))

    def ring(self, bitmap=b'\x05', pointers=(0x4003,0,0x5001)):
        p=object.__new__(PendingResources)
        p.stats={'io_uring_rings':0,'registered_file_references':0};p.max_nodes=4096;p.rings=[]
        fields={'nr_user_files':3,'file_table.files':0x2000,'file_table.bitmap':0x3000}
        p.l=NS(has=lambda kind,name:name in fields,sizes={'io_fixed_file':8},
               field=lambda kind,name:{'offset':0,'size':8})
        p.r=NS(value=lambda *args:0x1000,
               read=lambda at,size:{0x2000:struct.pack('<3Q',*pointers),0x3000:bitmap}[at][:size])
        p.value=lambda address,kind,field:fields[field]
        p.inputs=NS(owners=lambda *args:[]);p.held_file=Mock(side_effect=lambda address,holder:hex(address))
        return p

    def test_legacy_registered_files_preserve_sparse_slots_and_tags(self):
        p=self.ring();p.ring(0x8000)
        slots=p.rings[0]['slots']
        self.assertEqual([(s['slot'],s['file_address'],s['tag_bits']) for s in slots],[(0,'0x4000',3),(2,'0x5000',1)])
        self.assertEqual(p.rings[0]['table_layout'],'flat_tagged_files')
        self.assertEqual(p.stats['registered_file_references'],2)

    def test_legacy_registered_file_bitmap_mismatch_is_not_accepted(self):
        with self.assertRaisesRegex(AnalysisError,'bitmap/node mismatch'):
            self.ring(bitmap=b'\x07').ring(0x8000)

    def test_invalid_tagged_legacy_file_is_not_registered(self):
        p=self.ring(pointers=(0x4007,0,0x5001))
        with self.assertRaisesRegex(AnalysisError,'tagged io_uring'):
            p.ring(0x8000)
        p.held_file.assert_not_called()


class DamagedFileTreeVariants(unittest.TestCase):
    def file_tree(self, shift, slots, bad_node=None):
        fc=object.__new__(FileContents);fc.budget=NS(nodes=64)
        mapping,node=0x1000,0x3000
        fc.l=NS(off=lambda kind,name:0 if name in ('i_pages','xa_head') else 8,
                field=lambda kind,name:{'size':512})
        def value(address,kind,name):
            if kind=='xarray':return node|2
            if address==bad_node:raise AnalysisError('Uncollected child metadata')
            return {'shift':shift,'array':mapping,'parent':0}[name]
        fc.a=NS(value=value);fc.r=NS(read=lambda *args:struct.pack('<64Q',*(slots+[0]*(64-len(slots)))))
        return fc,mapping

    def test_corrupt_sibling_preserves_independent_valid_folios(self):
        fc,mapping=self.file_tree(0,[0x8000,(2<<2)|2,0xa000])
        with self.assertRaisesRegex(AnalysisError,'Invalid XArray sibling'):
            list(fc.entries(mapping))
        errors=[];items=list(fc.entries(mapping,errors))
        self.assertEqual([(i,p) for i,_,p,_ in items],[(0,0x8000),(2,0xa000)])
        self.assertEqual(len(errors),1);self.assertIn('slot 1',errors[0])

    def test_missing_child_does_not_discard_other_branch(self):
        fc,mapping=self.file_tree(6,[0x5002,0xa000],bad_node=0x5000)
        errors=[];items=list(fc.entries(mapping,errors))
        self.assertEqual([(i,n,p) for i,n,p,_ in items],[(64,64,0xa000)])
        self.assertEqual(len(errors),1);self.assertIn('Uncollected child',errors[0])

    def test_walk_budget_remains_fatal_even_with_error_collection(self):
        fc,mapping=self.file_tree(0,[0x8000,0xa000]);fc.budget.nodes=1
        with self.assertRaisesRegex(AnalysisError,'entry limit'):
            list(fc.entries(mapping,[]))


class DamagedSocketTreeVariants(unittest.TestCase):
    def field(self, missing_left=False, cycle=False):
        def read(kind,address,name):
            if kind=='rb_root':return 0x1000
            if missing_left and address==0x1000 and name=='rb_left':
                raise AnalysisError('Uncollected left link')
            return {(0x1000,'__rb_parent_color'):1,(0x1000,'rb_left'):0x1000 if cycle else 0x2000,
                    (0x1000,'rb_right'):0x3000,(0x2000,'__rb_parent_color'):0xdead,
                    (0x3000,'__rb_parent_color'):0x1001,(0x3000,'rb_left'):0,
                    (0x3000,'rb_right'):0}[(address,name)]
        return read

    def inspector(self,**options):
        p=object.__new__(Inspector);p.b=NS(norm=lambda address:address)
        p.field=self.field(**options);p.evidence=lambda *args:{};p.find=lambda *args:(16,{})
        p.buffer=lambda address:hex(address);p.unverified_references={}
        return p

    def test_unverified_parent_keeps_bytes_without_claiming_owner_and_continues_sibling(self):
        p=self.inspector();result=p.tree('tcp_rtx_queue',0x9000)
        self.assertEqual(set(result['buffers']),{'0xff0','0x2ff0'})
        self.assertEqual(result['unverified_buffers'],['0x1ff0'])
        self.assertEqual(result['status'],'partial')
        self.assertEqual(p.unverified_references['0x1ff0'][0]['reason'],'tree_parent_unverified')

    def test_missing_child_link_or_cycle_does_not_hide_independent_sibling(self):
        for options in ({'missing_left':True},{'cycle':True}):
            with self.subTest(options=options):
                result=self.inspector(**options).tree('out_of_order_queue',0x9000)
                self.assertEqual(set(result['buffers']),{'0xff0','0x2ff0'})
                self.assertEqual(result['status'],'partial')
                self.assertTrue(result['errors'])

    def test_relationship_tree_uses_same_branch_isolation_without_unverified_attribution(self):
        p=object.__new__(SocketContents);field=self.field();p.a=NS(value=lambda address,kind,name:field(kind,address,name))
        p.l=NS(off=lambda *args:16);p.budget=NS(nodes=4096)
        errors=[];self.assertEqual(list(p.tree(0x1000,errors)),[0xff0,0x2ff0])
        self.assertEqual(len(errors),1);self.assertIn('parent mismatch',errors[0])


class DamagedTaskListVariants(unittest.TestCase):
    def reader(self, broken=True):
        # head -> A -> B -> C -> head; A's forward edge was retired mid-copy.
        words={0x1000:0x2000,0x1008:0x4000,0x2000:0 if broken else 0x3000,
               0x2008:0x1000,0x3000:0x4000,0x3008:0x2000,0x4000:0x1000,0x4008:0x3000}
        def read(address):
            if address not in words:raise AnalysisError('Uncollected list link')
            return words[address]
        base=NS(head=0x1000,i32=lambda address:{0x1f20:11,0x2f20:12,0x3f20:13}[address])
        return NS(base=base,uint=read),NS(off=lambda typ,name:0x100 if name=='tasks' else 0x20)

    def test_reverse_walk_finds_valid_target_after_broken_forward_branch(self):
        reader,layout=self.reader();issues=Issues()
        self.assertEqual(find_task(reader,layout,13,issues),0x3f00)
        self.assertTrue(issues.errors)

    def test_intact_walk_does_not_duplicate_tasks_or_report_partial(self):
        reader,layout=self.reader(False);issues=Issues()
        self.assertEqual(list(tasks(reader,layout,issues)),[(0x1f00,11),(0x2f00,12),(0x3f00,13)])
        self.assertFalse(issues.errors)

    def linux_backend(self, broken=True):
        b=object.__new__(LinuxBackend);b.norm=lambda address:address
        init=NS(vol=NS(offset=0xf00),tasks=NS(next=0x2000,prev=0x4000))
        objects={0x1f00:NS(pid=11,tasks=NS(next=0 if broken else 0x3000,prev=0x1000)),
                 0x2f00:NS(pid=12,tasks=NS(next=0x4000,prev=0x2000)),
                 0x3f00:NS(pid=13,tasks=NS(next=0x1000,prev=0x3000))}
        b.init_task=lambda:init;b.kernel=NS(get_type=lambda kind:NS(relative_child_offset=lambda name:0x100))
        b.obj=lambda kind,address:objects[address];b.errors=(EvidenceError,KeyError,ValueError);b.issue=Mock()
        return b

    def test_native_decoder_recovers_other_direction_without_duplicate_tasks(self):
        b=self.linux_backend();self.assertEqual([t.pid for t in b.iter_tasks(10)],[11,13,12])
        self.assertTrue(b.issue.called)

    def test_native_decoder_intact_walk_remains_single_pass(self):
        b=self.linux_backend(False);self.assertEqual([t.pid for t in b.iter_tasks(10)],[11,12,13])
        b.issue.assert_not_called()

    def test_native_decoder_does_not_exceed_global_node_budget(self):
        b=self.linux_backend();self.assertEqual([t.pid for t in b.iter_tasks(1)],[11])
        self.assertTrue(b.issue.called)


class ThreadFDCommandVariants(unittest.TestCase):
    def backend(self, late_error=False):
        threads=[NS(pid=tid,tgid=10,files=files,fs=fs,vol=NS(offset=tid*0x1000))
                 for tid,files,fs in ((10,0x100,0x200),(11,0x100,0x200),(12,0x300,0x200),(13,0x100,0x400))]
        b=NS(issues=[],errors=(EvidenceError,KeyError,TypeError,ValueError),obj=lambda *args:threads[0])
        def issue(stage,error,address):b.issues.append({'stage':stage,'detail':str(error),'address':address})
        def walk(*args):
            yield from threads[:2] if late_error else threads
            if late_error:raise EvidenceError('Uncollected later thread link')
        b.issue,b.iter_threads=issue,walk
        def report(backend,pid,max_tasks=200000,max_fds=1048576,task=None):
            t=task or threads[0]
            return {'process':{'host_pid':10,'tid':t.pid,'task_address':hex(t.vol.offset),'files_address':hex(t.files)},
                    'requested_host_pid':10,'status':'ok','table':{'scanned_slots':8},
                    'fds':[{'fd':7,'file_address':hex(t.files+8)}],'issues':backend.issues}
        return b,report

    def test_shared_context_decoded_once_and_private_tables_keep_exact_tids(self):
        b,read=self.backend()
        with patch('kernel_analyzer.common.fd_records.list_process_fds',side_effect=read) as decode:
            result=list_process_thread_fds(b,10)
        self.assertEqual(decode.call_count,3)
        self.assertEqual([r['tids'] for r in result['fds']],[[10,11],[12],[13]])
        self.assertEqual(result['status'],'ok')
        self.assertEqual(len(result['same_file_object_groups']),1)

    def test_total_slot_limit_is_explicit_and_does_not_repeat_shared_work(self):
        b,read=self.backend()
        with patch('kernel_analyzer.common.fd_records.list_process_fds',side_effect=read) as decode:
            result=list_process_thread_fds(b,10,max_fds=8)
        self.assertEqual(decode.call_count,1)
        self.assertEqual(result['fds'][0]['tids'],[10,11])
        self.assertEqual(result['status'],'partial')
        self.assertTrue(any(e['stage']=='thread_fd_budget' for e in result['issues']))

    def test_late_thread_walk_error_preserves_already_decoded_rows(self):
        b,read=self.backend(True)
        with patch('kernel_analyzer.common.fd_records.list_process_fds',side_effect=read):
            result=list_process_thread_fds(b,10)
        self.assertEqual(result['fds'][0]['tids'],[10,11])
        self.assertEqual(result['status'],'partial')


def frame_chain(count=5):
    u = object.__new__(KernelUnwinder)
    stack, saved, offset = 0xffffc90000000000, 0xffffc90000000400, 16200
    chain = [saved + 40 + i * 16 for i in range(count - 1)] + [stack + offset - 16]
    words = {}
    for i, bp in enumerate(chain):
        words[bp] = chain[i + 1] if i + 1 < len(chain) else 0
        words[bp + 8] = 0xffffffff81000100 + i * 16
    u.max_nodes = 4096
    u.l = NS(data={'stack_size': 16384, 'regs_offset': offset,
                   'stack_unwinder': {'method': 'frame_pointer'}},
             sizes={'pt_regs': 168, 'inactive_task_frame': 56},
             off=lambda kind, name: {'bp': 40, 'ret_addr': 48}[name])
    registers = {'orig_ax': 0, 'ip': 0x400010, 'sp': 0x700000,
                 'cs': 0x33, 'di': 7, 'si': 0x500000, 'dx': 64,
                 'r10': 0, 'r8': 0, 'r9': 0}
    def value(address, kind, name):
        if kind == 'pt_regs':
            if address != stack + offset:
                raise AssertionError('Registers taken from another frame')
            return registers[name]
        return {'stack': stack, 'thread.sp': saved}[name]
    def word(address):
        if address not in words:
            raise AnalysisError('Synthetic uncollected stack page')
        return words[address]
    u.val, u.r = Mock(side_effect=value), NS(uint=word)
    u.name = lambda ip: 'test_function' if 0xffffffff81000000 <= ip < 0xffffffff82000000 else None
    return u, chain, words, registers


class FramePointerVariants(unittest.TestCase):
    def test_chain_over_64_frames_reaches_exact_user_register_boundary(self):
        u, chain, _, registers = frame_chain(80)
        frames = []
        result, reason = u.unwind(1, frames)
        self.assertEqual(result, registers)
        self.assertEqual(reason, 'full_user_register_frame')
        self.assertEqual(len(frames), 80)
        self.assertTrue(all(f['unwinder'] == 'frame_pointer' for f in frames))

    def test_cycle_never_supplies_saved_syscall_registers(self):
        u, chain, words, _ = frame_chain()
        words[chain[1]] = chain[0]
        frames = []
        with self.assertRaisesRegex(AnalysisError, 'Non-increasing'):
            u.unwind(1, frames)
        self.assertEqual(len(frames), 2)
        self.assertFalse(any(call.args[1] == 'pt_regs' for call in u.val.call_args_list))

    def test_missing_stack_word_preserves_prior_frames(self):
        u, chain, words, _ = frame_chain()
        del words[chain[2] + 8]
        frames = []
        with self.assertRaisesRegex(AnalysisError, 'uncollected'):
            u.unwind(1, frames)
        self.assertEqual(len(frames), 2)

    def test_wrong_encoded_register_frame_is_rejected(self):
        u, chain, words, _ = frame_chain()
        words[chain[1]] = (chain[-1] - 128) | 1
        with self.assertRaisesRegex(AnalysisError, 'encoded'):
            u.unwind(1, [])

    def test_module_or_invalid_return_address_is_not_invented_as_core_text(self):
        u, chain, words, _ = frame_chain()
        words[chain[1] + 8] = 0xdeadbeef
        frames = []
        with self.assertRaisesRegex(AnalysisError, 'core text'):
            u.unwind(1, frames)
        self.assertEqual(len(frames), 1)

    def test_explicit_node_budget_remains_enforced(self):
        u, _, _, _ = frame_chain()
        u.max_nodes = 2
        with self.assertRaisesRegex(AnalysisError, 'frame limit'):
            u.unwind(1, [])

    def test_missing_orc_metadata_does_not_select_unreviewed_frame_pointer_mode(self):
        u, _, _, _ = frame_chain()
        del u.l.data['stack_unwinder']
        u.load_orc = Mock(side_effect=AnalysisError('ORC table unavailable'))
        with self.assertRaisesRegex(AnalysisError, 'ORC table unavailable'):
            u.unwind(1, [])
        u.load_orc.assert_called_once()

    def test_unwinder_basis_and_frame_addresses_survive_result_compaction(self):
        row = KernelData.thread({'unwinder': {'method': 'frame_pointer'},
            'kernel_frames': [{'ip': '0x10', 'sp': '0x20', 'bp': '0x18',
                               'function': 'read', 'unwinder': 'frame_pointer'}]})
        self.assertEqual(row['unwinder']['method'], 'frame_pointer')
        self.assertEqual(row['kernel_frames'][0]['bp'], '0x18')


class ProtocolPayloadVariants(unittest.TestCase):
    def test_tcp_consumed_prefix_and_sequence_wrap(self):
        start, meta = tcp_window(16, 0xfffffff8, 8, 0, 'receive_unread', copied_seq=2)
        self.assertEqual((start, meta['payload_seq']), (10, 2))

    def test_tcp_syn_and_fin_consume_sequence_positions_but_are_not_body_bytes(self):
        start, meta = tcp_window(3, 100, 105, 3, 'receive_unread', copied_seq=102)
        self.assertEqual((start, meta['data_seq']), (1, 101))
        with self.assertRaisesRegex(PayloadLayoutError, 'sequence'):
            tcp_window(3, 100, 104, 3, 'receive_unread', copied_seq=102)

    def test_tcp_send_and_retransmit_use_ack_boundary_but_out_of_order_does_not(self):
        for role in ('send_queue', 'retransmit_queue'):
            self.assertEqual(tcp_window(20, 100, 120, 0, role, snd_una=108)[0], 8)
        self.assertEqual(tcp_window(20, 100, 120, 0, 'receive_out_of_order', snd_una=108)[0], 0)

    def test_udp_with_and_without_header_in_skb_data(self):
        header = struct.pack('!4H', 1234, 5678, 12, 0)
        self.assertEqual(udp_window(12, 0x1020, 0x1000, 32, header)[0], 8)
        start, meta = udp_window(4, 0x1028, 0x1000, 32, header)
        self.assertEqual(start, 0)
        self.assertEqual((meta['source_port'], meta['destination_port']), (1234, 5678))

    def test_udp_empty_datagram_is_distinct_from_missing_data(self):
        self.assertEqual(udp_window(0, 0x1028, 0x1000, 32, struct.pack('!4H', 1, 2, 8, 0))[0], 0)

    def test_udp_gro_or_bad_length_is_not_asserted_as_one_datagram(self):
        with self.assertRaisesRegex(PayloadLayoutError, 'aggregate/length'):
            udp_window(30, 0x1028, 0x1000, 32, struct.pack('!4H', 1, 2, 12, 0))

    def test_unix_stream_consumption_does_not_apply_to_datagram_or_seqpacket(self):
        self.assertEqual(unix_window(34, 1, 9)[0], 9)
        for kind in (2, 5):
            self.assertEqual(unix_window(34, kind, 9)[0], 0)
        with self.assertRaisesRegex(PayloadLayoutError, 'consumed'):
            unix_window(8, 1, 9)

    def test_unix_raw_buffer_kept_separate_from_unread_view_and_holes(self):
        with tempfile.TemporaryDirectory() as directory:
            raw = b'CONSUMED_remainder_with_gap'
            probe = NS(output=Path(directory), buffers={'0x1000': {'fields': {'len': len(raw)}}},
                       payload_parts={'0x1000': [{'offset': 0, 'data': raw[:18]},
                                                 {'offset': 22, 'data': raw[22:]}]},
                       field=lambda kind, at, name: 1 if name == 'sk_type' else 9,
                       address=lambda *args: (0, {}))
            row = queue_payload_view(probe, 0x2000, {'family': 1}, 'sk_receive_queue', '0x1000')
            self.assertEqual(row['skipped_prefix_bytes'], 9)
            self.assertEqual(row['status'], 'partial')
            self.assertEqual([p['payload_offset'] for p in row['ranges']], [0, 13])
            self.assertEqual((Path(directory)/row['ranges'][0]['file']).read_bytes(), b'remainder')
            self.assertEqual(probe.payload_parts['0x1000'][0]['data'], raw[:18])

    def test_error_queue_does_not_use_receive_message_layout(self):
        row = queue_payload_view(NS(), 1, {}, 'sk_error_queue', '0x1000')
        self.assertEqual(row['status'], 'raw_only')

    def test_verified_udp_body_does_not_strip_another_guessed_header(self):
        dns = bytes.fromhex('123401000001000000000000') + b'\x01a\x00\x00\x01\x00\x01'
        raw = struct.pack('!4H', 1234, 53, len(dns)+8, 0) + dns
        self.assertEqual(dns_message(raw, 'UDP')['payload_offset'], 8)
        self.assertIsNone(dns_message(raw, 'UDP', udp_payload_only=True))
        self.assertEqual(dns_message(dns, 'UDP', udp_payload_only=True)['payload_offset'], 0)


class FileModeVariants(unittest.TestCase):
    def test_nonotify_bit_after_backport_does_not_reinterpret_a_normal_file(self):
        backend = object.__new__(LinuxBackend)
        backend.file_mode_profile = file_mode_profile('Linux version 6.12.113 #1')
        file = NS(f_mode=1 << 25, f_path='normal_path')
        self.assertEqual(backend.mapped_path(file), ('normal_path', 'file.f_path'))

    def test_backing_flag_uses_isf_member_offset_and_reviewed_user_path(self):
        backend = object.__new__(LinuxBackend)
        backend.file_mode_profile = file_mode_profile('Linux version 6.12.113 #1')
        backend.kernel = NS(get_type=lambda name: NS(relative_child_offset=lambda member: 32))
        backend.obj = Mock(return_value=NS(user_path='reviewed_logical_path'))
        file = NS(f_mode=1 << 24, vol=NS(offset=0x1000), f_path='lower_path')
        self.assertEqual(backend.mapped_path(file), ('reviewed_logical_path', 'backing_file.user_path'))
        backend.obj.assert_called_once_with('backing_file', 0xfe0)


class OrcFormatVariants(unittest.TestCase):
    def test_legacy_call_zero_is_not_modern_undefined_or_end(self):
        raw = struct.pack('<hhBB', 16, 0, 5, 0)
        self.assertEqual(decode_orc_entry(raw, 'legacy_type2_end')[4:7], (2, False, False))
        self.assertEqual(decode_orc_entry(raw, 'type3_signal')[4:6], (0, True))

    def test_legacy_end_and_full_register_entries(self):
        self.assertEqual(decode_orc_entry(struct.pack('<hhBB', 0, 0, 5, 4), 'legacy_type2_end')[5], True)
        self.assertEqual(decode_orc_entry(struct.pack('<hhBB', 0, 0, 5, 1), 'legacy_type2_end')[4], 3)
        with self.assertRaisesRegex(AnalysisError, 'legacy ORC type'):
            decode_orc_entry(struct.pack('<hhBB', 0, 0, 5, 3), 'legacy_type2_end')

    def test_exact_isf_shape_selects_format_and_rejects_unknown_bits(self):
        for legacy in (True, False):
            fields = {'sp_offset': {'offset': 0, 'size': 2}, 'bp_offset': {'offset': 2, 'size': 2},
                      'sp_reg': {'offset': 4, 'bit_position': 0, 'bit_length': 4},
                      'bp_reg': {'offset': 4, 'bit_position': 4, 'bit_length': 4},
                      'type': {'offset': 5, 'bit_position': 0, 'bit_length': 2 if legacy else 3},
                      'end' if legacy else 'signal': {'offset': 5, 'bit_position': 2 if legacy else 3, 'bit_length': 1}}
            layout = NS(sizes={'orc_entry': 6}, field=lambda kind, name: fields[name])
            self.assertEqual(orc_entry_format(layout), 'legacy_type2_end' if legacy else 'type3_signal')
            fields['type']['bit_position'] = 1
            with self.assertRaisesRegex(AnalysisError, 'Unsupported ORC'):
                orc_entry_format(layout)

    def test_both_orc_formats_walk_over_64_frames_to_validated_registers(self):
        for legacy in (True, False):
            with self.subTest(legacy=legacy):
                u, _, _, registers = frame_chain()
                del u.l.data['stack_unwinder']
                u.orc_format = 'legacy_type2_end' if legacy else 'type3_signal'
                u.load_orc = lambda: None
                saved, stack = 0xffffc90000000400, 0xffffc90000000000
                sp, initial_ip = saved + 56, 0xffffffff81000100
                words = {saved + 48: initial_ip, saved + 40: 0}
                entries, ips = [], []
                for index in range(80):
                    ips.append(initial_ip + index * 16 - 1)
                    if index == 79:
                        delta, kind = stack + u.l.data['regs_offset'] - sp, 1 if legacy else 3
                    else:
                        delta, kind = 16, 0 if legacy else 2
                        words[sp + 8] = initial_ip + (index + 1) * 16
                    entries.append(struct.pack('<hhBB', delta, 0, 5, kind))
                    sp += delta
                u.orc, u.r = (ips, b''.join(entries)), NS(uint=lambda address: words[address])
                frames = []
                self.assertEqual(u.unwind(1, frames), (registers, 'full_user_register_frame'))
                self.assertEqual(len(frames), 80)

    def test_truncated_or_unreviewed_orc_record_is_not_decoded(self):
        with self.assertRaisesRegex(AnalysisError, 'Truncated'):
            decode_orc_entry(b'12345', 'type3_signal')
        with self.assertRaisesRegex(AnalysisError, 'Unreviewed'):
            decode_orc_entry(bytes(6), 'unknown')


if __name__ == '__main__':
    unittest.main()
