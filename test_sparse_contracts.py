"""Adversarial evidence inputs for the revised collection/analysis contract."""
import hashlib
import io
from pathlib import Path
import struct
import tempfile
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch

from kernel_analyzer.common.core_reader import CoreProcessEntry, CoreFormatError, ParsedCore, ELF_HEADER, PHDR64
from kernel_analyzer.common.vma_records import resolve_mapped_file
from kernel_analyzer.common.capture import EvidenceError
from kernel_analyzer.forensics import code, process_peek
from kernel_analyzer.forensics.shared import Issues
from kernel_analyzer.network.socket_queues import tcp_ranges
from kernel_analyzer.recovery.mapped_file_recovery import discover_tasks
from kernel_analyzer.recovery.verification import verify_plan
from kernel_analyzer.recovery.page_cache import bounded_spans
from kernel_analyzer.relations.kernel_io import AnalysisError
from kernel_analyzer.relations.memory_context import walk_vmas


class SparseContracts(unittest.TestCase):
    def test_tcp_holes_and_consumed_prefix_preserve_later_ranges(self):
        item = {'seq': 0xfffffff0, 'end_seq': 0x20, 'flags': 0, 'length': 48,
                'parts': [{'offset': 0, 'data': b'A'*16}, {'offset': 32, 'data': b'B'*16}]}
        self.assertEqual(tcp_ranges(0xfffffff8, [item]),
                         [{'offset': 0, 'data': b'A'*8}, {'offset': 24, 'data': b'B'*16}])

    def test_tcp_overlaps_and_false_declared_lengths_are_rejected(self):
        item = {'seq': 100, 'end_seq': 104, 'flags': 0, 'length': 4,
                'parts': [{'offset': 0, 'data': b'DATA'}]}
        with self.assertRaises(EvidenceError): tcp_ranges(100, [item, item])
        with self.assertRaises(EvidenceError): tcp_ranges(100, [dict(item, end_seq=105)])

    def test_preview_verifies_bytes_after_64k_without_retaining_them(self):
        data = b'A' * 65536 + b'B' * 4096
        plan = {'file_offset': 0, 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest(),
                'source_chunks': [{'file_offset': 0, 'physical_address': '0x0', 'bytes': len(data)}]}
        case = NS(spans=lambda address, size: [{'file_offset': hex(address), 'bytes': size, 'status': 'selected'}])
        self.assertEqual(verify_plan(case, io.BytesIO(data), plan, prefix_limit=65536), data[:65536])
        with self.assertRaises(EvidenceError):
            verify_plan(case, io.BytesIO(data[:-1] + b'X'), plan, prefix_limit=65536)

    def test_large_folio_reads_are_split_without_losing_offsets(self):
        spans = list(bounded_spans([{'status': 'selected', 'bytes': 3*1024*1024+17,
                                    'physical_address': '0x1000', 'file_offset': '0x2000'}]))
        self.assertEqual(sum(s['bytes'] for s in spans), 3*1024*1024+17)
        self.assertLessEqual(max(s['bytes'] for s in spans), 1024*1024)
        self.assertEqual(int(spans[-1]['file_offset'], 16), 0x2000+3*1024*1024)

    def test_secret_text_is_not_reexposed_as_hex(self):
        self.assertIsNone(process_peek.safe_hex_preview(b'Authorization: Bearer topsecret', 64))
        self.assertEqual(process_peek.safe_hex_preview(b'hello', 64), b'hello'.hex())

    def test_capture_digest_rejects_changed_core(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'test.core'; path.write_bytes(b'original')
            entry = CoreProcessEntry(pid=17, core_path=path,
                                     expected_sha256=hashlib.sha256(b'expected').hexdigest())
            with self.assertRaisesRegex(CoreFormatError, 'SHA-256'): entry.open_core()

    def test_large_unsupported_note_does_not_hide_later_cpu_registers(self):
        def note(kind, name, body):
            header = struct.pack('<III', len(name), len(body), kind)
            return header + name + bytes(-len(name)%4) + body + bytes(-len(body)%4)
        status = bytearray(336); struct.pack_into('<i', status, 32, 91)
        struct.pack_into('<Q', status, 112+16*8, 0x401234)
        notes = note(0x202, b'LINUX\0', bytes(5*1024*1024)) + note(1, b'CORE\0', status)
        ident = b'\x7fELF' + bytes([2, 1, 1]) + bytes(9)
        raw = ELF_HEADER.pack(ident, 4, 62, 1, 0, 64, 0, 0, 64, 56, 1, 0, 0, 0)
        raw += PHDR64.pack(4, 0, 120, 0, 0, len(notes), 0, 4) + notes
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'notes.core'; path.write_bytes(raw)
            parsed=ParsedCore(path).read_notes()
            self.assertEqual(parsed['thread_ids'], [91])
            self.assertEqual(parsed['threads'][0]['registers']['ip'], '0x401234')

    def test_core_comparison_can_run_when_kernel_translation_is_missing(self):
        detector = object.__new__(code.CodeTamperingDetector)
        detector.r = NS(value=lambda *args: 123)
        detector.rel, detector.issues = None, Issues()
        entry = NS(open_core=lambda: NS(read_contiguous_prefix=lambda *args:
                      (b'A'*4096, {'extents': [{'core_file_offset': 120}]})),
                   provenance=lambda: {'source': 'poddump_core'})
        with patch.object(code, 'cache_page', return_value=(b'B'*4096, {'source': 'cache'})):
            result, source, _ = detector.compare_with_file_cache(0x400000, 1, 0, 0x400000, None, entry)
        self.assertEqual(result['changed_bytes'], 4096)
        self.assertEqual(source['source'], 'poddump_core')

    def test_thread_only_address_space_is_indexed_once_with_all_owners(self):
        leader = NS(pid=10, tgid=10, mm=100, vol=NS(offset=1000))
        worker = NS(pid=11, tgid=10, mm=200, vol=NS(offset=2000))
        sibling = NS(pid=12, tgid=10, mm=200, vol=NS(offset=3000))
        backend = NS(errors=(ValueError,), norm=lambda n:n,
                     iter_tasks=lambda limit: iter([leader]),
                     iter_threads=lambda task, limit: iter([leader,worker,sibling]))
        selected, issues, count = discover_tasks(backend, 100)
        self.assertEqual([task.pid for task in selected], [10,11])
        self.assertEqual([owner['host_tid'] for owner in backend.recovery_mm_owners[2000]], [11,12])
        self.assertEqual((issues,count), ([],1))

    def test_broken_display_path_does_not_hide_inode(self):
        class Inode:
            i_sb = 4
            def member(self, name): return {'i_ino':17,'i_nlink':0}[name]
        file = NS(f_mode=0, f_inode=3, has_member=lambda name: True)
        backend = NS(errors=(ValueError, EvidenceError), obj=lambda kind, address:
            {'file':file,'inode':Inode(),'super_block':NS(s_dev=123)}[kind], evidence=lambda field: {},
            mapped_path=lambda f: (_ for _ in ()).throw(ValueError('path unreadable')))
        result = resolve_mapped_file(backend, None, 1)
        self.assertEqual((result['inode'], result['inode_address']), (17,'0x3'))
        self.assertEqual(result['status'], 'partial')

    def test_broken_vma_branch_preserves_unrelated_valid_branch(self):
        values = {(1,'mm_struct','mm_mt.ma_root'):0x1000a,
                  (0x10000,'maple_node','parent'):0,
                  (0x20000,'vm_area_struct','vm_mm'):1}
        fields = dict(vm_start=0x1000,vm_end=0x2000,vm_flags=5,vm_file=0,vm_pgoff=0)
        def read(address, kind, name):
            if address == 0x30000: raise AnalysisError('branch not captured')
            if address == 0x20000 and name in fields: return fields[name]
            return values[(address,kind,name)]
        reader = NS(uint=lambda address:0x5000, read=lambda address,size:
                    struct.pack('<QQ',0x20000,0x30000) if size==16 else struct.pack('<Q',0x5000))
        layout=NS(field=lambda *args:{'size':16}, off=lambda *args:64,
                  has=lambda kind,name:name=='mm_mt.ma_root')
        issues=[]
        result=walk_vmas(reader,layout,read,lambda *args:issues.append(args),100,1,{})
        self.assertEqual([item['address'] for item in result],[0x20000])
        self.assertTrue(issues)

    def test_terminated_string_before_missing_page_is_complete(self):
        peeker=object.__new__(process_peek.ProcessPeeker)
        peeker.issues=Issues()
        peeker.r=NS(memory=NS(read=lambda address,size:b'hello\0', locate=lambda address:(0,4096,0)))
        with patch.object(process_peek,'walk_user_pages',return_value=iter([
                ('page',0x1000,0,6,0),('unmapped',0x1006,None,250,0)])):
            result=peeker._read_cstring(0,None,0x1000,max_len=256)
        self.assertEqual((result['status'],result['text']),('complete','hello'))
        self.assertEqual(peeker.issues.error_count,0)

    def test_stripped_partial_elf_exposes_segments_without_inventing_functions(self):
        import sys
        sys.path.insert(0,str(Path(__file__).parent/'web/src'))
        from memfd_code import elf_executable_segments
        ident=b'\x7fELF'+bytes([2,1,1])+bytes(9)
        header=ELF_HEADER.pack(ident,2,62,1,0x400100,64,0,0,64,56,1,0,0,0)
        raw=header+PHDR64.pack(1,5,256,0x400100,0,4096,4096,4096)
        regions=elf_executable_segments(raw,4352)
        self.assertEqual(regions[0]['kind'],'executable_segment')
        self.assertEqual(regions[0]['file_offset'],256)
        self.assertIn('unknown',regions[0]['name'])
        with self.assertRaises(ValueError): elf_executable_segments(raw,4000)

    def test_web_context_failure_still_runs_independent_process_checks(self):
        import sys
        sys.path.insert(0,str(Path(__file__).parent/'web/src'))
        import attack_service
        from unittest.mock import Mock
        service=object.__new__(attack_service.AttackService)
        service.active=NS(release=lambda:None)
        with tempfile.TemporaryDirectory() as directory:
            service.storage=Path(directory); service.source=Path(directory)
            service.forensics=NS(symbols=Path(directory)/'isf.json',analyzer_root=Path(directory),
                                 start=Mock(return_value={'status':'finished'}))
            service.update=lambda state,**values:state.update(values)
            service.identity=lambda record:('key',None,{})
            service.checks=lambda *args:{17:{'status':'finished'},18:{'status':'finished'}}
            state={}
            with patch.object(attack_service,'sha256',return_value='digest'), patch.object(
                    attack_service.subprocess,'run',return_value=NS(returncode=1,stdout=b'{}',stderr=b'failed')):
                service.run({'pids':[17,18]},'key',Path(directory)/'memory.lime',{'expected_sha256':'digest'},state)
            self.assertEqual(service.forensics.start.call_count,2)
            self.assertEqual(state['status'],'finished')
            self.assertEqual(state['analysis_status'],'partial')


if __name__ == '__main__': unittest.main()
