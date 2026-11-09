"""Regression cases for independent address spaces, failed jobs and ambiguous notes."""
import json
from pathlib import Path
import struct
import sys
import tempfile
from types import SimpleNamespace as NS
import unittest
from unittest.mock import Mock, patch

from kernel_analyzer.common.core_reader import ParsedCore, ELF_HEADER, PHDR64
from kernel_analyzer.forensics import code, process_peek, shared
from kernel_analyzer.relations.kernel_io import AnalysisError

sys.path.insert(0, str(Path(__file__).parent/'web/src'))
import attack_model
import attack_service


def note_core(path, notes):
    data = b''
    for tid, ip in notes:
        status = bytearray(336)
        struct.pack_into('<i', status, 32, tid)
        struct.pack_into('<Q', status, 112+16*8, ip)
        data += struct.pack('<III', 5, 336, 1)+b'CORE\0\0\0\0'+status
    ident = b'\x7fELF'+bytes([2,1,1])+bytes(9)
    path.write_bytes(ELF_HEADER.pack(ident,4,62,1,0,64,0,0,64,56,1,0,0,0)+
                     PHDR64.pack(4,0,120,0,0,len(data),0,4)+data)


class ResumeFixes(unittest.TestCase):
    def test_legacy_commands_use_the_maintained_checks(self):
        import importlib
        for kind in ('code','isolation','memfd'):
            old=importlib.import_module('kernel_analyzer.web_checks.'+kind)
            current=importlib.import_module('kernel_analyzer.forensics.'+kind)
            self.assertIs(old.main,current.main)

    def test_separate_captures_never_form_one_synthetic_string(self):
        peeker=object.__new__(process_peek.ProcessPeeker); peeker.issues=shared.Issues()
        peeker.r=NS(memory=NS(read=lambda *args:b'OLD!', locate=lambda *args:(0,4096,0)))
        meta={'extents':[{'offset':0,'length':8,'core_file_offset':120}], 'missing_ranges':[]}
        entry=NS(open_core=lambda:NS(read_contiguous_prefix=lambda *args:(b'NEW!DATA',meta)),
                 provenance=lambda:{'source':'poddump_core','non_atomic_with_kernel_dump':True})
        with patch.object(process_peek,'walk_user_pages',return_value=iter([
                ('page',0x1000,0,4,0),('unmapped',0x1004,None,4,0)])):
            result=peeker._read_user_bytes(1,entry,0x1000,8)
        self.assertEqual(result['data'],b'NEW!DATA')
        self.assertNotEqual(result['data'],b'OLD!DATA')
        self.assertEqual(result['source'],'poddump_core')
        self.assertEqual(result['observations'][0]['contiguous_prefix_bytes'],4)
        self.assertEqual(len(result['observations']),2)

    def test_unterminated_arguments_and_environment_preserve_partial_text(self):
        peeker=object.__new__(process_peek.ProcessPeeker); peeker.issues=shared.Issues()
        peeker.limits=dict(process_peek.PEEK_LIMITS)
        peeker.r=NS(value=lambda address,kind,name:0x1005 if name.endswith('_end') else 0x1000)
        peeker._read_user_bytes=lambda *args,**kwargs:{'data':b'A=abc','source':'kernel_dump',
            'recovered_bytes':5,'contiguous_prefix_bytes':5,'extents':[],'missing_ranges':[]}
        for result in (peeker._read_argv(1,2,None), peeker._read_environ(1,2,None)):
            self.assertEqual(result['status'],'partial')
            self.assertFalse(result['final_item_terminated'])
        self.assertEqual(peeker.issues.error_count,2)

    def test_web_requires_same_mm_for_code_change_and_memory_access(self):
        def process(pid):
            return {'host_pid':pid,'task_address':hex(pid*100),'threads':[{'task_address':hex(pid*100+1)}],
                    'address_spaces':[{'mm_address':'0x100'},{'mm_address':'0x200'}]}
        relations={'processes':{'1':process(1),'2':process(2)}}
        data={'pid':2,'task_address':hex(200),'mm_address':'0x100','tampered_regions':[
            {'mm_address':'0x200','vma_start':'0x4000','vma_end':'0x5000','anomalous_pages':[
                {'virtual_address':'0x4100','comparison':{'status':'different_from_captured_cache','changed_bytes':1}}]}]}
        results={2:{'status':'finished','post_analysis_hash_verified':True,'checks':{'code':{'status':'partial','data':data}}}}
        access={'source_pid':1,'source_task_address':hex(101),'operations_symbol':'proc_mem_operations',
                'target_pids':[2],'target_mm_address':'0x100','writable':True,'fd':9}
        context={'post_analysis_hash_verified':True,'processes':[
            {'pid':2,'task_address':hex(200),'mm_address':'0x100','thread_address_spaces':[{'mm_address':'0x200'}]}],
                 'memory_access':[access]}
        view=attack_model.build_investigation(relations,results,context)
        self.assertFalse(next(node for node in view['nodes'] if node['pid']==2)['injection_target'])
        access['target_mm_address']='0x200'
        view=attack_model.build_investigation(relations,results,context)
        self.assertTrue(next(node for node in view['nodes'] if node['pid']==2)['injection_target'])

    def test_duplicate_tid_registers_are_unavailable_but_other_threads_survive(self):
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'notes.core'
            note_core(path, [(17,0x4000),(18,0x5000),(17,0x6000),(17,0x7000)])
            notes=ParsedCore(path).read_notes()
        self.assertEqual(notes['thread_ids'], [18])
        self.assertEqual(notes['ambiguous_thread_ids'], [17])
        self.assertEqual(notes['threads'][0]['registers']['ip'], '0x5000')
        self.assertTrue(notes['issues'])

    def test_core_note_errors_reach_peek_result(self):
        peeker=object.__new__(process_peek.ProcessPeeker)
        peeker.issues=shared.Issues()
        entry=NS(open_core=lambda:NS(read_notes=lambda:{'issues':[{'reason':'truncated_note'}]}))
        result=peeker._inspect_threads(1,17,100,200,[],{},entry,thread_records=[])
        self.assertEqual(result, [])
        self.assertEqual(peeker.issues.errors[0]['stage'], 'core_notes')

    def test_classification_failure_preserves_physical_page_for_comparison(self):
        detector=object.__new__(code.CodeTamperingDetector)
        detector.issues=shared.Issues(); detector.core_index=None
        detector.limits=dict(code.CODE_LIMITS); detector.compared_pages=0
        values={(1,'task_struct','mm'):2,(2,'mm_struct','pgd'):3,
                (10,'vm_area_struct','vm_start'):0x4000,(10,'vm_area_struct','vm_end'):0x5000,
                (10,'vm_area_struct','vm_flags'):5,(10,'vm_area_struct','vm_file'):20,
                (10,'vm_area_struct','vm_pgoff'):0,(20,'file','f_inode'):30,(30,'inode','i_nlink'):1}
        detector.r=NS(value=lambda *args:values[args],base=NS(comm=lambda _: 'test',translate_kernel=lambda _:4))
        detector.rel=NS(has=lambda *args:False,off=lambda *args:0)
        detector.walk_vmas=lambda _: [10]
        detector.walk_page_table=lambda *args:(0x9000,False)
        detector.is_page_anonymous=Mock(side_effect=AnalysisError('classification page missing'))
        detector.compare_with_file_cache=Mock(return_value=({'status':'different_from_captured_cache','changed_bytes':1},{},{}))
        with patch.object(code,'path_name',return_value='/test'):
            result=detector._analyze_address_space(1,17)
        self.assertEqual(detector.compare_with_file_cache.call_args.args[-2], 0x9000)
        page=result['tampered_regions'][0]['anomalous_pages'][0]
        self.assertEqual(page['physical_address'], '0x9000')
        self.assertIsNone(page['is_anonymous_copy_on_write'])
        self.assertFalse(result['analysis_complete'])

    def test_thread_spaces_are_deduplicated_and_do_not_borrow_leader_core(self):
        for module, cls, limits in ((code,code.CodeTamperingDetector,code.CODE_LIMITS),
                                     (process_peek,process_peek.ProcessPeeker,process_peek.PEEK_LIMITS)):
            with self.subTest(module=module.__name__):
                analyzer=object.__new__(cls); analyzer.issues=shared.Issues()
                analyzer.limits=dict(limits); analyzer.rel=None
                analyzer.r=NS(value=lambda task,*args:{10:100,11:200,12:200}[task])
                analyzer._analyze_address_space=Mock(side_effect=lambda task,pid,**kwargs:
                    {'mm_address':hex(100 if task==10 else 200),'analysis_complete':True,
                     'status':'complete','thread_peeks':[{'tid':task}]})
                with patch.object(shared,'task_threads',return_value=iter([(10,17),(11,18),(12,19)])):
                    result=analyzer.analyze_process(10,17)
                self.assertEqual(len(result['address_spaces']),2)
                self.assertEqual(len(result['address_spaces'][1]['thread_owners']),2)
                calls=analyzer._analyze_address_space.call_args_list
                self.assertTrue(calls[0].kwargs['allow_core'])
                self.assertFalse(calls[1].kwargs['allow_core'])

    def test_bad_first_mm_does_not_stop_later_mm(self):
        analyzer=object.__new__(code.CodeTamperingDetector)
        analyzer.issues=shared.Issues(); analyzer.limits=dict(code.CODE_LIMITS); analyzer.rel=None
        analyzer.r=NS(value=lambda task,*args:task*100)
        analyzer._analyze_address_space=Mock(side_effect=[AnalysisError('unreadable first mm'),
            {'mm_address':'0x44c','analysis_complete':True,'status':'CODE_DIFFERS_FROM_CAPTURED_FILE_CACHE',
             'tampered_regions':[{'vma_start':'0x4000'}]}])
        with patch.object(shared,'task_threads',return_value=iter([(10,17),(11,18)])):
            result=analyzer.analyze_process(10,17)
        self.assertEqual(result['status'],'CODE_DIFFERS_FROM_CAPTURED_FILE_CACHE')
        self.assertEqual(result['tampered_regions'][0]['mm_address'],'0x44c')
        self.assertFalse(result['analysis_complete'])

    def test_permission_lookup_uses_requested_mm_for_same_virtual_address(self):
        def space(mm,write):
            return {'mm_address':mm,'mappings':[{'start':'0x4000','end':'0x5000',
                'permissions':{'read':True,'write':write,'execute':True}}]}
        process={'address_spaces':[space('0x100',False),space('0x200',True)]}
        self.assertEqual(attack_model.region_permission(process,'0x4100','0x200'),'rwx')
        self.assertIsNone(attack_model.region_permission(process,'0x4100','0x300'))

    def test_failed_first_pid_does_not_stop_second_pid(self):
        service=object.__new__(attack_service.AttackService)
        service.active=NS(release=lambda:None)
        with tempfile.TemporaryDirectory() as directory:
            service.storage=Path(directory); service.source=Path(directory)
            service.forensics=NS(symbols=Path(directory)/'isf.json',analyzer_root=Path(directory),
                lock=NS(locked=lambda:False),start=Mock(side_effect=[ValueError('bad first PID'),{'status':'finished'}]))
            service.update=lambda state,**values:state.update(values)
            service.identity=lambda record:('key',None,{})
            service.checks=lambda *args:{17:{'status':'failed'},18:{'status':'finished','analysis_status':'complete'}}
            state={}
            with patch.object(attack_service,'sha256',return_value='digest'), patch.object(
                    attack_service.subprocess,'run',return_value=NS(returncode=0,stdout=b'{"analysis_complete":true}',stderr=b'')):
                service.run({'pids':[17,18]},'key',Path(directory)/'memory.lime',{'expected_sha256':'digest'},state)
            self.assertEqual(service.forensics.start.call_count,2)
            self.assertEqual(state['analysis_status'],'partial')
            self.assertEqual(state['process_errors'][0]['pid'],17)
            self.assertEqual(state['status'],'finished')


if __name__ == '__main__': unittest.main()
