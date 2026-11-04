"""Inspect memfd-named shmem objects and their captured FD/mapping references.

Object sharing, mapping permissions, private copies and byte availability are
separate observations. None establishes injection or malicious intent.
"""
from __future__ import annotations
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import sys

from kernel_analyzer.relations.kernel_io import AnalysisError, user_physical, FieldAccess
from kernel_analyzer.relations.memory_context import walk_vmas
from kernel_analyzer.web_checks.shared import (Issues,cache_page,fds,find_task,merge_fields,open_capture,path_name,source_metadata,tasks)

TMPFS_MAGIC=0x01021994
MEMFD_FIELDS={
    'task_struct':'comm pid tgid mm files tasks start_time',
    'mm_struct':'mm_mt.ma_root map_count pgd',
    'vm_area_struct':'vm_mm vm_start vm_end vm_flags vm_file vm_pgoff shared.rb',
    'address_space':'i_mmap.rb_root.rb_node host', 'rb_node':'rb_left rb_right',
    'maple_node':'parent slot mr64.slot mr64.pivot mr64.meta.end ma64.slot ma64.pivot ma64.meta.end',
}

class MemfdSharingDetector(Issues):
    def __init__(self,reader,layout,kernel,base_layout):
        super().__init__();self.r=reader;self.l=layout;self.k=kernel;self.bl=base_layout
        self.mm_to_procs=defaultdict(list);self.mapping_fds=defaultdict(list);self.task_fds={};self.fd_complete_by_pid={}
        for task,pid in tasks(reader,base_layout,self):
            before_errors=self.error_count
            try:
                comm=reader.bytes_field(task,'task_struct','comm').split(b'\0',1)[0].decode('utf-8','replace')
                info={'pid':pid,'comm':comm,'task_address':hex(task),'start_time':reader.value(task,'task_struct','start_time')}
                mm=reader.value(task,'task_struct','mm')
                if mm:self.mm_to_procs[mm].append(info)
                references=fds(reader,layout,task,self);self.task_fds[task]=references
                for fd,file in references:
                    try:
                        inode=reader.value(file,'file','f_inode');mapping=reader.value(file,'file','f_mapping')
                        if mapping and inode and reader.value(mapping,'address_space','host')==inode:
                            self.mapping_fds[(inode,mapping)].append({**info,'fd':fd,'file_address':hex(file)})
                    except AnalysisError as error:self.issue('fd_object_index',error,pid=pid,fd=fd)
            except AnalysisError as error:self.issue('process_index',error,pid=pid)
            self.fd_complete_by_pid[pid]=self.error_count==before_errors
        self.fd_index_complete=self.error_count==0

    def _traverse_i_mmap(self,mapping):
        stack=[self.r.value(mapping,'address_space','i_mmap.rb_root.rb_node')];seen=set();result=[]
        while stack:
            node=stack.pop()
            if not node:continue
            if node in seen or len(seen)>=4096:raise AnalysisError('i_mmap cycle or traversal limit')
            seen.add(node);vma=node-self.l.off('vm_area_struct','shared.rb')
            file=self.r.value(vma,'vm_area_struct','vm_file')
            if not file or self.r.value(file,'file','f_mapping')!=mapping:raise AnalysisError('i_mmap VMA file/mapping backlink mismatch')
            result.append(vma)
            stack.extend([self.r.value(node,'rb_node','rb_left'),self.r.value(node,'rb_node','rb_right')])
        return result

    def _preview(self,vma):
        start=self.r.value(vma,'vm_area_struct','vm_start');mm=self.r.value(vma,'vm_area_struct','vm_mm')
        offset=self.r.value(vma,'vm_area_struct','vm_pgoff')*4096
        result={'source':'current_process_mapping','virtual_address':hex(start),'file_offset':offset,'status':'unavailable','data_hex':''}
        try:
            physical=user_physical(self.r,FieldAccess(self.r,self.l),mm,start)
            raw=self.r.memory.read(physical,64);begin,_,where=self.r.memory.locate(physical)
            result.update(status='collected',physical_address=hex(physical),dump_file_offset=where+physical-begin,data_hex=raw.hex(),
                          ascii=''.join(chr(x) if 32<=x<127 else '.' for x in raw),sha256=hashlib.sha256(raw).hexdigest())
        except AnalysisError as error:
            result['error']=str(error);self.issue('mapping_preview',error,vma_address=hex(vma))
        return result

    def analyze_process(self,task,pid):
        comm=self.r.bytes_field(task,'task_struct','comm').split(b'\0',1)[0].decode('utf-8','replace')
        files={file for _,file in self.task_fds.get(task,[])};mm=self.r.value(task,'task_struct','mm')
        if mm:
            meta={'vmas':[],'errors':[],'error_count':0}
            def report(stage,error,*_):self.issue(stage,error,pid=pid)
            try:
                for vma in walk_vmas(self.r,self.l,self.r.value,report,4096,mm,meta):
                    if vma['file']:files.add(vma['file'])
            except AnalysisError as error:self.issue('target_vma_walk',error,pid=pid)
        objects={}
        for file in sorted(files):
            try:
                inode=self.r.value(file,'file','f_inode');mapping=self.r.value(file,'file','f_mapping')
                if not inode or not mapping:continue
                sb=self.r.value(inode,'inode','i_sb')
                if self.r.value(sb,'super_block','s_magic')!=TMPFS_MAGIC:continue
                path=path_name(self.r,self.l,file+self.l.off('file','f_path'))
                # Ordinary named tmpfs files, even names containing 'shmem', are not memfd.
                if not path or not path.lstrip('/').startswith('memfd:'):continue
                if self.r.value(mapping,'address_space','host')!=inode:raise AnalysisError('File mapping host backlink mismatch')
                key=(inode,mapping)
                if key in objects:objects[key]['file_addresses'].append(hex(file));continue
                objects[key]={'file_address':hex(file),'file_addresses':[hex(file)],'inode_address':hex(inode),'mapping_address':hex(mapping),
                    'inode_number':self.r.value(inode,'inode','i_ino'),'path':path,'file_size':self.r.value(inode,'inode','i_size'),
                    'classification':'memfd_named_tmpfs_object','classification_limit':'Name and tmpfs backing are observations; creation history is not established.',
                    'open_fd_holders':self.mapping_fds.get(key,[]),'peers':[]}
            except AnalysisError as error:self.issue('target_file',error,file_address=hex(file))
        for (inode,mapping),obj in objects.items():
            try:
                vmas=self._traverse_i_mmap(mapping)
                for vma in vmas:
                    start=self.r.value(vma,'vm_area_struct','vm_start');end=self.r.value(vma,'vm_area_struct','vm_end')
                    if not 0<=start<end or start%4096 or end%4096:raise AnalysisError('Invalid peer VMA range')
                    flags=self.r.value(vma,'vm_area_struct','vm_flags');peer_mm=self.r.value(vma,'vm_area_struct','vm_mm')
                    preview=self._preview(vma)
                    owners=self.mm_to_procs.get(peer_mm,[])
                    if not owners:
                        self.issue('peer_attribution','VMA mm has no indexed process',vma_address=hex(vma))
                        owners=[{'pid':None,'comm':None,'task_address':None}]
                    for owner in owners:
                        held=[entry['fd'] for entry in self.mapping_fds[(inode,mapping)] if entry['pid']==owner['pid']]
                        fd_complete=self.fd_complete_by_pid.get(owner['pid'],False)
                        obj['peers'].append({**owner,'is_target_process':owner['pid']==pid,'vma_address':hex(vma),'vma_range':f'{start:#x}-{end:#x}',
                            'vma_start':hex(start),'vma_end':hex(end),'vma_pgoff':hex(self.r.value(vma,'vm_area_struct','vm_pgoff')),
                            'permissions':[name for bit,name in [(1,'READ'),(2,'WRITE'),(4,'EXEC')] if flags&bit]+['SHARED' if flags&8 else 'PRIVATE'],
                            'has_open_fd':True if held else False if fd_complete else None,'open_fds':held,'is_hidden_fd_mapping':False if held else True if fd_complete else None,
                            'fd_index_complete_for_process':fd_complete,
                            'fd_observation':'no_matching_object_fd_observed' if not held else 'matching_object_fd_observed',
                            'private_copy_possible':not bool(flags&8),'content_equal_to_peers':None,'preview':preview})
                obj['sharing_processes_count']=len({peer['pid'] for peer in obj['peers'] if peer['pid'] is not None})
            except AnalysisError as error:self.issue('sharing_tree',error,mapping_address=hex(mapping));obj['sharing_processes_count']=None
            preview={'source':'resident_page_cache','file_offset':0,'status':'unavailable','data_hex':''}
            if obj['file_size']:
                try:
                    raw,location=cache_page(self.r,self.l,mapping,inode,0);raw=raw[:min(64,obj['file_size'])]
                    preview.update(location,status='collected',length=len(raw),page_sha256=location['sha256'],sha256=hashlib.sha256(raw).hexdigest(),data_hex=raw.hex(),ascii=''.join(chr(x) if 32<=x<127 else '.' for x in raw))
                except AnalysisError as error:
                    preview['error']=str(error);self.issue('cache_preview',error,mapping_address=hex(mapping))
            else:preview['status']='empty_file'
            obj['cache_preview']=preview;obj['payload_preview_hex']=preview['data_hex'];obj['payload_preview_ascii']=preview.get('ascii','')
            obj['sharing_interpretation']='Same inode/address_space and captured mappings; private mappings may contain COW copies, and matching content or injection is not inferred.'
        discoveries=list(objects.values())
        return {'pid':pid,'comm':comm,'task_address':hex(task),'status':'MEMFD_FOUND' if discoveries else 'INCOMPLETE' if self.error_count else 'NO_MEMFD_OBSERVED',
                'memfd_count':len(discoveries),'discoveries':discoveries,'analysis_complete':self.error_count==0,
                'error_count':self.error_count,'errors':self.errors,'scope':'Target FD/VMA objects and captured process-group-leader FD/i_mmap references. Thread-specific FD tables are outside this index.',
                'interpretation':'FD closure, memfd use, and object sharing are not evidence of an attack.'}

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('-f','--dump',type=Path,required=True);parser.add_argument('-s','--symbols',type=Path,required=True)
    parser.add_argument('-p','--pid',type=int,required=True);parser.add_argument('--json',action='store_true');args=parser.parse_args()
    memory,base,layout,reader=open_capture(args.dump,args.symbols,MEMFD_FIELDS)
    try:
        issues=Issues();task=find_task(reader,base,args.pid,issues)
        if not task:raise AnalysisError(f'Target PID not observed: {args.pid}; {issues.errors}')
        result=MemfdSharingDetector(reader,layout,reader.base,base).analyze_process(task,args.pid)
        result['source']=source_metadata(args.dump,args.symbols,reader,__file__)
        print(json.dumps(result,ensure_ascii=False,indent=2) if args.json else f"PID {args.pid}: {result['status']} | objects={result['memfd_count']} | errors={result['error_count']}")
        return 0 if result['analysis_complete'] else 2
    finally:memory.close()
if __name__=='__main__':sys.exit(main())
