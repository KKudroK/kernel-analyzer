"""Inspect current namespace and cross-mount references; do not infer escape history."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import sys

from kernel_analyzer.relations.kernel_io import AnalysisError
from kernel_analyzer.web_checks.shared import Issues,fds,find_task,mount_namespace,open_capture,path_name,source_metadata

ESCAPE_FIELDS={
    'task_struct':'comm pid tgid mm fs nsproxy files thread_pid cred tasks start_time seccomp.mode',
    'nsproxy':'mnt_ns pid_ns_for_children net_ns ipc_ns uts_ns',
    'mnt_namespace':'ns.inum','net':'ns.inum','ipc_namespace':'ns.inum','uts_namespace':'ns.inum',
    'fs_struct':'pwd root','pid':'level numbers','upid':'nr ns','pid_namespace':'ns.inum',
    'cred':'uid.val euid.val user_ns','user_namespace':'ns.inum',
}
def equal_known(left,right):return None if left is None or right is None else left==right

class ContainerEscapeVerifier(Issues):
    def __init__(self,reader,layout,kernel,base_layout):
        super().__init__();self.r=reader;self.l=layout;self.k=kernel;self.bl=base_layout
        host=find_task(reader,base_layout,1,self)
        self.host_info=self._namespaces(host) if host else {}
        if not host:self.issue('host_reference','Host PID 1 was not observed; comparisons remain unknown')

    def _namespaces(self,task):
        result={'task_address':hex(task)}
        try:
            proxy=self.r.value(task,'task_struct','nsproxy')
            for field,typ,name in [('mnt_ns','mnt_namespace','mnt_ns_inum'),('net_ns','net','net_ns_inum'),('ipc_ns','ipc_namespace','ipc_ns_inum'),('uts_ns','uts_namespace','uts_ns_inum'),('pid_ns_for_children','pid_namespace','pid_ns_for_children_inum')]:
                try:
                    ptr=self.r.value(proxy,'nsproxy',field)
                    if not ptr:raise AnalysisError('Null namespace pointer')
                    result[name]=self.r.value(ptr,typ,'ns.inum')
                except AnalysisError as error:result[name]=None;self.issue('namespace',error,task_address=hex(task),namespace=field)
        except AnalysisError as error:self.issue('nsproxy',error,task_address=hex(task))
        try:
            thread_pid=self.r.value(task,'task_struct','thread_pid');level=self.r.value(thread_pid,'pid','level')
            if level>32:raise AnalysisError('PID namespace nesting limit')
            upid=thread_pid+self.l.off('pid','numbers')+level*self.l.sizes['upid']
            ns=self.r.value(upid,'upid','ns');result['active_pid_ns_inum']=self.r.value(ns,'pid_namespace','ns.inum')
            result['innermost_pid']=self.r.value(upid,'upid','nr')
        except AnalysisError as error:result['active_pid_ns_inum']=None;self.issue('active_pid_namespace',error,task_address=hex(task))
        try:
            cred=self.r.value(task,'task_struct','cred');user_ns=self.r.value(cred,'cred','user_ns')
            result['user_ns_inum']=self.r.value(user_ns,'user_namespace','ns.inum')
            result['uid']=self.r.value(cred,'cred','uid.val');result['euid']=self.r.value(cred,'cred','euid.val')
        except AnalysisError as error:result['user_ns_inum']=None;self.issue('credentials',error,task_address=hex(task))
        return result

    def _path(self,path,target_mnt,host_mnt,stage):
        result={'path_address':hex(path),'path':None,'mount_namespace':{'inum':None,'status':'unavailable'}}
        try:result['path']=path_name(self.r,self.l,path)
        except AnalysisError as error:self.issue(stage+'_path',error,path_address=hex(path))
        try:
            mnt=self.r.value(path,'path','mnt');result['vfsmount_address']=hex(mnt)
            result['mount_namespace']=mount_namespace(self.r,self.l,mnt)
        except AnalysisError as error:self.issue(stage+'_mount',error,path_address=hex(path))
        number=result['mount_namespace']['inum']
        result['same_as_target_mount_namespace']=equal_known(number,target_mnt)
        result['same_as_host_mount_namespace']=equal_known(number,host_mnt)
        return result

    def verify_process(self,task,pid):
        comm=self.r.bytes_field(task,'task_struct','comm').split(b'\0',1)[0].decode('utf-8','replace')
        target=self._namespaces(task);target_mnt=target.get('mnt_ns_inum');host_mnt=self.host_info.get('mnt_ns_inum')
        shared=equal_known(target_mnt,host_mnt);different=None if shared is None else not shared
        roots={};references=[];unknown=[];findings=[]
        try:
            fs=self.r.value(task,'task_struct','fs')
            if not fs:raise AnalysisError('Target has no fs_struct')
            for name in ['root','pwd']:
                observed=self._path(fs+self.l.off('fs_struct',name),target_mnt,host_mnt,name)
                roots[name]=observed
                if different is True and observed['same_as_host_mount_namespace'] is True:
                    findings.append({'kind':name+'_host_mount_reference','path':observed['path'],'evidence':observed})
        except AnalysisError as error:self.issue('filesystem_roots',error,task_address=hex(task))
        descriptors=fds(self.r,self.l,task,self)
        for fd,file in descriptors:
            observed=self._path(file+self.l.off('file','f_path'),target_mnt,host_mnt,'fd')
            observed.update(fd=fd,file_address=hex(file))
            try:
                mode=self.r.value(file,'file','f_mode')&3
                observed['access_mode']={1:'READ',2:'WRITE',3:'READ_WRITE'}.get(mode,'OTHER')
            except AnalysisError as error:self.issue('fd_mode',error,fd=fd)
            if observed['same_as_target_mount_namespace'] is False:
                observed['is_host_mount_file']=observed['same_as_host_mount_namespace']
                references.append(observed)
            elif observed['same_as_target_mount_namespace'] is None:unknown.append(observed)
        if references:findings.append({'kind':'foreign_mount_fd_reference','fds':[f['fd'] for f in references],
                                       'host_mount_fds':[f['fd'] for f in references if f['same_as_host_mount_namespace'] is True]})
        shared_kinds=[]
        for name in ['mnt_ns_inum','net_ns_inum','ipc_ns_inum','uts_ns_inum','active_pid_ns_inum','user_ns_inum']:
            if equal_known(target.get(name),self.host_info.get(name)) is True:shared_kinds.append(name)
        if shared_kinds:findings.append({'kind':'namespace_shared_with_host','namespaces':shared_kinds})
        # Internal and detached file mounts have no owning namespace. Keep their
        # unknown comparisons explicit without claiming leakage or a read failure.
        verdict='CROSS_NAMESPACE_REFERENCE_OBSERVED' if references or any(f['kind'] in ['root_host_mount_reference','pwd_host_mount_reference'] for f in findings) else 'HOST_MOUNT_NAMESPACE_SHARED' if shared is True else 'INCOMPLETE' if self.error_count else 'NO_CROSS_NAMESPACE_REFERENCE_OBSERVED'
        return {'pid':pid,'comm':comm,'task_address':hex(task),'start_time':self.r.value(task,'task_struct','start_time'),
            'is_container_process':None,'container_origin':'not established by this snapshot','mount_namespace_differs_from_host':different,
            'verdict':verdict,'security_findings':[f['kind'] for f in findings],'findings':findings,
            'namespaces':{'target':target,'host':self.host_info},'filesystem_roots':roots,
            'open_fds_count':len(descriptors),'cross_namespace_fds_count':len(references),'cross_namespace_fds':references,
            'namespace_unclassified_fds_count':len(unknown),'namespace_unclassified_fds':unknown,
            'analysis_complete':self.error_count==0,'error_count':self.error_count,'errors':self.errors,
            'interpretation':'Current references can come from configured sharing, inherited/passed FDs, or namespace changes. Escape, intent, origin, and prior transitions are not established.',
            'scope':'Captured target fs/nsproxy/credentials and target process FD table, compared with captured node PID 1. Independent per-thread FD/fs/nsproxy state is outside this check.'}

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('-f','--dump',type=Path,required=True);parser.add_argument('-s','--symbols',type=Path,required=True)
    parser.add_argument('-p','--pid',type=int,required=True);parser.add_argument('--json',action='store_true');args=parser.parse_args()
    memory,base,layout,reader=open_capture(args.dump,args.symbols,ESCAPE_FIELDS)
    try:
        issues=Issues();task=find_task(reader,base,args.pid,issues)
        if not task:raise AnalysisError(f'Target PID not observed: {args.pid}; {issues.errors}')
        result=ContainerEscapeVerifier(reader,layout,reader.base,base).verify_process(task,args.pid)
        result['source']=source_metadata(args.dump,args.symbols,reader,__file__)
        print(json.dumps(result,ensure_ascii=False,indent=2) if args.json else f"PID {args.pid}: {result['verdict']} | cross-mount FDs={result['cross_namespace_fds_count']} | errors={result['error_count']}")
        return 0 if result['analysis_complete'] else 2
    finally:memory.close()
if __name__=='__main__':sys.exit(main())
