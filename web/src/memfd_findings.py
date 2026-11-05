"""Join executable memfd bytes to verified saved user context without using controls."""
import copy
import hashlib


def execution_proofs(process, mapped, function):
    if function.get('status') != 'collected':
        return []
    try:
        raw=bytes.fromhex(function['bytes_hex'])
    except (ValueError,KeyError):
        return []
    if hashlib.sha256(raw).hexdigest()!=function['sha256']:
        return []
    start,end=int(function['virtual_start'],16),int(function['virtual_end'],16)
    proofs=[]
    for thread in process.get('threads') or []:
        regs=thread.get('saved_registers',{})
        ip,cs=regs.get('ip'),regs.get('cs')
        if thread.get('syscall_status')!='verified_saved_context' or thread.get('syscall_abi')!='x86_64' or not isinstance(ip,int) or not isinstance(cs,int) or cs&3!=3:
            continue
        if thread.get('mm_address')!=mapped['mm_address'] or not start<ip<end:
            continue
        if regs.get('orig_ax')!=thread.get('syscall') or not thread.get('syscall_name'):
            continue
        for instruction in function.get('instructions',[]):
            address=int(instruction['address'],16)
            offset=address-start
            if instruction['mnemonic']=='syscall' and instruction['bytes_hex']=='0f05' and instruction['size']==2 and address+2==ip and raw[offset:offset+2]==b'\x0f\x05':
                proofs.append({'tid':thread['tid'],'saved_user_ip':hex(ip),'syscall_address':hex(address),
                               'syscall':thread['syscall_name'],'number':thread['syscall'],
                               'mm_address':mapped['mm_address'],
                               'basis':'verified native syscall context + user CS + same mm + saved user IP immediately after captured syscall instruction',
                               'source_ref':f"/processes/{process['host_pid']}/threads/{process['threads'].index(thread)}"})
    return proofs


def add_memfd_findings(nodes, processes, context, detail_pid):
    if not context.get('post_analysis_hash_verified'):
        return []
    known={p['pid']:p for p in context.get('processes',[])}
    edges=[]
    for obj in context.get('memfd_code',{}).get('objects',[]):
        valid=[]
        for mapped in obj['mappings']:
            pid=mapped['pid']
            if pid not in nodes or mapped['task_address']!=nodes[pid]['task_address']:
                continue
            known_process=known.get(pid,{})
            known_mms={space.get('mm_address') for space in known_process.get('thread_address_spaces',[])} | {known_process.get('mm_address')}
            if known_process.get('task_address')!=mapped['task_address'] or mapped['mm_address'] not in known_mms:
                continue
            spaces=[s for s in processes[pid].get('address_spaces',[]) if s.get('mm_address')==mapped['mm_address']]
            if not any(m['start']==mapped['start'] and m['end']==mapped['end'] for s in spaces for m in s.get('mappings',[])):
                continue
            item=copy.deepcopy(mapped)
            for function in item.get('functions',[]):
                function['execution_proofs']=execution_proofs(processes[pid],item,function)
            valid.append(item)
        executable=[m for m in valid if 'x' in m['permissions']]
        if not executable:
            continue
        for pid in {m['pid'] for m in valid}:
            node=nodes[pid]
            for finding in list(node['findings']):
                if finding['kind']!='shared_memory':
                    continue
                remaining=[item for item in finding.get('objects',[]) if
                           (item.get('inode_address'),item.get('mapping_address')) !=
                           (obj['inode_address'],obj['mapping_address'])]
                if len(remaining)==len(finding.get('objects',[])):
                    continue
                if remaining:
                    finding['objects']=remaining
                else:
                    node['findings'].remove(finding)
        consumers=[{'pid':m['pid'],'start':m['start'],'end':m['end'],'permissions':m['permissions'],
                    'functions':[f['name'] for f in m.get('functions',[])],
                    'execution_observed':any(f.get('execution_proofs') for f in m.get('functions',[]))} for m in executable]
        for pid in {m['pid'] for m in valid}:
            own=[m for m in executable if m['pid']==pid]
            if own:
                proofs=[proof for m in own for f in m.get('functions',[]) for proof in f.get('execution_proofs',[])]
                nodes[pid]['findings'].append({'kind':'memfd_code','priority':'high' if proofs else 'review',
                    'title':'memfd 코드 실행 흔적' if proofs else 'memfd 실행 코드',
                    'summary':'저장된 사용자 복귀 주소가 memfd 함수의 syscall 바로 다음 위치와 일치합니다.' if proofs else '실행 가능한 memfd 영역에 코드가 있습니다. 현재 호출 문맥과 연결된 실행 근거는 확인되지 않았습니다.',
                    'path':obj['path'],'inode_address':obj['inode_address'],'mapping_address':obj['mapping_address'],
                    'metadata_status':obj.get('metadata_status'),'metadata_error':obj.get('error'),
                    'regions':own if detail_pid==pid else [],'region_count':len(own),'consumers':consumers,
                    'holders':obj['holders'],'execution_proofs':proofs,
                    'unconfirmed':'현재 실행 문맥의 근거이며, 코드의 악성 여부·최초 작성자·전체 과거 호출 이력은 별도 판단입니다.'})
            elif executable:
                nodes[pid]['findings'].append({'kind':'memfd_code_relation','priority':'review',
                    'title':'실행 memfd 연결','summary':'다른 프로세스가 실행 가능한 메모리로 연결한 memfd를 이 프로세스도 참조합니다.',
                    'path':obj['path'],'inode_address':obj['inode_address'],'mapping_address':obj['mapping_address'],
                    'consumers':consumers,'holders':obj['holders'],
                    'unconfirmed':'현재 파일·매핑 연결이며 최초 생성자나 실제 작성자를 확정하지 않습니다.'})
            for consumer in consumers:
                if consumer['pid']!=pid:
                    edges.append({'kind':'memfd_code_reference','source':pid,'target':consumer['pid'],
                                  'path':obj['path'],'inode_address':obj['inode_address'],'mapping_address':obj['mapping_address']})
    return edges
