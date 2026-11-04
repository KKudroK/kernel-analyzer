"""Read actual analyzer results; keep source pointers and missing-data states."""
import json
from pathlib import Path
import shlex
import hashlib
import stat

TCP = {1:'ESTABLISHED',2:'SYN_SENT',3:'SYN_RECV',4:'FIN_WAIT1',5:'FIN_WAIT2',6:'TIME_WAIT',7:'CLOSE',8:'CLOSE_WAIT',9:'LAST_ACK',10:'LISTEN',11:'CLOSING'}

def read(path, default=None):
    return json.loads(path.read_text(encoding='utf-8-sig')) if path.is_file() else default

def safe_numbers(value):
    if isinstance(value, bool): return value
    if isinstance(value, int) and abs(value) > 2**53-1: return str(value)
    if isinstance(value, dict): return {k:safe_numbers(v) for k,v in value.items()}
    if isinstance(value, list): return [safe_numbers(v) for v in value]
    return value

def endpoint(value):
    if not value: return None
    address = value.get('address', '')
    return f"[{address}]:{value.get('port')}" if ':' in address else f"{address}:{value.get('port')}"

class ResultModel:
    def __init__(self, directory):
        from kernel_analyzer.relations.process_output import resolve_file, resolve_pointer
        self.root = Path(directory)
        self.envelope = read(self.root/'result.json', {})
        self.rel = read(self.root/'relations.json', {})
        self.net = read(self.root/'network/evidence.json', {})
        self.report = read(self.root/'files/report.json', {})
        self.links = read(self.root/'links.json', {})
        self.catalog = []
        if (self.root/'files/files.jsonl').is_file():
            with (self.root/'files/files.jsonl').open(encoding='utf-8') as stream:
                self.catalog = [json.loads(line) for line in stream if line.strip()]
        self.rows = {k:[] for k in ('processes','resources','sockets','threads','memory','pending','execution','catalog','payloads','issues')}
        self.details = {}
        def add(view, key, row, detail):
            key = str(key)
            self.rows[view].append({**row, 'key':key})
            self.details[(view,key)] = detail
        for pid,p in self.rel.get('processes',{}).items():
            fds = {fd for binding in self.rel.get('fd_bindings',[]) if binding['pid']==int(pid) for fd in binding['fds']}
            spaces = p.get('address_spaces') or []
            add('processes',pid,{'pid':int(pid),'name':p.get('process_name'),'parent':p.get('host_ppid'),
                'container_pid':p.get('namespace_pid'),'pod_uid':p.get('pod_uid'),'container_id':p.get('container_id'),
                'fds':len(fds),'threads':len(p.get('threads',[])),'mappings':sum(len(s.get('mappings',[])) for s in spaces)},p)
            for group in ('files','network','ipc'):
                for i,use in enumerate(p.get(group) or []):
                    f = resolve_file(self.rel,use,pid=pid)
                    numbers = sorted({fd for b in f.get('descriptors',[]) if b['pid']==int(pid) for fd in b['fds']})
                    kind = 'socket' if f.get('sk_address') else 'pipe' if stat.S_ISFIFO(f.get('mode',0)) else f.get('kind','file')
                    owners = sorted({b['pid'] for b in f.get('owners',[]) if b.get('pid') is not None})
                    row = {'pid':int(pid),'fds':numbers,'type':kind,'path':f.get('path'),
                        'address':f.get('file_address'),'inode':f.get('inode'),'owners':owners,
                        'local':endpoint(f.get('local')),'remote':endpoint(f.get('remote')),
                        'state':TCP.get(f.get('state'),str(f.get('state','—'))) if f.get('protocol')==6 else str(f.get('state','—')),
                        'protocol':{6:'TCP',17:'UDP'}.get(f.get('protocol'), 'UNIX' if f.get('family')==1 else 'IP '+str(f.get('protocol','—'))),
                        'size':f.get('size'),'unlinked':f.get('unlinked'),
                        'receive':(f.get('data') or {}).get('receive_unread_bytes'),
                        'send':(f.get('data') or {}).get('send_not_sent_bytes'),
                        'source_ref':f'/processes/{pid}/{group}/{i}'}
                    key = f'{pid}:{group}:{i}'
                    add('resources',key,row,f)
                    if group=='network': add('sockets',key,row,f)
            for i,t in enumerate(p.get('threads') or []):
                add('threads',f'{pid}:{i}',{'pid':int(pid),'tid':t['tid'],'container_tid':t.get('namespace_tid'),
                    'call':(t.get('syscall_name') or (t.get('syscall_details') or {}).get('name')) if t.get('syscall') is not None else None,
                    'saved_call':t.get('saved_syscall_name'),'status':t.get('syscall_status',t.get('context_status')),
                    'frames':len(t.get('kernel_frames',[])),'source_ref':f'/processes/{pid}/threads/{i}'},t)
            for si,space in enumerate(spaces):
                for mi,m in enumerate(space.get('mappings',[])):
                    perms=m.get('permissions',{})
                    address=m.get('file_address')
                    file=self.rel.get('files',{}).get(address,{})
                    add('memory',f'{pid}:{si}:{mi}',{'pid':int(pid),'start':m['start'],'end':m['end'],
                        'bytes':int(m['end'],16)-int(m['start'],16),'permissions':''.join(x if perms.get(n) else '-' for n,x in [('read','r'),('write','w'),('execute','x')])+('s' if m.get('shared') else 'p'),
                        'path':file.get('path'),'file_address':address,'mm':space['mm_address'],
                        'source_ref':f'/processes/{pid}/address_spaces/{si}/mappings/{mi}'}, {'mapping':m,'address_space':{k:v for k,v in space.items() if k!='mappings'},'file':file})
            for group,items in (p.get('pending_resources') or {}).items():
                if isinstance(items,list):
                    for i,item in enumerate(items): add('pending',f'{pid}:{group}:{i}',{'pid':int(pid),'type':group,'address':item.get('ring_file_address',item.get('receiver_sk_address'))},item)
            for i,item in enumerate(p.get('ptrace') or []): add('execution',f'{pid}:ptrace:{i}',{'pid':int(pid),'type':'ptrace','address':item.get('task_address')},item)
            for k in ('executable','execution','execution_context'):
                if p.get(k): add('execution',f'{pid}:{k}',{'pid':int(pid),'type':k},p[k])
        # Executable VMAs remain useful even when no ptrace relationships exist.
        for row in self.rows['memory']:
            if 'x' in row['permissions']:
                add('execution','vma:'+row['key'],{**row,'type':'executable_mapping'}, self.details[('memory',row['key'])])
        for i,item in enumerate(self.catalog):
            plans=item.get('save_plan', item.get('exports',[]))
            intervals=sorted((p['file_offset'],p['file_offset']+p['bytes']) for p in plans)
            count=end=0
            for start,stop in intervals:
                count+=max(0,stop-max(start,end)); end=max(stop,end)
            add('catalog',i,{'id':item.get('id'),'pid':item.get('host_pid'),'paths':item.get('paths',[]),'status':item.get('status'),
                'size':item.get('size'),'available':count,'route':item.get('route'),
                'inode':item.get('inode'),'inode_address':item.get('inode_address')},item)
        for item in self.net.get('items',[]):
            add('payloads',item['id'],{'id':item['id'],'type':item.get('kind'),'title':item.get('title'),
                'bytes':item.get('bytes'),'sha256':item.get('sha256'),'file':item.get('file')},item)
        def issues(value,ref):
            if isinstance(value,dict):
                for k,v in value.items():
                    if 'error' in k or k=='issues':
                        if v: add('issues',f'{ref}/{k}',{'source':ref,'type':k,'message':json.dumps(v,ensure_ascii=False)},v)
                    elif isinstance(v,(dict,list)): issues(v,f'{ref}/{k}')
            elif isinstance(value,list):
                for i,v in enumerate(value): issues(v,f'{ref}/{i}')
        issues(self.rel.get('coverage',{}),'/coverage')
        issues(self.envelope.get('modules',{}),'/modules')
        for i,error in enumerate(self.envelope.get('errors',[])): add('issues',f'envelope:{i}',{'source':'result.json','type':'error','message':str(error)},error)
        for route in ('page-cache','mapped'):
            report=read(self.root/'files'/route/'report.json',{})
            if report.get('issues'): issues({'issues':report['issues']},'/files/'+route)
            issues(report.get('traversal',{}),'/files/'+route+'/traversal')

    def summary(self):
        capture=self.envelope.get('capture',{})
        ns=self.net.get('network_summary',{})
        previews=[]
        for cache in self.rel.get('contents',{}).get('file_cache',{}).values():
            matches=[row for row in self.rows['resources'] if row['address'] in cache.get('file_addresses',[])]
            if not matches: continue
            row=matches[0]
            extents=sorted((e for e in cache.get('extents',[]) if e.get('status')=='recovered'),key=lambda e:e['offset'])
            raw=bytearray(); end=0
            for extent in extents:
                if extent['offset']!=end: break
                data=bytes.fromhex(extent['data_hex'])
                if hashlib.sha256(data).hexdigest()!=extent['sha256']: raise ValueError('본문 조각 해시 불일치')
                raw.extend(data); end+=len(data)
                if end>=8192: break
            if not raw or b'\0' in raw: continue
            text=bytes(raw[:8192]).decode('utf-8',errors='replace')
            if sum(c.isprintable() or c in '\n\r\t' for c in text)<len(text)*.95: continue
            kind='TEXT'
            try:
                parsed=json.loads(text)
                text=json.dumps(parsed,ensure_ascii=False,indent=2); kind='JSON'
            except ValueError:
                if ',' in text.partition('\n')[0] and '\n' in text: kind='CSV'
                elif (row.get('path') or '').endswith('.log'): kind='LOG'
            previews.append({'key':row['key'],'path':row['path'],'pid':row['pid'],'fds':row['fds'],
                'format':kind,'text':text,'offset':0,'preview_bytes':min(end,8192),
                'file_bytes':cache.get('file_size'),'recovered_bytes':cache.get('recovered_bytes'),
                'complete_file_bytes':cache.get('complete_file_bytes',False),'unlinked':row.get('unlinked'),
                'source_ref':'/contents/file_cache/'+cache['mapping_address']})
        previews.sort(key=lambda x:((x.get('path') or '').split('/')[-1],x['pid']))
        return {'status':self.envelope.get('status','failed'),'modules':self.envelope.get('modules',{}),
            'counts':{k:len(v) for k,v in self.rows.items()},'capture':capture,
            'network_summary':ns,'file_report':self.report,'tls':{k:v for k,v in self.net.get('tls',{}).items() if k not in ('records','candidates')},
            'processes':self.rows['processes'],'resource_preview':self.rows['sockets'][:6],
            'available_files':sum(r['available']>0 for r in self.rows['catalog']),
            'unique_resources':len({r['address'] for r in self.rows['resources']}),
            'catalog_count':len(self.catalog),'available_bytes':sum(r['available'] for r in self.rows['catalog']),
            'coverage':self.rel.get('coverage',{}),'related_processes':self.rel.get('process_index',{}),
            'input_file_bytes':Path(capture['image']).stat().st_size if capture.get('image') else None,
            'links':self.links,'source_sha256':self.envelope.get('source_sha256',{}),
            'body_previews':previews,'activity_preview':self.rows['threads'],
            'pending_preview':self.rows['pending']}

    def table(self, view, query='', pid=None, offset=0, limit=50, available=False):
        if view not in self.rows: raise ValueError('Unknown view')
        rows=self.rows[view]
        if pid: rows=[r for r in rows if str(r.get('pid'))==str(pid)]
        if available: rows=[r for r in rows if r.get('available',0)>0]
        terms=shlex.split(query)
        for term in terms:
            if '=' in term:
                key,value=term.split('=',1)
                aliases={'fd':'fds','ip':'local','name':'name'}
                key=aliases.get(key,key)
                if key not in {'pid','fds','type','state','protocol','path','local','remote','name','tid','status','permissions'}: raise ValueError('Unknown search field: '+key)
                rows=[r for r in rows if value.lower() in str(r.get(key,'')).lower()]
            else: rows=[r for r in rows if term.lower() in json.dumps(r,ensure_ascii=False).lower()]
        return {'total':len(rows),'offset':offset,'limit':limit,'rows':rows[offset:offset+limit]}

    def detail(self,view,key):
        from kernel_analyzer.relations.process_output import resolve_resource, resolve_contents, resolve_pointer
        if view=='processes' and (view,str(key)) not in self.details:
            return {'data':self.rel['process_index'][str(key)],'view':view,'key':key,'identity_only':True}
        value=self.details[(view,str(key))]
        result={'data':value,'view':view,'key':key}
        if view in ('resources','sockets'):
            address=value['file_address']
            result['relationships']=resolve_resource(self.rel,address)
            content=resolve_contents(self.rel,file_address=address)
            result['contents']=[{'source_ref':ref,'data':resolve_pointer(self.rel,ref)} for ref in content.get('resource_refs',[])]
            result['owners']=[{**b,'process':self.rel.get('process_index',{}).get(str(b.get('pid')), self.rel.get('processes',{}).get(str(b.get('pid')),{}))} for b in value.get('owners',[])]
        if view=='threads':
            from kernel_analyzer.relations.process_output import resolve_call
            result['call']=resolve_call(self.rel,int(str(key).split(':')[0]),value['tid'])
            addresses={x.get('file_address') for x in (value.get('syscall_details') or {}).get('fd_links',[])}
            result['linked_resources']=[r for r in self.rows['resources'] if r['pid']==int(str(key).split(':')[0]) and r['address'] in addresses]
        if view=='pending':
            addresses=set(value.get('file_addresses',[]))
            addresses.update(slot['file_address'] for slot in value.get('slots',[]) if slot.get('file_address'))
            result['linked_resources']=[r for r in self.rows['resources'] if r['address'] in addresses]
            socket=self.rel.get('contents',{}).get('sockets',{}).get(value.get('receiver_sk_address'))
            if socket: result['contents']=[{'source_ref':'/contents/sockets/'+value['receiver_sk_address'],'data':socket}]
        return result

    def preview(self,key):
        from kernel_analyzer.common.capture import DumpCase
        from kernel_analyzer.recovery.file_selection import source_plans
        from kernel_analyzer.recovery.verification import verify_plan
        row=self.details[('catalog',str(key))]
        if not row.get('save_plan'): return {'extents':[],'reason':'no_collected_content'}
        if not hasattr(self,'_case'): self._case=DumpCase(Path(self.envelope['capture']['directory']))
        plans=source_plans(self.root/'files',row)
        extents=[]; budget=65536
        with self._case.image.open('rb') as image:
            for plan in plans:
                if plan['bytes']>budget:
                    extents.append({'file_offset':plan['file_offset'],'bytes':plan['bytes'],'status':'preview_budget_exceeded'})
                    continue
                verify_plan(self._case,image,plan)
                raw=bytearray()
                for chunk in plan['source_chunks']:
                    for span in self._case.spans(int(chunk['physical_address'],16),chunk['bytes']):
                        if span['status']!='selected': raise ValueError('Preview source bytes were not collected')
                        image.seek(int(span['file_offset'],16)); raw.extend(image.read(span['bytes']))
                if len(raw)!=plan['bytes'] or hashlib.sha256(raw).hexdigest()!=plan['sha256']: raise ValueError('Preview hash differs from source')
                try: text=raw.decode('utf-8') if b'\0' not in raw else None
                except UnicodeDecodeError: text=None
                extents.append({'file_offset':plan['file_offset'],'bytes':len(raw),'sha256':plan['sha256'],
                                'text':text,'hex':raw.hex(),'status':'verified_source_extent'})
                budget-=len(raw)
        return {'extents':extents,'missing_ranges':row.get('missing_file_ranges',[]),'preview_limit_bytes':65536,
                'meaning':'Separate verified fragments. Missing ranges were not padded or joined.'}
