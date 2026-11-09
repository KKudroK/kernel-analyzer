"""Local exploration UI around the existing offline analyzer. No cloud services."""
import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import mimetypes
from pathlib import Path
import subprocess
import os
import tempfile
import sys
import threading
import time
import traceback
from urllib.parse import parse_qs, urlparse
import uuid

from result_model import ResultModel, read, safe_numbers
from forensic_service import ForensicService
from attack_service import AttackService
from terminal_service import TerminalService

parser=argparse.ArgumentParser()
parser.add_argument('--config',type=Path,required=True)
parser.add_argument('--port',type=int,help='Override the local port without changing the config file.')
args=parser.parse_args()
config_path=args.config.resolve(strict=True)
config=read(config_path)
def configured_path(name,default=None):
    value=config.get(name,default)
    if not value:return None
    path=Path(value).expanduser()
    return str((config_path.parent/path).resolve())
config['analyzer_root']=str(Path(__file__).resolve().parents[2])
config['symbols']=configured_path('symbols','../inputs/isf.json')
config['sample_case']=configured_path('sample_case')
config['baseline_result']=configured_path('baseline_result')
config.setdefault('sample_pids',[])
config.setdefault('kernel_release','')
config['port']=args.port if args.port is not None else config.get('port',8765)
if type(config['port']) is not int or not 1<=config['port']<=65535:
    parser.error('port must be an integer between 1 and 65535')
lab=Path(configured_path('storage_root','../outputs/web'))
sys.path.insert(0,config['analyzer_root'])
static=Path(__file__).resolve().parent/'static'
models={}
baseline_output=Path(config['baseline_result'] or lab/'outputs/baseline_all')
sample_name=Path(config['sample_case']).parent.name if config['sample_case'] else '예제 수집본 미설정'
jobs={}
if config['sample_case'] and (baseline_output/'result.json').is_file():
    jobs['baseline']={'id':'baseline','status':'finished','output':str(baseline_output),'label':sample_name,'pids':config['sample_pids'],'case':config['sample_case']}
forensics=ForensicService(config['analyzer_root'],config['symbols'],lab/'outputs/forensic_checks')
attacks=AttackService(forensics,lab/'outputs/attack_investigations')
terminals=TerminalService(forensics,lab/'outputs/terminal_recovery')
uploads=set()
active_lock=threading.Lock()

def model(job):
    record=jobs[job]
    if record['status']!='finished': raise ValueError('분석이 아직 끝나지 않았습니다.')
    if job not in models: models[job]=ResultModel(record['output'])
    return models[job]

def save_job(job):
    (lab/'outputs'/('job_'+job['id']+'.json')).write_text(json.dumps(job,ensure_ascii=False,indent=2),encoding='utf-8')

def analyze(record, request):
    try:
        from kernel_analyzer.common.capture import DumpCase
        if not Path(config['symbols']).is_file():raise ValueError('config.local.json의 symbols에 고정 ISF 파일 경로를 설정해 주세요.')
        if not config['kernel_release']:raise ValueError('config.local.json에 ISF와 일치하는 kernel_release를 설정해 주세요.')
        record['stage']='입력 파일과 SHA-256 확인'
        case=DumpCase(Path(record['case']))
        release=case.manifest.get('source',{}).get('kernel_release')
        if release!=config['kernel_release']: raise ValueError('고정 ISF와 커널 버전이 다릅니다: '+str(release))
        selected=request.get('pids') or []
        manifests=[]
        if request.get('upload_id'):
            manifests=sorted((lab/'inputs'/request['upload_id']).glob('poddump_*.json'))
        if manifests:
            record['poddump'] = [str(path) for path in manifests]
        if not selected and not manifests:
            selected=[p['pid'] for p in case.manifest.get('source',{}).get('pod_scope',{}).get('processes',[])]
        if not selected and not manifests: raise ValueError('PodDump manifest 또는 분석할 호스트 PID를 입력해 주세요.')
        if any(type(p) is not int or p<=0 for p in selected): raise ValueError('PID는 양의 정수여야 합니다.')
        record['pids']=selected
        command=[sys.executable,'-X','utf8','-m','kernel_analyzer','all','--case',str(case.directory),
                 '--symbols',config['symbols'],'--output',record['output']]
        if manifests: command+=['--manifest',*map(str,manifests)]
        if selected: command+=['--pid',*map(str,selected)]
        record['command']=command
        record['stage']='프로세스·네트워크·전역 파일 목록 분석'
        with (lab/'outputs'/('job_'+record['id']+'.log')).open('w',encoding='utf-8') as stream:
            process=subprocess.Popen(command,cwd=config['analyzer_root'],stdout=stream,stderr=subprocess.STDOUT)
            record['process_id']=process.pid
            record['returncode']=process.wait()
        if not (Path(record['output'])/'result.json').is_file():
            raise ValueError('분석 결과를 만들지 못했습니다. 실행 로그를 확인해 주세요.')
        envelope=read(Path(record['output'])/'result.json')
        record['analysis_status']=envelope['status']
        if envelope['status'] == 'failed':
            raise ValueError('전체 분석에 실패했습니다. 실행 로그와 result.json을 확인해 주세요.')
        relations=read(Path(record['output'])/'relations.json', {})
        excluded=set(relations.get('coverage',{}).get('identity_rejected_pids',[]))
        excluded.update(relations.get('coverage',{}).get('missing_pids',[]))
        record['pids']=[pid for pid in relations.get('target_pids', selected) if pid not in excluded
                        and str(pid) in relations.get('processes',{})]
        record['status']='finished'
        record['stage']='분석 완료' if envelope['status']=='complete' else '분석 종료 · 부분 결과와 오류 확인'
    except Exception as exc:
        record.update(status='failed',error=str(exc),stage='분석 중단')
        (lab/'outputs'/('job_'+record['id']+'_error.txt')).write_text(traceback.format_exc(),encoding='utf-8')
    finally:
        record['finished_unix']=time.time()
        save_job(record)
        active_lock.release()

class Handler(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'

    def send(self, data, content_type='application/json; charset=utf-8',status=200,download=None):
        if not isinstance(data,bytes): data=json.dumps(safe_numbers(data),ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type',content_type)
        self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Content-Security-Policy',"default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
        if download: self.send_header('Content-Disposition','attachment; filename="'+download+'"')
        self.end_headers()
        self.wfile.write(data)

    def send_file(self, path, content_type, download):
        with path.open('rb') as stream:
            length = os.fstat(stream.fileno()).st_size
            self.send_response(200)
            self.send_header('Content-Type', content_type)
            self.send_header('Content-Length', str(length))
            self.send_header('Cache-Control', 'no-store')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Content-Disposition', 'attachment; filename="' + download + '"')
            self.end_headers()
            remaining = length
            while remaining:
                block = stream.read(min(1024 * 1024, remaining))
                if not block:
                    raise OSError('Download source truncated')
                self.wfile.write(block)
                remaining -= len(block)

    def check_origin(self):
        host=self.headers.get('Host','')
        if host not in ('127.0.0.1:'+str(config['port']),'localhost:'+str(config['port'])):
            raise ValueError('이 웹은 로컬 주소에서만 사용합니다.')
        origin=self.headers.get('Origin')
        if origin and origin not in ('http://127.0.0.1:'+str(config['port']),'http://localhost:'+str(config['port'])):
            raise ValueError('다른 사이트에서 요청할 수 없습니다.')

    def do_GET(self):
        try:
            self.check_origin()
            url=urlparse(self.path); q={k:v[0] for k,v in parse_qs(url.query).items()}; job=q.get('job','baseline')
            if url.path=='/api/config':
                m=read(Path(config['sample_case'])/'manifest.json',{}) if config['sample_case'] else {}
                return self.send({'sample_case':config['sample_case'],'sample_name':sample_name,
                    'sample_target':config.get('sample_target','Pod UID '+str(m.get('source',{}).get('pod_scope',{}).get('pod_uid','미확인'))),
                    'sample_pids':config['sample_pids'],'isf':Path(config['symbols']).name,
                    'kernel_release':config['kernel_release'],'sample_bytes':m.get('file_bytes'),
                    'sample_uid':m.get('source',{}).get('pod_scope',{}).get('pod_uid'),
                    'has_baseline':'baseline' in jobs,'has_sample':bool(config['sample_case']),
                    'symbols_available':Path(config['symbols']).is_file(),
                    'default_job':'baseline' if 'baseline' in jobs else next(iter(jobs),None)})
            if url.path=='/api/summary': return self.send(model(job).summary())
            if url.path=='/api/collections':
                return self.send({'collections':[{'id':r['id'],'label':r.get('label',r['id']),'pids':r['pids']} for r in jobs.values() if r.get('status')=='finished' and r.get('case')]})
            if url.path=='/api/terminal':return self.send(terminals.status(jobs[job],int(q['pid'])))
            if url.path=='/api/forensic':return self.send(forensics.status(jobs[job],int(q['pid'])))
            if url.path=='/api/investigation':return self.send(attacks.snapshot(jobs[job],model(job),int(q['pid']) if 'pid' in q else None))
            if url.path=='/api/table':
                return self.send(model(job).table(q['view'],q.get('q',''),q.get('pid'),max(0,int(q.get('offset',0))),min(100,max(1,int(q.get('limit',30)))),q.get('available')=='true'))
            if url.path=='/api/detail': return self.send(model(job).detail(q['view'],q['key']))
            if url.path=='/api/preview': return self.send(model(job).preview(q['key']))
            if url.path=='/api/jobs':
                record=dict(jobs[q['id']]); out=Path(record['output'])
                if record['status']=='running':
                    if (out/'files.log').is_file(): record['stage']='전역 파일 캐시·매핑 목록 분석'
                    elif (out/'network.log').is_file(): record['stage']='소켓 큐·통신 바이트 분석'
                    elif (out/'relations.log').is_file(): record['stage']='프로세스·자원·현재 호출 분석'
                    for name in ('files','network','relations'):
                        path=out/(name+'.log')
                        if path.is_file():
                            with path.open('rb') as stream:
                                stream.seek(max(0,path.stat().st_size-4000)); record['log_tail']=stream.read().decode('utf-8',errors='replace')
                            break
                return self.send(record)
            if url.path=='/api/artifact':
                names={'result':'result.json','relations':'relations.json','network':'network/evidence.json','files':'files/report.json','links':'links.json'}
                name=names[q['name']]; path=Path(jobs[job]['output'])/name
                return self.send_file(path,'application/json; charset=utf-8',Path(name).name)
            if url.path=='/api/payload':
                item=next(x for x in model(job).net.get('items',[]) if x['id']==q['id'])
                root=(Path(jobs[job]['output'])/'network').resolve()
                path=(root/item['file']).resolve(strict=True)
                if not path.is_relative_to(root): raise ValueError('Invalid result path')
                return self.send_file(path,'application/octet-stream',path.name)
            if url.path.startswith('/api/'): return self.send({'error':'없는 API입니다.'},status=404)
            file=(static/('index.html' if url.path=='/' else url.path.lstrip('/'))).resolve()
            if not file.is_relative_to(static.resolve()) or not file.is_file(): return self.send({'error':'없는 파일입니다.'},status=404)
            mime=mimetypes.guess_type(file.name)[0] or 'application/octet-stream'
            self.send(file.read_bytes(),mime+('; charset=utf-8' if mime.startswith('text/') or mime=='application/javascript' else ''))
        except (KeyError,ValueError,FileNotFoundError,StopIteration) as exc: self.send({'error':str(exc)},status=400)
        except (BrokenPipeError,ConnectionResetError): pass
        except Exception as exc:
            traceback.print_exc(); self.send({'error':str(exc),'type':type(exc).__name__},status=500)

    def json_body(self):
        length=int(self.headers.get('Content-Length','0'))
        if not 0<length<=1024*1024: raise ValueError('잘못된 요청 크기입니다.')
        return json.loads(self.rfile.read(length))

    def do_POST(self):
        try:
            self.check_origin(); request=self.json_body()
            if self.path=='/api/terminal':
                return self.send(terminals.start(jobs[request.get('job','baseline')],request['pid']),status=202)
            if self.path=='/api/forensic':
                return self.send(forensics.start(jobs[request.get('job','baseline')],request['pid']),status=202)
            if self.path=='/api/investigation':
                return self.send(attacks.start(jobs[request.get('job','baseline')]),status=202)
            if self.path=='/api/uploads':
                id=uuid.uuid4().hex; (lab/'inputs'/id).mkdir(parents=True); uploads.add(id)
                return self.send({'id':id})
            if self.path!='/api/analyze': return self.send({'error':'없는 API입니다.'},status=404)
            if not active_lock.acquire(blocking=False): return self.send({'error':'이미 분석 중입니다. 현재 작업이 끝난 뒤 실행해 주세요.'},status=409)
            try:
                source=request.get('source','sample')
                if source=='sample':
                    if not config['sample_case']:raise ValueError('예제 수집본을 설정하거나 PC의 수집 폴더·파일 선택을 사용해 주세요.')
                    case=Path(config['sample_case'])
                elif source=='path': case=Path(request['case_path']).resolve(strict=True)
                elif source=='upload':
                    id=request['upload_id']
                    if id not in uploads: raise ValueError('업로드 정보를 찾을 수 없습니다.')
                    case=lab/'inputs'/id
                    manifest=read(case/'manifest.json',{})
                    artifact=manifest.get('artifact')
                    if artifact not in ('memory.lime','memory.lime.partial'): raise ValueError('KernelDump manifest의 artifact를 확인해 주세요.')
                    for name in (artifact,'manifest.json','ranges.jsonl'):
                        if not (case/name).is_file(): raise ValueError('필수 파일이 없습니다: '+name)
                else: raise ValueError('잘못된 입력 방식입니다.')
                id=uuid.uuid4().hex
                record={'id':id,'status':'running','stage':'분석 준비','case':str(case),'label':case.parent.name if case.name=='kernel' else case.name,
                        'output':str(lab/'outputs'/('analysis_'+id)),'started_unix':time.time()}
                jobs[id]=record; threading.Thread(target=analyze,args=(record,request),daemon=True).start()
                return self.send({'id':id},status=202)
            except Exception:
                active_lock.release(); raise
        except (KeyError,ValueError,OSError) as exc: self.send({'error':str(exc)},status=400)

    def do_PUT(self):
        try:
            self.check_origin()
            parts=urlparse(self.path).path.strip('/').split('/')
            if len(parts)!=4 or parts[:2]!=['api','uploads'] or parts[2] not in uploads: raise ValueError('잘못된 업로드 주소입니다.')
            kind=parts[3]
            names={'memory':'memory.lime','manifest':'manifest.json','ranges':'ranges.jsonl'}
            if kind=='memory':
                manifest=read(lab/'inputs'/parts[2]/'manifest.json',{})
                if manifest.get('artifact')=='memory.lime.partial': names['memory']='memory.lime.partial'
            if kind.startswith('poddump_') and kind[8:].isdigit() and int(kind[8:])<16: names[kind]=kind+'.json'
            if kind not in names: raise ValueError('지원하지 않는 파일입니다.')
            length=int(self.headers.get('Content-Length',0))
            bound=64*1024**3 if kind=='memory' else 128*1024**2
            if not 0<length<=bound: raise ValueError('파일 크기가 허용 범위를 벗어났습니다.')
            target=lab/'inputs'/parts[2]/names[kind]
            temporary = None
            try:
                with tempfile.NamedTemporaryFile(dir=target.parent, prefix='.upload-', delete=False) as stream:
                    temporary = Path(stream.name)
                    remaining=length
                    while remaining:
                        block=self.rfile.read(min(1024*1024,remaining))
                        if not block: raise ValueError('전송이 중간에 끝났습니다.')
                        stream.write(block); remaining-=len(block)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.link(temporary, target)  # Exclusive publication; refuse existing files.
            finally:
                if temporary is not None:
                    temporary.unlink(missing_ok=True)
            self.send({'name':target.name,'bytes':length})
        except (ValueError,OSError) as exc: self.send({'error':str(exc)},status=400)

    def log_message(self,format,*args):
        print(format % args,flush=True)

if __name__=='__main__':
    (lab/'outputs').mkdir(parents=True,exist_ok=True)
    for saved in (lab/'outputs').glob('job_*.json'):
        record=read(saved,{})
        if record.get('status')=='finished' and Path(record['output'],'result.json').is_file(): jobs[record['id']]=record
    print(f"Local: http://127.0.0.1:{config['port']}",flush=True)
    ThreadingHTTPServer(('127.0.0.1',config['port']),Handler).serve_forever()
