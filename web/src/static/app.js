'use strict';
const $ = s => document.querySelector(s);
const E = v => String(v ?? '—').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const N = n => Number(n ?? 0).toLocaleString('en-US');
const bytes = n => n==null?'미확인':n<1024?`${N(n)} B`:n<1048576?`${(n/1024).toFixed(1)} KiB`:n<1073741824?`${(n/1048576).toFixed(1)} MiB`:`${(n/1073741824).toFixed(3)} GiB`;
const pretty = v => v==null?'미확인':Array.isArray(v)?v.length?v.join(', '):'관측 없음':typeof v==='object'?JSON.stringify(v):typeof v==='boolean'?(v?'예':'아니요'):String(v);
function readableText(text){try{return JSON.stringify(JSON.parse(text),null,2);}catch{return text;}}
const label = {pid:'호스트 PID',host_pid:'호스트 PID',host_ppid:'부모 PID',namespace_pid:'컨테이너 PID',process_name:'프로세스 이름',pod_uid:'Pod UID',container_id:'컨테이너 ID',task_address:'task 저장 위치',start_boottime_ns:'프로세스 시작값 (ns)',file_address:'열린 자원 저장 위치',inode_address:'inode 저장 위치',inode:'inode 번호',path:'경로',size:'관측 크기',position:'파일 위치',flags:'플래그',unlinked:'삭제 후 열림',sk_address:'소켓 저장 위치',state:'현재 상태',protocol:'프로토콜',local:'로컬 주소',remote:'상대 주소',tid:'호스트 TID',namespace_tid:'컨테이너 TID',syscall_name:'검증한 현재 호출',syscall_status:'호출 해석 상태',mm_address:'주소 공간',file_page_offset:'파일 페이지 위치',permissions:'접근 권한',bytes:'바이트 수',sha256:'SHA-256',status:'상태',source_ref:'결과 원문 위치',available:'남은 바이트',source:'출처'};
const statuses = {complete:['완료','green'],complete_within_scope:['범위 내 완료','green'],partial:['부분 분석','amber'],failed:['실패','red'],partial_available:['부분 내용 있음','amber'],no_content_recovered:['본문 미수집',''],no_cached_content:['캐시 내용 없음',''],empty_observed_inode:['관측 크기 0',''],unresolved:['읽기 미확정','amber'],verified_saved_context:['호출 경로 확인','green'],saved_number_path_mismatch:['저장값·경로 불일치','amber'],executable_mapping:['실행 가능 매핑',''],no_candidate_bytes:['후보 본문 없음','']};
function tag(status){const [text,color]=statuses[status]||[status??'미확인',''];return `<span class="tag ${color}">${E(text)}</span>`;}
const views={
 overview:['증거 탐색','프로세스에서 시작해 파일, 통신, 현재 호출을 따라갑니다.'],
 processes:['프로세스','Pod·컨테이너 소속과 호스트 PID를 확인하고 자원으로 이동합니다.'],
 resources:['열린 파일·자원','프로세스의 FD에서 실제 파일·파이프·소켓을 따라갑니다.'],
 sockets:['네트워크','소켓 연결, 상대 후보, 큐에 남은 바이트를 확인합니다.'],
 payloads:['네트워크','실제 수집한 통신 바이트와 복구한 본문을 확인합니다.'],
 threads:['현재 커널 호출','저장된 CPU 값과 커널 호출 경로, 인자·버퍼·자원을 함께 확인합니다.'],
 memory:['메모리 구간','현재 주소 공간의 접근 권한, 파일 매핑, 보유 프로세스를 확인합니다.'],
 execution:['실행·추적 관계','실행 가능한 메모리 구간과 관측된 ptrace 관계를 확인합니다.'],
 pending:['전달·등록 자원','UNIX 전달 대기 파일과 io_uring 등록 파일을 확인합니다.'],
 terminal:['터미널 복구','입출력과 남은 화면을 복구하고 원본 바이트를 확인합니다.'],
 forensic:['공격 분석','의심 프로세스에서 변경 영역과 연결된 접근 근거를 따라갑니다.'],
 catalog:['파일 복구 목록','노드 전체의 커널 파일 목록과 매핑에서 확인한 복구 가능 구간입니다.'],
 issues:['수집 범위·오류','읽기 실패와 부분 누락을 원래 분석 결과에서 확인합니다.'],
 evidence:['원본 분석 결과','화면에 표시한 값의 원본 JSON과 입력 식별 정보를 확인합니다.']
};
let state={job:localStorage.getItem('kernel_job')||'baseline',summary:null,config:null,view:'overview',q:'',pid:'',offset:0,available:false,source:'sample',selected:null,detailTab:'fields',dockCollapsed:true,readerContextOpen:false};
let requestSequence=0;
const previewCache=new Map();
async function api(path,options){const r=await fetch(path,options);const d=await r.json();if(!r.ok)throw Error(d.error||`HTTP ${r.status}`);return d;}
const query=(path,params={})=>path+'?'+new URLSearchParams({job:state.job,...params});
function toast(text){$('#toast').textContent=text;$('#toast').classList.remove('hidden');setTimeout(()=>$('#toast').classList.add('hidden'),4000);}
function fields(data,keys){return `<table class="field-table"><tbody>${keys.filter(k=>Object.hasOwn(data,k)).map(k=>`<tr><td>${E(label[k]||k)}</td><td>${E(pretty(data[k]))}</td></tr>`).join('')}</tbody></table>`;}
function tree(value,key='',depth=0){
 if(value==null)return `<div class="json-leaf"><span class="json-key">${E(label[key]||key)}</span><span class="data-empty">미확인 (null)</span></div>`;
 if(typeof value!=='object')return `<div class="json-leaf"><span class="json-key">${E(label[key]||key)}</span>${E(value)}</div>`;
 const entries=Object.entries(value),isArray=Array.isArray(value);
 if(!entries.length)return `<div class="json-leaf"><span class="json-key">${E(label[key]||key)}</span><span class="data-empty">${isArray?'관측 항목 없음 []':'빈 항목 {}'}</span></div>`;
 return `<details ${depth===0?'open':''}><summary>${E(label[key]||key||'관측값')} <span class="muted">${isArray?'['+entries.length+']':'{'+entries.length+'}'}</span></summary>${entries.map(([k,v])=>tree(v,k,depth+1)).join('')}</details>`;
}
function moduleName(k){return {relations:'프로세스 관계',network:'네트워크 바이트',files:'전역 파일 복구',terminal:'터미널 복구'}[k]||k;}
async function loadJob(job='baseline'){
 state.job=job;
 try{state.summary=await api(query('/api/summary'));}
 catch(error){const fallback=state.config?.default_job;if(fallback&&job!==fallback){localStorage.removeItem('kernel_job');return loadJob(fallback);}throw error;}
 const s=state.summary,c=s.capture;
 localStorage.setItem('kernel_job',job);
 $('#download-result').classList.remove('hidden');
 const caseParts=(c.directory||'수집본').split(/[\\/]/).filter(Boolean);$('#case-name').textContent=caseParts.at(-1)==='kernel'?caseParts.at(-2):caseParts.at(-1);
 $('#active-case').textContent=$('#case-name').textContent;
 $('#input-size').textContent=bytes(s.input_file_bytes??state.config?.sample_bytes);
 $('#download-result').href=query('/api/artifact',{name:'result'});
 document.querySelectorAll('[data-count]').forEach(el=>el.textContent=N(s.counts[el.dataset.count]));
 $('#capture-status').innerHTML=`<span class="status-pill ${E(s.status)}">${s.status==='partial'?'◐ 부분 분석':s.status==='complete'?'✓ 분석 완료':'! 분석 실패'}</span><span>입력 해시 ${c.post_analysis_hash_verified?'확인됨':'미확인'}</span><span class="status-rule"></span><span>선택 프로세스 ${N(s.counts.processes)}개</span><span class="status-rule"></span><span>커널 ${E(c.source?.kernel_release||state.config.kernel_release)}</span><button class="text-button" data-nav="issues">범위·오류 확인 →</button>`;
 await render();
}
function navigate(view){if(!views[view])view='overview';location.hash=view;if(state.view===view)render();}
async function render(){
 if(!state.summary)return;
 window.TerminalPanel?.dispose();
 const current=++requestSequence;
 state.view=views[location.hash.slice(1)]?location.hash.slice(1):'overview';
 const v=state.view,[title,description]=views[v];
 if(v!=='overview'){state.readerFocused=false;document.body.classList.remove('reader-focused');}
 document.querySelectorAll('[data-app-view]').forEach(a=>a.classList.toggle('active',a.dataset.appView===(v==='catalog'?'catalog':v==='evidence'?'evidence':v==='overview'?'overview':'resources')));
 $('#page-title').textContent=title;$('#page-description').textContent=description;
 $('#breadcrumb').textContent=$('#case-name').textContent+' / '+title;
 document.querySelectorAll('nav [data-view]').forEach(a=>a.classList.toggle('active',a.dataset.view===(v==='payloads'?'sockets':v)));
 $('#search').value=state.q;
 $('#search-scope').textContent=v==='catalog'?'검색 범위: 노드 전체 파일 목록':state.pid?'검색 범위: PID '+state.pid:'검색 범위: 현재 보기';
 $('#view-content').innerHTML='<div class="loading">결과를 읽고 있습니다.</div>';
 try{
  if(v==='overview'){renderOverview();return;}
  if(v==='evidence'){renderEvidence();return;}
  if(v==='terminal'){await TerminalPanel.render({container:$('#view-content'),job:state.job,pid:state.pid,summary:state.summary,api,query,E,toast,isCurrent:()=>current===requestSequence});return;}
  if(v==='forensic'){await renderForensics();return;}
  const d=await api(query('/api/table',{view:v,q:state.q,pid:['catalog','payloads','issues'].includes(v)?'':state.pid,offset:state.offset,available:state.available&&v==='catalog'}));
  if(current!==requestSequence)return;
  renderTable(d);
 }catch(error){$('#view-content').innerHTML=`<div class="panel empty-state"><strong>결과를 표시하지 못했습니다.</strong><p>${E(error.message)}</p></div>`;}
}
const columns={
 processes:[['pid','호스트 PID'],['name','이름'],['parent','부모 PID'],['container_pid','컨테이너 PID'],['fds','FD 수'],['threads','스레드'],['pod_uid','Pod UID']],
 resources:[['fds','FD'],['pid','PID'],['type','종류'],['path','경로 / 이름'],['inode','inode'],['size','관측 크기'],['address','자원 저장 위치']],
 sockets:[['fds','FD'],['pid','PID'],['protocol','프로토콜'],['local','로컬 주소'],['remote','상대 주소'],['state','상태'],['receive','미수신'],['send','미송신']],
 threads:[['tid','호스트 TID'],['pid','PID'],['container_tid','컨테이너 TID'],['call','검증한 현재 호출'],['saved_call','저장 호출'],['status','해석 상태'],['frames','커널 프레임']],
 memory:[['pid','PID'],['start','시작 주소'],['end','끝 주소'],['bytes','크기'],['permissions','권한'],['file_address','배경 파일'],['mm','주소 공간']],
 execution:[['pid','PID'],['type','관측 종류'],['start','시작 주소'],['end','끝 주소'],['permissions','권한'],['file_address','배경 파일']],
 pending:[['pid','PID'],['type','종류'],['address','자원 저장 위치']],
 catalog:[['id','ID'],['paths','관측 경로'],['pid','매핑 PID'],['status','본문 상태'],['available','남은 바이트'],['size','관측 크기'],['route','탐색 경로']],
 payloads:[['id','ID'],['type','분류'],['title','관측 내용'],['bytes','크기'],['file','원문 파일']],
 issues:[['source','결과 위치'],['type','종류'],['message','상세 내용']]
};
function cell(k,v,row){
 if(k==='type'&&v==='scm_messages')return 'UNIX 파일 전달';
 if(k==='type'&&v==='registered_files')return '등록 파일';
 if(k==='status'||k==='type'&&statuses[v])return tag(v);
 if(['size','bytes','receive','send','available'].includes(k))return E(bytes(v));
 if(k==='path'&&!v)return `<span class="muted">${row.local?E(row.local+' → '+(row.remote||'—')):'경로 미확인'}</span>`;
 if(k==='fds')return `<span class="cell-link mono">${E(Array.isArray(v)?v.join(', '):v)}</span>`;
 if(k==='call'&&!v)return '<span class="muted">미확정</span>';
 if(k==='route')return E({page_cache:'파일 캐시',process_mapping:'프로세스 매핑',unverified_candidate:'미검증 후보'}[v]||v);
 if(k==='paths')return `<span class="cell-link mono">${E(v?.length?v.join(' · '):'경로 미확인')}</span>`;
 return `<span class="${['pid','tid','id','name'].includes(k)?'cell-link ':''}${['pid','tid','start','end','mm','file_address','local','remote','address','permissions','sha256'].includes(k)?'mono':''}">${E(pretty(v))}</span>`;
}
function renderTable(d){
 const v=state.view,cols=columns[v];
 const pidFilter=!['catalog','payloads','issues'].includes(v);
 const tabs=['sockets','payloads'].includes(v)?`<div class="tabs"><button data-nav="sockets" class="${v==='sockets'?'active':''}">소켓과 연결 ${N(state.summary.counts.sockets)}</button><button data-nav="payloads" class="${v==='payloads'?'active':''}">남은 통신 본문 ${N(state.summary.counts.payloads)}</button></div>`:'';
 const hints={threads:'현재 호출이 확인되지 않으면 저장된 호출 번호를 별도로 표시합니다. 호출 행을 눌러 인자·커널 스택·참조 자원을 확인하세요.',catalog:'전역 목록입니다. 내용이 남아 있는 항목과 이름·관리 정보만 확보한 항목을 구분합니다. 이 목록은 디스크의 전체 파일 목록이 아닙니다.',execution:'실행 권한이 있는 매핑은 실행 완료나 코드 변조의 확정 증거가 아닙니다.',pending:'수집 범위에서 관측한 전달 대기·등록 파일입니다. 과거 전달 이력이나 모든 비동기 요청을 뜻하지 않습니다.',payloads:'확보한 큐 바이트 범위만 표시합니다. TLS 형식 후보·인증된 복호화·평문 후보를 구분합니다.'};
 $('#view-content').innerHTML=`${hints[v]?`<div class="hint-bar">${hints[v]}</div>`:''}<section class="panel">${tabs}<div class="table-toolbar"><div class="toolbar-left">${pidFilter?`<label>프로세스 <select id="pid-filter" aria-label="프로세스 필터"><option value="">선택 대상 전체</option>${state.summary.processes.map(p=>`<option value="${p.pid}" ${state.pid==p.pid?'selected':''}>${p.pid} / ${E(p.name)}</option>`).join('')}</select></label>`:'<span class="tag">'+(v==='catalog'?'노드 전체':v==='issues'?'분석 전체':'선택 대상의 복구 결과')+'</span>'}${v==='catalog'?`<label class="check-toggle"><input type="checkbox" id="available-only" ${state.available?'checked':''}>내용이 남은 항목만</label>`:''}</div><span class="result-count">${state.q?`검색 <span class="mono">${E(state.q)}</span> · `:''}${N(d.total)}개 결과</span></div>${d.total?`<div class="table-scroll"><table><thead><tr>${cols.map(([,name])=>`<th>${name}</th>`).join('')}</tr></thead><tbody>${d.rows.map(row=>`<tr data-key="${E(row.key)}"><td>${cell(cols[0][0],row[cols[0][0]],row)}</td>${cols.slice(1).map(([k])=>`<td title="${E(pretty(row[k]))}">${cell(k,row[k],row)}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`:`<div class="empty-state"><strong>${state.q||state.pid?'검색 조건에 맞는 항목이 없습니다.':v==='pending'?'관측된 전달·등록 자원이 없습니다.':'표시할 관측 항목이 없습니다.'}</strong><p>${state.q||state.pid?'검색어 또는 프로세스 필터를 바꿔 보세요.':'이 결과만으로 과거에도 자원이 없었거나 수집 범위 밖에도 없다고 판단하지 않습니다.'}</p></div>`}<div class="table-footer"><span>행을 눌러 값·연결·원문 보기</span><div class="pagination"><button id="prev-page" ${!state.offset?'disabled':''}>이전</button><span>${d.total?N(state.offset+1):0}–${N(Math.min(state.offset+d.limit,d.total))} / ${N(d.total)}</span><button id="next-page" ${state.offset+d.limit>=d.total?'disabled':''}>다음</button></div></div></section>`;
}
function renderEvidence(){
 const s=state.summary,c=s.capture;
 $('#view-content').innerHTML=`<div class="evidence-banner">화면의 원본입니다. 개별 값의 저장 위치와 읽기 오류는 각 JSON에 남아 있습니다.</div><div class="artifact-grid">${[['result','result.json','전체 실행 상태 · 입력 해시 · 모듈별 범위'],['relations','relations.json','프로세스 · FD · 소켓 · 스레드 · 메모리'],['network','network/evidence.json','소켓 큐 · 통신 원문 · 출처'],['files','files/report.json','전역 파일 탐색 범위 · 부분 복구 상태'],['links','links.json','동일 덤프의 자원 주소를 대조한 연결']].map(([id,name,note])=>`<div class="artifact"><span class="artifact-icon">{ }</span><div><strong>${name}</strong><p>${note}</p></div><a class="button" href="${query('/api/artifact',{name:id})}">↓</a></div>`).join('')}</div><section class="panel" style="margin-top:20px"><header class="panel-header"><h2>입력 식별</h2><span class="tag green">${c.post_analysis_hash_verified?'분석 후 해시 일치':'확인 필요'}</span></header><div class="summary-block">${[['덤프 SHA-256',c.lime_sha256],['manifest SHA-256',c.manifest_sha256],['범위 기록 SHA-256',c.ranges_sha256],['커널',c.source?.kernel_release],['부팅 ID',c.source?.boot_id],['고정 ISF',state.config.kernel_release]].map(([k,v])=>`<div><span class="info-label">${k}</span><span class="info-value">${E(v)}</span></div>`).join('')}</div></section>`;
}
async function openDetail(view,key){
 document.querySelectorAll('tr[data-key]').forEach(row=>row.classList.toggle('selected',row.dataset.key===String(key)));
 $('#inspector').classList.remove('hidden');$('#detail-content').innerHTML='<div class="loading">상세 결과를 읽고 있습니다.</div>';
 try{
  const d=await api(query('/api/detail',{view,key}));state.selected={view,key,...d};state.detailTab='fields';
  let title=d.data.path||d.data.paths?.[0]?.split('/').pop()||d.data.process_name||d.data.title||d.data.tid&&'TID '+d.data.tid||d.data.mapping?.start||key;
  if(['resources','sockets'].includes(view)&&!d.data.path)title=endpoint(d.data.local)+' → '+endpoint(d.data.remote);
  $('#detail-title').textContent=title;$('#detail-type').textContent=(views[view]?.[0]||'상세')+' / '+(d.data.id??key);
  $('#detail-tabs').innerHTML=[['fields','관측값'],['links','연결'],['content','본문'],['raw','원문']].map(([id,text])=>`<button data-detail-tab="${id}" class="${id==='fields'?'active':''}">${text}</button>`).join('');
  renderDetail();
 }catch(error){$('#detail-title').textContent='상세 정보';$('#detail-content').innerHTML=`<div class="detail-notice">${E(error.message)}</div>`;}
}
function endpoint(p){if(!p)return '미확인';return `${p.address||'—'}:${p.port??'—'}`;}
function renderDetail(){
 const d=state.selected;if(!d)return;const {view,data}=d;
 document.querySelectorAll('[data-detail-tab]').forEach(b=>b.classList.toggle('active',b.dataset.detailTab===state.detailTab));
 let out='';
 if(state.detailTab==='fields'){
  if(view==='processes')out=`${d.identity_only?'<div class="detail-notice">대상의 관계에서 참조한 프로세스의 식별 정보입니다. 이 프로세스의 전체 상세 분석은 실행하지 않았습니다.</div>':`<div class="detail-actions"><button class="button" data-pid-nav="resources" data-pid="${data.host_pid}">이 PID의 자원</button><button class="button" data-pid-nav="threads" data-pid="${data.host_pid}">현재 호출</button><button class="button" data-pid-nav="memory" data-pid="${data.host_pid}">메모리 구간</button></div>`}${fields(data,['process_name','host_pid','namespace_pid','host_ppid','pod_uid','container_id','start_boottime_ns','task_address'])}<div class="detail-section" style="margin-top:20px">${tree(data.cgroup,'cgroup')}</div>`;
  else if(['resources','sockets'].includes(view))out=fields(data,['path','file_address','inode_address','inode','sk_address','protocol','state','local','remote','size','position','flags','unlinked'])+`<div class="detail-section" style="margin-top:18px"><h3>현재 자원 값</h3>${tree(data.data||{},'data')}</div>`;
  else if(view==='threads')out=`${fields(data,['tid','namespace_tid','mm_address','syscall_name','saved_syscall_name','syscall_status','context_status','unwind_stop'])}<div class="detail-notice">저장한 현재 값입니다. 요청한 입출력이 완료되었다는 뜻은 아닙니다.</div><div class="detail-section"><h3>호출 인자</h3>${argumentTable(data.syscall_details)}${tree(data.syscall_details||{status:'미해석'},'인자 상세와 읽기 범위')}</div><div class="detail-section"><h3>커널 호출 스택</h3>${(data.kernel_frames||[]).map((f,i)=>`<div class="stack-frame"><span>${String(i).padStart(2,'0')}</span><div>${E(f.function)}<br><span>${E(f.ip)}</span></div></div>`).join('')}</div>`;
  else if(view==='payloads')out=`${fields(data,['id','kind','bytes','sha256','file'])}<div class="detail-notice">본문 탭에서 확보한 내용을 확인할 수 있습니다.</div>${tree(data.source||data.provenance||{},'source')}`;
  else if(view==='pending'&&data.ring_file_address)out=`<div class="detail-section"><h3>io_uring에 등록된 파일</h3><div class="detail-notice">일반 FD를 닫은 뒤에도 io_uring이 파일 참조를 보유할 수 있습니다. 등록 슬롯 ${data.slots?.length??0}개를 관측했습니다. 등록 자체는 입출력 요청의 실행·완료를 뜻하지 않습니다.</div>${fields(data,['ring_file_address','context_address','capacity'])}${tree(data.slots,'등록 슬롯과 파일 참조')}<div class="detail-actions"><button class="button" data-detail-tab="links">같은 파일의 현재 보유자 보기</button><button class="button" data-detail-tab="raw">등록 기록 원문 보기</button></div></div>`;
  else if(view==='pending')out=`<div class="detail-section"><h3>수신 대기 메시지에 연결된 자원</h3><div class="detail-notice">다른 프로세스에 열린 파일이나 연결을 넘기는 UNIX 메시지입니다. 수신자가 아직 가져가지 않은 참조 ${data.file_addresses?.length??0}개를 관측했습니다.</div>${fields(data,['message_address','receiver_sk_address','length','consumed'])}${tree(data.file_addresses,'전달할 자원 위치')}<div class="detail-actions"><button class="button" data-detail-tab="links">연결된 파일·소켓 보기</button><button class="button" data-detail-tab="content">메시지 본문 보기</button></div></div>`;
  else if(view==='catalog')out=`${fields(data,['id','status','size','available_bytes','route','path_basis','inode_address','inode_number','mapping_address','content_saved'])}${tree(data.paths,'paths')}${tree(data.missing_file_ranges,'missing_file_ranges')}<div class="detail-notice">남은 조각과 확보하지 못한 구간을 구분합니다. 이 화면은 파일 전체가 복원되었다고 표시하지 않습니다.</div>`;
  else out=tree(data);
 }else if(state.detailTab==='links'){
  if(view==='processes')out=`<div class="detail-section"><h3>이 프로세스의 연결</h3>${['files','network','ipc','children','address_spaces','pending_resources'].map(k=>tree(data[k],k)).join('')}</div>`;
  else if(['resources','sockets'].includes(view))out=`<div class="detail-section"><h3>같은 열린 자원의 보유자</h3>${(d.owners||[]).map(o=>`<div class="owner"><span class="tag">PID ${o.pid}</span><div><strong>${E(o.process?.process_name||'이름 미확인')}</strong><small>FD ${E(o.fds?.join(', '))} · ${E(o.process?.pod_uid||'Pod 미확인')}</small></div><button class="text-button" data-open-view="processes" data-open-key="${o.pid}">소속 보기 ↗</button></div>`).join('')||'<p class="data-empty">보유자 기록이 없습니다.</p>'}</div><div class="detail-section"><h3>상대·주소 대조 후보</h3>${['peers','peer_candidates','bound_endpoint_candidates','conntrack'].filter(k=>data[k]).map(k=>tree(data[k],k)).join('')||'<p class="data-empty">관측된 상대 연결이 없습니다.</p>'}</div><div class="detail-section"><h3>자원 참조 원문</h3>${tree(d.relationships)}</div>`;
  else if(view==='threads')out=`<div class="detail-section"><h3>인자에서 연결한 현재 자원</h3>${(d.linked_resources||[]).map(r=>`<button class="graph-resource" data-open-view="resources" data-open-key="${E(r.key)}"><span class="tag">FD ${E(r.fds.join(', '))}</span><span class="endpoints">${E(r.path||r.local||r.address)}<small>현재 파일 목록의 참조</small></span><span>↗</span></button>`).join('')||'<p class="data-empty">검증해 연결한 열린 자원이 없습니다.</p>'}</div>${tree(d.call||{},'호출 조회 결과')}${tree(Object.fromEntries(Object.entries(data).filter(([k])=>/resource|file|buffer|mm_|argument/.test(k))))}`;
  else if(view==='pending')out=`<div class="detail-section"><h3>전달·등록 자원의 현재 보유자</h3>${(d.linked_resources||[]).map(r=>`<button class="graph-resource" data-open-view="resources" data-open-key="${E(r.key)}"><span class="tag">PID ${r.pid} · FD ${E(r.fds.join(', '))}</span><span class="endpoints">${E(r.path||[r.local,r.remote].filter(Boolean).join(' → ')||r.address)}</span><span>↗</span></button>`).join('')||'<p class="data-empty">대상 프로세스의 열린 자원 목록에서 같은 참조를 찾지 못했습니다.</p>'}${tree(data,'전달·등록 기록 원문')}</div>`;
  else out=tree(data.process_links||data.file_identity||data.source||data);
 }else if(state.detailTab==='content'){
  if(view==='payloads'){
   out=`<div class="detail-actions"><a class="button" href="${query('/api/payload',{id:data.id})}">↓ 확보한 원문 바이트</a></div><div class="detail-notice">${E(data.kind==='plaintext'?'복구 바이트의 평문 후보입니다. 전체 통신 기록은 아닙니다.':data.kind||'복구 항목')}</div>`;
   const text=data.view?.text;
   out+=text!=null?`<pre>${E(text)}</pre>`:tree(data.view||data);
  }else if(view==='catalog'){
   out='<div class="loading preview-loading" role="status"><span class="spinner"></span><strong>원본 데이터를 확인하고 있습니다</strong><p>처음 열 때는 덤프의 무결성과 조각의 해시를 검사합니다.<br>검사가 끝나면 데이터가 표시됩니다.</p></div>';
   const selectedKey=d.key;
   const cacheKey=state.job+':'+selectedKey;
   const preview=previewCache.has(cacheKey)?Promise.resolve(previewCache.get(cacheKey)):api(query('/api/preview',{key:selectedKey})).then(result=>{previewCache.set(cacheKey,result);return result;});
   preview.then(result=>{
    if(state.selected?.key!==selectedKey||state.selected?.view!=='catalog'||state.detailTab!=='content')return;
    $('#detail-content').innerHTML='<div class="detail-notice">최대 64KiB의 조각을 표시합니다. 원래 파일 안의 위치를 유지하며 빠진 구간을 채우거나 서로 이어 붙이지 않습니다. JSON은 들여쓰기로 정리해 보여 줍니다.</div>'+(result.extents.length?result.extents.map(x=>`<div class="fragment-heading"><span class="tag ${x.status==='verified_source_extent'?'green':'amber'}">${x.status==='verified_source_extent'?'원본 바이트·해시 일치':'미리보기 한도'}</span><span>파일 위치 ${N(x.file_offset)} · ${bytes(x.bytes)}</span></div>${x.hex?`<pre class="byte-preview">${E(x.text!=null?readableText(x.text):hexDump(x.hex,x.file_offset))}</pre>`:''}`).join(''):'<div class="empty-state">이 항목의 본문 바이트는 확보되지 않았습니다.</div>')+tree(result.missing_ranges,'미수집 구간');
   }).catch(error=>{if(state.selected?.key===selectedKey)$('#detail-content').innerHTML=`<div class="detail-notice">본문을 확인하지 못했습니다: ${E(error.message)}</div>`;});
  }else if(d.contents?.length)out=d.contents.map(c=>`<div class="detail-section"><h3>${E(c.source_ref)}</h3>${contentText(c.data)}${tree(c.data,'본문과 출처')}</div>`).join('');
  else out=`<div class="empty-state"><strong>이 항목에서 보여 줄 본문이 없습니다.</strong><p>${view==='catalog'?'가능한 조각의 위치와 누락 구간은 관측값·원문에 있습니다. 이 웹에서는 파일 전체를 자동 복원하지 않습니다.':'관리 정보의 존재와 본문 바이트의 확보는 다릅니다. 미수집·읽기 실패는 원문 기록에서 확인하세요.'}</p></div>`;
 }else out=tree(d.data,'원본 관측 기록');
 $('#detail-content').innerHTML=out;
}
function contentText(content){
 const pieces=[];
 function show(hex,offset){try{const raw=Uint8Array.from(hex.match(/../g)||[],x=>parseInt(x,16));let text=new TextDecoder('utf-8',{fatal:true}).decode(raw);if(text.includes('\u0000'))return;try{text=JSON.stringify(JSON.parse(text),null,2);}catch{}pieces.push(`<div class="fragment-heading">확보 구간 · 위치 ${N(offset)} · ${bytes(raw.length)}</div><pre class="byte-preview">${E(text)}</pre>`);}catch{}}
 function scan(v){
  if(!v||typeof v!=='object')return;
  if(Array.isArray(v.extents)){
   let group=null;
   for(const x of v.extents){
    if(x.status!=='recovered'||!x.data_hex){if(group){show(group.hex,group.start);group=null;}continue;}
    const identity=(x.queue||'')+':'+(x.packet_address||'');
    if(group&&(x.offset!==group.end||identity!==group.identity)){show(group.hex,group.start);group=null;}
    if(!group)group={start:x.offset,end:x.offset,hex:'',identity};
    group.hex+=x.data_hex;group.end=x.offset+x.length;
   }
   if(group)show(group.hex,group.start);return;
  }
  if(typeof v.data_hex==='string'&&v.data_hex){show(v.data_hex,v.offset||0);return;}
  for(const x of Object.values(v))if(typeof x==='object')scan(x);
 }
 scan(content);return pieces.join('')||'<p class="data-empty">문자열로 바로 표시할 본문이 없습니다. 아래 바이트와 누락 기록을 확인하세요.</p>';
}
function hexDump(hex,offset){const bytes=hex.match(/../g)||[],lines=[];for(let i=0;i<bytes.length;i+=16){const line=bytes.slice(i,i+16);lines.push((offset+i).toString(16).padStart(8,'0')+'  '+line.join(' ').padEnd(47,' ')+'  '+line.map(x=>{const c=parseInt(x,16);return c>=32&&c<127?String.fromCharCode(c):'.';}).join(''));}return lines.join('\n');}
function openInput(){const dialog=$('#input-dialog');$('#input-error').classList.add('hidden');dialog.showModal();updateSource();}
function updateSource(){document.querySelectorAll('[data-source]').forEach(b=>b.classList.toggle('active',b.dataset.source===state.source));document.querySelectorAll('.source-section').forEach(el=>el.classList.toggle('hidden',el.id!=='source-'+state.source));$('#run-analysis').textContent=state.source==='sample'&&$('#reuse-result').checked?'분석 결과 열기 →':'분석 실행 →';}
function uploadFile(id,kind,file){return new Promise((resolve,reject)=>{const xhr=new XMLHttpRequest();xhr.open('PUT',`/api/uploads/${id}/${kind}`);xhr.setRequestHeader('Content-Type','application/octet-stream');xhr.upload.onprogress=e=>{if(e.lengthComputable){$('#upload-bar').value=e.loaded/e.total*100;$('#upload-label').textContent=file.name+' · '+Math.round(e.loaded/e.total*100)+'%';}};xhr.onload=()=>{try{const d=JSON.parse(xhr.responseText);if(xhr.status>=400)reject(Error(d.error));else resolve(d);}catch{reject(Error('파일 전달 응답을 읽지 못했습니다.'));}};xhr.onerror=()=>reject(Error('로컬 서버로 파일을 전달하지 못했습니다.'));xhr.send(file);});}
async function runAnalysis(event){
 event.preventDefault();const button=$('#run-analysis');button.disabled=true;$('#input-error').classList.add('hidden');
 try{
  if(state.source==='sample'&&$('#reuse-result').checked){$('#input-dialog').close();state.pid='';state.q='';await loadJob('baseline');toast(state.config.sample_name+'의 실제 분석 결과를 열었습니다.');return;}
  const request={source:state.source};
  const raw=$('#pid-input').value.trim();if(raw){request.pids=raw.split(/[\s,]+/).map(Number);if(request.pids.some(n=>!Number.isInteger(n)||n<=0))throw Error('PID에는 양의 정수만 입력하세요.');}
  if(state.source==='path'){request.case_path=$('#case-path').value.trim();if(!request.case_path)throw Error('수집 폴더 경로를 입력하세요.');}
  if(state.source==='upload'){
   const pairs=['manifest','ranges','memory'].map(kind=>[kind,$('#file-'+kind).files[0]]);if(pairs.some(([,file])=>!file))throw Error('덤프, KernelDump manifest, 범위 기록을 모두 선택하세요.');
   const extra=Array.from($('#file-poddump').files);if(extra.length>16)throw Error('PodDump manifest는 최대 16개까지 선택할 수 있습니다.');
   pairs.push(...extra.map((file,i)=>['poddump_'+i,file]));
   request.upload_id=(await api('/api/uploads',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'})).id;
   $('#upload-progress').classList.remove('hidden');
   for(const [kind,file]of pairs)await uploadFile(request.upload_id,kind,file);
  }
  const job=await api('/api/analyze',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(request)});
  $('#input-dialog').close();localStorage.setItem('kernel_active_job',job.id);$('#job-banner').classList.remove('hidden');pollJob(job.id);
 }catch(error){$('#input-error').textContent=error.message;$('#input-error').classList.remove('hidden');}
 finally{button.disabled=false;$('#upload-progress').classList.add('hidden');}
}
async function pollJob(id){
 try{
  const job=await api('/api/jobs?id='+encodeURIComponent(id));
  if(job.status==='running'){
   $('#job-banner').innerHTML=`<span class="spinner"></span>${E(job.stage)} <span class="muted">· ${Math.round(Date.now()/1000-job.started_unix)}초 경과</span><small>${E((job.log_tail||'').trim().split('\n').slice(-2).join('\n'))}</small>`;
   setTimeout(()=>pollJob(id),1500);
  }else if(job.status==='finished'){
   localStorage.removeItem('kernel_active_job');$('#job-banner').classList.add('hidden');state.pid='';state.q='';state.offset=0;await loadJob(id);toast('실제 분석이 끝났습니다. 모듈별 상태를 확인하세요.');
  }else {localStorage.removeItem('kernel_active_job');$('#job-banner').innerHTML=`분석을 완료하지 못했습니다: ${E(job.error)} <button class="text-button" id="retry-analysis">입력 다시 확인</button>`;}
 }catch(error){$('#job-banner').textContent='작업 상태를 읽지 못했습니다: '+error.message;}
}
document.addEventListener('click',event=>{
 const t=event.target.closest('button,a,[role="button"],tr[data-key]');if(!t)return;
 if(t.dataset.view){state.q='';state.pid='';state.offset=0;state.available=false;}
 if(t.dataset.source){state.source=t.dataset.source;updateSource();return;}
 if(t.dataset.nav){state.offset=0;state.pid='';state.q='';if(t.classList.contains('metric')&&t.dataset.nav==='catalog')state.available=true;navigate(t.dataset.nav);return;}
 if(t.dataset.openView){openDetail(t.dataset.openView,t.dataset.openKey);return;}
 if(t.dataset.pidNav){state.pid=t.dataset.pid;state.offset=0;$('#inspector').classList.add('hidden');navigate(t.dataset.pidNav);return;}
 if(t.dataset.detailTab){state.detailTab=t.dataset.detailTab;renderDetail();return;}
 if(t.dataset.query){$('#search').value=t.dataset.query;$('#search-form').requestSubmit();return;}
 if(t.matches('tr[data-key]')){openDetail(state.view,t.dataset.key);return;}
 if(t.id==='prev-page'){state.offset=Math.max(0,state.offset-30);render();}
 if(t.id==='next-page'){state.offset+=30;render();}
 if(['input-top','input-button','retry-analysis'].includes(t.id))openInput();
 if(t.id==='close-input')$('#input-dialog').close();
 if(t.id==='close-detail')$('#inspector').classList.add('hidden');
});
document.addEventListener('change',event=>{if(event.target.id==='pid-filter'){state.pid=event.target.value;state.offset=0;render();}if(event.target.id==='available-only'){state.available=event.target.checked;state.offset=0;render();}if(event.target.id==='reuse-result')updateSource();});
document.addEventListener('keydown',event=>{if(event.key==='Escape')$('#inspector').classList.add('hidden');if(event.key==='Enter'&&event.target.classList.contains('metric'))event.target.click();});
$('#search-form').addEventListener('submit',event=>{event.preventDefault();state.q=$('#search').value.trim();state.offset=0;if(['overview','evidence','forensic'].includes(state.view)){navigate(/protocol=|state=|remote=|local=/.test(state.q)?'sockets':'resources');}else render();});
$('#input-form').addEventListener('submit',runAnalysis);
window.addEventListener('hashchange',()=>{state.offset=0;$('#inspector').classList.add('hidden');window.scrollTo(0,0);render();});
statuses.complete_available=['관측 크기만큼 확보','green'];
Object.assign(label,{available_bytes:'확보한 바이트',route:'확보 경로',path_basis:'경로 확인 범위',inode_number:'inode 번호',mapping_address:'매핑 관리 위치',content_saved:'별도 파일로 저장',missing_file_ranges:'미수집 구간',saved_syscall_name:'저장된 호출',context_status:'문맥 읽기',unwind_stop:'스택 읽기 범위'});
(async()=>{try{
 state.config=await api('/api/config');
 if(localStorage.getItem('kernel_sample_name')!==state.config.sample_name){state.job=state.config.default_job;localStorage.setItem('kernel_sample_name',state.config.sample_name);}
 $('#sample-name').textContent=state.config.sample_name;
 $('#sample-target').textContent=state.config.sample_target;
 $('#case-path').value=state.config.sample_case||'';
 $('#fixed-isf').textContent=state.config.kernel_release||'커널 버전 미설정';
 $('.kernel-short').textContent=state.config.kernel_release||'커널 버전 미설정';
 $('.locked').textContent=state.config.symbols_available?'▣ 커널 설명 파일 연결됨':'커널 설명 파일 경로 설정 필요';
 $('#sample-meta').textContent=bytes(state.config.sample_bytes)+' · memory.lime + manifest.json + ranges.jsonl';
 $('[data-source="sample"]').disabled=!state.config.has_sample;
 $('#reuse-result').checked=state.config.has_baseline;
 $('#reuse-result').disabled=!state.config.has_baseline;
 if(!state.config.has_sample){state.source='path';updateSource();}
 if(state.config.default_job){await loadJob(state.job||state.config.default_job);}
 else{
  $('#case-name').textContent='수집본을 선택하세요';$('#active-case').textContent='새 분석';
  $('#capture-status').textContent='분석할 메모리 수집본을 선택해 주세요.';
  $('#download-result').classList.add('hidden');
  $('#view-content').innerHTML='<div class="empty-state"><strong>메모리 수집본을 열어 분석을 시작하세요.</strong><p>위의 입력 파일 버튼에서 수집 폴더를 지정하거나 덤프와 manifest를 선택할 수 있습니다.</p></div>';
 }
 const active=localStorage.getItem('kernel_active_job');if(active){$('#job-banner').classList.remove('hidden');pollJob(active);}
}catch(error){$('#view-content').innerHTML=`<div class="empty-state"><strong>분석 결과를 열지 못했습니다.</strong><p>${E(error.message)}</p></div>`;}})();

function argumentTable(details){const args=details?.arguments||[];if(!args.length)return '<p class="data-empty">해석한 고정 인자가 없습니다.</p>';return '<div class="table-scroll"><table class="argument-table"><thead><tr><th>인자</th><th>원래 형</th><th>현재 값</th></tr></thead><tbody>'+args.map(a=>'<tr><td class="mono">'+E(a.name)+'</td><td class="mono">'+E(a.c_type)+'</td><td class="mono">'+E(a.value)+'</td></tr>').join('')+'</tbody></table></div>';}
Object.assign(label,{virtual_address:'가상 시작 주소',virtual_end:'가상 끝 주소',physical_address:'덤프의 물리 주소',offset_in_file:'파일 안의 바이트 위치',is_anonymous_copy_on_write:'별도 메모리 사본',pte_writable:'현재 페이지 쓰기 가능'});
