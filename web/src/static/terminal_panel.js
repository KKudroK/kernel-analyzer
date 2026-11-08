'use strict';
window.TerminalPanel = (() => {
 let terminal=null, timer=null, generation=0;
 const decode=b64=>Uint8Array.from(atob(b64||''),c=>c.charCodeAt(0));
 const concat=parts=>{const b=new Uint8Array(parts.reduce((n,p)=>n+p.length,0));let i=0;for(const p of parts){b.set(p,i);i+=p.length;}return b;};
 const readEvidence=e=>e?.complete?concat(e.extents.map(x=>decode(x.base64))):null;
 function dispose(){generation++;clearTimeout(timer);timer=null;terminal?.dispose();terminal=null;}
 function save(name,data,type='application/octet-stream'){
  const url=URL.createObjectURL(new Blob([data],{type})),a=document.createElement('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
 }
 function contiguous(segments){
  const runs=[];let current=null;
  for(const s of segments||[]){
   if(s.status!=='read'){current=null;continue;}
   if(!current||current.end!==s.offset){current={start:s.offset,end:s.offset,parts:[]};runs.push(current);}
   current.parts.push(decode(s.base64));current.end+=s.length;
  }
  return runs.map(r=>({...r,bytes:concat(r.parts)}));
 }
 function evidenceSources(t){
  const sources=[];
  for(const key of ['read_buf','echo_buf'])if(t.n_tty?.[key])sources.push({label:key==='read_buf'?(t.direction==='output_to_client'?'화면으로 보낸 바이트':'프로그램 입력 바이트'):'화면에 되비친 입력의 내부 기록',e:t.n_tty[key],replay:key==='read_buf'&&t.direction==='output_to_client'});
  if(t.direction==='output_to_client'&&t.n_tty?.read_buf)sources.push({label:'출력 버퍼 전체 저장 영역 · 순서 미확정 조각 포함',e:t.n_tty.read_buf});
  if(t.write_scratch)sources.push({label:'쓰기 작업 공간 · 유효 출력 길이 미확인',e:t.write_scratch});
  for(const f of t.flip_buffers||[])sources.push({label:`전달 버퍼 · ${f.chain==='active'?'연결된 버퍼':'재사용 대기 조각'} · ${f.address}`,e:f.contents});
  return sources;
 }
 function entries(data){
  const result=[];
  for(const t of data.terminals||[]){
   const peer=data.terminals.find(p=>p.address===t.link_address);
   const isPty=t.driver_kind?t.driver_kind==='pty':t.driver_type===4;
   if(isPty&&t.direction==='input_to_program'&&peer?.direction==='output_to_client')continue;
   const slave=t.direction==='output_to_client'?peer:t;
   result.push({label:`${slave?.name||t.name||t.address}`,kind:isPty?'원격 터미널':'터미널 입력',t,peer,
    owners:[...(t.references||[]),...(peer?.references||[])].filter(r=>r.pid),cols:slave?.columns||0,rows:slave?.rows||0,sources:evidenceSources(t).concat(peer?evidenceSources(peer).map(s=>({...s,label:`상대쪽 · ${s.label}`})):[])});
  }
  for(const c of data.consoles||[]){const sources=c.sources.map(e=>({label:e.label,e}));if(c.saved_screen)sources.push({label:'보관된 별도 화면 · 현재 화면 아님',e:c.saved_screen});result.push({label:`tty${c.index+1}`,kind:'호스트 콘솔 화면',console:c,cols:c.vc_cols,rows:c.vc_rows,sources});}
  for(const p of data.pipes||[]){
   const sources=[];
   for(const x of p.temporary_pages||[])if(x.evidence)sources.push({label:'재사용 페이지 · 남은 조각',e:x.evidence});
   for(const x of p.slots||[])if(x.page?.evidence)sources.push({label:`${x.active?'대기 중인 내용':'이전 칸의 남은 후보'} · ${x.slot}`,e:x.page.evidence});
   result.push({label:`파이프 ${p.pipe_address.slice(-6)}`,kind:'화면 없는 입출력',owners:p.owners,sources,pipe:p});
  }
  return result;
 }
 async function render(ctx){
  const token=generation,{container,api,query,E}=ctx;
  const processes=ctx.summary.processes||[],pids=processes.map(p=>Number(p.pid));
  const pid=pids.includes(Number(ctx.pid))?Number(ctx.pid):pids[0];
  container.innerHTML=`<section class="terminal-panel"><div class="terminal-controls"><label>프로세스 <select id="terminal-pid">${processes.map(p=>`<option value="${E(p.pid)}" ${Number(p.pid)===pid?'selected':''}>${E(p.pid)} · ${E(p.name||'프로세스')}</option>`).join('')}</select></label><button id="terminal-start">터미널 복구</button><span id="terminal-state" role="status">저장된 결과 확인 중</span></div><div id="terminal-result"></div></section>`;
  const select=container.querySelector('#terminal-pid'),status=container.querySelector('#terminal-state'),body=container.querySelector('#terminal-result'),start=container.querySelector('#terminal-start');
  if(!pid){status.textContent='선택된 프로세스가 없습니다.';start.disabled=true;return;}
  let request=0;
  async function refresh(begin=false){
   const seq=++request,selected=Number(select.value);clearTimeout(timer);terminal?.dispose();terminal=null;body.innerHTML='';start.disabled=true;
   try{
    const data=await api(begin?'/api/terminal':query('/api/terminal',{pid:selected}),begin?{method:'POST',body:JSON.stringify({job:ctx.job,pid:selected})}:undefined);
    if(token!==generation||seq!==request||!ctx.isCurrent())return;
    start.disabled=data.status==='running';status.textContent={not_run:'아직 복구하지 않았습니다.',running:'덤프에서 입출력을 읽고 있습니다.',finished:'복구 결과',failed:'복구 실패'}[data.status]||data.status;
    if(data.status==='running')timer=setTimeout(()=>refresh(),1200);
    else if(data.status==='finished')show(data.data,ctx,body);
    else if(data.status==='failed')body.textContent=data.error;
   }catch(error){if(token===generation){status.textContent=error.message;start.disabled=false;}}
  }
  select.onchange=()=>refresh();start.onclick=()=>refresh(true);await refresh();
 }
 function show(data,ctx,body){
  const {E}=ctx,list=entries(data);
  const ownerLabel=pid=>{const p=(data.processes||[]).find(p=>p.pid===pid),c=p?.credentials;
   return `PID ${pid}`+(c?.uid!=null?` · UID ${c.uid}`:'')+(c?.effective_uid!=null&&c.effective_uid!==c.uid?` · 권한 UID ${c.effective_uid}`:'');};
  const sessionLabel=s=>s.label+(list.filter(other=>other.label===s.label).length>1&&s.t?` · ${s.t.address}`:'');
  body.innerHTML=`<div class="terminal-note">${data.status==='partial'?'일부 읽기 실패가 있습니다. ':''}현재 남은 바이트를 표시합니다. 덮어쓴 내용과 접속한 컴퓨터의 글꼴·테마는 확인할 수 없습니다.</div><div class="terminal-layout"><aside class="terminal-sessions" aria-label="복구한 터미널 목록">${list.map((s,i)=>`<button data-session="${i}"><strong>${E(sessionLabel(s))}</strong><small>${E(s.kind)}</small><small>${E([...new Set((s.owners||[]).map(o=>o.pid))].map(ownerLabel).join(' / '))}</small></button>`).join('')||'<p>참조 가능한 터미널이나 파이프를 찾지 못했습니다.</p>'}</aside><div class="terminal-work"><div id="terminal-session"></div></div></div><details class="terminal-evidence"><summary>복구 근거와 읽기 오류 (${E(data.issue_count)})</summary><pre id="terminal-issues"></pre><button id="terminal-json">분석 결과 저장</button></details>`;
  body.querySelector('#terminal-issues').textContent=JSON.stringify({scope:data.scope,summary:data.summary,read_budget:data.read_budget,issues:data.issues,limitations:data.limitations},null,2);
  body.querySelector('#terminal-json').onclick=()=>save('terminal_evidence.json',JSON.stringify(data,null,2),'application/json');
  function choose(index){
   terminal?.dispose();terminal=null;
   body.querySelectorAll('[data-session]').forEach(b=>b.classList.toggle('active',Number(b.dataset.session)===index));
   display(list[index],ctx,body.querySelector('#terminal-session'));
  }
  body.querySelectorAll('[data-session]').forEach(b=>b.onclick=()=>choose(Number(b.dataset.session)));
  if(list.length)choose(0);
 }
 function display(item,ctx,host){
  const {E}=ctx;
  host.innerHTML=`<div class="terminal-title"><strong>${E(item.label)}</strong><span>${E(item.kind)}</span><span>${item.cols&&item.rows?`${E(item.cols)} × ${E(item.rows)}`:'화면 크기 미확인'}</span></div><div class="terminal-toolbar"><select id="terminal-source" aria-label="복구 출처">${item.sources.map((s,i)=>`<option value="${i}">${E(s.label)}</option>`).join('')}</select><label>글자 <select id="terminal-font"><option>12</option><option selected>14</option><option>16</option><option>18</option><option>20</option></select></label><button id="terminal-fullscreen">크게 보기</button></div><div id="terminal-warning" class="terminal-note"></div><div class="terminal-search"><input id="terminal-search" placeholder="화면에서 찾기" aria-label="화면에서 찾기"><button id="terminal-find">다음</button><button id="terminal-copy">화면 글자 복사</button><button id="terminal-download">원본 바이트 저장</button></div><div id="terminal-segments"></div><div id="terminal-scroll" class="terminal-scroll"><div id="terminal-screen"></div></div><div id="terminal-position" class="terminal-position"></div><details class="terminal-evidence"><summary>이 출처의 저장 위치·해시·카운터</summary><pre id="terminal-source-details"></pre></details>`;
  const screen=host.querySelector('#terminal-screen'),warning=host.querySelector('#terminal-warning'),sourceSelect=host.querySelector('#terminal-source'),segments=host.querySelector('#terminal-segments'),position=host.querySelector('#terminal-position');
  let currentBytes=new Uint8Array(),search=null;
  const boundsOk=item.cols>=1&&item.cols<=1000&&item.rows>=1&&item.rows<=1000&&item.cols*item.rows<=250000;
  function raw(e){
   const chunks=(e?.extents||[]).map(x=>x.status==='read'?`[offset ${x.offset}, ${x.length} B]\n`+new TextDecoder().decode(decode(x.base64)).replace(/\x00{8,}/g,s=>`\n[0x00 ${s.length}바이트 연속]\n`).replace(/[\x00-\x08\x0b-\x1f\x7f]/g,c=>`\\x${c.charCodeAt(0).toString(16).padStart(2,'0')}`):`[${x.offset}–${x.offset+x.length}: ${x.status}]`);
   const pre=document.createElement('pre');pre.className='terminal-fragments';pre.textContent=chunks.join('\n\n');screen.append(pre);currentBytes=readEvidence(e)||new Uint8Array();
   host.querySelector('#terminal-download').disabled=!e?.complete;
  }
  async function replay(bytes){
   terminal?.dispose();screen.innerHTML='';currentBytes=bytes;
   terminal=new Terminal({cols:item.cols,rows:item.rows,disableStdin:true,cursorBlink:false,cursorStyle:'block',fontSize:Number(host.querySelector('#terminal-font').value),fontFamily:'Consolas, "DejaVu Sans Mono", monospace',scrollback:10000,allowProposedApi:false,allowTransparency:false,convertEol:false,theme:{background:'#0b0e14',foreground:'#d8dee9',cursor:'#d8dee9',selectionBackground:'#3b526e'}});
   // Output is untrusted evidence. No clipboard, hyperlinks or terminal responses.
   terminal.parser.registerOscHandler(52,()=>true);terminal.parser.registerOscHandler(8,()=>true);
   terminal.open(screen);search=new SearchAddon.SearchAddon();terminal.loadAddon(search);
   const thisTerminal=terminal;await new Promise(resolve=>thisTerminal.write(bytes,resolve));
   if(terminal!==thisTerminal)return;thisTerminal.scrollToBottom();
  }
  function chooseSource(){
   terminal?.dispose();terminal=null;search=null;screen.innerHTML='';segments.innerHTML='';position.innerHTML='';
   const source=item.sources[Number(sourceSelect.value)];if(!source){warning.textContent='읽을 수 있는 내용이 없습니다.';return;}
   const canSearch=source.replay&&boundsOk&&source.e.counter_range_valid;
   host.querySelector('#terminal-search').disabled=!canSearch;host.querySelector('#terminal-find').disabled=!canSearch;
   host.querySelector('#terminal-font').disabled=!!item.console;
   host.querySelector('#terminal-source-details').textContent=JSON.stringify(source.e,null,2);host.querySelector('#terminal-download').disabled=false;
   if(item.console){
    warning.textContent='커널에 남은 글자 칸과 색상입니다. 글꼴이 수집된 경우 원래 글자 모양으로 표시합니다.';
    const saved=source.e.label==='saved_screen_not_current';
    drawConsole(saved?{...item.console,vc_cols:source.e.columns,vc_rows:source.e.rows,cursor_enabled:false}:item.console,source.e,screen);currentBytes=readEvidence(source.e)||new Uint8Array();host.querySelector('#terminal-download').disabled=!source.e.complete;return;
   }
   if(!source.replay||!boundsOk||!source.e.counter_range_valid){warning.textContent=!boundsOk&&source.replay?'화면 크기가 확인되지 않아 원본 조각으로 표시합니다.':'입력·내부 기록·남은 조각입니다. 실행된 명령이나 연속된 화면으로 단정할 수 없습니다.';raw(source.e);return;}
   const runs=contiguous(source.e.segments);if(!runs.length){warning.textContent=source.e.window_length?'바이트를 읽지 못했습니다.':'현재 카운터 범위에 바이트가 없습니다. 이전 기록이 없었다는 뜻은 아닙니다.';return;}
   warning.textContent=source.e.prefix_unavailable?'앞부분이 덮어써졌거나 카운터가 돌아갔습니다. 각 연속 구간을 빈 화면에서 재생한 결과입니다.':'남은 출력 바이트를 빈 화면에서 재생합니다. 전달 성공과 이전 화면 상태까지 증명하지는 않습니다.';
   segments.innerHTML=`<label>연속 구간 <select id="terminal-run">${runs.map((r,i)=>`<option value="${i}" ${i===runs.length-1?'selected':''}>${r.start}–${r.end} (${r.bytes.length} B)</option>`).join('')}</select></label>`;
   function chooseRun(){const r=runs[Number(segments.querySelector('select').value)];position.innerHTML=`<label>바이트 순서 <input id="terminal-seek" type="range" min="0" max="${r.bytes.length}" value="${r.bytes.length}"></label><span id="terminal-byte-position">${r.bytes.length} / ${r.bytes.length} B · 시간 정보 없음</span>`;const slider=position.querySelector('input');slider.onchange=()=>{position.querySelector('span').textContent=`${slider.value} / ${r.bytes.length} B · 시간 정보 없음`;replay(r.bytes.slice(0,Number(slider.value)));};replay(r.bytes);}
   segments.querySelector('select').onchange=chooseRun;chooseRun();
  }
  sourceSelect.onchange=chooseSource;
  host.querySelector('#terminal-font').onchange=e=>{if(terminal)terminal.options.fontSize=Number(e.target.value);else{const pre=screen.querySelector('pre');if(pre)pre.style.fontSize=e.target.value+'px';}};
  host.querySelector('#terminal-find').onclick=()=>{if(search&&!search.findNext(host.querySelector('#terminal-search').value))ctx.toast('일치하는 글자가 없습니다.');};
  host.querySelector('#terminal-search').onkeydown=e=>{if(e.key==='Enter')host.querySelector('#terminal-find').click();};
  host.querySelector('#terminal-copy').onclick=async()=>{let text='';if(terminal){const b=terminal.buffer.active;text=Array.from({length:b.length},(_,i)=>b.getLine(i)?.translateToString(true)||'').join('\n');}else text=item.console?(item.console.unicode_rows?.map(r=>r.text||'').join('\n')||item.sources[Number(sourceSelect.value)]?.e.lines?.join('\n')||''):screen.textContent;try{await navigator.clipboard.writeText(text);ctx.toast('화면 글자를 복사했습니다.');}catch{ctx.toast('브라우저에서 복사를 허용하지 않았습니다. 글자를 선택해 복사해 주세요.');}};
  host.querySelector('#terminal-download').onclick=()=>save('terminal_bytes.bin',currentBytes);
  const expandButton=host.querySelector('#terminal-fullscreen');
  function expand(value){host.classList.toggle('terminal-expanded',value);expandButton.textContent=value?'원래 크기':'크게 보기';expandButton.setAttribute('aria-pressed',String(value));}
  expandButton.onclick=()=>expand(!host.classList.contains('terminal-expanded'));
  host.onkeydown=e=>{if(e.key==='Escape')expand(false);};
  chooseSource();
 }
 function drawConsole(c,e,host){
  const bytes=readEvidence(e);if(!bytes){host.textContent='이 화면의 글자 칸을 모두 읽지 못했습니다. 출처 정보에서 누락을 확인해 주세요.';return;}
  const font=c.font,bitmap=readEvidence(font?.evidence),w=font?.width||8,h=font?.height||16,cols=c.vc_cols,rows=c.vc_rows;
  if(!cols||!rows||cols*rows>250000||w>64||h>64)return;
  const canvas=document.createElement('canvas');canvas.width=cols*w;canvas.height=rows*h;canvas.setAttribute('aria-label','복구한 호스트 콘솔 화면');host.append(canvas);
  const x=canvas.getContext('2d'),palette=c.palette_rgb||[[0,0,0],[170,0,0],[0,170,0],[170,85,0],[0,0,170],[170,0,170],[0,170,170],[170,170,170],[85,85,85],[255,85,85],[85,255,85],[255,255,85],[85,85,255],[255,85,255],[85,255,255],[255,255,255]];
  const colors=[0,4,2,6,1,5,3,7,8,12,10,14,9,13,11,15].map(i=>'rgb('+palette[i].join(',')+')');
  for(let cell=0;cell<cols*rows;cell++){const value=bytes[cell*2]|bytes[cell*2+1]<<8,attributes=value&~(c.vc_hi_font_mask||0),px=cell%cols*w,py=Math.floor(cell/cols)*h,fg=(attributes>>8)&15,bg=(attributes>>12)&7; x.fillStyle=colors[bg];x.fillRect(px,py,w,h);x.fillStyle=colors[fg];const glyph=(value&255)|((value&(c.vc_hi_font_mask||0))?256:0);
   if(bitmap&&glyph<font.charcount){const stride=Math.ceil(w/8);for(let y=0;y<h;y++)for(let z=0;z<w;z++)if(bitmap[(glyph*h+y)*stride+(z>>3)]&(0x80>>(z%8)))x.fillRect(px+z,py+y,1,1);}
   else{x.font=`${h-2}px monospace`;x.fillText(e.lines?.[Math.floor(cell/cols)]?.[cell%cols]||' ',px,py+h-3);}
  }
  if(c.cursor_enabled){x.strokeStyle=colors[7];x.strokeRect(c['state.x']*w,c['state.y']*h,w,h);}
 }
 return {render,dispose};
})();
