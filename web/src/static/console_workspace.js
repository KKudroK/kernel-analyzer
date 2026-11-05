'use strict';
const navigationWidthKey='kernel_navigation_width';
const savedNavigationWidth=Number(localStorage.getItem(navigationWidthKey));
let preferredNavigationWidth=Number.isFinite(savedNavigationWidth)&&savedNavigationWidth>0?savedNavigationWidth:null;
let navigationResize=null;
function navigationWidthLimits(){
 const total=document.querySelector('.shell').clientWidth,compact=window.matchMedia('(max-width:760px)').matches;
 const max=Math.max(48,Math.min(360,total-(compact?320:560)-8));
 return {min:Math.min(compact?48:160,max),max};
}
function applyNavigationWidth(wanted){
 const shell=document.querySelector('.shell'),handle=shell.querySelector('.navigation-resizer');
 const {min,max}=navigationWidthLimits(),fallback=parseFloat(getComputedStyle(shell).getPropertyValue('--navigation-default'))||200;
 const width=Math.min(Math.floor(max),Math.max(Math.ceil(min),Math.round(wanted??preferredNavigationWidth??fallback)));
 shell.style.setProperty('--navigation-width',width+'px');shell.classList.toggle('navigation-expanded',width>=150);
 handle.setAttribute('aria-valuemin',String(Math.ceil(min)));handle.setAttribute('aria-valuemax',String(Math.floor(max)));
 handle.setAttribute('aria-valuenow',String(width));handle.setAttribute('aria-valuetext','왼쪽 메뉴 '+width+'픽셀');
 return width;
}
function finishNavigationResize(){
 const drag=navigationResize;if(!drag)return;
 navigationResize=null;document.body.classList.remove('navigation-resizing');
 preferredNavigationWidth=drag.width;localStorage.setItem(navigationWidthKey,String(drag.width));
 if(drag.handle.hasPointerCapture(drag.pointerId))drag.handle.releasePointerCapture(drag.pointerId);
}
document.addEventListener('pointerdown',event=>{
 const handle=event.target.closest('.navigation-resizer');
 if(!handle||event.button!==0||navigationResize||fileListResize||contextPanelResize||contextDockResize)return;
 navigationResize={handle,pointerId:event.pointerId,startX:event.clientX,startWidth:document.querySelector('.shell>.sidebar').getBoundingClientRect().width};
 navigationResize.width=navigationResize.startWidth;
 handle.setPointerCapture(event.pointerId);document.body.classList.add('navigation-resizing');event.preventDefault();
});
document.addEventListener('pointermove',event=>{
 if(!navigationResize||event.pointerId!==navigationResize.pointerId)return;
 const drag=navigationResize;drag.width=applyNavigationWidth(drag.startWidth+event.clientX-drag.startX);event.preventDefault();
});
for(const name of ['pointerup','pointercancel','lostpointercapture'])document.addEventListener(name,event=>{if(navigationResize?.pointerId===event.pointerId)finishNavigationResize();});
window.addEventListener('blur',finishNavigationResize);
window.addEventListener('hashchange',finishNavigationResize);
document.addEventListener('dblclick',event=>{
 if(!event.target.closest('.navigation-resizer'))return;
 preferredNavigationWidth=null;localStorage.removeItem(navigationWidthKey);applyNavigationWidth();
});
document.addEventListener('keydown',event=>{
 if(!event.target.closest('.navigation-resizer')||!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return;
 const limits=navigationWidthLimits(),current=document.querySelector('.shell>.sidebar').getBoundingClientRect().width,step=event.shiftKey?48:16;
 const wanted=event.key==='Home'?limits.min:event.key==='End'?limits.max:current+(event.key==='ArrowRight'?step:-step);
 preferredNavigationWidth=applyNavigationWidth(wanted);localStorage.setItem(navigationWidthKey,String(preferredNavigationWidth));event.preventDefault();
});
applyNavigationWidth();
const navigationObserver=new ResizeObserver(()=>{if(!navigationResize)applyNavigationWidth();});
navigationObserver.observe(document.querySelector('.shell'));
const readerContextCache=new Map();
const fileGlyph=type=>`<span class="file-glyph ${type.toLowerCase()}">${type==='JSON'?'{ }':type==='CSV'?'▦':'≡'}</span>`;
const readableFilename=path=>E((path||'이름 미확인').split('/').at(-1).replace(/^memfd:/,'')).replaceAll('_','_<wbr>');
const fileListWidthKey='kernel_file_list_width';
const savedFileListWidth=Number(localStorage.getItem(fileListWidthKey));
let preferredFileListWidth=Number.isFinite(savedFileListWidth)&&savedFileListWidth>0?savedFileListWidth:null;
let fileListResize=null,fileListObserver=null;
const contextWidthKey='kernel_reader_context_width';
const savedContextWidth=Number(localStorage.getItem(contextWidthKey));
let preferredContextWidth=Number.isFinite(savedContextWidth)&&savedContextWidth>0?savedContextWidth:null;
let contextPanelResize=null;
function paneReaderMinimum(layout){return Math.min(320,Math.max(160,(layout.clientWidth-16)*.4));}
function contextPanelWidthLimits(layout,reserveMinimumFile=false){
 const sidebar=layout.querySelector('.context-sidebar'),style=getComputedStyle(sidebar),total=layout.clientWidth;
 if(style.position==='absolute')return {min:Math.min(200,Math.max(120,total*.45)),max:Math.max(120,Math.min(560,total-80))};
 const fileMinimum=total<480?120:160;
 const fileWidth=reserveMinimumFile||style.display==='none'?fileMinimum:layout.querySelector('.evidence-list').getBoundingClientRect().width;
 const max=Math.max(120,Math.min(560,total-fileWidth-16-paneReaderMinimum(layout)));
 return {min:Math.min(200,max),max};
}
function setContextPanelWidth(layout,wanted,reserveMinimumFile=false){
 const handle=layout.querySelector('.context-resizer');if(!handle)return 0;
 const {min,max}=contextPanelWidthLimits(layout,reserveMinimumFile);
 const fallback=parseFloat(getComputedStyle(layout).getPropertyValue('--context-panel-default'))||260;
 const width=Math.min(Math.floor(max),Math.max(Math.ceil(min),Math.round(wanted??preferredContextWidth??fallback)));
 layout.style.setProperty('--context-panel-width',width+'px');
 handle.setAttribute('aria-valuemin',String(Math.ceil(min)));handle.setAttribute('aria-valuemax',String(Math.floor(max)));
 handle.setAttribute('aria-valuenow',String(width));handle.setAttribute('aria-valuetext','연결 정보 '+width+'픽셀');
 return width;
}
function syncPaneWidths(layout){setContextPanelWidth(layout,undefined,true);setFileListWidth(layout);setContextPanelWidth(layout);}
function finishContextPanelResize(){
 const drag=contextPanelResize;if(!drag)return;
 contextPanelResize=null;document.body.classList.remove('context-resizing');
 preferredContextWidth=drag.width;localStorage.setItem(contextWidthKey,String(drag.width));
 if(drag.handle.hasPointerCapture(drag.pointerId))drag.handle.releasePointerCapture(drag.pointerId);
}
document.addEventListener('pointerdown',event=>{
 const handle=event.target.closest('.context-resizer');
 if(!handle||event.button!==0||contextPanelResize||fileListResize||contextDockResize||navigationResize)return;
 const layout=handle.closest('.investigation-layout'),width=layout.querySelector('.context-sidebar').getBoundingClientRect().width;
 contextPanelResize={handle,layout,pointerId:event.pointerId,startX:event.clientX,startWidth:width,width};
 handle.setPointerCapture(event.pointerId);document.body.classList.add('context-resizing');event.preventDefault();
});
document.addEventListener('pointermove',event=>{
 if(!contextPanelResize||event.pointerId!==contextPanelResize.pointerId)return;
 const drag=contextPanelResize;drag.width=setContextPanelWidth(drag.layout,drag.startWidth+drag.startX-event.clientX);event.preventDefault();
});
for(const name of ['pointerup','pointercancel','lostpointercapture'])document.addEventListener(name,event=>{if(contextPanelResize?.pointerId===event.pointerId)finishContextPanelResize();});
window.addEventListener('blur',finishContextPanelResize);
window.addEventListener('hashchange',finishContextPanelResize);
document.addEventListener('dblclick',event=>{
 const handle=event.target.closest('.context-resizer');if(!handle)return;
 preferredContextWidth=null;localStorage.removeItem(contextWidthKey);syncPaneWidths(handle.closest('.investigation-layout'));
});
document.addEventListener('keydown',event=>{
 const handle=event.target.closest('.context-resizer');if(!handle||!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return;
 const layout=handle.closest('.investigation-layout'),limits=contextPanelWidthLimits(layout),current=layout.querySelector('.context-sidebar').getBoundingClientRect().width;
 const step=event.shiftKey?48:16;
 const wanted=event.key==='Home'?limits.min:event.key==='End'?limits.max:current+(event.key==='ArrowLeft'?step:-step);
 preferredContextWidth=setContextPanelWidth(layout,wanted);localStorage.setItem(contextWidthKey,String(preferredContextWidth));event.preventDefault();
});
const dockHeightKey='kernel_context_dock_height',dockCollapsedKey='kernel_context_dock_collapsed';
const savedDockHeight=Number(localStorage.getItem(dockHeightKey));
let preferredDockHeight=Number.isFinite(savedDockHeight)&&savedDockHeight>42?savedDockHeight:null;
let contextDockResize=null,contextDockObserver=null;
function contextDockLimits(){
 const workbench=$('.console-workbench'),toolbar=workbench.querySelector('.workbench-toolbar');
 const available=workbench.clientHeight-toolbar.getBoundingClientRect().height-8;
 return {min:42,max:Math.max(42,Math.min(560,Math.floor(available-200)))};
}
function applyContextDockHeight(wanted){
 const host=$('#context-dock'),handle=$('.dock-resizer');if(!host||!handle)return 42;
 const {min,max}=contextDockLimits();
 const height=Math.min(max,Math.max(Math.min(120,max),Math.round(wanted??preferredDockHeight??210)));
 const collapsed=Boolean(state.dockCollapsed)||max<=min;
 host.style.setProperty('--context-dock-height',height+'px');
 host.classList.toggle('is-collapsed',collapsed);
 const toggle=host.querySelector('[data-dock-collapse]');
 if(toggle){toggle.setAttribute('aria-label',collapsed?'문맥 패널 펼치기':'문맥 패널 접기');toggle.textContent=collapsed?'⌃':'⌄';}
 const shown=collapsed?min:height;
 handle.setAttribute('aria-valuemin',String(min));handle.setAttribute('aria-valuemax',String(max));
 handle.setAttribute('aria-valuenow',String(shown));handle.setAttribute('aria-valuetext','문맥 패널 '+shown+'픽셀');
 return shown;
}
function rememberContextDock(){
 const host=$('#context-dock');
 if(host&&!state.dockCollapsed&&host.getBoundingClientRect().height>42)preferredDockHeight=Math.round(host.getBoundingClientRect().height);
 if(preferredDockHeight!=null)localStorage.setItem(dockHeightKey,String(preferredDockHeight));
 localStorage.setItem(dockCollapsedKey,String(Boolean(state.dockCollapsed)));
}
function setupContextDockResize(){
 contextDockObserver?.disconnect();const workbench=$('.console-workbench');if(!workbench)return;
 contextDockObserver=new ResizeObserver(()=>{if(!contextDockResize&&!document.body.classList.contains('reader-focused'))applyContextDockHeight();});
 contextDockObserver.observe(workbench);
}
function finishContextDockResize(){
 const drag=contextDockResize;if(!drag)return;
 contextDockResize=null;document.body.classList.remove('dock-resizing');rememberContextDock();
 if(drag.handle.hasPointerCapture(drag.pointerId))drag.handle.releasePointerCapture(drag.pointerId);
}
document.addEventListener('pointerdown',event=>{
 const handle=event.target.closest('.dock-resizer');
 if(!handle||event.button!==0||contextDockResize||fileListResize||contextPanelResize||navigationResize)return;
 contextDockResize={handle,pointerId:event.pointerId,startY:event.clientY,startHeight:$('#context-dock').getBoundingClientRect().height};
 handle.setPointerCapture(event.pointerId);document.body.classList.add('dock-resizing');event.preventDefault();
});
document.addEventListener('pointermove',event=>{
 if(!contextDockResize||event.pointerId!==contextDockResize.pointerId)return;
 const drag=contextDockResize,wanted=drag.startHeight+drag.startY-event.clientY;
 state.dockCollapsed=wanted<=42;applyContextDockHeight(wanted);event.preventDefault();
});
for(const name of ['pointerup','pointercancel','lostpointercapture'])document.addEventListener(name,event=>{if(contextDockResize?.pointerId===event.pointerId)finishContextDockResize();});
window.addEventListener('blur',finishContextDockResize);
window.addEventListener('hashchange',()=>{finishContextDockResize();contextDockObserver?.disconnect();});
document.addEventListener('dblclick',event=>{
 const handle=event.target.closest('.dock-resizer');if(!handle)return;
 preferredDockHeight=null;state.dockCollapsed=false;localStorage.removeItem(dockHeightKey);localStorage.setItem(dockCollapsedKey,'false');applyContextDockHeight();
});
document.addEventListener('keydown',event=>{
 const handle=event.target.closest('.dock-resizer');if(!handle||!['ArrowUp','ArrowDown','Home','End'].includes(event.key))return;
 const limits=contextDockLimits(),current=$('#context-dock').getBoundingClientRect().height,step=event.shiftKey?48:16;
 const wanted=event.key==='Home'?limits.min:event.key==='End'?limits.max:current+(event.key==='ArrowUp'?step:-step);
 state.dockCollapsed=wanted<=42;applyContextDockHeight(wanted);rememberContextDock();event.preventDefault();
});
function fileListWidthLimits(layout){
 const context=layout.querySelector('.context-sidebar'),style=context&&getComputedStyle(context);
 const contextWidth=style&&style.display!=='none'&&style.position!=='absolute'?context.getBoundingClientRect().width+8:0;
 const available=layout.clientWidth-contextWidth;
 const min=available<480?120:160;
 const max=Math.max(min,Math.min(620,available-8-paneReaderMinimum(layout)));
 return {min,max};
}
function setFileListWidth(layout,wanted){
 const {min,max}=fileListWidthLimits(layout);
 const fallback=parseFloat(getComputedStyle(layout).getPropertyValue('--file-list-default'))||224;
 const width=Math.min(Math.floor(max),Math.max(Math.ceil(min),Math.round(wanted??preferredFileListWidth??fallback)));
 layout.style.setProperty('--file-list-width',width+'px');
 const handle=layout.querySelector('.panel-resizer');
 if(handle){handle.setAttribute('aria-valuemin',String(Math.ceil(min)));handle.setAttribute('aria-valuemax',String(Math.floor(max)));handle.setAttribute('aria-valuenow',String(width));handle.setAttribute('aria-valuetext','파일 목록 '+width+'픽셀');}
 return width;
}
function setupFileListResize(layout){
 fileListObserver?.disconnect();
 if(!layout)return;
 syncPaneWidths(layout);
 fileListObserver=new ResizeObserver(()=>{if(!fileListResize&&!contextPanelResize&&!document.body.classList.contains('reader-focused'))syncPaneWidths(layout);});
 fileListObserver.observe(layout);
}
function finishFileListResize(){
 const drag=fileListResize;if(!drag)return;
 fileListResize=null;document.body.classList.remove('panel-resizing');
 preferredFileListWidth=drag.width;localStorage.setItem(fileListWidthKey,String(drag.width));
 if(drag.handle.hasPointerCapture(drag.pointerId))drag.handle.releasePointerCapture(drag.pointerId);
}
document.addEventListener('pointerdown',event=>{
 const handle=event.target.closest('.panel-resizer');
 if(!handle||event.button!==0||fileListResize||contextDockResize||contextPanelResize||navigationResize)return;
 const layout=handle.closest('.investigation-layout');
 const width=layout.querySelector('.evidence-list').getBoundingClientRect().width;
 fileListResize={handle,layout,pointerId:event.pointerId,startX:event.clientX,startWidth:width,width};
 handle.setPointerCapture(event.pointerId);document.body.classList.add('panel-resizing');event.preventDefault();
});
document.addEventListener('pointermove',event=>{
 if(!fileListResize||event.pointerId!==fileListResize.pointerId)return;
 const drag=fileListResize;
 drag.width=setFileListWidth(drag.layout,drag.startWidth+event.clientX-drag.startX);event.preventDefault();
});
for(const name of ['pointerup','pointercancel','lostpointercapture'])document.addEventListener(name,event=>{if(fileListResize?.pointerId===event.pointerId)finishFileListResize();});
window.addEventListener('blur',finishFileListResize);
window.addEventListener('hashchange',()=>{finishFileListResize();fileListObserver?.disconnect();});
document.addEventListener('dblclick',event=>{
 const handle=event.target.closest('.panel-resizer');if(!handle)return;
 preferredFileListWidth=null;localStorage.removeItem(fileListWidthKey);setFileListWidth(handle.closest('.investigation-layout'));
});
document.addEventListener('keydown',event=>{
 const handle=event.target.closest('.panel-resizer');
 if(!handle||!['ArrowLeft','ArrowRight','Home','End'].includes(event.key))return;
 const layout=handle.closest('.investigation-layout'),limits=fileListWidthLimits(layout);
 const current=layout.querySelector('.evidence-list').getBoundingClientRect().width;
 const step=event.shiftKey?48:16;
 const wanted=event.key==='Home'?limits.min:event.key==='End'?limits.max:current+(event.key==='ArrowRight'?step:-step);
 preferredFileListWidth=setFileListWidth(layout,wanted);localStorage.setItem(fileListWidthKey,String(preferredFileListWidth));event.preventDefault();
});
function syntaxLine(line,format){
 if(format!=='JSON')return E(line);
 let out='',end=0;const tokens=/"(?:\\.|[^"\\])*"(?:\s*:)?|\b(?:true|false|null|-?\d+(?:\.\d+)?)\b/g;
 for(const match of line.matchAll(tokens)){
  out+=E(line.slice(end,match.index));const value=match[0];
  const kind=value.endsWith(':')?'key':value.startsWith('"')?'string':value==='null'?'null':'value';
  out+=`<span class="token-${kind}">${E(value)}</span>`;end=match.index+value.length;
 }
 return out+E(line.slice(end));
}
function csvPreview(text){
 const rows=[];let row=[],field='',quoted=false;
 for(let i=0;i<text.length;i++){
  const c=text[i];
  if(c==='"'){if(quoted&&text[i+1]==='"'){field+='"';i++;}else quoted=!quoted;}
  else if(c===','&&!quoted){row.push(field);field='';}
  else if(c==='\n'&&!quoted){row.push(field.replace(/\r$/,''));rows.push(row);row=[];field='';}
  else field+=c;
 }
 if(field.length||row.length){row.push(field.replace(/\r$/,''));rows.push(row);}
 if(quoted)return null; // Show raw text when the preview ends inside a quoted field.
 if(rows.length<2)return null;
 const [header,...body]=rows;
 return `<table class="csv-table"><thead><tr><th class="row-number">#</th>${header.map(x=>`<th>${E(x)}</th>`).join('')}</tr></thead><tbody>${body.map((r,i)=>`<tr><td class="row-number">${i+1}</td>${r.map(x=>`<td class="${/^-?\d+(\.\d+)?$/.test(x)?'numeric':''}">${E(x)}</td>`).join('')}</tr>`).join('')}</tbody></table>`;
}
function renderContext(item,detail){
 const host=$('#reader-context');if(!host||host.dataset.key!==item.key)return;
 const s=state.summary,owners=detail?.owners||[],data=detail?.data||{};
 const pids=owners.length?owners.map(o=>o.pid):[item.pid];
 const calls=(s.activity_preview||[]).filter(t=>pids.includes(t.pid));
 host.innerHTML=`<header class="context-header"><span>연결 정보</span><span class="context-mark">↗</span></header>
 <section class="context-section"><h3>현재 보유 참조</h3>${owners.length?owners.map(o=>`<button class="context-owner" data-open-view="processes" data-open-key="${o.pid}"><span class="process-symbol">P</span><span><strong>${E(o.process?.process_name||'이름 미확인')}</strong><small>PID ${o.pid} · FD ${E(o.fds?.join(', '))}</small></span><span class="context-arrow">↗</span></button>`).join(''):`<div class="context-loading"><span class="spinner"></span>자원 연결 확인 중</div>`}</section>
 <section class="context-section"><h3>보유 프로세스의 호출</h3>${calls.map(t=>`<button class="context-call" data-open-view="threads" data-open-key="${E(t.key)}"><span class="call-dot ${t.call?'verified':''}"></span><strong>${E(t.call||'미확정')}</strong><small>TID ${t.tid}</small><span class="context-arrow">↗</span></button>`).join('')||'<p class="data-empty">연결된 호출 없음</p>'}<p class="context-caption">수집 당시 상태</p></section>
 <section class="context-section"><h3>파일 관측값</h3><dl class="context-fields"><div><dt>크기</dt><dd>${bytes(item.file_bytes)}</dd></div><div><dt>확보</dt><dd>${bytes(item.recovered_bytes)}</dd></div><div><dt>파일 위치</dt><dd>${data.position==null?'—':bytes(data.position)}</dd></div><div><dt>디렉터리 삭제</dt><dd>${item.unlinked?'삭제 후 열림':'아니요'}</dd></div></dl></section>
 <section class="context-section source-section-compact"><h3>원본 위치</h3><code>${E(item.source_ref)}</code>${data.file_address?`<code>${E(data.file_address)}</code>`:''}</section>
 <button class="context-inspect" data-open-view="resources" data-open-key="${E(item.key)}">관측값 · 연결 · 원문 <span>→</span></button>`;
}
function hydrateContext(item){
 const cacheKey=state.job+':'+item.key;
 if(readerContextCache.has(cacheKey)){renderContext(item,readerContextCache.get(cacheKey));return;}
 renderContext(item,null);
 api(query('/api/detail',{view:'resources',key:item.key})).then(detail=>{
  readerContextCache.set(cacheKey,detail);renderContext(item,detail);
 }).catch(error=>{const host=$('#reader-context');if(host?.dataset.key===item.key)host.innerHTML=`<div class="context-section data-empty">연결을 읽지 못했습니다.<br>${E(error.message)}</div>`;});
}
function renderDock(){
 const host=$('#context-dock');if(!host)return;
 if(!state.dockPreferencesLoaded){state.dockCollapsed=localStorage.getItem(dockCollapsedKey)!=='false';state.dockPreferencesLoaded=true;}
 const s=state.summary,tab=state.dockTab||'threads';
 const tabs=[['threads','커널 호출',s.counts.threads],['processes','프로세스',s.counts.processes],['pending','전달 자원',s.counts.pending]];
 let table='';
 if(tab==='threads')table=`<thead><tr><th>TID</th><th>프로세스</th><th>현재 호출</th><th>경로 검증</th></tr></thead><tbody>${(s.activity_preview||[]).map(t=>`<tr data-open-view="threads" data-open-key="${E(t.key)}" data-key="${E(t.key)}"><td class="cell-link">${t.tid}</td><td>${E(s.processes.find(p=>p.pid===t.pid)?.name)}</td><td><span class="call-badge">${E(t.call||'미확정')}</span></td><td>${tag(t.status)}</td></tr>`).join('')}</tbody>`;
 else if(tab==='processes')table=`<thead><tr><th>호스트 PID</th><th>이름</th><th>부모 PID</th><th>FD</th><th>컨테이너 PID</th></tr></thead><tbody>${s.processes.map(p=>`<tr data-open-view="processes" data-open-key="${p.pid}" data-key="${p.pid}"><td class="cell-link">${p.pid}</td><td>${E(p.name)}</td><td>${p.parent}</td><td>${p.fds}</td><td>${p.container_pid}</td></tr>`).join('')}</tbody>`;
 else table=`<thead><tr><th>PID</th><th>이름</th><th>종류</th><th>수신 소켓 위치</th></tr></thead><tbody>${(s.pending_preview||[]).map(p=>`<tr data-open-view="pending" data-open-key="${E(p.key)}" data-key="${E(p.key)}"><td class="cell-link">${p.pid}</td><td>${E(s.processes.find(x=>x.pid===p.pid)?.name)}</td><td>${p.type==='scm_messages'?'UNIX 파일 전달':E(p.type)}</td><td class="mono">${E(p.address)}</td></tr>`).join('')}</tbody>`;
 host.classList.toggle('is-collapsed',Boolean(state.dockCollapsed));
 host.innerHTML=`<header class="dock-tabs" role="tablist">${tabs.map(([id,title,count])=>`<button role="tab" aria-selected="${tab===id}" class="${tab===id?'active':''}" data-dock="${id}">${title}<span>${count}</span></button>`).join('')}<button class="dock-expand" data-nav="${tab}">전체 보기 ↗</button><button class="dock-toggle" data-dock-collapse="true" aria-label="${state.dockCollapsed?'문맥 패널 펼치기':'문맥 패널 접기'}">${state.dockCollapsed?'⌃':'⌄'}</button></header><div class="dock-table"><table>${table}</table></div>`;
 applyContextDockHeight();
}
function renderOverview(){
 const s=state.summary,previews=s.body_previews||[],filter=state.formatFilter||'all';
 const visible=previews.map((item,index)=>({item,index})).filter(({item})=>filter==='all'||item.format===filter);
 if(!visible.some(x=>x.index===(state.readerIndex||0)))state.readerIndex=visible[0]?.index||0;
 const selected=state.readerIndex||0,item=visible.find(x=>x.index===selected)?.item;
 const filename=path=>(path||'이름 미확인').split('/').at(-1).replace(/^memfd:/,'');
 $('#view-content').innerHTML=`<div class="console-workbench">
 <div class="workbench-toolbar"><div class="evidence-heading"><span class="section-indicator"></span>복구 본문<span class="tab-count">${previews.length}</span></div><div class="format-tabs" aria-label="본문 형식 필터">${['all','JSON','CSV','LOG'].map(type=>`<button class="${filter===type?'active':''}" data-format="${type}">${type==='all'?'전체':type}<span>${type==='all'?previews.length:previews.filter(x=>x.format===type).length}</span></button>`).join('')}</div><div class="reader-tools"><button class="context-visibility ${state.readerContextOpen?'active':''}" data-toggle-context="true" aria-pressed="${state.readerContextOpen}">연결 정보</button><button class="reader-focus-toggle" data-toggle-focus="true">${state.readerFocused?'확대 끝내기':'본문 확대'}</button></div></div>
 ${item?`<div class="investigation-layout ${state.readerContextOpen?'context-open':''}"><div class="evidence-list"><div class="list-heading"><span>파일</span><span>${visible.length}개</span></div><div class="file-entries">${visible.map(({item:x,index})=>`<button class="evidence-entry ${index===selected?'active':''}" data-reader="${index}" title="${E(x.path)}">${fileGlyph(x.format)}<span class="entry-info"><strong>${readableFilename(x.path)}</strong><small>PID ${x.pid}<span>·</span>${bytes(x.file_bytes)}</small></span>${x.complete_file_bytes?'<span class="entry-status" title="관측 크기만큼 확보"></span>':''}</button>`).join('')}</div><button class="catalog-shortcut" data-nav="catalog">전체 파일 목록 <span>${N(s.catalog_count)} ↗</span></button></div>
 <div class="panel-resizer" role="separator" aria-orientation="vertical" aria-label="파일 목록과 본문 너비 조절" tabindex="0" title="좌우로 드래그 · 두 번 누르면 기본 너비"></div>
 <section class="evidence-pane" aria-label="복구 본문 탐색"><header class="editor-tab"><div>${fileGlyph(item.format)}<strong title="${E(item.path)}">${E(filename(item.path))}</strong><span class="editor-dot"></span></div><button class="editor-copy" data-copy-reader="${selected}" title="표시한 내용을 복사" aria-label="표시 내용 복사">복사</button></header><div class="editor-location"><span>${E(item.path)}</span><button data-open-view="resources" data-open-key="${E(item.key)}">FD ${E(item.fds.join(', '))} ↗</button></div><div class="source-code ${item.format==='CSV'?'csv-grid':''}" role="region" aria-label="${E(filename(item.path))} 복구 본문" tabindex="0">${(item.format==='CSV'&&csvPreview(item.text))||item.text.split('\n').map((line,i)=>`<div class="code-line"><span class="line-number">${i+1}</span><span class="code-text">${syntaxLine(line,item.format)}</span></div>`).join('')}</div><footer class="editor-status"><span class="${item.complete_file_bytes?'content-complete':'content-partial'}">● ${item.complete_file_bytes?'관측 크기만큼 확보':'부분 본문'}</span><span>${item.format} · 처음 ${bytes(item.preview_bytes)}</span><span>조각 해시 확인</span></footer></section>
 <div class="context-resizer" role="separator" aria-orientation="vertical" aria-label="본문과 연결 정보 너비 조절" tabindex="0" title="좌우로 드래그 · 두 번 누르면 기본 너비"></div>
 <aside id="reader-context" class="context-sidebar" data-key="${E(item.key)}" aria-label="선택 파일의 연결 정보"></aside></div>`:'<div class="empty-state">표시할 본문이 없습니다.</div>'}
 <div class="dock-resizer" role="separator" aria-orientation="horizontal" aria-label="본문과 문맥 패널 높이 조절" tabindex="0" title="위아래로 드래그 · 두 번 누르면 기본 높이"></div>
 <section id="context-dock" class="context-dock" aria-label="실행 문맥 탐색"></section></div>`;
 renderDock();setupFileListResize($('.investigation-layout'));setupContextDockResize();if(item)hydrateContext(item);
}
document.addEventListener('click',event=>{
 const button=event.target.closest('button');if(!button)return;
 if(button.dataset.reader!=null){state.readerIndex=Number(button.dataset.reader);renderOverview();}
 if(button.dataset.format){state.formatFilter=button.dataset.format;renderOverview();}
 if(button.dataset.dock){state.dockTab=button.dataset.dock;state.dockCollapsed=false;renderDock();rememberContextDock();}
 if(button.dataset.dockCollapse){state.dockCollapsed=!state.dockCollapsed;renderDock();rememberContextDock();}
 if(button.dataset.toggleContext){state.readerContextOpen=!state.readerContextOpen;const layout=$('.investigation-layout');layout?.classList.toggle('context-open',state.readerContextOpen);if(layout)syncPaneWidths(layout);button.classList.toggle('active',state.readerContextOpen);button.setAttribute('aria-pressed',String(state.readerContextOpen));}
 if(button.dataset.toggleFocus){state.readerFocused=!state.readerFocused;document.body.classList.toggle('reader-focused',state.readerFocused);button.textContent=state.readerFocused?'확대 끝내기':'본문 확대';}
 if(button.dataset.copyReader!=null){const item=state.summary.body_previews[Number(button.dataset.copyReader)];navigator.clipboard.writeText(item.text).then(()=>toast('표시 내용을 복사했습니다.')).catch(()=>toast('클립보드에 복사하지 못했습니다.'));}
});
