'use strict';
const attackState={job:null,pid:null,summary:null,detail:null,region:0,finding:0,request:0};
const attackPriority={high:'의심 근거',review:'추가 확인',information:'관계 관측',none:'검토한 범위',unknown:'근거 미확인'};
function attackTable(headers,rows){return `<div class="attack-table"><table><thead><tr>${headers.map(x=>`<th>${E(x)}</th>`).join('')}</tr></thead><tbody>${rows.join('')}</tbody></table></div>`;}
function attackPid(pid,text){return `<button class="attack-link" data-attack-pid="${pid}">${E(text||'PID '+pid)} ↗</button>`;}
function attackHex(hex,start,ranges){return ((hex||'').match(/../g)||[]).map((value,i)=>`${i&&i%8===0?'<br>':''}<span class="${ranges.some(r=>start+i>=r.start&&start+i<r.end)?'changed-byte':''}">${E(value)}</span>`).join(' ');}
function attackProgress(data){return data.status==='finished'?`${data.completed}/${data.total}개 분석 · 의심 프로세스 ${data.suspicious_count}개`:data.status==='failed'?data.error||'분석 중단':`${data.completed}/${data.total}개 분석 · ${data.stage}`;}
async function renderForensics(){
 clearTimeout(attackState.timer);
 const job=state.job,request=++attackState.request;
 if(attackState.job!==job)Object.assign(attackState,{job,pid:null,detail:null,region:0,finding:0,autoStarted:false,userSelected:false});
 const [collections,data]=await Promise.all([api('/api/collections'),api(query('/api/investigation'))]);
 if(state.view!=='forensic'||state.job!==job||request!==attackState.request)return;
 attackState.summary=data;
 const previousDetail=$('.attack-detail')?.scrollTop||0,previousList=$('.attack-process-list')?.scrollTop||0;
 if(!attackState.userSelected||!data.nodes.some(p=>p.pid===attackState.pid))attackState.pid=data.default_pid;
 $('#view-content').innerHTML=`<div class="attack-toolbar"><label>수집본 <select id="attack-collection" aria-label="공격 분석 수집본">${collections.collections.map(c=>`<option value="${E(c.id)}" ${c.id===job?'selected':''}>${E(c.label)}</option>`).join('')}</select></label><div class="attack-progress" role="status"><span class="${data.status==='running'?'spinner':''}"></span>${E(attackProgress(data))}</div>${data.status==='failed'?'<button class="button" data-attack-retry>분석 재시도</button>':''}<span class="attack-scope">선택 프로세스 전체</span></div><div class="attack-workspace"><aside class="attack-processes" aria-label="분석 프로세스"><div class="attack-rail-heading"><strong>프로세스</strong><span>${data.nodes.length}</span></div><div class="attack-process-list">${renderAttackNodes(data)}</div><div class="attack-legend"><span><i class="high"></i>의심 근거</span><span><i class="review"></i>추가 확인</span><span><i></i>관측·판단 보류</span></div></aside><div class="attack-divider" role="separator" aria-label="프로세스와 분석 내용 너비 조절" aria-orientation="vertical" tabindex="0" title="좌우로 드래그 · 두 번 누르면 기본 너비"></div><article class="attack-detail" aria-label="프로세스 공격 분석"><div class="loading">프로세스의 근거를 읽고 있습니다.</div></article></div>`;
 const width=Number(localStorage.getItem('kernel_attack_list_width'));resizeAttackList(width||300);
 if(attackState.pid)await loadAttackDetail(attackState.pid);else $('.attack-detail').innerHTML='<div class="empty-state">분석할 선택 프로세스가 없습니다.</div>';
 if($('.attack-detail'))$('.attack-detail').scrollTop=previousDetail;
 if($('.attack-process-list'))$('.attack-process-list').scrollTop=previousList;
 if(request!==attackState.request||job!==state.job||state.view!=='forensic')return;
 if(data.status==='not_run'&&!attackState.autoStarted){attackState.autoStarted=true;await startAttackAnalysis();return;}
 if(data.status==='running'||data.status==='not_run')attackState.timer=setTimeout(()=>renderForensics().catch(forensicError),1600);
}
function renderAttackNodes(data){
 const selected=new Set(data.nodes.map(n=>n.pid));
 return data.nodes.map(node=>`<button class="attack-process ${E(node.priority)} ${node.pid===attackState.pid?'selected':''}" data-attack-pid="${node.pid}" aria-pressed="${node.pid===attackState.pid}"><span class="attack-node-top"><span class="attack-node-icon">${node.injection_target?'↳':'◻'}</span><strong>${E(node.name)}</strong><span class="attack-node-status">${E(attackPriority[node.priority])}</span></span><span class="attack-node-pid">PID ${node.pid}${selected.has(node.parent)?`<span>부모 ${node.parent}</span>`:''}</span><span class="attack-node-finding">${E(node.headline)}</span>${node.findings.length>1?`<span class="attack-node-count">근거 ${node.findings.length}개</span>`:''}</button>`).join('');
}
async function startAttackAnalysis(){
 const job=state.job,started=await api('/api/investigation',{method:'POST',headers:{['Content-Type']:'application/json'},body:JSON.stringify({job})});
 if(state.job!==job||state.view!=='forensic')return;
 if(started.status==='waiting')attackState.autoStarted=false;
 clearTimeout(attackState.timer);attackState.timer=setTimeout(()=>renderForensics().catch(forensicError),350);
}
function forensicError(error){if(state.view==='forensic')$('#view-content').innerHTML=`<div class="empty-state"><strong>공격 분석을 표시하지 못했습니다.</strong><p>${E(error.message)}</p><button class="button" data-attack-reload>다시 읽기</button></div>`;}
async function loadAttackDetail(pid){
 const job=state.job;attackState.pid=pid;
 const detail=await api(query('/api/investigation',{pid}));
 if(state.job!==job||state.view!=='forensic'||attackState.pid!==pid)return;
 attackState.detail=detail;
 document.querySelectorAll('.attack-process').forEach(b=>{b.classList.toggle('selected',Number(b.dataset.attackPid)===pid);b.setAttribute('aria-pressed',String(Number(b.dataset.attackPid)===pid));});
 const node=detail.process,findings=node.findings;
 attackState.finding=Math.min(attackState.finding,Math.max(0,findings.length-1));
 const finding=findings[attackState.finding],callouts=Object.entries(detail.raw?.checks||{}).filter(([,c])=>c.status==='failed'||c.data?.error_count).map(([kind,c])=>`${{code:'실행 페이지',memfd:'메모리 파일 참조',isolation:'경계',peek:'프로세스 내부 확인'}[kind]||kind}: ${c.status==='failed'?'검사 실패':N(c.data.error_count)+'개 읽기·누락 문제'}`);
 const article=$('.attack-detail'),scrollTop=article.scrollTop;
 article.innerHTML=`<header class="attack-detail-header"><div class="attack-detail-kicker"><span class="attack-severity ${E(node.priority)}">${E(attackPriority[node.priority])}</span><span>PID ${pid}${node.container_pid!=null?' · 컨테이너 PID '+node.container_pid:''}</span><button class="attack-link" data-attack-raw>분석 원문 ↗</button></div><h2>${E(node.headline)}</h2><div class="attack-subject"><strong>${E(node.name)}</strong>${node.parent?`<span>부모 PID ${node.parent}</span>`:''}<button class="attack-link" data-open-view="processes" data-open-key="${pid}">프로세스 상세 ↗</button></div></header>${findings.length>1?`<div class="attack-findings" aria-label="관측 근거 선택">${findings.map((f,i)=>`<button data-attack-finding="${i}" class="${i===attackState.finding?'active':''}">${E(f.title)}</button>`).join('')}</div>`:''}<div class="attack-detail-body">${finding?renderAttackFinding(finding,node):renderAttackEmpty(node,detail)}${renderProcessPeek(node.process_peek)}${callouts.length?`<details class="attack-coverage"><summary>일부 근거를 읽지 못했습니다 · ${callouts.length}종</summary><p>${E(callouts.join(' / '))}</p><button class="attack-link" data-attack-raw>오류와 검사 범위 보기 ↗</button></details>`:''}</div>`;
 article.scrollTop=scrollTop;
}
function formatPreviewBytes(hex){
 const raw=Uint8Array.from((hex||'').match(/../g)||[],x=>parseInt(x,16));
 if(!raw.length)return '';
 const printable=raw.every(b=>b===9||b===10||b===13||(b>=32&&b<=126));
 return printable?new TextDecoder().decode(raw):`HEX: ${hex}`;
}
function renderAttackFinding(finding,node){
 if(finding.kind==='memfd_code'||finding.kind==='memfd_code_relation')return renderMemfdFinding(finding,node);
 if(finding.kind==='code_change')return renderAttackCode(finding,node);
 if(finding.kind==='process_memory_access'){
  const ref=finding.reference;
  return `<p class="attack-lead">${E(finding.summary)}</p><div class="attack-connection"><div><small>현재 선택</small><strong>${E(node.name)}</strong><span>PID ${node.pid}</span></div><span class="attack-connection-arrow">FD ${ref.fd} →</span><div><small>코드 차이가 있는 대상</small>${attackPid(finding.target_pid,attackState.summary.nodes.find(n=>n.pid===finding.target_pid)?.name)}<span>PID ${finding.target_pid}</span></div></div><section class="attack-section"><h3>대상 메모리로 이어지는 커널 근거</h3>${attackMemoryReference(ref)}</section><p class="attack-limit">${E(finding.unconfirmed)}</p>`;
 }
 if(finding.kind==='host_boundary')return `<p class="attack-lead">${E(finding.summary)}</p><section class="attack-section"><h3>호스트 파일·폴더에 연결된 참조</h3>${attackTable(['접근 경로','현재 참조','파일·마운트 위치'],finding.references.map(ref=>`<tr><td class="mono">${E(ref.path)}</td><td>${ref.reference==='fd'?'열린 FD '+ref.fd:ref.reference==='pwd'?'작업 폴더':'루트 폴더'}</td><td class="mono">${E(ref.file_address||ref.vfsmount_address)}<small>${E(ref.mount_namespace?.inum?'namespace '+ref.mount_namespace.inum:'')}</small></td></tr>`))}</section><p class="attack-limit">${E(finding.unconfirmed)}</p>`;
 if(finding.kind==='shared_memory')return `<p class="attack-lead">${E(finding.summary)}</p>${finding.objects.map(obj=>`<section class="attack-section"><h3>${E(obj.path)}</h3><div class="attack-metadata"><span>관측 크기 <b>${E(bytes(obj.file_size))}</b></span><span>매핑 프로세스 <b>${N(obj.sharing_processes_count)}</b></span></div>${attackTable(['연결된 프로세스','메모리 구간 / 권한','열린 FD'],(obj.peers||[]).map(peer=>`<tr><td>${attackState.summary.nodes.some(p=>p.pid===peer.pid)?attackPid(peer.pid,peer.comm):E(peer.comm)}<small>PID ${peer.pid}</small></td><td class="mono">${E(peer.vma_range)}<small>${E(peer.permissions.join(' / '))}</small></td><td>${peer.open_fds.length?E(peer.open_fds.join(', ')):peer.fd_index_complete_for_process?'관측 없음':'미확인'}</td></tr>`))}${obj.cache_preview?.status==='collected'?`<div class="attack-preview-label">메모리 파일의 현재 캐시 · ${obj.cache_preview.length} B</div><pre class="attack-text-preview">${E(formatPreviewBytes(obj.cache_preview.data_hex))}</pre>`:''}</section>`).join('')}<p class="attack-limit">${E(finding.unconfirmed)}</p>`;
 if(finding.kind==='anon_exec_code')return `<p class="attack-lead">${E(finding.summary)}</p><section class="attack-section"><h3>익명 실행 메모리 구간</h3>${attackTable(['가상 주소 구간','권한','상주 페이지','첫 페이지 미리보기'],(finding.regions||[]).map(r=>`<tr><td class="mono">${E(r.vma_start)} – ${E(r.vma_end)}</td><td class="mono">${E(r.permissions||'r-x')}${r.is_rwx?' <strong>(RWX)</strong>':''}</td><td>${N(r.present_pages)} / ${N(r.total_pages)}</td><td class="mono">${E((r.first_present_page_preview?.preview_hex||'').slice(0,32)||'미수집')}</td></tr>`))}</section><p class="attack-limit">${E(finding.unconfirmed)}</p>`;
 if(finding.kind==='execution_hijack')return `<p class="attack-lead">${E(finding.summary)}</p><section class="attack-section"><h3>관측된 실행·로더 이상 징후</h3>${attackTable(['유형','내용'],(finding.observations||[]).map(o=>`<tr><td class="mono">${E(o.kind)}</td><td>${E(o.summary)}</td></tr>`))}</section><p class="attack-limit">${E(finding.unconfirmed)}</p>`;
 return `<p class="attack-lead">${E(finding.summary)}</p><p class="attack-limit">권한과 페이지 사본만으로 코드 변경을 확정하지 않습니다. 비교 결과와 미수집 영역은 분석 원문에서 확인할 수 있습니다.</p><button class="button" data-attack-raw>해당 프로세스의 분석 원문 보기</button>`;
}
function renderProcessPeek(peek){
 if(!peek||!peek.available)return '';
 const id=peek.execution_identity||{},creds=peek.credentials||{},threads=peek.thread_peeks||[],core=peek.core_attachment;
 const exePath=id.exe_file?.path||id.exe_file?.file_path||'미확인';
 const cmdStr=id.cmdline?.cmdline||(Array.isArray(id.cmdline?.argv)?id.cmdline.argv.join(' '):'')||(Array.isArray(id.cmdline?.arguments)?id.cmdline.arguments.join(' '):'');
 const cmdSrc=id.cmdline?.source||'kernel_dump';
 const env=id.environment||{},hijackVars=Object.entries(env.hijack_and_loader_vars||{}),ctxVars=Object.entries(env.context_vars||{});
 const obs=id.identity_observations||[];
 const capList=(creds.notable_effective_capabilities||[]).join(', ')||(creds.cap_effective_hex||'미확인');
 const seccomp=creds.seccomp?`${creds.seccomp.mode_name} (모드 ${creds.seccomp.mode}${creds.seccomp.filter_count!=null?', 필터 '+creds.seccomp.filter_count+'개':''})`:'미확인';
 return `<details class="attack-kernel-proof" open><summary>커널 포인터 기반 프로세스 내부 확인 (비런타임 메모리 검사)</summary><div class="attack-metadata"><span>실행 파일 (mm.exe_file) <b class="mono">${E(exePath)}${id.exe_file?.unlinked?' (삭제됨)':''}</b></span><span>프로세스명 (comm) <b class="mono">${E(id.comm||'')}</b></span>${core?.source==='poddump_core'?`<span>보조 메모리 출처 <b class="mono">PodDump Core (${E(core.core_path?.split(/[\\/]/).pop()||'')})</b></span>`:''}</div>${obs.length?`<div class="attack-evidence-chain">${obs.map(o=>`<div><span>${E(o.kind)}</span><strong>${E(o.summary)}</strong></div>`).join('')}</div>`:''}<dl class="attack-key-values"><div><dt>명령줄 (mm.arg_start..end)</dt><dd class="mono">${E(cmdStr||'미수집 (유저 페이지 미포함)')} <small>[출처: ${E(cmdSrc)}]</small></dd></div>${id.execfn?.text?`<div><dt>초기 실행 경로 (AT_EXECFN)</dt><dd class="mono">${E(id.execfn.text)} <small>[출처: ${E(id.execfn.source||'')}]</small></dd></div>`:''}${id.auxv?.entry_vma?`<div><dt>진입점 (AT_ENTRY)</dt><dd class="mono">${E(id.auxv.entries?.AT_ENTRY||'')} → ${E(id.auxv.entry_vma.file_path||'')} (${E(id.auxv.entry_vma.permissions||'')})</dd></div>`:''}<div><dt>권한 및 Seccomp</dt><dd class="mono">UID ${creds.uid??'-'} / EUID ${creds.euid??'-'} · 주요 권한: ${E(capList)} · Seccomp: ${E(seccomp)}</dd></div>${hijackVars.length?`<div><dt>로더·주입 관련 환경변수</dt><dd class="mono">${hijackVars.map(([k,v])=>`${E(k)}=${E(v)}`).join(' · ')}</dd></div>`:''}${ctxVars.length?`<div><dt>주요 실행 환경변수 (${N(env.total_parsed_count||ctxVars.length)}개 중 일부${env.masked_secret_keys?.length?', 비밀값 '+env.masked_secret_keys.length+'개 마스킹':''})</dt><dd class="mono">${ctxVars.slice(0,8).map(([k,v])=>`${E(k)}=${E(v)}`).join(' · ')}</dd></div>`:''}</dl>${threads.length?`<div class="attack-preview-label">스레드 사용자 문맥 및 스택 복귀 주소 후보 (${threads.length}개 스레드)</div>${attackTable(['TID / 호출','저장된 사용자 RIP (코드 위치)','사용자 스택 상단 복귀 주소 후보 (RSP 기준)','시스템 콜 버퍼·경로 확인'],threads.slice(0,8).map(t=>`<tr><td class="mono">TID ${t.tid}<small>${E(t.syscall_name||t.syscall_status||'')}</small></td><td class="mono">${E(t.ip_peek?.saved_user_ip||'-')}<small>${E(t.ip_peek?.vma?.file_path||'')}${t.ip_peek?.preceded_by_syscall_insn?' · 직전 syscall(0f05) 확인':''}</small></td><td class="mono">${(t.stack_peek?.return_address_candidates||[]).slice(0,3).map(c=>`${E(c.stack_offset)}: ${E(c.target_address)} (${E(c.file_path?.split('/').pop()||'')})`).join('<br>')||'관측 없음'}</td><td class="mono">${(t.syscall_peeks||[]).slice(0,2).map(sp=>`${E(sp.argument)}: ${E(sp.text||sp.preview_text_utf8||(sp.preview_hex||'').slice(0,32)||'미수집')}`).join('<br>')||'-'}</td></tr>`))}`:''}</details>`;
}
function attackMemoryReference(ref){return `<dl class="attack-key-values"><div><dt>열린 메모리 파일</dt><dd class="mono">${E(ref.path)} · FD ${ref.fd} · ${ref.writable?'쓰기 가능':'읽기'}</dd></div><div><dt>파일 처리 함수</dt><dd class="mono">${E(ref.operations_symbol)}<small>${E(ref.operations_address)}</small></dd></div><div><dt>가리키는 주소 공간</dt><dd class="mono">${E(ref.target_mm_address)}</dd></div><div><dt>연결 확인</dt><dd>열린 파일의 private_data 값과 대상 프로세스의 mm 주소가 같습니다.</dd></div></dl>`;}
function renderAttackCode(finding,node){
 const pages=finding.regions;attackState.region=Math.min(attackState.region,Math.max(0,pages.length-1));
 const page=pages[attackState.region],c=page.comparison,ranges=c.changed_ranges||[],context=page.byte_context;
 return `<p class="attack-lead">${E(finding.summary)}</p>${finding.sources?.length?`<div class="attack-evidence-chain">${finding.sources.map(ref=>`<div><span>메모리 접근</span>${attackPid(ref.source,attackState.summary.nodes.find(p=>p.pid===ref.source)?.name)}<span>FD ${ref.fd} → 이 프로세스 · 쓰기 가능</span></div>`).join('')}</div>`:''}<section class="attack-section"><div class="attack-section-heading"><h3>변경이 관측된 실행 영역</h3><span>${N(finding.region_count)}개 페이지 · ${N(finding.changed_bytes)} B 차이</span></div>${pages.length>1?`<label class="attack-region-select">메모리 페이지 <select id="attack-region" aria-label="변경 페이지">${pages.map((p,i)=>`<option value="${i}" ${i===attackState.region?'selected':''}>${E(p.virtual_address)} · ${p.comparison.changed_bytes} B</option>`).join('')}</select></label>`:''}<div class="attack-region-location"><strong class="mono">${E(page.virtual_address)} <span>– ${E(page.virtual_end)}</span></strong><span class="attack-permissions">${E(page.permissions||'권한 미확인')}</span></div><div class="attack-page-map" aria-label="4096 바이트 페이지의 변경 위치">${ranges.map(r=>`<i style="left:${r.start/4096*100}%;width:max(3px,${(r.end-r.start)/4096*100}%)" title="+${r.start} · ${r.end-r.start} B 차이"></i>`).join('')}</div><div class="attack-page-axis"><span>페이지 시작</span><span>4 KiB</span></div><div class="attack-metadata"><span>연결 파일 <b class="mono">${E(page.file_path)}</b></span><span>파일 내 위치 <b class="mono">${E(page.offset_in_file)}</b></span></div>${attackTable(['차이가 있는 가상 주소','파일 캐시','프로세스 메모리','크기'],ranges.slice(0,32).map(r=>`<tr><td class="mono">${E(r.virtual_start)}</td><td class="mono attack-before">${E(r.cache_hex)}</td><td class="mono attack-after">${E(r.memory_hex)}</td><td>${r.end-r.start} B</td></tr>`))}${c.omitted_changed_ranges||ranges.length>32?'<p class="attack-limit">일부 변경 구간을 표시합니다. 전체 수와 생략된 범위는 분석 원문에 남아 있습니다.</p>':''}<div class="attack-hex-pair"><div><h4>비교 기준 · 수집된 파일 캐시</h4><pre>${context&&!context.error?attackHex(context.before_hex,context.offset,ranges):E(context?.error||'해당 구간을 읽지 못했습니다.')}</pre></div><div><h4>현재 프로세스 메모리</h4><pre>${context&&!context.error?attackHex(context.after_hex,context.offset,ranges):E(context?.error||'해당 구간을 읽지 못했습니다.')}</pre></div></div><p class="attack-byte-caption">붉은 바이트가 서로 다른 부분입니다. 기준은 같은 덤프의 파일 캐시이며, 변경 전 원본을 확보한 것은 아닙니다.</p></section>${finding.sources?.length?`<details class="attack-kernel-proof"><summary>다른 프로세스의 접근과 이 영역을 연결한 근거</summary>${finding.sources.map(attackMemoryReference).join('')}</details>`:''}<p class="attack-limit">${E(finding.unconfirmed)}</p>`;
}
function renderAttackEmpty(node,detail){
 if(node.status==='failed')return `<div class="attack-no-finding"><h3>이 프로세스의 분석을 완료하지 못했습니다.</h3><p>${E(detail.raw?.error||detail.error||'분석 원문에서 실패 원인을 확인해 주세요.')}</p><button class="button" data-attack-raw>실패 기록 보기</button></div>`;
 if(node.status==='not_run'||node.status==='running')return `<div class="attack-no-finding"><span class="spinner"></span><h3>프로세스의 흔적을 분석하고 있습니다.</h3><p>${E(detail.stage)}</p></div>`;
 return `<div class="attack-no-finding"><h3>${node.code_same_pages?'별도 코드 사본이 있지만 바이트는 같습니다.':node.partial?'확보한 근거만으로 의심 행위를 정하지 못했습니다.':'검토한 범위에서 추가 의심 근거가 관측되지 않았습니다.'}</h3><p>${node.code_same_pages?`${node.code_same_pages}개 후보 페이지에서 파일 캐시와 비교한 바이트 차이는 0 B입니다.`:'실행 페이지의 차이, 다른 프로세스 메모리 접근, 호스트 파일 참조를 함께 확인합니다.'}</p><button class="button" data-attack-raw>범위·누락·관측값 보기</button></div>`;
}
function showAttackRaw(){
 const detail=attackState.detail;if(!detail)return;
 $('#inspector').classList.remove('hidden');$('#detail-type').textContent='공격 분석 근거';$('#detail-title').textContent=detail.process.name+' · PID '+detail.process.pid;
 $('#detail-tabs').innerHTML='<span class="attack-raw-label">분석 원문 · 주소 연결 · 수집 범위</span>';
 $('#detail-content').innerHTML=tree({checks:detail.raw,process_memory_access:detail.edges,memfd_code:detail.context?.memfd_code,findings:detail.process.findings,process_peek:detail.process.process_peek});
}
function resizeAttackList(width){const layout=$('.attack-workspace');if(!layout)return;const w=Math.max(230,Math.min(width,layout.clientWidth-390));layout.style.setProperty('--attack-list-width',w+'px');const handle=layout.querySelector('.attack-divider');handle.setAttribute('aria-valuenow',Math.round(w));handle.setAttribute('aria-valuemin',230);handle.setAttribute('aria-valuemax',Math.max(230,layout.clientWidth-390));return w;}
document.addEventListener('click',async event=>{
 const button=event.target.closest('button');if(!button)return;
 try{
  if(button.dataset.attackPid!=null){attackState.userSelected=true;attackState.memfdFunction=0;attackState.region=0;attackState.finding=0;await loadAttackDetail(Number(button.dataset.attackPid));}
  if(button.dataset.attackFinding!=null){attackState.finding=Number(button.dataset.attackFinding);attackState.region=0;await loadAttackDetail(attackState.pid);}
  if(button.hasAttribute('data-attack-raw'))showAttackRaw();
  if(button.hasAttribute('data-attack-retry')){button.disabled=true;await startAttackAnalysis();}
  if(button.hasAttribute('data-attack-reload'))await renderForensics();
 }catch(error){toast(error.message);}
});
document.addEventListener('change',async event=>{
 try{
  if(event.target.id==='attack-collection'){$('#inspector').classList.add('hidden');await loadJob(event.target.value);}
  if(event.target.id==='attack-region'){attackState.region=Number(event.target.value);await loadAttackDetail(attackState.pid);}
 }catch(error){forensicError(error);}
});
document.addEventListener('pointerdown',event=>{
 const divider=event.target.closest('.attack-divider');if(!divider||event.button!==0)return;
 event.preventDefault();const layout=divider.parentElement,initial=layout.querySelector('.attack-processes').getBoundingClientRect().width,start=event.clientX;
 divider.setPointerCapture(event.pointerId);divider.classList.add('dragging');
 const move=e=>resizeAttackList(initial+e.clientX-start);
 const end=()=>{divider.classList.remove('dragging');localStorage.setItem('kernel_attack_list_width',layout.querySelector('.attack-processes').getBoundingClientRect().width);divider.removeEventListener('pointermove',move);divider.removeEventListener('pointerup',end);divider.removeEventListener('pointercancel',end);};
 divider.addEventListener('pointermove',move);divider.addEventListener('pointerup',end);divider.addEventListener('pointercancel',end);
});
document.addEventListener('dblclick',event=>{if(event.target.closest('.attack-divider')){resizeAttackList(300);localStorage.removeItem('kernel_attack_list_width');}});
document.addEventListener('keydown',event=>{if(event.target.matches('.attack-divider')&&['ArrowLeft','ArrowRight','Home'].includes(event.key)){event.preventDefault();const width=event.key==='Home'?300:$('.attack-processes').getBoundingClientRect().width+(event.key==='ArrowLeft'?-20:20);localStorage.setItem('kernel_attack_list_width',resizeAttackList(width));}});
