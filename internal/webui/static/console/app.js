'use strict';
const $ = (s, parent = document) => parent.querySelector(s);
const $$ = (s, parent = document) => [...parent.querySelectorAll(s)];
const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const paths = {
 overview:'<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>',
 nodes:'<rect x="3" y="3" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><path d="M7 6.5h.01M7 17.5h.01M12 6.5h5M12 17.5h5"/>',
 proxies:'<path d="M4 7h16m-4-4 4 4-4 4M20 17H4m4-4-4 4 4 4"/>',
 certificates:'<rect x="5" y="10" width="14" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3m-4 5v2"/>',
 audit:'<path d="M8 3H5v18h14V3h-3M8 3h8v4H8zM8 12h8M8 16h5"/>',
 network:'<circle cx="12" cy="5" r="3"/><circle cx="5" cy="19" r="3"/><circle cx="19" cy="19" r="3"/><path d="M12 8v5M5 16v-3h14v3"/>',
 globe:'<circle cx="12" cy="12" r="9"/><ellipse cx="12" cy="12" rx="4" ry="9"/><path d="M3 12h18"/>',
 info:'<circle cx="12" cy="12" r="9"/><path d="M12 11v6m0-10h.01"/>',
 chart:'<path d="M4 3v18h17M8 16v-4m5 4V8m5 8V5"/>',
};
const icon = name => `<svg viewBox="0 0 24 24" aria-hidden="true">${paths[name] || paths.overview}</svg>`;
paths.operations='<path d="m4 6 6 6-6 6m9 0h7"/>';
paths.peers=paths.network;
paths.services=paths.network;
paths.system='<path d="M3 7h18M3 17h18M8 3v8m8 2v8"/>';
const pages = {
 overview:['概览','概览','OVERVIEW',''],
 certificates:['域名与证书','域名与证书','CERTIFICATES',''],
 audit:['日志管理','日志管理','LOGS',''],
 proxies:['反向代理','反向代理','REVERSE PROXY',''],
 nodes:['节点管理','节点管理','NODES',''],
 services:['节点服务','节点服务','SERVICES',''],
 operations:['远程服务','远程服务','REMOTE',''],
 system:['系统管理','系统管理','SYSTEM',''],
};
function routePage(hash){return ({cluster:'overview',peers:'services',ingresses:'proxies'}[hash] || (pages[hash]?hash:'overview'));}
const onlinePeers=()=>state.nodes.filter(n=>n.online&&n.id!==state.local_node?.id);
let state = {nodes:[],rules:[],certificates:[],events:[],probes:{},requests:0};
let csrf = '', page = 'overview', loaded = false, toastTimer, refreshBusy = false;
function toast(message, error = false) {
 const el = $('#toast'); el.textContent = message; el.classList.toggle('error', error); el.hidden = false;
 clearTimeout(toastTimer); toastTimer = setTimeout(() => el.hidden = true, 4500);
}
async function api(path, options = {}) {
 const method = options.method || 'GET';
 const response = await fetch('/api' + path, {credentials:'same-origin', ...options,
  headers:{'Content-Type':'application/json', ...(method !== 'GET' ? {'X-CSRF-Token':csrf} : {}), ...options.headers}});
 const data = await response.json();
 if (!response.ok) {
  if (response.status === 401 && path !== '/login') showLogin();
  throw new Error(data.error || '请求失败，请重试');
 }
 return data;
}
function showLogin() { certificateAssets.unmount();renderedPage=''; PerformanceDashboard.unmount();SystemManagement.unmount();NodeServices.unmount(); ClusterView.unmount(); RemoteOperations.unmount(); $('#app').hidden = true; $('#login').hidden = false; loaded = false; }
function showApp() { $('#login').hidden = true; $('#app').hidden = false; }
const badge = (text, type = '') => `<span class="pill ${type}">${esc(text)}</span>`;
function date(value) { if (!value || value.startsWith('0001')) return '尚未连接'; return new Date(value).toLocaleString('zh-CN',{hour12:false}); }
function empty(kind, title, text, button = '') { return `<div class="empty"><div class="empty-icon">${icon(kind)}</div><h3>${esc(title)}</h3><p>${esc(text)}</p>${button}</div>`; }
function actionButton(text, action, id = '', cls = 'text-button') { return `<button class="${cls}" data-action="${action}" data-id="${esc(id)}">${esc(text)}</button>`; }
function probeFor(b, rule) { return state.probes[`${b.node_id}|${b.target}|${rule.health_path}|${rule.preserve_host ? (rule.domains[0] || "") : ""}`]; }
function backendHealthy(b, rule) { return state.nodes.some(n => n.id === b.node_id && n.online) && probeFor(b, rule)?.healthy; }
function ipEntryURL(rule) {
 const host=state.public_ip?.includes(':') ? `[${state.public_ip}]` : state.public_ip;
 return rule.ip_port ? `https://${host}:${rule.ip_port}/` : '';
}
function entryHTML(rule) {
 const host=state.public_ip?.includes(':') ? `[${state.public_ip}]` : state.public_ip;
 return rule.domains.map(esc).concat(rule.ip_default ? [`<a href="https://${esc(host)}/" target="_blank" rel="noopener">https://${esc(host)}/</a>`] : []).concat(rule.ip_port ? [`<a href="${esc(ipEntryURL(rule))}" target="_blank" rel="noopener">${esc(ipEntryURL(rule))}</a>`] : []).join('<br>');
}
function renderNav() {
 $('#nav').innerHTML = Object.entries(pages).map(([key, p]) => `<a href="#${key}" class="${page === key ? 'active' : ''}">${icon(key)}<span>${p[0]}</span>${key === 'nodes' ? `<span class="nav-count">${onlinePeers().length}</span>` : ''}</a>`).join('');
}
const certificateAssets=CertificateControl.create({admin:true});
let renderedPage='';
function render() {
 const p=pages[page];renderNav();
 $('#breadcrumb-title').textContent=p[0];$('#page-title').textContent=p[1];$('#page-eyebrow').textContent=p[2];$('#page-description').hidden=true;
 $('#gateway-address').textContent=state.local_node?.name||state.public_ip||'';
 $('#page-actions').innerHTML=page==='certificates'?actionButton('申请证书','new-cert','','button primary'):page==='nodes'?actionButton('添加节点','new-invite','','button primary'):'';
 if(renderedPage!==page){certificateAssets.unmount();PerformanceDashboard.unmount();SystemManagement.unmount();NodeServices.unmount();NodeIngress.unmount();ClusterView.unmount();RemoteOperations.unmount();$('#content').replaceChildren();renderedPage=page;}
 if(page==='proxies'){NodeIngress.mount($('#content'),[{id:'',name:(state.local_node?.name||'本节点')+' · 本机',online:true},...onlinePeers()],(path,opts)=>api(path.startsWith('/managed/')||path==='/peers'?path:'/local'+path,opts),{standard:()=>document.dispatchEvent(new CustomEvent('omnilink-standard-proxy')),rows:()=>state.rules.map(r=>`<tr><td>${esc(r.name)}</td><td>${entryHTML(r)}<div class="cell-sub">80 / 443${r.ip_port?' · '+r.ip_port:''}</div></td><td>${r.backends.length} 个后端 · ${r.algorithm==='least_conn'?'最少连接':'加权轮询'}</td><td>${badge(r.enabled?'启用':'停用',r.enabled?'good':'')}</td><td>${actionButton('编辑','edit-proxy',r.id)}${actionButton(r.enabled?'停用':'启用','toggle-proxy',r.id)}${actionButton('删除','delete-proxy',r.id,'text-button danger')}</td></tr>`).join('')});return;}
 if(page==='services'){NodeServices.mount($('#content'),state,api);return;}
 if(page==='operations'){RemoteOperations.mount($('#content'),onlinePeers(),api,csrf);return;}
 if(page==='overview'){PerformanceDashboard.mount($('#content'),state,api);return;}
 if(page==='system'){SystemManagement.mount($('#content'),api);return;}
 if(page==='certificates'){if(!$('#certificate-assets'))$('#content').innerHTML='<div id="certificate-assets"></div><div id="certificate-legacy"></div>';certificateAssets.mount($('#certificate-assets'),api,state.nodes);const old=$('#certificate-legacy');const opened=[...old.querySelectorAll('details[open][id]')].map(x=>x.id);old.innerHTML=certificatesPage();opened.forEach(id=>{const e=document.getElementById(id);if(e)e.open=true});return;}
 // Keep active filters and disclosure state during background refreshes.
 if(page==='audit'&&document.activeElement?.id==='log-search')return;
 const search=$('#log-search')?.value||'';
 const openDetails=[...$('#content').querySelectorAll('details[open][id]')].map(d=>d.id);
 $('#content').innerHTML=({nodes:nodesPage,proxies:proxiesPage,certificates:certificatesPage,audit:auditPage}[page])();
 for(const id of openDetails){const d=document.getElementById(id);if(d)d.open=true;}
 if(page==='audit'){$('#log-search').value=search;filterLogs();}
}
function nodesPage(){const nodes=onlinePeers();return `<section class="card"><div class="card-heading"><h2>在线节点 <span class="pill outline">${nodes.length}</span></h2><span class="live-label"><i></i>实时</span></div>${nodes.length?`<div class="node-grid">${nodes.map(n=>`<button class="node-tile" data-action="node" data-id="${esc(n.id)}"><span class="node-tile-top"><span class="node-box">${icon('nodes')}</span><span class="pill good">在线</span></span><strong>${esc(n.name)}</strong><span class="mono">${esc(n.address?.replace('http://','')||n.id)}</span><span class="node-tile-bottom">${esc(n.connection||'WireGuard')}<span aria-hidden="true">↗</span></span></button>`).join('')}</div>`:empty('nodes','暂无在线节点','',actionButton('添加节点','new-invite','','button secondary small'))}</section>`;}
document.addEventListener('omnilink-standard-proxy',()=>{const b=document.createElement('button');b.dataset.action='new-proxy';b.hidden=true;document.body.append(b);b.click();b.remove();});
function proxiesPage() {
 const body = state.rules.length ? `<div class="table-wrap"><table><thead><tr><th>规则 / 访问入口</th><th>状态</th><th>负载均衡</th><th>后端</th><th>操作</th></tr></thead><tbody>${state.rules.map(r => {
  const healthy = r.backends.filter(b => backendHealthy(b,r)).length;
  return `<tr><td><div class="cell-title">${esc(r.name)}</div><div class="cell-sub">${entryHTML(r)}</div></td><td>${!r.enabled ? badge('已停用') : badge(healthy ? '运行中' : '待就绪',healthy ? 'good' : 'warn')}</td><td><span class="cell-title">${r.algorithm === 'least_conn' ? '最少连接' : '加权轮询'}</span><div class="cell-sub">${r.https_redirect ? 'HTTPS 跳转' : 'HTTP / HTTPS'}</div></td><td><div class="cell-title">${healthy} / ${r.backends.length} 健康</div><div class="backend-summary">${r.backends.map(b => `${esc(state.nodes.find(n => n.id === b.node_id)?.name || b.node_id)} · ${esc(b.target)}`).join('<br>')}</div></td><td><div class="row-actions">${actionButton('编辑','edit-proxy',r.id)}${actionButton(r.enabled ? '停用' : '启用','toggle-proxy',r.id)}${actionButton('删除','delete-proxy',r.id,'text-button danger')}</div></td></tr>`;
 }).join('')}</tbody></table></div>` : empty('proxies','暂无代理','',actionButton('新建反向代理','new-proxy','','button secondary small'));
 return `${state.tls_error?'<p class="form-error">'+esc(state.tls_error)+'</p>':''}<section class="card"><div class="card-heading"><h2>代理规则 <span class="field-help">${state.rules.length}</span></h2>${badge('HTTP · HTTPS · WebSocket','outline')}</div>${body}</section>`;
}
function certificatesPage() {
 const statuses = {remote:['所属节点','outline'],issuing:['签发中','warn'],waiting_dns:['等待 TXT','warn'],issued:['已签发','good'],failed:['失败','bad'],interrupted:['已中断','warn']};
 const methods = {http01:'HTTP-01',dns_manual:'DNS-01 · 手动 TXT',dns_api:'DNS-01 · API'};
 const providers = state.dns_providers || [];
 return `<div class="capability-strip"><span class="pill good">HTTP-01</span><span class="pill good">DNS-01</span></div>
 <details class="card compact-disclosure" id="dns-providers"><summary>DNS API <span class="pill outline">自动续期</span></summary><div class="card-heading"><h2>自动续期</h2>${actionButton('配置 API','configure-dns','','button secondary small')}</div>${providers.length ? `<div class="card-body">${providers.map(p=>`<div class="hint-line">${icon('certificates')}<span><strong>${esc(p.zone)}</strong> ${badge('已配置','good')}<br>${esc(p.provider)} · ${esc(p.key_hint)} · ${esc(date(p.updated_at))}</span></div>`).join('')}</div>` : '<div class="card-body field-help">未配置 API</div>'}</details>
 <section class="card"><div class="card-heading"><h2>域名证书 <span class="field-help">${state.certificates.length}</span></h2>${badge("Let's Encrypt",'outline')}</div>${state.certificates.length ? `<div class="table-wrap"><table><thead><tr><th>域名 / 验证方式</th><th>状态</th><th>最近签发有效期</th><th>任务信息</th><th></th></tr></thead><tbody>${state.certificates.map(c => `<tr><td><div class="cell-title">${esc(c.domain)}</div><div class="cell-sub">${esc(methods[c.method] || 'HTTP-01')}</div><div class="cell-sub">${esc(c.email)}</div></td><td>${badge(...(statuses[c.status] || [c.status,'']))}</td><td class="cell-sub">${c.expires_at && !c.expires_at.startsWith('0001') ? esc(date(c.expires_at)) : '—'}<div class="cell-sub">${c.auto_renew ? '自动续期' : '手动续期'}</div></td><td><details id="cert-detail-${esc(c.domain)}"><summary>详情</summary><div class="cert-message">${esc(c.message)}</div></details><div class="cell-sub">${esc(date(c.updated_at))}</div></td><td>${c.method === 'dns_manual' && ['issuing','waiting_dns'].includes(c.status) ? actionButton('验证 TXT','view-dns',c.job_id) : ['issuing','remote'].includes(c.status) ? '' : actionButton('申请','retry-cert',c.domain)}</td></tr>`).join('')}</tbody></table></div>` : empty('certificates','暂无证书','',actionButton('申请第一张证书','new-cert','','button secondary small'))}</section>`;
}
const eventNames = {'operation.shell.open':'打开终端','operation.shell.close':'关闭终端','operation.file':'文件操作','operation.copy':'节点文件复制','node.invite':'生成入网码','node.join':'节点注册加入','node.remove':'移除接入节点','proxy.save':'保存代理配置','proxy.delete':'删除代理配置','proxy.toggle':'切换代理状态','certificate.request':'申请域名证书','certificate.issued':'证书签发成功','certificate.failed':'证书申请失败','dns.configure':'保存 DNS API 配置'};
function eventsList(limit = 100) {
 const events = [...state.events].reverse().slice(0,limit);
 return events.length ? `<ul class="audit-list">${events.map(e => `<li><span class="audit-icon">${icon(e.action.startsWith('certificate') ? 'certificates' : 'proxies')}</span><span>${esc(eventNames[e.action] || e.action)}<div class="cell-sub">${esc(e.detail)}</div></span><time>${esc(date(e.at))}</time></li>`).join('')}</ul>` : '<div class="empty compact"><h3>暂无记录</h3></div>';
}
function auditPage(){return `<div class="section-tabs"><span class="selected">操作日志</span><span class="future-tab">访问日志 <small>待开发</small></span><span class="future-tab">运行日志 <small>待开发</small></span></div><section class="card"><div class="card-heading"><input id="log-search" type="search" aria-label="搜索日志" placeholder="搜索日志"><span class="pill outline">最近 100 条</span></div>${eventsList()}<p id="log-empty" class="empty compact" hidden>无匹配记录</p></section>`;}
function filterLogs(){const term=$('#log-search')?.value.toLowerCase()||'';const rows=$$('.audit-list li');for(const row of rows)row.hidden=!row.textContent.toLowerCase().includes(term);if($('#log-empty'))$('#log-empty').hidden=!rows.length||rows.some(r=>!r.hidden);}
document.addEventListener('input',e=>{if(e.target.id==='log-search')filterLogs();});
async function refresh(silent = false) {
 if (refreshBusy || $('#app').hidden) return;
 refreshBusy = true;
 try { state = await api('/state'); loaded = true; render(); updateChallengeDialog(); $('#last-refresh').textContent = '刚刚更新'; }
 catch (err) { $('#last-refresh').textContent = '连接中断'; if (!silent) toast(err.message,true); }
 finally { refreshBusy = false; }
}
async function openProxy(rule) {
 const f = $('#proxy-form'); f.reset();f.elements.certificate_asset.innerHTML='<option value="legacy">现有域名证书</option><option value="">自动匹配授权证书</option>';try{const tls=await api('/local/tls');const list=(tls.entries||[]).filter(c=>c.source.kind!=='issuer').concat((tls.received||[]).map(c=>({id:c.asset.id,name:c.selection.domain})));f.elements.certificate_asset.innerHTML+=list.map(c=>`<option value="${esc(c.id)}">${esc(c.name)}</option>`).join('')}catch(e){toast(e.message,true)}f.elements.certificate_asset.value=rule?.managed_tls?(rule.certificate_asset||''):'legacy'; $('#proxy-error').textContent = ''; $('#editor-title').textContent = rule ? '编辑反向代理' : '新建反向代理';
 for (const field of ['id','name','algorithm','health_path']) f.elements[field].value = rule?.[field] ?? ({algorithm:'round_robin',health_path:'/'}[field] || '');
 f.elements.domains.value = rule?.domains.join('\n') || '';
 f.elements.ip_port.innerHTML='<option value="0">不使用独立 IP 端口</option>'+(state.ip_entry_ports || []).map(port=>`<option value="${port}">${esc(state.public_ip)}:${port} · HTTPS</option>`).join('');f.elements.ip_port.value=String(rule?.ip_port || 0);
 for (const field of ['enabled','preserve_host','https_redirect','ip_default']) f.elements[field].checked = rule ? rule[field] : !['https_redirect','ip_default'].includes(field);
 $('#backend-rows').replaceChildren(); for (const b of rule?.backends || [{}]) addBackend(b);
 $('#editor').showModal();
}
function addBackend(b = {}) {
 const row = document.createElement('div'); row.className = 'backend-row';
 row.innerHTML = `<label>接入节点<select name="node_id" required>${state.nodes.map(n => `<option value="${esc(n.id)}">${esc(n.name)}${n.online ? ' · 在线' : ' · 离线'}</option>`).join('')}</select></label><label>目标地址<input name="target" placeholder="http://127.0.0.1:8080" required></label><label>权重<input name="weight" type="number" min="1" max="100" value="1" required></label><button class="icon-button" type="button" data-remove-backend aria-label="删除后端">×</button>`;
 if (b.node_id) $('[name=node_id]',row).value = b.node_id;
 $('[name=target]',row).value = b.target || ''; $('[name=weight]',row).value = b.weight || 1;
 $('#backend-rows').append(row);
}
function syncCertMethod() {
 const f = $('#cert-form'), method = f.elements.method.value;
 $('#http-dns-check').hidden = method !== 'http01'; $('#dns-api-zone-field').hidden = method !== 'dns_api';
 $('#cert-method-help').textContent = {http01:'域名指向本机，开放 TCP 80。',dns_manual:'添加 TXT 后继续验证；续期需手动操作。',dns_api:'自动验证与续期。'}[method];
 const current = f.elements.dns_zone.value;
 f.elements.dns_zone.innerHTML = (state.dns_providers || []).map(p=>`<option value="${esc(p.zone)}">${esc(p.zone)} · ${esc(p.key_hint)}</option>`).join('');
 if (current) f.elements.dns_zone.value = current;
}
function openCert(domain = '') {
 const f = $('#cert-form'), cert = state.certificates.find(c => c.domain === domain); f.reset(); f.elements.domain.value = domain;
 f.elements.email.value = cert?.email || '';
 f.elements.method.value = cert?.method === 'http01' && cert.status === 'failed' ? 'dns_manual' : cert?.method || 'dns_manual';
 syncCertMethod(); if (cert?.dns_zone) f.elements.dns_zone.value = cert.dns_zone;
 $('#cert-error').textContent = ''; $('#dns-result').textContent = ''; $('#cert-editor').showModal();
}
let dnsDrivers=[];
async function openProvider() {
 const f=$('#provider-form');f.reset(); $('#provider-error').textContent='';
 const domain=$('#cert-form').elements.domain.value.replace(/^\*\./,'');
 f.elements.zone.value=(state.dns_providers || []).find(p=>domain===p.zone || domain.endsWith('.'+p.zone))?.zone || (domain.split('.').length===2 ? domain : '');
 $('#provider-editor').showModal();
 try {const result=await api('/dns/drivers');dnsDrivers=result.drivers||[];f.elements.provider.innerHTML=dnsDrivers.map(d=>`<option value="${esc(d.id)}" ${d.available?'':'disabled'}>${esc(d.name)}${d.available?'':' · 未安装'}</option>`).join('');renderDriverFields();}catch(e){$('#provider-error').textContent=e.message;}
}
function renderDriverFields(){
 const driver=dnsDrivers.find(d=>d.id===$('#provider-form').elements.provider.value);
 $('#dns-driver-fields').innerHTML=(driver?.fields||[]).map(f=>`<label>${esc(f.name)}<input data-dns-field="${esc(f.name)}" type="${f.type==='boolean'?'checkbox':f.type==='number'?'number':f.name==='endpoint'?'url':'password'}" data-field-type="${esc(f.type||'string')}" autocomplete="new-password" ${f.required?'required':''} title="${esc(f.help||f.name)}"></label>`).join('');
}
$('#provider-form').elements.provider.addEventListener('change',renderDriverFields);
let currentDNSJob='';
function updateChallengeDialog() {
 if (!$('#dns-challenge-dialog').open || !currentDNSJob) return;
 const cert=state.certificates.find(c=>c.job_id===currentDNSJob), challenge=cert?.challenge;
 $('#dns-record-fields').hidden=!challenge; $('#confirm-dns-job').disabled=!challenge || challenge.status!=='waiting_dns';
 $('#cancel-dns-job').disabled=!cert || !['issuing','waiting_dns'].includes(cert.status);
 $('#dns-challenge-message').textContent=cert?.message || '正在生成 TXT 验证记录…';
 if (challenge) { $('#dns-record-name').value=challenge.record_name;$('#dns-record-value').value=challenge.record_value;$('#dns-record-expiry').value=date(challenge.expires_at); }
}
function openChallenge(job) { currentDNSJob=job;$('#dns-challenge-error').textContent='';$('#dns-challenge-dialog').showModal();updateChallengeDialog(); }
async function action(name,id) {
 switch (name) {
  case 'new-invite': {
   const invite=await api('/nodes/join-codes',{method:'POST',body:'{}'});
   $('#join-gateway').value=invite.gateway_url;$('#join-code').value=invite.code;$('#join-expiry').textContent=date(invite.expires_at);
   $('#join-dialog').showModal();await refresh();break;
  }
  case 'set-node-path': {
   await api(`/nodes/${id}/path`,{method:'PUT',body:JSON.stringify({mode:$('#node-path-mode').value})});$('#node-dialog').close();await refresh();toast('路径策略已保存，节点正在重连');break;
  }
  case 'remove-node': {
   const n=state.nodes.find(n=>n.id===id);if(!confirm(`移除「${n.name}」？请先删除引用它的代理后端。`))return;
   await api(`/nodes/${id}`,{method:'DELETE',body:'{}'});$('#node-dialog').close();await refresh();toast('节点已移除');break;
  }
  case 'new-proxy': if (!state.nodes.length) return toast('请先配置至少一个接入节点',true); openProxy(); break;
  case 'edit-proxy': openProxy(state.rules.find(r => r.id === id)); break;
  case 'toggle-proxy': await api(`/proxies/${id}/toggle`,{method:'POST',body:'{}'}); await refresh(); toast('规则状态已更新'); break;
  case 'delete-proxy': {
   const rule = state.rules.find(r => r.id === id); if (!confirm(`删除「${rule.name}」？此操作会停止该规则的新请求转发。`)) return;
   await api(`/proxies/${id}`,{method:'DELETE',body:'{}'}); await refresh(); toast('代理规则已删除'); break;
  }
  case 'new-cert': openCert(); break;
  case 'configure-dns': openProvider(); break;
  case 'view-dns': openChallenge(id); break;
  case 'retry-cert': openCert(id); break;
  case 'node': {
   const n = state.nodes.find(n => n.id === id); $('#node-title').textContent = n.name;
   $('#node-details').innerHTML = `<dl class="detail-grid"><dt>节点 ID</dt><dd class="mono">${esc(n.id)}</dd><dt>连接状态</dt><dd>${badge(n.online ? '在线' : '离线',n.online ? 'good' : 'bad')}</dd><dt>隧道地址</dt><dd class="mono">${esc(n.address)}</dd><dt>最近心跳</dt><dd>${esc(date(n.seen_at))}</dd><dt>转发后端</dt><dd>${state.rules.flatMap(r => r.backends).filter(b => b.node_id === id).length} 个</dd></dl><div class="info-box">该节点由内网主动建立加密连接。目标地址在代理规则中配置，Agent 不需要单独声明业务服务。</div>`;
   if(n.managed)$('#node-details').insertAdjacentHTML('beforeend',`<dl class="detail-grid"><dt>实际连接</dt><dd>${esc(n.connection)}</dd><dt>数据路径</dt><dd>${esc(n.path ? `${n.path.kind} · ${n.path.local_candidate} → ${n.path.remote_candidate} · ${n.path.relay_protocol||'UDP'}` : 'HTTPS / 尚无加速路径')}</dd><dt>加密链路流量</dt><dd>${n.path ? `发送 ${n.path.bytes_sent} / 接收 ${n.path.bytes_received} 字节` : '—'}</dd><dt>最近路径诊断</dt><dd>${esc(n.path_error||'—')}</dd></dl><label>连接策略<select id="node-path-mode">${[['auto','自动：WireGuard / ICE / TURN，HTTPS 兜底'],['https','仅 HTTPS'],['direct','仅 WireGuard / ICE 直连'],['turn-udp','仅 WireGuard / TURN UDP'],['turn-tcp','仅 WireGuard / TURN TCP'],['turn-tls','仅 WireGuard / TURN TLS']].map(([v,label])=>`<option value="${v}" ${v===(n.path_mode||'auto')?'selected':''}>${label}</option>`).join('')}</select></label><p class="field-help">保存会重建该节点连接，现有长连接可能中断。强制模式失败时不使用 HTTPS 兜底。</p><p>${actionButton('保存连接策略','set-node-path',n.id,'button primary')} ${actionButton('移除节点','remove-node',n.id,'button danger')}</p>`);
   $('#node-dialog').showModal(); break;
  }
 }
}
document.addEventListener('click',e => {
 const copy=e.target.closest('[data-copy]');if(copy){navigator.clipboard.writeText(document.getElementById(copy.dataset.copy).value).then(()=>toast('已复制')).catch(()=>toast('复制失败，请手动选择复制',true));}
 const close = e.target.closest('[data-close]'); if (close) close.closest('dialog').close();
 const remove = e.target.closest('[data-remove-backend]'); if (remove) { if ($$('.backend-row').length > 1) remove.closest('.backend-row').remove(); else toast('至少保留一个后端',true); }
 const btn = e.target.closest('[data-action]'); if (btn) { btn.disabled = true; Promise.resolve(action(btn.dataset.action,btn.dataset.id)).catch(err => toast(err.message,true)).finally(() => btn.disabled = false); }
});
$('#login-form').addEventListener('submit',async e => {
 e.preventDefault(); const f = e.currentTarget, button = $('button',f); button.disabled = true; $('#login-error').textContent = '';
 try { const data = await api('/login',{method:'POST',body:JSON.stringify({username:f.elements.username.value,password:f.elements.password.value})}); csrf = data.csrf_token; $('#session-username').textContent=data.username; f.elements.password.value = ''; showApp(); await refresh(); }
 catch (err) { $('#login-error').textContent = err.message; } finally { button.disabled = false; }
});
$('#proxy-form').addEventListener('submit',async e => {
 e.preventDefault(); const f = e.currentTarget, button = $('[type=submit]',f); button.disabled = true; $('#proxy-error').textContent = '';
 const data = {managed_tls:f.elements.certificate_asset.value!=='legacy',certificate_asset:f.elements.certificate_asset.value==='legacy'?'':f.elements.certificate_asset.value,name:f.elements.name.value,ip_port:Number(f.elements.ip_port.value),ip_default:f.elements.ip_default.checked,domains:f.elements.domains.value.split(/[\s,，]+/).filter(Boolean),algorithm:f.elements.algorithm.value,health_path:f.elements.health_path.value,enabled:f.elements.enabled.checked,preserve_host:f.elements.preserve_host.checked,https_redirect:f.elements.https_redirect.checked,
  backends:$$('.backend-row').map(row => ({node_id:$('[name=node_id]',row).value,target:$('[name=target]',row).value,weight:Number($('[name=weight]',row).value)}))};
 try { const id = f.elements.id.value; await api('/proxies' + (id ? `/${id}` : ''),{method:id ? 'PUT' : 'POST',body:JSON.stringify(data)}); $('#editor').close(); await refresh(); toast('代理配置已保存，正在检查后端'); }
 catch (err) { $('#proxy-error').textContent = err.message; } finally { button.disabled = false; }
});
$('#add-backend').addEventListener('click',() => addBackend());
$('#check-dns').addEventListener('click',async e => {
 const button = e.currentTarget; button.disabled = true; $('#dns-result').textContent = '正在查询解析…';
 try { const data = await api('/domains/check?domain=' + encodeURIComponent($('#cert-form').elements.domain.value)); $('#dns-result').textContent = `${data.ready ? '✓ ' : ''}${data.message}${data.ipv4.length ? '（' + data.ipv4.join(', ') + '）' : ''}`; }
 catch (err) { $('#dns-result').textContent = err.message; } finally { button.disabled = false; }
});
$('#cert-form').addEventListener('submit',async e => {
 e.preventDefault(); const f = e.currentTarget, button = $('[type=submit]',f); button.disabled = true; $('#cert-error').textContent = '';
 try { const cert=await api('/certificates',{method:'POST',body:JSON.stringify({domain:f.elements.domain.value,email:f.elements.email.value,agree_tos:f.elements.agree_tos.checked,method:f.elements.method.value,dns_zone:f.elements.dns_zone.value})}); $('#cert-editor').close(); location.hash = 'certificates'; await refresh(); if(cert.method==='dns_manual')openChallenge(cert.job_id);toast('证书申请已提交，可在列表查看进度'); }
 catch (err) { $('#cert-error').textContent = err.message; } finally { button.disabled = false; }
});
$('#cert-form').elements.method.addEventListener('change',syncCertMethod);
$('#configure-dns').addEventListener('click',openProvider);
$('#provider-form').addEventListener('submit',async e=>{
 e.preventDefault();const f=e.currentTarget,button=$('[type=submit]',f);button.disabled=true;$('#provider-error').textContent='';
 try{await api('/dns/providers',{method:'POST',body:JSON.stringify({provider:f.elements.provider.value,zone:f.elements.zone.value,credentials:Object.fromEntries([...f.querySelectorAll('[data-dns-field]')].filter(e=>e.type==='checkbox'||e.value).map(e=>[e.dataset.dnsField,e.type==='checkbox'?e.checked:e.type==='number'?Number(e.value):e.value]))})});f.reset();$('#provider-editor').close();await refresh();syncCertMethod();toast('DNS 凭据已验证并保存');}
 catch(err){$('#provider-error').textContent=err.message;}finally{button.disabled=false;}
});
async function dnsJobAction(operation){
 const cert=state.certificates.find(c=>c.job_id===currentDNSJob);$('#dns-challenge-error').textContent='';
 $('#confirm-dns-job').disabled=true;$('#cancel-dns-job').disabled=true;
 try{await api(`/certificates/dns/${currentDNSJob}/${operation}`,{method:'POST',body:JSON.stringify({challenge_id:cert?.challenge?.id || ''})});toast(operation==='confirm'?'TXT 已匹配，正在提交 CA 验证':'已请求取消任务');if(operation==='cancel')$('#dns-challenge-dialog').close();await refresh();}
 catch(err){$('#dns-challenge-error').textContent=err.message;}finally{updateChallengeDialog();}
}
$('#confirm-dns-job').addEventListener('click',()=>dnsJobAction('confirm'));
$('#cancel-dns-job').addEventListener('click',()=>dnsJobAction('cancel'));
$('#logout').addEventListener('click',async () => { try { await api('/logout',{method:'POST',body:'{}'}); showLogin(); } catch (err) { toast(err.message,true); } });
$('#refresh').addEventListener('click',() => refresh());
$('#mobile-menu').addEventListener('click',() => $('.sidebar').classList.toggle('open'));
$('#nav').addEventListener('click',e=>{if(e.target.closest('a'))$('.sidebar').classList.remove('open');});
window.addEventListener('hashchange',() => { page = routePage(location.hash.slice(1)); if (loaded) render(); $('.sidebar').classList.remove('open'); });
async function start() {
 page = routePage(location.hash.slice(1));
 try { const data = await api('/session'); csrf = data.csrf_token; $('#session-username').textContent=data.username; showApp(); await refresh(); } catch { showLogin(); }
 setInterval(() => refresh(true),5000);
}
start();

window.addEventListener('omnilink-account-changed',e=>{csrf='';showLogin();$('#login-form').elements.username.value=e.detail.username;$('#login-error').textContent='账号已更新，请重新登录';});
