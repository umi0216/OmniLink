'use strict';
window.FrameControl = {create({admin = false} = {}) {
 const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
 const uid = () => Array.from(crypto.getRandomValues(new Uint8Array(24)), x => x.toString(16).padStart(2,'0')).join('');
 let root, api, mounted = false, busy = false, generation = 0, data = {}, resources = {}, authorityResources = {}, editConfigs = [], revision = 0, authorityBusy = false, editing = -1, preview = '', selected = [], own = [];
 const key = ref => JSON.stringify([ref?.network,ref?.id,ref?.revision]);
 const active = a => a.enabled && new Date(a.expires_at) > new Date();
 const requests = new Map();
 const current = turn => mounted && generation === turn;
 const q = s => root.querySelector(s);
 const write = (path, body) => api(path, {method:'POST', body:JSON.stringify(body)});
 const same = (a,b) => a?.id === b?.id && a?.revision === b?.revision && a?.network === b?.network;
 function unmount() {mounted = false; generation++; revision++; root?.querySelectorAll('dialog[open]').forEach(d => d.close());}
 function mount(container, request) {
  if (mounted) {refresh(); return;}
  root = container; api = request; mounted = true; generation++;
  root.innerHTML = `<section class="card"><div class="card-heading"><h2>二层网络 <span class="pill outline">TAP · VXLAN / QUIC</span></h2><div><button class="button secondary small" data-frame-add>＋ 接入</button> ${admin ? '<button class="button secondary small" data-frame-authority>域 / 地址</button> <button class="button primary small" data-frame-grants>互访授权</button>' : ''}</div></div><div data-frame-list></div><p class="form-error card-body" data-frame-error role="alert"></p></section>
  <dialog data-frame-dialog><form data-frame-form><div class="dialog-heading"><h2>本机二层接入</h2><button type="button" class="icon-button" data-frame-close aria-label="关闭">×</button></div><div class="dialog-body">
  <label class="checkbox-label"><input type="checkbox" name="enabled" checked>启用</label><label>MAC / 二层域<select name="allocation" required></select></label><label>本机 IP<textarea name="addresses" rows="2" required placeholder="/32 或 /128"></textarea></label>
  <div class="form-grid"><label>TAP 接口<input name="interface" required pattern="ol-[a-z0-9-]{1,12}" value="ol-frame"></label><label>路由表<input name="table" type="number" min="20000" max="29000" value="24600" required></label></div>
  <details><summary>连接与策略</summary><label>路径<select name="path"><option value="auto">自动 · 直连优先</option><option value="https">HTTPS</option><option value="direct">ICE 直连</option><option value="turn-udp">TURN UDP</option><option value="turn-tcp">TURN TCP</option><option value="turn-tls">TURN TLS</option></select></label><label>协议<select name="networks"><option value="tcp,udp,icmp">TCP / UDP / Ping</option><option value="tcp,udp">TCP / UDP</option><option value="tcp">TCP</option></select></label><label>地址族<select name="families"><option value="ipv4,ipv6">IPv4 + IPv6</option><option value="ipv4">IPv4</option><option value="ipv6">IPv6</option></select></label><label>端口<input name="ports" value="*" required></label><label>广播上限 / 秒<input name="broadcast" type="number" min="1" max="100" value="20" required></label><label class="checkbox-label"><input name="auto_connect" type="checkbox" checked>自动连接已授权节点</label></details>
  <p class="field-help">独立二层域 · 不桥接物理网卡</p><div data-frame-preview role="status"></div><p class="form-error" role="alert"></p></div><div class="dialog-footer"><button type="button" class="button secondary" data-frame-plan>预览</button><button type="submit" class="button primary" disabled>应用</button></div></form></dialog>
  ${admin ? `<dialog data-frame-admin><div class="dialog-heading"><h2>二层域与地址</h2><button type="button" class="icon-button" data-frame-close aria-label="关闭">×</button></div><div class="dialog-body"><details data-frame-create-domain class="compact-disclosure"><summary>新建二层域</summary><form data-frame-domain><p class="field-help">独立虚拟交换网络，与网站域名无关。</p><div class="form-grid"><label>名称<input name="name" required maxlength="100"></label><label>路由域<input name="routing_domain" required value="mesh"></label><label>VNI<input name="vni" type="number" min="1" max="16777215" required value="100"></label></div><button class="button secondary small">创建</button></form></details><hr><form data-frame-mac><h3>分配 MAC</h3><label>二层域<select name="domain" required></select></label><label>节点 IP 授权<select name="address" required></select></label><label>MAC<input name="mac" required pattern="([0-9a-f]{2}:){5}[0-9a-f]{2}" placeholder="02:xx:xx:xx:xx:xx"></label><p class="field-help" data-frame-address-help role="status"></p><button class="button secondary small">分配</button></form><div data-frame-owned></div><p class="form-error" role="alert"></p></div></dialog>
  <dialog data-frame-access><form data-frame-grant-form><div class="dialog-heading"><h2>二层互访授权</h2><button type="button" class="icon-button" data-frame-close aria-label="关闭">×</button></div><div class="dialog-body"><div data-frame-services></div><p data-frame-count></p><p class="form-error" role="alert"></p></div><div class="dialog-footer"><button class="button primary" disabled>允许互访</button></div></form></dialog>` : ''}`;
  root.querySelectorAll('[data-frame-close]').forEach(b => b.onclick = () => b.closest('dialog').close());
  q('[data-frame-add]').onclick = () => edit(-1);
  q('[data-frame-form]').oninput = invalidate;
  q('[data-frame-form]').onchange = invalidate;
  q('[data-frame-form] [name=allocation]').onchange = () => {const a = own[+q('[name=allocation]').value]; q('[name=addresses]').value = a?.ips.prefixes.join('\n') || ''; invalidate();};
  q('[data-frame-dialog]').onclose = invalidate;
  q('[data-frame-plan]').onclick = plan;
  q('[data-frame-form]').onsubmit = apply;
  if (admin) {
   q('[data-frame-authority]').onclick = authority;
   q('[data-frame-grants]').onclick = grants;
   q('[data-frame-domain]').onsubmit = createDomain;
   q('[data-frame-mac]').onsubmit = createMAC;
   q('[data-frame-mac] [name=domain]').onchange = addressOptions;
   q('[data-frame-grant-form]').onsubmit = grant;
  }
  refresh();
 }
 function invalidate() {revision++; preview = ''; q('[data-frame-form] [type=submit]').disabled = true; q('[data-frame-preview]').textContent = '';}
 function edit(index) {
  editing = index; editConfigs = structuredClone(data.configs || []); const c = editConfigs[index], f = q('[data-frame-form]');
  own = (resources.macs || []).filter(a => a.enabled && a.owner === data.node_id && new Date(a.expires_at) > new Date() && (resources.bridge_domains || []).some(d => d.enabled && same(d.ref,a.domain)));
  if (c && !own.some(a => same(a.ref,c.ownership.allocations[0]))) {const previous = (resources.macs || []).find(a => same(a.ref,c.ownership.allocations[0])); if (previous) own.push(previous);}
  f.elements.allocation.innerHTML = own.map((a,i) => `<option value="${i}">${esc(a.mac)} · ${esc((resources.bridge_domains || []).find(d => same(d.ref,a.domain))?.name)}</option>`).join('');
  const chosen = c ? own.findIndex(a => same(a.ref,c.ownership.allocations[0])) : 0;
  f.elements.allocation.value = String(chosen); const a = own[chosen];
  f.elements.enabled.checked = c?.enabled ?? true; f.elements.addresses.value = c?.addresses.join('\n') || a?.ips.prefixes.join('\n') || '';
  f.elements.interface.value = c?.interface || 'ol-frame' + (data.configs?.length || ''); f.elements.table.value = c?.table || 24600 + 100 * (data.configs?.length || 0);
  f.elements.path.value = c?.path || 'auto'; f.elements.networks.value = c?.networks.join(',') || 'tcp,udp,icmp'; f.elements.families.value = c?.families.join(',') || 'ipv4,ipv6'; f.elements.ports.value = c?.ports.all ? '*' : c?.ports.values?.join(',') || '*'; f.elements.broadcast.value = c?.broadcast_pps || 20; f.elements.auto_connect.checked = c?.auto_connect ?? true;
  f.querySelector('.form-error').textContent = own.length ? '' : '先分配本节点的 MAC/IP'; invalidate(); q('[data-frame-dialog]').showModal();
 }
 function input() {
  if (JSON.stringify(data.configs || []) !== JSON.stringify(editConfigs)) throw Error('本机配置已变化，请关闭后重新打开');
  const f = q('[data-frame-form]'), a = own[+f.elements.allocation.value]; if (!a) {if (!f.elements.enabled.checked && editing >= 0) {const configs = structuredClone(editConfigs); configs[editing].enabled = false; return {configs};} throw Error('请选择 MAC 授权');}
  const ports = f.elements.ports.value.trim();
  const c = {enabled:f.elements.enabled.checked,ownership:{domain:a.domain,allocations:[a.ref]},addresses:f.elements.addresses.value.trim().split(/\s+/).filter(Boolean),interface:f.elements.interface.value.trim(),table:+f.elements.table.value,path:f.elements.path.value,networks:f.elements.networks.value.split(','),families:f.elements.families.value.split(','),ports:ports === '*' ? {all:true} : {values:ports.split(/[ ,]+/).map(Number)},broadcast_pps:+f.elements.broadcast.value,auto_connect:f.elements.auto_connect.checked};
  const configs = structuredClone(editConfigs); if (editing < 0) configs.push(c); else configs[editing] = c; return {configs};
 }
 async function formTask(f, action) {
  if (f.dataset.busy) return;
  f.dataset.busy = '1'; const turn = generation;
  const buttons = [...f.querySelectorAll('button')]; buttons.forEach(b => b.disabled = true);
  try {await action(turn);} catch(e) {if (current(turn)) f.closest('dialog').querySelector('.form-error').textContent = e.message;}
  finally {delete f.dataset.busy; buttons.forEach(b => b.disabled = false); if (current(turn)) {if (f.matches('[data-frame-form]')) f.querySelector('[type=submit]').disabled = !preview; else if (f.matches('[data-frame-mac]')) addressOptions();}}
 }
 async function plan() {
  const f = q('[data-frame-form]'); if (!f.reportValidity()) return;
  await formTask(f, async turn => {
   invalidate(); const version = revision, body = input(), result = await write('/local/frames/plan',body);
   if (!current(turn) || version !== revision || !q('[data-frame-dialog]').open) return;
   if (JSON.stringify(body) !== JSON.stringify(input())) return;
   preview = JSON.stringify(body);
   q('[data-frame-preview]').textContent = result.plans.map(p => p.waiting || `${p.request?.resources?.length || 0} 项资源${p.reconcile_required ? ' · 将重建' : ''}`).join(' · ') || '停止本机接入';
   f.querySelector('.form-error').textContent = '';
  });
 }
 async function apply(event) {
  event.preventDefault(); const f = event.currentTarget;
  await formTask(f, async turn => {
   const body = input(); if (JSON.stringify(body) !== preview) throw Error('请重新预览');
   await write('/local/frames',body); if (!current(turn)) return;
   q('[data-frame-dialog]').close(); await refresh();
  });
 }
 async function authority() {
  if (authorityBusy) return; authorityBusy = true; const turn = generation;
  try {
   let snapshot = await api('/resources');
   if (!current(turn)) return;
   if (snapshot.schema < 6) {await write('/resources/frames/activate',{}); snapshot = await api('/resources');}
   if (!current(turn)) return;
   authorityResources = structuredClone(snapshot); adminOptions(); q('[data-frame-create-domain]').open = !(authorityResources.bridge_domains || []).some(d => d.enabled); q('[data-frame-admin] .form-error').textContent = ''; q('[data-frame-admin]').showModal();
  } catch(e) {if (current(turn)) q('[data-frame-error]').textContent = e.message;}
  finally {authorityBusy = false;}
 }
 function addressOptions() {
  const f = q('[data-frame-mac]'), before = f.elements.address.value;
  const d = (authorityResources.bridge_domains || []).find(d => key(d.ref) === f.elements.domain.value && d.enabled);
  const addresses = (authorityResources.addresses || []).filter(a => active(a) && a.routing_domain === d?.routing_domain);
  f.elements.address.innerHTML = addresses.map(a => `<option value="${esc(key(a.ref))}">${esc(a.owner)} · ${esc(a.prefixes.join(' / '))}</option>`).join('') || '<option value="">无可用 IP 授权</option>';
  if (addresses.some(a => key(a.ref) === before)) f.elements.address.value = before;
  q('[data-frame-address-help]').textContent = !d ? '先创建二层域' : !addresses.length ? `路由域 ${d.routing_domain} 无有效 IP 授权，请在节点服务 → 地址授权中分配` : `路由域：${d.routing_domain} · 仅列出有效 IP 授权`;
  f.querySelector('button').disabled = !!f.dataset.busy || !d || !addresses.length;
 }
 function adminOptions() {
  const domains = (authorityResources.bridge_domains || []).filter(d => d.enabled), f = q('[data-frame-mac]'), before = f.elements.domain.value;
  f.elements.domain.innerHTML = domains.map(d => `<option value="${esc(key(d.ref))}">${esc(d.name)} · ${d.vni}</option>`).join('') || '<option value="">先创建二层域</option>';
  if (domains.some(d => key(d.ref) === before)) f.elements.domain.value = before;
  addressOptions();
  if (!f.elements.mac.value) {const bytes = crypto.getRandomValues(new Uint8Array(6)); bytes[0] = 2; f.elements.mac.value = Array.from(bytes,x => x.toString(16).padStart(2,'0')).join(':');}
  q('[data-frame-owned]').innerHTML = `<div class="table-wrap"><table><thead><tr><th>节点</th><th>MAC</th><th></th></tr></thead><tbody>${(authorityResources.macs || []).filter(active).map(a => `<tr><td>${esc(a.owner)}</td><td class="mono">${esc(a.mac)}</td><td><button class="button danger small" data-frame-revoke="${esc(a.ref.id)}">撤销</button></td></tr>`).join('') || '<tr><td colspan="3" class="muted">尚未分配 MAC</td></tr>'}</tbody></table></div>`;
  root.querySelectorAll('[data-frame-revoke]').forEach(b => b.onclick = async () => {
   if (b.disabled || !confirm('撤销此 MAC 的全部二层访问？')) return; b.disabled = true; const turn = generation;
   try {await api('/resources/frames/macs/'+encodeURIComponent(b.dataset.frameRevoke),{method:'DELETE'}); const snapshot = await api('/resources'); if (current(turn)) {authorityResources = structuredClone(snapshot); adminOptions();}}
   catch(e) {if (current(turn)) q('[data-frame-admin] .form-error').textContent = e.message;}
   finally {b.disabled = false;}
  });
 }
 async function authorityWrite(path, body, turn) {
  const signature = JSON.stringify(body), previous = requests.get(path);
  const request = previous?.signature === signature ? previous : {signature,id:uid()}; requests.set(path,request);
  await write(path,{...body,request_id:request.id});
  const snapshot = await api('/resources');
  if (!current(turn)) return false;
  authorityResources = structuredClone(snapshot); q('[data-frame-admin] .form-error').textContent = ''; return true;
 }
 async function createDomain(event) {
  event.preventDefault(); const f = event.currentTarget;
  await formTask(f, async turn => {if (await authorityWrite('/resources/frames/domains',{name:f.elements.name.value.trim(),routing_domain:f.elements.routing_domain.value.trim(),vni:+f.elements.vni.value},turn)) adminOptions();});
 }
 async function createMAC(event) {
  event.preventDefault(); const f = event.currentTarget;
  await formTask(f, async turn => {
   const d = (authorityResources.bridge_domains || []).find(d => d.enabled && key(d.ref) === f.elements.domain.value);
   const a = (authorityResources.addresses || []).find(a => key(a.ref) === f.elements.address.value);
   if (!d) throw Error('二层域不可用，请重新打开核对');
   if (!a || !active(a)) throw Error('IP 授权已失效，请重新选择');
   if (a.routing_domain !== d.routing_domain) throw Error('IP 授权与二层域不属于同一路由域');
   if (await authorityWrite('/resources/frames/macs',{domain:d.ref,owner:a.owner,mac:f.elements.mac.value.trim(),ips:{routing_domain:a.routing_domain,allocations:[a.ref],prefixes:a.prefixes},expires_at:a.expires_at},turn)) {f.elements.mac.value = ''; adminOptions();}
  });
 }
 async function grants() {try {const turn = generation, all = await api('/resources'); if (!current(turn)) return; selected = (all.services || []).filter(s => !s.revoked && s.definition.kind === 'frame'); q('[data-frame-services]').innerHTML = selected.map((s,i) => `<label class="checkbox-label"><input type="checkbox" value="${i}">${esc(s.definition.name)} · ${esc(s.definition.owner)}</label>`).join('') || '先在各节点接入二层域'; q('[data-frame-grant-form] .form-error').textContent = ''; q('[data-frame-grant-form]').onchange = count; count(); q('[data-frame-access]').showModal();} catch(e) {q('[data-frame-error]').textContent = e.message;}}
 function count() {const n = q('[data-frame-services]').querySelectorAll('input:checked').length; q('[data-frame-count]').textContent = `${n} 节点 · ${n*(n-1)} 条定向授权`; q('[data-frame-grant-form] button:not([type=button])').disabled = n < 2;}
 async function grant(event) {event.preventDefault(); const f = event.currentTarget, button = f.querySelector('button:not([type=button])'); button.disabled = true; try {await write('/resources/mesh-grants',{request_id:uid(),services:[...q('[data-frame-services]').querySelectorAll('input:checked')].map(i => selected[+i.value].definition.ref)}); q('[data-frame-access]').close(); await refresh();} catch(e) {f.querySelector('.form-error').textContent = e.message;} finally {count();}}
 async function refresh() {if (!mounted || busy) return; busy = true; const turn = generation; try {const [s,b] = await Promise.all([api('/local/frames'),api('/local/bindings')]); if (!mounted || generation !== turn) return; if (preview && JSON.stringify(data.configs || []) !== JSON.stringify(s.configs || [])) invalidate(); data = s; resources = b.resources || {}; q('[data-frame-add]').disabled = !s.enabled; q('[data-frame-list]').innerHTML = `<div class="table-wrap"><table><thead><tr><th>接口 / 表</th><th>地址</th><th>连接</th><th></th></tr></thead><tbody>${(s.configs || []).map((c,i) => {const state = s.states?.[c.ownership.domain.id] || {}; return `<tr><td><strong>${esc(c.interface)}</strong><small class="cell-sub">${c.table}</small></td><td class="mono">${c.addresses.map(esc).join('<br>')}</td><td><span class="pill ${state.state === 'ready' ? 'good' : 'outline'}">${c.enabled ? state.state === 'ready' ? `${state.links || 0} 会话` : '等待' : '已停用'}</span>${state.error ? `<small class="cell-sub">${esc(state.error)}</small>` : ''}</td><td><button class="button secondary small" data-frame-edit="${i}">配置</button></td></tr>`}).join('') || '<tr><td colspan="4" class="muted">暂无二层接入</td></tr>'}</tbody></table></div>`; root.querySelectorAll('[data-frame-edit]').forEach(b => b.onclick = () => edit(+b.dataset.frameEdit)); q('[data-frame-error]').textContent = s.enabled ? s.declaration_error || '' : '本机未启用 Bridge / 网络助手';} catch(e) {if (mounted && turn === generation) q('[data-frame-error]').textContent = e.message;} finally {busy = false; if (mounted && turn !== generation) refresh();}}
 return {mount,unmount,refresh};
}};
