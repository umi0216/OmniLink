'use strict';
window.MeshDomainsControl={create({admin=false}={}){
 const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
 let root,api,child,mounted=false,turn=0,busy=false,selected='',domains=[],available=false,allocations=[],network='';
 const q=s=>root?.querySelector(s);
 function unmount(){mounted=false;turn++;child?.unmount();q('dialog[open]')?.close()}
 function render(){
  child?.unmount();q('[data-domain-panel]').innerHTML='';
  const id=selected;
  child=MeshControl.create({admin});
  child.mount(q('[data-domain-panel]'),async(path,options)=>{
   if(id && path==='/local/mesh'){
    const result=await api('/local/mesh-domains/'+encodeURIComponent(id),options);
    if(options?.method==='POST'&&mounted&&selected===id){const row=domains.find(d=>d.id===id);if(row){row.config=JSON.parse(options.body);row.state='waiting';paint()}}
    return result;
   }
   if(id && path==='/local/mesh/plan')return api('/local/mesh-domains/'+encodeURIComponent(id)+'?operation=plan',options);
   return api(path,options);
  });
 }
 function paint(){
  q('[data-domain-select]').innerHTML='<option value="">宿主网络</option>'+domains.map(d=>`<option value="${esc(d.id)}">${esc(d.config.ownership.routing_domain)} · 隔离</option>`).join('');
  q('[data-domain-select]').value=selected;
  q('[data-domain-add]').disabled=!available||domains.length>=15;
  q('[data-domain-add]').title=available?'':'需启用隔离网络助手';
  const current=domains.find(d=>d.id===selected);
  q('[data-domain-remove]').hidden=!current;
  q('[data-domain-remove]').disabled=!!current?.config.enabled||current?.state!=='stopped'||!!current?.error;
 }
 async function refresh(){
  if(!mounted||busy)return;busy=true;const version=turn;
  try{
   const result=await api('/local/mesh-domains');
   if(!mounted||version!==turn)return;
   domains=result.domains||[];available=!!result.available;
   if(selected&&!domains.some(d=>d.id===selected)){selected='';render()}
   paint();await child?.refresh();
  }catch(e){if(mounted&&version===turn){available=false;paint();q('[data-domain-error]').textContent=e.message}}
  finally{busy=false;if(mounted&&version!==turn)refresh()}
 }
 function mount(container,request){
  if(mounted){refresh();return}
  root=container;api=request;mounted=true;turn++;
  root.innerHTML=`<section class="card"><div class="card-heading"><label>网络 <select aria-label="当前 Mesh 网络" data-domain-select><option value="">宿主网络</option></select></label><div><button class="button secondary small" type="button" data-domain-remove hidden>删除网络</button> <button class="button primary small" type="button" data-domain-add disabled>＋ 隔离网络</button></div></div><p class="form-error" data-domain-error role="alert"></p></section><div data-domain-panel></div><dialog data-domain-dialog><form data-domain-form><div class="dialog-heading"><h2>新增隔离网络</h2><button class="icon-button" type="button" data-domain-close aria-label="关闭">×</button></div><div class="dialog-body"><label>路由域<select name="domain" required></select></label><p class="field-help">使用已分配地址，创建后配置连接。</p><p class="form-error" role="alert"></p></div><div class="dialog-footer"><button type="submit" class="button primary">创建</button></div></form></dialog>`;
  q('[data-domain-select]').onchange=e=>{selected=e.target.value;turn++;q('[data-domain-error]').textContent='';render();paint()};
  q('[data-domain-close]').onclick=()=>q('[data-domain-dialog]').close();
  q('[data-domain-add]').onclick=async()=>{
   const version=turn;
   try{
    const [base,bindings]=await Promise.all([api('/local/mesh'),api('/local/bindings')]);
    if(!mounted||version!==turn)return;
    const resources=bindings.resources||{};network=resources.network;
    const used=new Set([base.config?.ownership?.routing_domain,...domains.map(d=>d.config.ownership.routing_domain)]);
    allocations=(resources.addresses||[]).filter(a=>a.owner===base.node_id&&a.enabled&&new Date(a.expires_at)>new Date()&&!used.has(a.routing_domain));
    const names=[...new Set(allocations.map(a=>a.routing_domain))];
    const f=q('[data-domain-form]');f.elements.domain.innerHTML=names.map(n=>`<option value="${esc(n)}">${esc(n)}</option>`).join('');
    f.querySelector('[type=submit]').disabled=!names.length;
    f.querySelector('.form-error').textContent=names.length?'':'请先分配新路由域的地址';q('[data-domain-dialog]').showModal();
   }catch(e){q('[data-domain-error]').textContent=e.message}
  };
  q('[data-domain-form]').onsubmit=async e=>{
   e.preventDefault();const f=e.currentTarget,button=f.querySelector('[type=submit]');if(button.disabled||!f.reportValidity())return;
   button.disabled=true;const version=turn;
   try{
    const name=f.elements.domain.value,chosen=allocations.filter(a=>a.routing_domain===name);
    if(!chosen.length)throw Error('请选择已授权路由域');
    const prefixes=chosen.flatMap(a=>a.prefixes);
    const config={isolated:true,enabled:false,network,ownership:{routing_domain:name,allocations:chosen.map(a=>a.ref),prefixes},addresses:prefixes.filter(p=>p.endsWith('/32')||p.endsWith('/128')).slice(0,16),interface:'ol-mesh',table:24500,profile:'omnilink-native-wireguard-v1',path:'auto',networks:['tcp','udp','icmp'],ports:{all:true},auto_connect:true,forward_subnets:false,dns:'127.0.0.1:1053'};
    await api('/local/mesh-domains',{method:'POST',body:JSON.stringify(config)});
    const result=await api('/local/mesh-domains');if(!mounted||version!==turn)return;
    domains=result.domains||[];selected=domains.find(d=>d.config.network===network&&d.config.ownership.routing_domain===name)?.id||'';
    q('[data-domain-dialog]').close();turn++;render();paint();
   }catch(err){if(mounted&&version===turn)f.querySelector('.form-error').textContent=err.message}
   finally{button.disabled=false}
  };
  q('[data-domain-remove]').onclick=async()=>{
   const id=selected;if(!id||!confirm('删除已停止的隔离网络？'))return;
   const version=turn;
   try{await api('/local/mesh-domains/'+encodeURIComponent(id),{method:'DELETE'});if(!mounted||version!==turn)return;selected='';turn++;render();await refresh()}
   catch(e){q('[data-domain-error]').textContent=e.message}
  };
  render();refresh();
 }
 return {mount,unmount,refresh};
}};
