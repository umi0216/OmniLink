'use strict';
const $=s=>document.querySelector(s);let csrf='',joining=false;
async function api(path,options={}){
 const method=options.method||'GET';const response=await fetch('/api'+path,{credentials:'same-origin',...options,headers:{'Content-Type':'application/json',...(method!=='GET'?{'X-CSRF-Token':csrf}:{}),...options.headers}});
 const data=await response.json();if(!response.ok){if(response.status===401&&path!=='/login')showLogin();throw new Error(data.error||'请求失败');}return data;
}
function showLogin(){NodeIngress.unmount();$('#client-login').hidden=false;$('#client-main').hidden=true;$('#client-logout').hidden=true;}
function showMain(){NodeIngress.mount($('#local-ingresses'),[],api);$('#client-login').hidden=true;$('#client-main').hidden=false;$('#client-logout').hidden=false;}
function displayTime(value){return !value||value.startsWith('0001')?'尚未连接':new Date(value).toLocaleString('zh-CN',{hour12:false});}
async function refresh(){
 if($('#client-main').hidden)return;
 try{const s=await api('/state');$('#client-status').textContent=s.connected?'已连接':s.joined?'连接中':'尚未加入';$('#client-status').className='pill '+(s.connected?'good':s.joined?'warn':'');
  $('#client-message').textContent=s.message;$('#client-gateway').textContent=s.gateway_url||'—';$('#client-name').textContent=s.name||'—';$('#client-node-id').textContent=s.node_id||'—';$('#client-heartbeat').textContent=displayTime(s.last_heartbeat_at);
  $('#client-connection').textContent=s.connected?s.connection:'未连接';$('#client-path-mode').textContent=s.path_mode||'auto';$('#client-path-status').textContent=s.path?s.path.kind+' · '+s.path.security+' · 发送 '+s.path.bytes_sent+' / 接收 '+s.path.bytes_received+' 字节':s.path_error||'HTTPS 兜底就绪';
  $('#client-actions').hidden=!s.joined;$('#client-join-card').hidden=s.joined;
 }catch(e){$('#client-action-error').textContent=e.message;}
}
$('#client-login-form').addEventListener('submit',async e=>{e.preventDefault();const f=e.currentTarget;$('#client-login-error').textContent='';try{const s=await api('/login',{method:'POST',body:JSON.stringify({username:f.elements.username.value,password:f.elements.password.value})});csrf=s.csrf_token;f.elements.password.value='';showMain();await refresh();}catch(e){$('#client-login-error').textContent=e.message;}});
$('#client-join-form').addEventListener('submit',async e=>{e.preventDefault();if(joining)return;joining=true;const f=e.currentTarget,button=$('#client-join-button');button.disabled=true;button.textContent='正在注册并建立连接…';$('#client-join-error').textContent='';
 try{await api('/join',{method:'POST',body:JSON.stringify({gateway_url:f.elements.gateway_url.value,name:f.elements.name.value,code:f.elements.code.value})});f.elements.code.value='';await refresh();}catch(e){$('#client-join-error').textContent=e.message;}finally{joining=false;button.disabled=false;button.textContent='注册并加入集群';}
});
$('#client-reconnect').addEventListener('click',async()=>{try{await api('/reconnect',{method:'POST',body:'{}'});await refresh();}catch(e){$('#client-action-error').textContent=e.message;}});
$('#client-forget').addEventListener('click',async()=>{if(!confirm('清除后将断开连接，公网记录与代理配置保留，节点会显示离线。确认继续？'))return;try{await api('/forget',{method:'POST',body:'{}'});await refresh();}catch(e){$('#client-action-error').textContent=e.message;}});
$('#client-logout').addEventListener('click',async()=>{try{await api('/logout',{method:'POST',body:'{}'});showLogin();}catch(e){$('#client-action-error').textContent=e.message;}});
(async()=>{try{const s=await api('/session');csrf=s.csrf_token;showMain();await refresh();}catch{showLogin();}})();setInterval(refresh,3000);

const escapeText=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function refreshServices(){if($('#client-main').hidden)return;try{const data=await api('/services');$('#service-list').innerHTML=data.services.filter(s=>!s.kind||s.kind==="tcp").map(s=>`<tr><td>${escapeText(s.name)}</td><td>${escapeText(s.target)}</td><td><button class="text-button danger" data-service-remove="${escapeText(s.id)}">撤销共享</button></td></tr>`).join('')||'<tr><td colspan="3">尚未声明服务</td></tr>';$('#exit-list').innerHTML=data.services.filter(s=>s.kind==='exit'||s.kind==='network-exit').map(s=>`<tr><td>${escapeText(s.name)}</td><td>${escapeText(s.hosts.join(', '))}<div>${escapeText(s.ports.join(', '))}</div></td><td><button class="text-button danger" data-service-remove="${escapeText(s.id)}">撤销出口</button></td></tr>`).join('')||'<tr><td colspan="3">尚未声明出口</td></tr>';$('#local-peer-status').innerHTML=data.statuses.map(s=>`<p>${escapeText(s.name||s.rule)} · ${s.role==='consumer'?'本地入口 '+escapeText(s.listen):'提供方'} · ${escapeText(s.state==='ready'?'已建联':s.state==='connecting'?'协商中':'重试中')} · ${escapeText(s.path? s.path.security+' / '+s.path.carrier+' / '+s.path.kind:s.error||'等待对端')}</p>`).join('')||'尚无互访授权';}catch(e){$('#service-error').textContent=e.message;}}
$('#service-form').onsubmit=async e=>{e.preventDefault();const f=e.currentTarget;try{await api('/services',{method:'POST',body:JSON.stringify({name:f.elements.name.value,target:f.elements.target.value,enabled:true})});f.reset();$('#service-error').textContent='';await refreshServices();}catch(e){$('#service-error').textContent=e.message;}};
$('#service-list').onclick=async e=>{const b=e.target.closest('[data-service-remove]');if(!b||!confirm('撤销此服务的共享？已有互访连接将关闭。'))return;try{await api('/services/'+b.dataset.serviceRemove,{method:'DELETE',body:'{}'});await refreshServices();}catch(e){$('#service-error').textContent=e.message;}};
setInterval(refreshServices,3000);

$('#exit-form').onsubmit=async e=>{e.preventDefault();const f=e.currentTarget;try{const ports=f.elements.ports.value.split(/[,，\s]+/).filter(Boolean).map(Number);if((f.elements.kind.value==='exit'&&!ports.length)||ports.some(p=>!Number.isInteger(p)||p<1||p>65535))throw new Error('端口必须为 1–65535 的整数');await api('/services',{method:'POST',body:JSON.stringify({kind:f.elements.kind.value,name:f.elements.name.value,hosts:f.elements.hosts.value.split(/[,，\s]+/).filter(Boolean),ports,enabled:true})});f.reset();$('#exit-error').textContent='';await refreshServices();}catch(e){$('#exit-error').textContent=e.message;}};
$('#exit-list').onclick=$('#service-list').onclick;
