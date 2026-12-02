'use strict';
const nodeAccount=AccountSettings.create();
const nodeCertificates=CertificateControl.create();
const nodePanel=CertificateControl.create({panel:true});
const nodeServices=ResourceServices.create();
const nodeMesh=MeshDomainsControl.create();
const nodeFrames=FrameControl.create();
const nodeTopology=TopologyControl.create();
const nodeNetwork=NetworkManagement.create();
const nodeHostNetwork=HostNetworkControl.create();
const nodeServerFirewall=ServerFirewallControl.create();
const nodeLogs=LogControl.create();
const $=s=>document.querySelector(s);let csrf='',joining=false;
async function api(path,options={}){
 const method=options.method||'GET';const response=await fetch('/api'+path,{credentials:'same-origin',...options,headers:{'Content-Type':'application/json',...(method!=='GET'?{'X-CSRF-Token':csrf}:{}),...options.headers}});
 const data=await response.json();if(!response.ok){if(response.status===401&&path!=='/login')showLogin();throw new Error(data.error||'请求失败');}return data;
}
function showLogin(){nodeAccount.unmount();nodeCertificates.unmount();nodePanel.unmount();nodeTopology.unmount();nodeMesh.unmount();nodeFrames.unmount();nodeNetwork.unmount();nodeHostNetwork.unmount();nodeServerFirewall.unmount();nodeLogs.unmount();nodeServices.unmount();$('#client-login').hidden=false;$('#client-main').hidden=true;$('#client-logout').hidden=true;}
function showMain(){$('#client-login').hidden=true;$('#client-main').hidden=false;$('#client-logout').hidden=false;}
function displayTime(value){return !value||value.startsWith('0001')?'尚未连接':new Date(value).toLocaleString('zh-CN',{hour12:false});}
async function refresh(){
 if($('#client-main').hidden)return;
 try{const s=await api('/state');$('#client-status').textContent=s.connected?'已连接':s.joined?'连接中':'尚未加入';$('#client-status').className='pill '+(s.connected?'good':s.joined?'warn':'');
  $('#client-message').textContent=s.message;$('#client-gateway').textContent=s.gateway_url||'—';$('#client-name').textContent=s.name||'—';$('#client-node-id').textContent=s.node_id||'—';$('#client-heartbeat').textContent=displayTime(s.last_heartbeat_at);
  $('#client-connection').textContent=s.connected?s.connection:'未连接';$('#client-path-mode').textContent=s.path_mode||'auto';$('#client-path-status').textContent=s.path?s.path.kind+' · '+s.path.security+' · 发送 '+s.path.bytes_sent+' / 接收 '+s.path.bytes_received+' 字节':s.path_error||'HTTPS 兜底就绪';
  $('#client-actions').hidden=!s.joined;$('#client-join-card').hidden=s.joined;
  nodeAccount.mount($('#node-account'),api);
  if(!s.joined&&!$('#client-join-form').elements.name.dataset.edited)$('#client-join-form').elements.name.value=s.name||'节点';
  nodeCertificates.mount($('#node-certificates'),nodeResourceAPI);nodePanel.mount($('#node-panel'),nodeResourceAPI);
 nodeTopology.mount($('#node-topology'),nodeResourceAPI);
  nodeMesh.mount($('#node-mesh'),nodeResourceAPI);
 nodeFrames.mount($('#node-frames'),nodeResourceAPI);
  nodeNetwork.mount($('#node-network'),api);
 nodeHostNetwork.mount($('#node-host-network'),api);nodeServerFirewall.mount($('#node-server-firewall'),api);nodeLogs.mount($('#node-logs'),api);
  NodeIngress.mount($('#node-ingresses'),[],api);
  nodeServices.mount($('#node-services'),{local_node:{available:true,joined:s.joined,id:s.node_id,name:s.name},nodes:[]},nodeResourceAPI);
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

function nodeResourceAPI(path,options){
 const rest=path.replace(/^\/local/,'');
 if(rest.startsWith('/publish-service/'))return api('/services/'+rest.split('/').at(-1)+'/publish',options);
 const routes={'/binding-options':'/bindings/options','/binding-plan':'/bindings/plan','/import-binding':'/bindings/import'};
 return api(routes[rest]||rest,options);
}

$('#client-join-form').elements.name.addEventListener('input',e=>e.target.dataset.edited='1');
window.addEventListener('omnilink-account-changed',e=>{csrf='';showLogin();$('#client-login-form').elements.username.value=e.detail.username;$('#client-login-error').textContent='账号已更新，请重新登录';});
