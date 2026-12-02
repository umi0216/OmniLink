'use strict';
window.AccountSettings=(()=>{
 const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
 function create(){
  let root,api,generation=0;
  function unmount(){generation++;if(root)root.replaceChildren();root=null;}
  async function mount(container,request){if(root===container)return;root=container;api=request;const turn=++generation;
   root.innerHTML='<section class="card card-body"><div class="skeleton"></div></section>';
   const [account,profile]=await Promise.allSettled([api('/account'),api('/profile')]);if(turn!==generation||!root)return;
   const card=(title,content)=>`<section class="card"><div class="card-heading"><h2>${title}</h2></div>${content}</section>`;
   root.innerHTML=card('本节点',profile.status==='fulfilled'?`<form data-node-profile class="card-body"><label>节点名称<input name="name" value="${esc(profile.value.name)}" maxlength="100" required></label><div class="cell-sub mono">${esc(profile.value.node_id||'尚未入网')}</div>${profile.value.raft_member_id?`<div class="field-help" data-raft-identity>Raft ID · <code>${esc(profile.value.raft_member_id)}</code> <span class="pill outline">${profile.value.raft_enabled?'已启用':'未启用'}</span></div>`:''}<p data-feedback role="status"></p><button class="button primary" type="submit">保存名称</button></form>`:`<p class="card-body form-error">${esc(profile.reason.message)}</p>`)+card('登录账号',account.status==='fulfilled'?`<form data-account class="card-body"><label>用户名<input name="username" value="${esc(account.value.username)}" autocomplete="username" maxlength="64" required></label><label>当前密码<input name="current_password" type="password" autocomplete="current-password" required maxlength="256"></label><div class="two-columns"><label>新密码<input name="password" type="password" autocomplete="new-password" minlength="12" maxlength="256" placeholder="不修改则留空"></label><label>确认新密码<input name="confirmation" type="password" autocomplete="new-password" maxlength="256"></label></div><p class="field-help">仅修改当前面板账号；保存后重新登录。</p><p data-feedback role="status"></p><button class="button primary" type="submit">保存账号</button></form>`:`<p class="card-body form-error">${esc(account.reason.message)}</p>`);
   for(const form of root.querySelectorAll('form'))form.onsubmit=async event=>{
    event.preventDefault();const button=form.querySelector('button'),feedback=form.querySelector('[data-feedback]'),isAccount=form.hasAttribute('data-account');feedback.textContent='';feedback.className='';button.disabled=true;
    try{
     let data;
     if(isAccount){const f=form.elements;if(f.password.value!==f.confirmation.value)throw Error('两次新密码不一致');data={username:f.username.value,current_password:f.current_password.value,password:f.password.value};}
     else data={name:form.elements.name.value.trim()};
     await api(isAccount?'/account':'/profile',{method:'PUT',body:JSON.stringify(data)});
     if(isAccount){form.reset();window.dispatchEvent(new CustomEvent('omnilink-account-changed',{detail:{username:data.username}}));}
     else {feedback.textContent='已保存';feedback.className='good';}
    }catch(e){feedback.textContent=e.message;feedback.className='form-error';}finally{button.disabled=false;}
   };
  }
  return{mount,unmount};
 }
 return{create};
})();
