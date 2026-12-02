'use strict';
window.SystemManagement=(()=>{
 const account=AccountSettings.create();
 const panel=CertificateControl.create({panel:true});
 const network=NetworkManagement.create();
 const hostNetwork=HostNetworkControl.create();
 const serverFirewall=ServerFirewallControl.create();
 const topology=TopologyControl.create();
 const mesh=MeshControl.create({admin:true});
 const frames=FrameControl.create({admin:true});
 let mounted=false,busy=false,generation=0,api,tab='interfaces',firewallView='server',snapshot=null,selectNavigation;
 const q=s=>document.querySelector(s),esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
 function unmount(){account.unmount();panel.unmount();network.unmount();hostNetwork.unmount();serverFirewall.unmount();mesh.unmount();frames.unmount();topology.unmount();mounted=false;generation++;}
 function mount(container,request){api=request;if(mounted){topology.refresh();mesh.refresh();frames.refresh();network.refresh();hostNetwork.refresh();serverFirewall.refresh();refresh();return;}mounted=true;generation++;
  container.innerHTML=`<div class="subpage-layout">${SectionNavigation.html('system','系统管理分类',[
   ['account','账号与节点'],['panel','面板访问'],['interfaces','接口'],['vlan','VLAN'],['dhcp','DHCP'],['tun','TUN / TAP'],['topology','网络拓扑'],['mesh','Mesh 组网'],['frames','二层网络'],['routes','路由策略'],['dns','DNS'],['domains','域名路由'],['firewall','防火墙'],['modules','扩展模块']
  ],'data-system-tab')}<div id="system-content" class="subpage-content" role="tabpanel"><p id="system-error" class="form-error" role="alert"></p><div id="system-account" hidden></div><div id="system-panel" hidden></div><div id="system-topology" hidden></div><div id="system-mesh" hidden></div><div id="system-frames" hidden></div><nav id="firewall-scopes" class="firewall-scopes" aria-label="防火墙范围" hidden><button class="button secondary small" data-firewall-view="server">本机防火墙</button><button class="button secondary small" data-firewall-view="omnilink">OmniLink 网络</button><button class="button secondary small" data-firewall-view="snapshot">系统快照</button></nav><div id="network-manager" hidden></div><div id="host-network-manager" hidden></div><div id="server-firewall-manager" hidden></div><div id="system-body"></div></div></div>`;
  selectNavigation=SectionNavigation.bind(container.querySelector('[data-subpage-nav]'));
  account.mount(container.querySelector('#system-account'),request);
  panel.mount(container.querySelector('#system-panel'),request);
 topology.mount(container.querySelector('#system-topology'),request);
  mesh.mount(container.querySelector('#system-mesh'),request);
 frames.mount(container.querySelector('#system-frames'),request);
  network.mount(container.querySelector('#network-manager'),(path,options)=>request(path==='/bindings/plan'?'/local/binding-plan':(path==='/bindings'||path.startsWith('/bindings/'))?'/local'+path:path.replace('/network','/system/network'),options));
  hostNetwork.mount(container.querySelector('#host-network-manager'),(path,options)=>request(path.replace('/network','/system/network'),options));
  serverFirewall.mount(container.querySelector('#server-firewall-manager'),request);
  container.querySelectorAll('[data-firewall-view]').forEach(b=>b.onclick=()=>{firewallView=b.dataset.firewallView;paint()});
  container.querySelectorAll('[data-system-tab]').forEach(b=>b.onclick=()=>{tab=b.dataset.systemTab;paint();});paint();refresh();
 }
 const table=(headers,rows)=>`<div class="table-wrap"><table><thead><tr>${headers.map(h=>`<th>${h}</th>`).join('')}</tr></thead><tbody>${rows.join('')||`<tr><td colspan="${headers.length}" class="muted">无记录</td></tr>`}</tbody></table></div>`;
 const unavailable=result=>`<div class="empty compact"><h3>${esc(result?.error||'暂无数据')}</h3><p>读取不可用，不能据此判断未配置。</p></div>`;
 function routes(result){if(!result?.available)return unavailable(result);return table(['目标','下一跳','接口','表 / Metric'],(result.data||[]).map(r=>`<tr><td class="mono">${esc(r.dst||'default')}</td><td class="mono">${esc(r.gateway||r.nexthops?.map(n=>(n.gateway||'直连')+' '+(n.dev||'')).join(' / ')||r.type||'直连')}</td><td>${esc(r.dev||'—')}</td><td>${esc(r.table||'main')} / ${esc(r.metric??'—')}</td></tr>`));}
 function rules(result){if(!result?.available)return unavailable(result);return table(['优先级','源 → 目标','表'],(result.data||[]).map(r=>`<tr><td>${esc(r.priority??'—')}</td><td class="mono">${esc(r.src||'all')} → ${esc(r.dst||'all')}</td><td>${esc(r.table||r.action||'—')}</td></tr>`));}
 function containerScope(){document.querySelectorAll('[data-firewall-view]').forEach(b=>{const selected=b.dataset.firewallView===firewallView;b.classList.toggle('selected',selected);b.setAttribute('aria-pressed',String(selected))})}
 function paint(){if(!mounted)return;selectNavigation(tab);const body=q('#system-body'),s=snapshot;
  for(const key of ['account','panel','topology','mesh','frames'])q('#system-'+key).hidden=tab!==key;
  q('#firewall-scopes').hidden=tab!=='firewall';q('#server-firewall-manager').hidden=tab!=='firewall'||firewallView!=='server';containerScope();
  q('#host-network-manager').hidden=!['interfaces','vlan','dhcp','firewall'].includes(tab)||(tab==='firewall'&&firewallView!=='omnilink');hostNetwork.setSection(tab);
  const networkSection={tun:'interfaces',routes:'routes',dns:'dns',domains:'domains',firewall:'firewall'}[tab];
  q('#network-manager').hidden=!networkSection||(tab==='firewall'&&firewallView!=='omnilink');if(networkSection)network.setSection(networkSection);
  const systemView=['interfaces','tun','routes','firewall','modules'].includes(tab)&&(tab!=='firewall'||firewallView==='snapshot');
  q('#system-error').hidden=!systemView;body.hidden=!systemView;
  if(!systemView)return;
  if(!s){body.innerHTML='<section class="card card-body"><div class="skeleton"></div></section>';return;}
  if(tab==='interfaces')body.innerHTML=`<section class="card"><div class="card-heading"><h2>接口 <span class="pill outline">${s.interfaces.length}</span></h2><button class="button secondary small" disabled>只读</button></div>${s.interface_error?unavailable({error:s.interface_error}):table(['接口','状态','地址','MAC / MTU'],s.interfaces.map(n=>`<tr><td><strong>${esc(n.name)}</strong><div class="cell-sub">${esc(n.kind)}</div></td><td><span class="pill ${n.up?'good':''}">${n.up?'UP':'DOWN'}</span></td><td class="mono">${(n.addresses||[]).map(esc).join('<br>')||'—'}</td><td class="mono">${esc(n.mac||'—')}<div class="cell-sub">MTU ${n.mtu}</div></td></tr>`))}</section>`;
  else if(tab==='tun'){const devices=s.interfaces.filter(n=>['tun','tap'].includes(n.kind));body.innerHTML=`<section class="card"><div class="card-heading"><h2>本机虚拟接口</h2><span class="pill ${s.tun_device?'good':'warn'}">${s.tun_device?'TUN 设备可用':'TUN 设备不可用'}</span></div><div class="card-body tun-control"><div><strong>接口配置</strong><p class="field-help">在受管网络中配置与撤回</p></div></div>${table(['接口','类型','状态','地址'],devices.map(n=>`<tr><td>${esc(n.name)}</td><td>${esc(n.kind.toUpperCase())}</td><td>${n.up?'UP':'DOWN'}</td><td class="mono">${n.addresses.map(esc).join('<br>')||'—'}</td></tr>`))}<div class="inline-note">设备可用 ≠ 已接管整机流量</div></section>`;}
  else if(tab==='routes')body.innerHTML=`<details class="card compact-disclosure"><summary>系统路由表 <span class="pill outline">只读</span></summary><section class="card"><div class="card-heading"><h2>IPv4</h2></div>${routes(s.routes4)}</section><section class="card"><div class="card-heading"><h2>IPv6</h2></div>${routes(s.routes6)}</section><details class="card compact-disclosure"><summary>策略路由</summary>${rules(s.rules4)}${rules(s.rules6)}<div class="system-raw"><details><summary>原始规则</summary><pre>${esc(JSON.stringify({ipv4:s.rules4.data,ipv6:s.rules6.data},null,2))}</pre></details></div></details></details>`;
  else if(tab==='firewall'){const f=s.firewall,items=f?.data?.nftables||[];body.innerHTML=`<section class="card"><div class="card-heading"><h2>nftables</h2><button class="button secondary small" disabled>全部系统规则 · 只读</button></div>${!f?.available?unavailable(f):`<div class="system-counts">${[['表','table'],['链','chain'],['规则','rule']].map(([label,key])=>`<div><strong>${items.filter(i=>i[key]).length}</strong><span>${label}</span></div>`).join('')}</div><details class="system-raw"><summary>规则快照</summary><pre>${esc(JSON.stringify(f.data,null,2))}</pre></details>`}</section>`;}
  else body.innerHTML='<section class="card card-body"><h2>功能入口</h2><div class="system-modules">'+[['vlan','VLAN 与地址'],['dhcp','DHCP'],['firewall','区域 / NAT / iptables'],['dns','DNS 接管'],['frames','二层网络']].map(([key,label])=>`<button class="button secondary" data-module-open="${key}">${label} →</button>`).join('')+'</div></section>';
  body.querySelectorAll('[data-module-open]').forEach(b=>b.onclick=()=>{tab=b.dataset.moduleOpen;paint()});
 }
 async function refresh(){if(!mounted||busy)return;busy=true;const turn=generation;try{const s=await api('/system');if(!mounted||turn!==generation)return;snapshot=s;q('#system-error').textContent='';const expanded=[...q('#system-body').querySelectorAll('details')].map(d=>d.open);paint();q('#system-body').querySelectorAll('details').forEach((d,i)=>d.open=!!expanded[i]);}catch(e){if(mounted&&turn===generation)q('#system-error').textContent=e.message;}finally{busy=false;}}
 return{mount,unmount};
})();
