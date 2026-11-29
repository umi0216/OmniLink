'use strict';
window.PerformanceDashboard=(()=>{
 const q=s=>document.querySelector(s),esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
 let mounted=false,busy=false,generation=0,api,model,history=[],minutes=15,device='',paused=false;
 const number=(v,unit='')=>v==null?'—':Number(v).toLocaleString('zh-CN',{maximumFractionDigits:1})+unit;
 const rate=v=>{if(v==null)return '—';const units=['B/s','KiB/s','MiB/s','GiB/s'];let i=0;while(v>=1024&&i<3){v/=1024;i++;}return number(v)+' '+units[i];};
 const clock=t=>new Date(t).toLocaleTimeString('zh-CN',{hour12:false});
 function unmount(){mounted=false;generation++;ClusterView.unmount();}
 function mount(container,state,request){api=request;model=state;if(mounted){if(!paused)refresh();ClusterView.mount(q('#performance-cluster'),api);return;}mounted=true;generation++;
 container.innerHTML=`<section class="performance-board"><div class="performance-toolbar"><div><span class="monitor-dot"></span><strong>本机性能</strong><span id="metric-status">采集中</span></div><div class="performance-controls"><select id="metric-device" aria-label="监控接口"><option value="">接口</option></select><select id="metric-range" aria-label="时间范围"><option value="5">最近 5 分钟</option><option value="15">最近 15 分钟</option><option value="60">最近 1 小时</option></select><button id="metric-pause" class="monitor-button" aria-label="暂停看板">暂停</button></div></div><p id="metric-error" role="alert"></p><div id="metric-stats" class="metric-stats"></div><div class="metric-panels">${[['resources','CPU / 内存'],['traffic','接口吞吐'],['requests','代理请求'],['latency','后端探测']].map(([id,title])=>`<section class="metric-panel"><header><h2>${title}</h2><span id="legend-${id}"></span></header><div id="plot-${id}" class="metric-plot" tabindex="0" aria-label="${title}时间曲线"></div></section>`).join('')}</div><div class="monitor-footer"><span>5s 采样 · 内存保留 1h</span><span id="metric-activity"></span></div></section><div id="performance-cluster"></div>`;
 q('#metric-range').value=String(minutes);q('#metric-range').onchange=()=>{minutes=Number(q('#metric-range').value);paint();};q('#metric-device').onchange=()=>{device=q('#metric-device').value;paint();};q('#metric-pause').onclick=()=>{paused=!paused;q('#metric-pause').textContent=paused?'继续':'暂停';q('#metric-pause').setAttribute('aria-label',paused?'继续看板':'暂停看板');if(!paused)refresh();else paint();};q('#metric-pause').textContent=paused?'继续':'暂停';
 paint();refresh();ClusterView.mount(q('#performance-cluster'),api);
 }
 function draw(id,points,series,format,ceiling){
  const target=q('#plot-'+id),W=Math.max(target.clientWidth,280),H=178,left=74,right=10,top=12,bottom=26,w=W-left-right,h=H-top-bottom;
  const valid=points.flatMap(p=>series.map(s=>s.get(p))).filter(v=>v!=null&&Number.isFinite(v));
  if(!valid.length){target.onpointermove=target.onpointerleave=target.onkeydown=target.onfocus=target.onblur=null;target.innerHTML='<div class="plot-empty">等待有效采样</div>';return;}
  const max=ceiling||Math.max(...valid,1)*1.15;const end=points.length?new Date(points.at(-1).at).getTime():Date.now();const start=end-minutes*60000;
  const x=p=>left+(new Date(p.at).getTime()-start)/(end-start)*w,y=v=>top+h-Math.min(max,Math.max(0,v))/max*h;
  let svg=[0,.5,1].map(f=>`<line x1="${left}" y1="${top+h-f*h}" x2="${W-right}" y2="${top+h-f*h}" class="plot-grid"/><text x="${left-7}" y="${top+h-f*h+4}" text-anchor="end">${esc(format(max*f))}</text>`).join('');
  for(const seriesItem of series){let path='',last=null;const dots=[];for(const p of points){const v=seriesItem.get(p),at=new Date(p.at).getTime();if(v==null||!Number.isFinite(v)){last=null;continue;}const a=x(p),b=y(v);path+=(last==null||at-last>15000?'M':'L')+a.toFixed(2)+','+b.toFixed(2)+' ';last=at;dots.push(`<circle cx="${a}" cy="${b}" r="2" fill="${seriesItem.color}"/>`);}svg+=`<path d="${path}" fill="none" stroke="${seriesItem.color}" stroke-width="2" vector-effect="non-scaling-stroke"/>`+(points.length<3?dots.join(''):'');}
  svg+=`<text x="${left}" y="${H-4}">${clock(start)}</text><text x="${W-right}" y="${H-4}" text-anchor="end">${clock(end)}</text>`;
  target.innerHTML=`<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(series.map(s=>s.name).join(' / '))} 时间曲线">${svg}</svg><div class="plot-tooltip" hidden></div>`;
  const show=index=>{const p=points[index];if(!p)return;const tip=target.querySelector('.plot-tooltip');tip.hidden=false;tip.textContent=clock(p.at)+' · '+series.map(s=>s.name+' '+format(s.get(p))).join(' / ');};
  target.onpointermove=e=>{const rect=target.getBoundingClientRect(),time=start+Math.max(0,Math.min(1,((e.clientX-rect.left)/rect.width*W-left)/w))*(end-start);let index=0;for(let i=1;i<points.length;i++)if(Math.abs(new Date(points[i].at)-time)<Math.abs(new Date(points[index].at)-time))index=i;show(index);};
  target.onpointerleave=()=>{target.querySelector('.plot-tooltip').hidden=true;};target.onfocus=()=>show(points.length-1);target.onblur=target.onpointerleave;
  let selected=points.length-1;target.onkeydown=e=>{if(!['ArrowLeft','ArrowRight'].includes(e.key))return;e.preventDefault();selected=Math.max(0,Math.min(points.length-1,selected+(e.key==='ArrowLeft'?-1:1)));show(selected);};
 }
 function paint(){if(!mounted)return;const latest=history.at(-1),network=latest?.network||{},devices=Object.keys(network);if(!devices.includes(device))device=latest?.default_interface||devices.find(n=>n!=='lo')||devices[0]||'';
  q('#metric-device').innerHTML=devices.map(n=>`<option value="${esc(n)}">${esc(n)}</option>`).join('')||'<option value="">无接口数据</option>';q('#metric-device').value=device;
  const n=network[device]||{},b=latest?.business||{};
  q('#metric-stats').innerHTML=[['CPU',number(latest?.cpu_percent,'%'),'#80c7ff'],['内存',number(latest?.memory_percent,'%'),'#ba9cff'],['接收',rate(n.rx_bps),'#62d9b5'],['发送',rate(n.tx_bps),'#f6bd6b'],['请求 / 秒',number(latest?.rps),'#80c7ff'],['探测均值',number(b.latency_ms,' ms'),'#e7a6d5']].map(([label,value,color])=>`<div class="metric-stat" data-color="${color}"><span>${label}</span><strong>${value}</strong></div>`).join('');
  const status=q('#metric-status');status.textContent=paused?'已暂停':!latest?'等待采样':Date.now()-new Date(latest.at)>15000?'数据延迟':'实时';status.title=latest?'采样于 '+clock(latest.at):'';
  q('#metric-activity').textContent=`在线 ${b.online??'—'} · 代理活跃 ${b.active??'—'} · 累计请求 ${number(b.requests)}`;
  const end=latest?new Date(latest.at).getTime():Date.now(),points=history.filter(p=>new Date(p.at).getTime()>=end-minutes*60000);
  const panels={resources:[{name:'CPU',color:'#80c7ff',get:p=>p.cpu_percent},{name:'内存',color:'#ba9cff',get:p=>p.memory_percent}],traffic:[{name:'RX',color:'#62d9b5',get:p=>p.network[device]?.rx_bps},{name:'TX',color:'#f6bd6b',get:p=>p.network[device]?.tx_bps}],requests:[{name:'请求/s',color:'#80c7ff',get:p=>p.rps}],latency:[{name:'健康后端 · ms',color:'#e7a6d5',get:p=>p.business.latency_ms}]};
  for(const [id,series]of Object.entries(panels)){q('#legend-'+id).innerHTML=series.map(s=>`<span data-color="${s.color}"><i></i>${s.name}</span>`).join('');draw(id,points,series,id==='traffic'?rate:v=>number(v),id==='resources'?100:undefined);}
 }
 async function refresh(){if(!mounted||busy)return;busy=true;const turn=generation;try{const data=await api('/metrics');if(!mounted||turn!==generation)return;history=data.samples||[];q('#metric-error').textContent='';paint();}catch(e){if(mounted&&turn===generation){q('#metric-error').textContent=e.message;q('#metric-status').textContent='采集不可用';}}finally{busy=false;}}
 return{mount,unmount};
})();
