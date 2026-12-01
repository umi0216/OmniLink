'use strict';
// Lives across background state refreshes; leaving the page closes all work.
window.RemoteOperations = (() => {
 let mounted=false, selected='', directory='.', socket, terminal, observer, upload, copyController, generation=0, listing=0, info=null;
 const q=s=>document.querySelector(s);
 const safe=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
 let model,request,csrfToken;
 const endpoint=(action,params='')=>`/operations/${encodeURIComponent(selected)}/${action}${params}`;
 const fullPath=name=>directory==='.'?name:`${directory}/${name}`;
 function message(text,error=false){const el=q('#ops-message');if(el){el.textContent=text;el.className=error?'form-error':'field-help';}}
 function closeShell(){if(socket){socket.close();socket=null;}observer?.disconnect();observer=null;terminal?.dispose();terminal=null;if(q('#ops-terminal'))q('#ops-terminal').replaceChildren();if(q('#ops-connect'))q('#ops-connect').disabled=!info;}
 function unmount(){generation++;listing++;q('#ops-copy-dialog')?.close();closeShell();upload?.abort();copyController?.abort();mounted=false;info=null;}
 function update(nodes){model=nodes;if(!mounted)return;const node=nodes.find(n=>n.id===selected);q('#ops-route').textContent=node ? `${node.online?'在线':'离线'} · ${node.connection || 'WireGuard'}`:'节点已移除';const pick=q('#ops-node');const signature=JSON.stringify(nodes.map(n=>[n.id,n.name,n.online]));if(pick.dataset.signature!==signature){pick.innerHTML=nodes.map(n=>`<option value="${safe(n.id)}">${safe(n.name)} · ${n.online?'在线':'离线'}</option>`).join('');pick.value=selected;pick.dataset.signature=signature;}
 const destination=q('#ops-copy-node').value;q('#ops-copy-node').innerHTML=nodes.map(n=>`<option value="${safe(n.id)}">${safe(n.name)}</option>`).join('');if(nodes.some(n=>n.id===destination))q('#ops-copy-node').value=destination;
 if(!node){closeShell();info=null;q('#ops-connect').disabled=true;}}
 function mount(container,nodes,api,csrf){request=api;csrfToken=csrf;if(mounted){update(nodes);return;}
 mounted=true;model=nodes;selected=nodes.find(n=>n.online)?.id || nodes[0]?.id || '';directory='.';
 container.innerHTML=`<section class="card"><div class="card-heading"><div><h2>目标节点</h2></div><span class="pill outline" id="ops-route"></span></div><div class="card-body"><label>目标节点<select id="ops-node" aria-label="目标节点"></select></label><p id="ops-identity" class="field-help">正在检查节点能力…</p><p id="ops-message" role="status" class="field-help"></p></div></section>
 <section class="card"><div class="card-heading"><div><h2>终端</h2></div><div class="row-actions"><button class="button primary small" id="ops-connect" disabled>连接终端</button><button class="button secondary small" id="ops-disconnect">断开</button></div></div><div id="ops-terminal" aria-label="节点终端"></div><p class="ops-note">服务账号 · 离页断开 · 2 会话 / 1 小时</p></section>
 <section class="card"><div class="card-heading"><div><h2>文件互传</h2><p>独立目录 · ≤ 512 MiB</p></div><button class="button secondary small" id="ops-files-refresh">刷新目录</button></div><div class="card-body"><form id="ops-path-form" class="ops-toolbar"><label>相对目录<input id="ops-path" value="." aria-label="相对目录"></label><button class="button secondary">打开目录</button><button type="button" class="button secondary" id="ops-up">上一级</button></form><div class="ops-toolbar"><label>上传文件<input type="file" id="ops-file"></label><button id="ops-upload" class="button primary">上传</button><button id="ops-cancel" class="button secondary" disabled>取消传输</button><button id="ops-mkdir" class="button secondary">新建目录</button></div><progress id="ops-progress" max="100" value="0" aria-label="上传进度"></progress><p id="ops-transfer" role="status" class="field-help">同名文件不会被覆盖；传输失败不保留半个文件。</p></div><div class="table-wrap"><table><thead><tr><th>文件名</th><th>大小</th><th>操作</th></tr></thead><tbody id="ops-files"></tbody></table></div></section>
 <dialog id="ops-copy-dialog"><form id="ops-copy-form"><div class="dialog-heading"><h2>复制到节点</h2></div><div class="dialog-body"><p id="ops-copy-source"></p><label>目标节点<select id="ops-copy-node"></select></label><label>目标相对路径<input id="ops-copy-path" required></label><p class="field-help">经公网网关流式转发，不在网关落盘。目标目录须已存在。</p></div><div class="dialog-footer"><button type="button" class="button secondary" id="ops-copy-close">关闭</button><button type="submit" class="button primary">开始复制</button></div></form></dialog>`;
 q('#ops-node').onchange=()=>{generation++;listing++;q('#ops-copy-dialog').close();closeShell();upload?.abort();copyController?.abort();selected=q('#ops-node').value;directory='.';q('#ops-path').value='.';info=null;update(model);loadInfo();};
 q('#ops-connect').onclick=connect;q('#ops-disconnect').onclick=closeShell;
 q('#ops-files-refresh').onclick=()=>list().catch(e=>message(e.message,true));
 q('#ops-path-form').onsubmit=e=>{e.preventDefault();list(q('#ops-path').value||'.').catch(e=>message(e.message,true));};
 q('#ops-up').onclick=()=>{list(directory.split('/').slice(0,-1).join('/')||'.').catch(e=>message(e.message,true));};
 q('#ops-upload').onclick=sendFile;q('#ops-cancel').onclick=()=>{upload?.abort();copyController?.abort();};
 q('#ops-mkdir').onclick=async()=>{const name=prompt('新目录名称');if(!name)return;try{await request(endpoint('directory','?path='+encodeURIComponent(fullPath(name))),{method:'POST',body:'{}'});await list();}catch(e){message(e.message,true);}};
 q('#ops-copy-close').onclick=()=>q('#ops-copy-dialog').close();q('#ops-copy-form').onsubmit=copy;
 update(nodes);loadInfo();
 }
 async function loadInfo(){const current=++generation;info=null;q('#ops-connect').disabled=true;q('#ops-files').replaceChildren();if(!selected){q('#ops-identity').textContent='暂无在线节点';return;}
 try{const data=await request(endpoint('info'));if(current!==generation)return;info=data;q('#ops-identity').textContent=`服务账号 UID ${data.uid} · 收发目录 ${data.directory}`;q('#ops-connect').disabled=false;message('就绪');await list();}catch(e){if(current===generation){q('#ops-identity').textContent='远程操作不可用';message(e.message,true);}}
 }
 async function list(path=directory){const current=generation,sequence=++listing;q('#ops-files').innerHTML='<tr><td colspan="3">读取中</td></tr>';let data;try{data=await request(endpoint('files','?path='+encodeURIComponent(path)))}catch(e){if(!mounted||current!==generation||sequence!==listing)return;q('#ops-path').value=directory;q('#ops-files').innerHTML='<tr><td colspan="3">读取失败，请刷新目录</td></tr>';throw e}if(current!==generation||sequence!==listing||!mounted)return;directory=data.path;q('#ops-path').value=directory;
 const entries=data.entries.sort((a,b)=>Number(b.directory)-Number(a.directory)||a.name.localeCompare(b.name));
 q('#ops-files').innerHTML=entries.map((f,i)=>`<tr><td>${f.directory?'📁 ':''}${safe(f.name)}</td><td>${f.directory?'—':`${f.size.toLocaleString()} B`}</td><td>${f.directory?`<button class="text-button" data-open="${i}">打开</button>`:f.regular?`<a class="text-button" href="/api${endpoint('file','?path='+encodeURIComponent(fullPath(f.name)))}" download>下载</a> <button class="text-button" data-copy-file="${i}">复制到节点</button>`:'特殊文件'}</td></tr>`).join('')||'<tr><td colspan="3">空目录</td></tr>';
 q('#ops-files').onclick=e=>{const open=e.target.closest('[data-open]');if(open){list(fullPath(entries[Number(open.dataset.open)].name)).catch(err=>message(err.message,true));}
 const cp=e.target.closest('[data-copy-file]');if(cp){const name=entries[Number(cp.dataset.copyFile)].name;q('#ops-copy-source').textContent=fullPath(name);q('#ops-copy-path').value=name;q('#ops-copy-dialog').showModal();}};
 if(data.truncated)message('目录只展示前 1000 项，请缩小目录范围。');
 }
 async function connect(){closeShell();q('#ops-connect').disabled=true;const ws=new WebSocket(`${location.protocol==='https:'?'wss':'ws'}://${location.host}/api${endpoint('shell')}`);socket=ws;ws.binaryType='arraybuffer';
 terminal=new Terminal({disableStdin:true,cursorBlink:true,fontSize:14,scrollback:2000,theme:{background:'#10272e',foreground:'#e4eeee'},allowProposedApi:false});const term=terminal,fit=new FitAddon.FitAddon();term.loadAddon(fit);term.open(q('#ops-terminal'));fit.fit();term.writeln('正在连接节点…');
 const resize=()=>{fit.fit();if(ws.readyState===WebSocket.OPEN)ws.send(JSON.stringify({cols:term.cols,rows:term.rows}));};observer=new ResizeObserver(resize);observer.observe(q('#ops-terminal'));
 term.onData(text=>{if(ws.readyState===WebSocket.OPEN)ws.send(new TextEncoder().encode(text));});
 ws.onopen=()=>{ws.send(JSON.stringify({csrf_token:csrfToken}));term.options.disableStdin=false;resize();term.focus();};
 ws.onmessage=e=>{if(socket===ws)term.write(new Uint8Array(e.data));};
 ws.onclose=e=>{if(socket!==ws)return;term.writeln(`\r\n[${e.reason || '连接已断开，请重新连接'}]`);q('#ops-connect').disabled=!info;};ws.onerror=()=>message('终端连接失败，请检查节点连接及远程操作配置。',true);
 }
 function busy(value){q('#ops-cancel').disabled=!value;q('#ops-upload').disabled=value;}
 function sendFile(){if(upload||copyController)return message('请等待当前传输完成',true);const file=q('#ops-file').files[0];if(!file)return message('请先选择文件',true);if(!info)return message('请等待节点就绪',true);if(file.size>info.max_file_bytes)return message('单文件不能超过 512 MiB',true);
 const current=generation,xhr=new XMLHttpRequest();upload=xhr;busy(true);xhr.open('PUT','/api'+endpoint('file','?path='+encodeURIComponent(fullPath(file.name))));xhr.timeout=30*60*1000;xhr.setRequestHeader('X-CSRF-Token',csrfToken);xhr.setRequestHeader('Content-Type','application/octet-stream');
 xhr.upload.onprogress=e=>{if(current===generation){q('#ops-progress').value=e.lengthComputable?e.loaded/e.total*100:0;q('#ops-transfer').textContent=`正在上传 ${file.name} · ${e.loaded.toLocaleString()} 字节`;}};
 xhr.onload=()=>{if(current!==generation)return;let result={};try{result=JSON.parse(xhr.responseText);}catch{}if(xhr.status===201){q('#ops-transfer').textContent=`已上传 ${result.bytes.toLocaleString()} 字节 · SHA-256 ${result.sha256}`;list().catch(e=>message(e.message,true));}else message(result.error||'上传失败',true);};
 xhr.onerror=xhr.ontimeout=()=>{if(current===generation)message('上传中断，请重新上传；不会覆盖现有文件。',true);};xhr.onabort=()=>{if(current===generation)q('#ops-transfer').textContent='传输已取消';};xhr.onloadend=()=>{if(upload===xhr)upload=null;if(mounted)busy(!!upload||!!copyController);};xhr.send(file);
 }
 async function copy(e){e.preventDefault();if(copyController||upload)return message('请等待当前传输完成',true);const current=generation;copyController=new AbortController();const controller=copyController;busy(true);const input={target_node:q('#ops-copy-node').value,source_path:q('#ops-copy-source').textContent,target_path:q('#ops-copy-path').value};q('#ops-copy-dialog').close();q('#ops-transfer').textContent='正在复制到目标节点…';
 try{const data=await request(endpoint('copy'),{method:'POST',body:JSON.stringify(input),signal:controller.signal});if(current===generation){q('#ops-transfer').textContent=`复制完成 · ${data.bytes.toLocaleString()} 字节 · SHA-256 ${data.sha256}`;await list();}}
 catch(err){if(current===generation)message(err.name==='AbortError'?'复制已取消':err.message,true);}finally{if(copyController===controller)copyController=null;if(mounted)busy(!!upload||!!copyController);}
 }
 return {mount,unmount,update};
})();
