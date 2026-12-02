import {chromium} from '../../.local/qa/node_modules/playwright/index.mjs';
import {createServer} from 'node:http';
import {readFile,mkdir} from 'node:fs/promises';
import assert from 'node:assert/strict';
const root=new URL('../../',import.meta.url),files=new Map();
for(const p of ['shared/mesh.js','shared/mesh-domains.js','shared/style.css','console/workspace.css'])files.set('/'+p,await readFile(new URL('internal/webui/static/'+p,root)));
const server=createServer((req,res)=>{if(files.has(req.url)){res.setHeader('Content-Type',req.url.endsWith('.js')?'application/javascript':'text/css');res.end(files.get(req.url));return}res.end('<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><link rel="stylesheet" href="/shared/style.css"><link rel="stylesheet" href="/console/workspace.css"><main class="card-body" id="panel"></main><script src="/shared/mesh.js"></script><script src="/shared/mesh-domains.js"></script></html>')});
await new Promise(r=>server.listen(0,'127.0.0.1',r));
const browser=await chromium.launch({headless:true}),page=await browser.newPage({viewport:{width:1100,height:900}}),errors=[];
page.on('pageerror',e=>errors.push(e.message));page.on('dialog',d=>d.accept());
try{
 await page.goto('http://127.0.0.1:'+server.address().port);
 await page.evaluate(()=>{
  window.writes=[];window.available=true;
  const ref=id=>({network:'test',id,revision:'v1'});
  const address=domain=>({owner:'node',ref:ref(domain),routing_domain:domain,prefixes:['10.42.0.1/32','fd42::1/128'],expires_at:'2099-01-01T00:00:00Z',enabled:true});
  window.resources={schema:5,network:'test',addresses:['red','blue','green'].map(address),services:[]};
  const config=domain=>({isolated:domain!=='red',enabled:false,network:'test',ownership:{routing_domain:domain,allocations:[ref(domain)],prefixes:address(domain).prefixes},addresses:address(domain).prefixes,interface:'ol-mesh',table:24500,path:'auto',profile:'omnilink-native-wireguard-v1',networks:['tcp','udp','icmp'],ports:{all:true},auto_connect:true});
  window.base={node_id:'node',config:config('red'),state:'stopped',names:{}};
  window.domains=[{id:'blue-id',config:config('blue'),state:'stopped',error:''}];
  window.panel=MeshDomainsControl.create();panel.unmount();
  panel.mount(document.querySelector('#panel'),async(path,options={})=>{
   const body=options.body?JSON.parse(options.body):null;
   if(options.method)writes.push({path,body,method:options.method});
   if(path==='/system')return {interfaces:[]};
   if(path==='/local/bindings')return {resources};
   if(path==='/local/mesh')return structuredClone(base);
   if(path==='/local/mesh-domains'){
    if(body)domains.push({id:body.ownership.routing_domain+'-id',config:body,state:'stopped',error:''});
    return structuredClone({available,domains});
   }
   const match=path.match(/^\/local\/mesh-domains\/([^?]+)(\?operation=plan)?$/);
   if(match){
    const row=domains.find(d=>d.id===match[1]);if(!row)throw Error('not found');
    if(match[2])return {preview_only:true,network_environment_pending:true,request:{resources:[]}};
    if(options.method==='DELETE'){if(row.config.enabled||row.state!=='stopped')throw Error('not stopped');domains=domains.filter(d=>d!==row);return {ok:true}}
    if(body){row.config=body;row.state=body.enabled?'ready':'stopped'}
    return structuredClone({...row,node_id:'node',names:{},links:0});
   }
   throw Error(path);
  });
 });
 await page.getByRole('button',{name:'＋ 隔离网络',exact:true}).waitFor();
 await page.waitForFunction(()=>!document.querySelector('[data-domain-add]').disabled);
 await page.getByLabel('当前 Mesh 网络').selectOption('blue-id');
 await page.getByRole('button',{name:'配置',exact:true}).click();
 assert.equal(await page.locator('[name=allocation] option').count(),1);
 assert.match(await page.locator('[name=allocation] option').textContent(),/blue/);
 assert(await page.locator('[name=forward_subnets]').isHidden());
 await page.getByLabel('启用',{exact:true}).check();
 await page.getByRole('button',{name:'预览',exact:true}).click();
 await page.getByRole('button',{name:'应用',exact:true}).click();
 await page.locator('[data-mesh-dialog]').waitFor({state:'hidden'});
 const saved=await page.evaluate(()=>writes.at(-1));assert.equal(saved.path,'/local/mesh-domains/blue-id');assert.equal(saved.body.isolated,true);assert.equal(saved.body.ownership.routing_domain,'blue');
 assert(await page.getByRole('button',{name:'删除网络',exact:true}).isDisabled());
 await page.getByRole('button',{name:'＋ 隔离网络',exact:true}).click();
 assert.equal(await page.locator('[data-domain-form] [name=domain] option').count(),1);
 assert.equal(await page.locator('[data-domain-form] [name=domain]').inputValue(),'green');
 await page.getByRole('button',{name:'创建',exact:true}).click();
 await page.locator('[data-domain-dialog]').waitFor({state:'hidden'});
 assert.equal(await page.getByLabel('当前 Mesh 网络').inputValue(),'green-id');
 const created=await page.evaluate(()=>writes.find(w=>w.path==='/local/mesh-domains'));assert.equal(created.body.enabled,false);assert.equal(created.body.isolated,true);
 await page.getByRole('button',{name:'删除网络',exact:true}).click();
 await page.waitForFunction(()=>document.querySelector('[data-domain-select]').value==='');
 assert.equal(await page.evaluate(()=>domains.length),1);
 await page.evaluate(async()=>{available=false;await panel.refresh()});assert(await page.getByRole('button',{name:'＋ 隔离网络',exact:true}).isDisabled());
 await page.setViewportSize({width:390,height:844});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
 await mkdir(new URL('.local/network-foundation',root),{recursive:true});await page.screenshot({path:new URL('.local/network-foundation/domains-mobile.png',root).pathname,fullPage:true});
 await page.evaluate(()=>panel.unmount());assert.deepEqual(errors,[]);
 console.log(JSON.stringify({passed:true,domain_switch:true,immutable_scope:true,stopped_creation:true,delete_guard:true,mobile:true}));
}finally{await browser.close();server.close()}
