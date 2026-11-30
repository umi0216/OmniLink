import {chromium} from '../../.local/qa/node_modules/playwright/index.mjs';
import {createServer} from 'node:http';
import {readFile,mkdir} from 'node:fs/promises';
import assert from 'node:assert/strict';
const root=new URL('../../',import.meta.url),files=new Map();
for(const p of ['shared/topology.js','shared/style.css','console/workspace.css'])files.set('/'+p,await readFile(new URL('internal/webui/static/'+p,root)));
const server=createServer((req,res)=>{if(files.has(req.url)){res.setHeader('Content-Type',req.url.endsWith('.js')?'application/javascript':'text/css');res.end(files.get(req.url));return;}res.setHeader('Content-Type','text/html');res.end('<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><link rel="stylesheet" href="/shared/style.css"><link rel="stylesheet" href="/console/workspace.css"><main class="card-body" id="panel"></main><script src="/shared/topology.js"></script></html>')});
await new Promise(r=>server.listen(0,'127.0.0.1',r));const browser=await chromium.launch({headless:true}),page=await browser.newPage({viewport:{width:1100,height:850}}),errors=[];page.on('pageerror',e=>errors.push(e.message));
try{
 await page.goto('http://127.0.0.1:'+server.address().port);
 await page.evaluate(()=>{
  const ref=id=>({network:'mesh',id,revision:'r'});
  window.calls=[];window.failed=false;window.state={observer:'node-a',observed_at:new Date().toISOString(),authority_valid:true,nodes:[{id:'node-a',local:true},{id:'node-b',local:false}],services:[{ref:ref('site'),owner:'node-b',name:'办公室',kind:'network',prefixes:['10.70.0.0/24','fd42:70::/64']},{ref:ref('exit'),owner:'node-a',name:'<img src=x onerror=alert(1)>',kind:'egress'}],edges:[{grant:ref('grant-out'),service:ref('site'),consumer:'node-a',provider:'node-b',sessions:[{binding:ref('binding'),state:'ready',path:{kind:'relay',carrier:'https',security:'WireGuard'},traffic:{rx_bytes:2048,tx_bytes:4096,rejected:2,queue_dropped:0}}]},{grant:ref('grant-in'),service:ref('exit'),consumer:'node-b',provider:'node-a',sessions:[{binding:ref('other'),state:'unknown'}]}]};
  window.panel=TopologyControl.create();panel.mount(document.querySelector('#panel'),async(path,options)=>{calls.push({path,options});if(failed)throw Error('观测不可用');return structuredClone(state)});
 });
 await page.getByText('已授权视图',{exact:true}).waitFor();assert.equal(await page.locator('[data-topology-edge]').count(),2);assert.equal(await page.locator('[data-topology-edge].is-ready').count(),1);assert.equal(await page.locator('#panel img').count(),0);
 const outgoing=page.locator('[data-topology-edge="grant-out"]'),incoming=page.locator('[data-topology-edge="grant-in"]');assert.deepEqual(await outgoing.locator('.topology-endpoint').allTextContents(),['本节点','node-b']);assert.deepEqual(await incoming.locator('.topology-endpoint').allTextContents(),['node-b','本节点']);
 await outgoing.locator('summary').click();await page.getByText('10.70.0.0/24',{exact:true}).waitFor();assert.match(await outgoing.innerText(),/↓ 2.0 KiB \/ ↑ 4.0 KiB/);await page.evaluate(()=>panel.refresh());assert(await outgoing.getAttribute('open')!==null);
 await page.getByLabel('拓扑服务类型').selectOption('egress');assert.equal(await page.locator('[data-topology-edge]').count(),1);await incoming.locator('summary').click();assert.match(await incoming.innerText(),/路径未知/);assert.match(await incoming.innerText(),/↓ — \/ ↑ —/);
 await page.getByLabel('拓扑服务类型').selectOption('');await page.setViewportSize({width:390,height:844});await outgoing.locator('summary').click();assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);await mkdir(new URL('.local/screenshots/',root),{recursive:true});await page.screenshot({path:new URL('.local/screenshots/topology-mobile.png',root).pathname,fullPage:true});
 await page.evaluate(async()=>{state.authority_valid=false;state.edges=[];state.services=[];state.nodes=[state.nodes[0]];await panel.refresh()});assert.equal(await page.locator('[data-topology-edge]').count(),0);await page.getByText('授权过期',{exact:true}).waitFor();
 await page.evaluate(async()=>{failed=true;await panel.refresh()});await page.getByText('观测不可用',{exact:true}).waitFor();await page.locator('[data-topology-state]').filter({hasText:'未知'}).waitFor();assert.equal(await page.locator('[data-topology-edge]').count(),0);
 const calls=await page.evaluate(()=>window.calls);assert(calls.every(c=>c.path==='/local/topology'&&!c.options));assert.deepEqual(errors,[]);console.log('topology browser authorization, direction, freshness, details and mobile passed');
}finally{await browser.close();await new Promise(r=>server.close(r))}
