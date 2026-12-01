import {chromium} from '../../.local/qa/node_modules/playwright/index.mjs';
import {createServer} from 'node:http';
import {readFile,mkdir} from 'node:fs/promises';
import assert from 'node:assert/strict';
const root=new URL('../../',import.meta.url),files=new Map();
for(const p of ['shared/frames.js','shared/style.css','console/workspace.css'])files.set('/'+p,await readFile(new URL('internal/webui/static/'+p,root)));
const server=createServer((req,res)=>{if(files.has(req.url)){res.setHeader('Content-Type',req.url.endsWith('.js')?'application/javascript':'text/css');res.end(files.get(req.url));return;}res.end('<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><link rel="stylesheet" href="/shared/style.css"><link rel="stylesheet" href="/console/workspace.css"><main class="card-body" id="panel"></main><script src="/shared/frames.js"></script></html>')});
await new Promise(r=>server.listen(0,'127.0.0.1',r));const browser=await chromium.launch({headless:true}),page=await browser.newPage({viewport:{width:1100,height:900}}),errors=[];page.on('pageerror',e=>errors.push(e.message));
try{
 await page.goto('http://127.0.0.1:'+server.address().port);
 await page.evaluate(()=>{window.writes=[];const ref=id=>({network:'test',id,revision:'v1'}),domain={ref:ref('segment'),enabled:true,name:'Segment',vni:42,routing_domain:'l2'};window.resources={schema:6,bridge_domains:[domain],addresses:['a','b'].map((owner,i)=>({ref:ref('ip-'+owner),enabled:true,owner,routing_domain:'l2',prefixes:[`198.18.0.${i+1}/32`],expires_at:'2099-01-01T00:00:00Z'})),macs:['a','b'].map((owner,i)=>({ref:ref(owner),enabled:true,owner,domain:domain.ref,mac:`02:00:00:00:00:0${i+1}`,expires_at:'2099-01-01T00:00:00Z',ips:{prefixes:[`198.18.0.${i+1}/32`]}})),services:['a','b'].map(owner=>({definition:{kind:'frame',ref:ref('service-'+owner),owner,name:'Frame '+owner}}))};window.state={configs:[],states:{},enabled:true,node_id:'a'};window.panel=FrameControl.create({admin:true});panel.mount(document.querySelector('#panel'),async(path,options={})=>{const b=options.body?JSON.parse(options.body):null;if(options.method)writes.push({path,body:b});if(path==='/local/frames/plan'){if(window.delayPlan)await new Promise(r=>window.releasePlan=r);return {preview_only:true,plans:[{request:{resources:[{},{}]}}]};}if(path==='/local/frames'){if(b)state.configs=b.configs;return structuredClone(state)};if(path==='/local/bindings')return {resources:window.localResources||resources};if(path==='/resources')return resources;if(path==='/resources/mesh-grants')return[];if(path==='/resources/frames/macs'){if(window.delayMAC)await new Promise(r=>window.releaseMAC=r);return {ok:true}};throw Error(path)})});
 await page.getByRole('button',{name:'＋ 接入',exact:true}).click();assert.equal(await page.getByLabel('MAC / 二层域').locator('option').count(),1);assert.equal(await page.getByLabel('本机 IP',{exact:true}).inputValue(),'198.18.0.1/32');assert(await page.getByRole('button',{name:'应用',exact:true}).isDisabled());await page.getByRole('button',{name:'预览',exact:true}).click();await page.getByLabel('TAP 接口').fill('ol-test');assert(await page.getByRole('button',{name:'应用',exact:true}).isDisabled());await page.getByRole('button',{name:'预览',exact:true}).click();await page.getByRole('button',{name:'应用',exact:true}).click();await page.locator('[data-frame-dialog]').waitFor({state:'hidden'});
 const writes=await page.evaluate(()=>window.writes);assert.equal(writes.at(-1).path,'/local/frames');assert.equal(writes.at(-1).body.configs[0].ownership.allocations[0].id,'a');assert.equal(writes.at(-1).body.configs[0].interface,'ol-test');assert(!('forward_subnets' in writes.at(-1).body.configs[0]));
 await page.getByRole('button',{name:'互访授权',exact:true}).click();const checks=page.locator('[data-frame-services] input');await checks.nth(0).check();assert(await page.getByRole('button',{name:'允许互访',exact:true}).isDisabled());await checks.nth(1).check();await page.getByText('2 节点 · 2 条定向授权',{exact:true}).waitFor();await page.getByRole('button',{name:'允许互访',exact:true}).click();await page.locator('[data-frame-access]').waitFor({state:'hidden'});assert.equal(await page.evaluate(()=>writes.at(-1).path),'/resources/mesh-grants');
 await page.getByRole('button',{name:'域 / 地址',exact:true}).click();assert.equal(await page.getByLabel('节点 IP 授权').locator('option').count(),2);assert.equal(await page.getByLabel('MAC',{exact:true}).inputValue().then(x=>x.slice(0,3)),'02:');
 // Authority-wide choices survive a background refresh of the smaller node projection.
 await page.getByLabel('节点 IP 授权').selectOption({label:'b · 198.18.0.2/32'});
 const mac=await page.getByLabel('MAC',{exact:true}).inputValue();
 await page.evaluate(async()=>{window.localResources={schema:6,bridge_domains:[],addresses:[],macs:[]};await panel.refresh()});
 assert.equal(await page.getByLabel('MAC',{exact:true}).inputValue(),mac);
 await page.evaluate(()=>{window.delayMAC=true});await page.getByRole('button',{name:'分配',exact:true}).click();
 await page.waitForFunction(()=>!!window.releaseMAC);
 // Repeated form submits cannot issue a second allocation while the first is pending.
 await page.locator('[data-frame-mac]').evaluate(f=>f.dispatchEvent(new Event('submit',{bubbles:true,cancelable:true})));
 assert.equal(await page.evaluate(()=>writes.filter(w=>w.path==='/resources/frames/macs').length),1);
 assert.equal(await page.evaluate(()=>writes.at(-1).body.owner),'b');
 assert.equal(await page.evaluate(()=>writes.at(-1).body.ips.allocations[0].id),'ip-b');
 await page.evaluate(()=>{window.delayMAC=false;window.releaseMAC()});
 await page.waitForFunction(()=>!document.querySelector('[data-frame-mac]').dataset.busy);
 assert.equal(await page.locator('[data-frame-admin] .form-error').textContent(),'');
 await page.locator('[data-frame-admin] [data-frame-close]').click();
 // Different routing domains are not offered as interchangeable IP authorizations.
 await page.evaluate(()=>{resources.bridge_domains.push({ref:{network:'test',id:'other',revision:'v1'},enabled:true,name:'Other',vni:43,routing_domain:'other'})});
 await page.getByRole('button',{name:'域 / 地址',exact:true}).click();await page.locator('[data-frame-mac] [name=domain]').selectOption({label:'Other · 43'});
 assert(await page.getByRole('button',{name:'分配',exact:true}).isDisabled());await page.getByText('路由域 other 无有效 IP 授权，请在节点服务 → 地址授权中分配',{exact:true}).waitFor();
 await page.locator('[data-frame-mac] [name=domain]').selectOption({label:'Segment · 42'});
 await mkdir(new URL('.local/ui-audit',root),{recursive:true});await page.locator('[data-frame-address-help]').scrollIntoViewIfNeeded();await page.screenshot({path:new URL('.local/ui-audit/03-frame-fixed.png',root).pathname});
 // Expiry cannot shift an index and silently choose a different node.
 await page.getByLabel('节点 IP 授权').selectOption({label:'a · 198.18.0.1/32'});
 await page.evaluate(()=>{const Original=Date;window.Date=class extends Original {constructor(...args){super(...(args.length?args:['2100-01-01T00:00:00Z']))}static now(){return new Original('2100-01-01T00:00:00Z').getTime()}};window.restoreDate=()=>window.Date=Original});
 await page.getByRole('button',{name:'分配',exact:true}).click();await page.getByText('IP 授权已失效，请重新选择',{exact:true}).waitFor();assert.equal(await page.evaluate(()=>writes.filter(w=>w.path==='/resources/frames/macs').length),1);
 await page.evaluate(()=>{restoreDate();window.localResources=null});await page.locator('[data-frame-admin] [data-frame-close]').click();await page.evaluate(()=>panel.refresh());
 // A delayed preview must not re-enable Apply after edits.
 await page.getByRole('button',{name:'配置',exact:true}).click();await page.evaluate(()=>window.delayPlan=true);await page.getByRole('button',{name:'预览',exact:true}).click();await page.waitForFunction(()=>!!window.releasePlan);await page.getByLabel('TAP 接口').fill('ol-changed');await page.evaluate(()=>releasePlan());await page.waitForFunction(()=>!document.querySelector('[data-frame-form]').dataset.busy);assert(await page.getByRole('button',{name:'应用',exact:true}).isDisabled());await page.evaluate(()=>window.delayPlan=false);
 // Concurrent config changes cannot overwrite an unrelated interface by array index.
 await page.evaluate(async()=>{state.configs.unshift({...structuredClone(state.configs[0]),interface:'ol-other'});await panel.refresh()});await page.getByRole('button',{name:'预览',exact:true}).click();await page.getByText('本机配置已变化，请关闭后重新打开',{exact:true}).waitFor();await page.locator('[data-frame-dialog] [data-frame-close]').click();await page.evaluate(async()=>{state.configs.shift();await panel.refresh()});

 await page.evaluate(async()=>{state.states.segment={state:'ready',links:2};state.declaration_error='发布失败 <img src=x onerror=alert(1)>';await panel.refresh()});assert.equal(await page.locator('[data-frame-error]').textContent(),'发布失败 <img src=x onerror=alert(1)>');assert.equal(await page.locator('[data-frame-error] img').count(),0);await page.getByText('2 会话',{exact:true}).waitFor();await page.evaluate(async()=>{state.declaration_error='';await panel.refresh()});assert.equal(await page.locator('[data-frame-error]').textContent(),'');
 await page.evaluate(async()=>{state.enabled=false;await panel.refresh()});assert(await page.getByRole('button',{name:'＋ 接入',exact:true}).isDisabled());await page.setViewportSize({width:390,height:844});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));await mkdir(new URL('.local/frame-qa',root),{recursive:true});await page.screenshot({path:new URL('.local/frame-qa/mobile.png',root).pathname,fullPage:true});assert.deepEqual(errors,[]);console.log(JSON.stringify({passed:true,ownership:true,preview_invalidation:true,directed_grants:true,role_gating:true,mobile:true}));
}finally{await browser.close();server.close()}
