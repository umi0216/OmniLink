import {chromium} from '../../.local/qa/node_modules/playwright/index.mjs';
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import assert from 'node:assert/strict';
const root=new URL('../../',import.meta.url),files=new Map();
for(const p of ['shared/services.js','shared/navigation.js','shared/style.css','console/workspace.css'])files.set('/'+p,await readFile(new URL('internal/webui/static/'+p,root)));
const server=createServer((req,res)=>{if(files.has(req.url)){res.setHeader('Content-Type',req.url.endsWith('.js')?'application/javascript':'text/css');res.end(files.get(req.url));return}res.end('<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><link rel="stylesheet" href="/shared/style.css"><link rel="stylesheet" href="/console/workspace.css"><main id="panel"></main><script>window.PrivateProxies={create:()=>({unmount(){},mount(){}})}</script><script src="/shared/navigation.js"></script><script src="/shared/services.js"></script></html>')});
await new Promise(r=>server.listen(0,'127.0.0.1',r));
const browser=await chromium.launch({headless:true}),page=await browser.newPage({viewport:{width:1100,height:900}}),errors=[];
page.on('pageerror',e=>errors.push(e.message));page.on('dialog',d=>d.accept());
try {
 await page.goto('http://127.0.0.1:'+server.address().port);
 await page.evaluate(()=>{
  const ref={network:'test',id:'allocation',revision:'r1'};
  window.address={schema:1,ref,owner:'node',routing_domain:'mesh',generation:1,prefixes:['10.42.0.1/32','fd42::1/128'],expires_at:'2099-01-01T00:00:00Z',enabled:true};
  window.resources={schema:10,network:'test',addresses:[address],services:[],grants:[],address_releases:[]};window.waiting=['node'];window.writes=[];
  ResourceServices.create({admin:true}).mount(document.querySelector('#panel'),{local_node:{id:'node',name:'本节点',available:true,joined:true},nodes:[{id:'node',name:'测试节点',managed:true,online:true}]},async(path,opts={})=>{
   const body=opts.body?JSON.parse(opts.body):null;
   if(opts.method)writes.push({path,body});
   if(path==='/local/services')return {services:[],statuses:[]};
   if(path==='/local/bindings')return {resources,bindings:[],statuses:{}};
   if(path==='/local/binding-options')return {offers:[],valid:true};
   if(path==='/resources')return structuredClone(resources);
   if(path==='/resources/status')return {active:true,enabled:true};
   if(path==='/peers')return {rules:[],catalog:{}};
   if(path==='/resources/addresses/release/activate'){resources.schema=11;return structuredClone(resources)}
   if(path==='/resources/addresses/allocation/release'){
    if(body){address.enabled=false;resources.address_releases=[{allocation:ref,challenge:'challenge',state:'draining',participants:[{node:'node',identity:'key'}]}];return resources.address_releases[0]}
    return {release:resources.address_releases[0],waiting};
   }
   if(path==='/resources/addresses/allocation/release/finish'){if(waiting.length)throw Error('未确认');resources.address_releases[0].state='released';return resources.address_releases[0]}
   throw Error(path);
  });
 });
 await page.locator('[data-tab=addresses]').click();
 await page.getByRole('button',{name:'安全回收',exact:true}).click();
 await page.getByText('等待 1 个节点',{exact:true}).waitFor();
 assert(await page.getByRole('button',{name:'完成回收',exact:true}).isDisabled());
 assert.deepEqual((await page.evaluate(()=>writes)).map(v=>v.path),['/resources/addresses/release/activate','/resources/addresses/allocation/release']);
 await page.evaluate(()=>waiting=[]);
 await page.getByRole('button',{name:'刷新确认',exact:true}).click();
 await page.getByText('全部确认',{exact:true}).waitFor();
 await page.getByRole('button',{name:'完成回收',exact:true}).click();
 await page.locator('#srv-release-state').getByText('已回收',{exact:true}).waitFor();
 assert(await page.getByRole('button',{name:'完成回收',exact:true}).isDisabled());
 const finish=await page.evaluate(()=>writes.at(-1));assert.equal(finish.body.challenge,'challenge');assert.equal(finish.body.ref.id,'allocation');
 await page.setViewportSize({width:390,height:844});
 assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
 assert.deepEqual(errors,[]);
 console.log('Address release UI passed: explicit revocation, pending acknowledgement gate, completion and mobile layout.');
} finally {await browser.close();server.close()}
