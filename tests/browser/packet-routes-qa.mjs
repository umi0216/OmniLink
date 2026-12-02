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
  const ref=id=>({network:'test',id,revision:'v1'});
  const service={schema:1,ref:ref('network'),owner:'provider',kind:'network',name:'目标网络',enabled:true,network_service:{targets:{prefixes:['10.42.0.1/32']}}};
  const grant={ref:ref('grant'),service:service.ref,provider:'provider',consumer:'consumer',enabled:true,limits:{sessions:8},packet_paths:[['consumer','router','provider']]};
  window.resources={schema:11,network:'test',addresses:[{ref:ref('source'),owner:'consumer',routing_domain:'mesh',prefixes:['10.42.0.2/32'],enabled:true,expires_at:'2099-01-01T00:00:00Z'}],services:[{definition:service,local:{id:'network',kind:'network'}}],grants:[grant]};window.writes=[];window.bindings=[];
  const offer={service,grant,packet_paths:[{id:'a'.repeat(64),nodes:grant.packet_paths[0]}],choices:[{id:'mesh-wg',label:'Mesh',profile:'omnilink-native-wireguard-v1',supported:true,access:{mode:'mesh',protocol:'ip-native',networks:['tcp','udp'],families:['ipv4']}}]};
  ResourceServices.create({admin:true}).mount(document.querySelector('#panel'),{local_node:{id:'consumer',name:'使用方',available:true,joined:true},nodes:[{id:'consumer',name:'使用方'},{id:'router',name:'中转方'},{id:'provider',name:'提供方'}].map(n=>({...n,managed:true,online:true}))},async(path,opts={})=>{
   const body=opts.body?JSON.parse(opts.body):null;if(opts.method)writes.push({path,body});
   if(path==='/local/services')return {services:[],statuses:[]};
   if(path==='/local/bindings'){if(body){bindings.push({...body.binding,ref:ref('binding')});return bindings.at(-1)}return {resources,bindings,statuses:{}}}
   if(path==='/local/binding-options')return {offers:[offer],valid:true};
   if(path==='/local/binding-plan')return {execution:{support:'native',pipeline:{input:'packet',families:['ipv4']}},access:body.binding.access};
   if(path==='/resources')return structuredClone(resources);
   if(path==='/resources/status')return {active:true,enabled:true};
   if(path==='/peers')return {rules:[],catalog:{}};
   if(path==='/resources/packet-routes/activate'){resources.schema=12;return structuredClone(resources)}
   if(path==='/resources/grants')return {...grant,...body};
   throw Error(path);
  });
 });
 await page.locator('[data-tab=grants]').click();await page.getByRole('button',{name:'新增授权',exact:true}).click();
 await page.locator('#srv-grant-form [name=consumer]').selectOption('consumer');await page.locator('#srv-grant-form [name=source]').selectOption('0');
 await page.getByText('授权中转路径',{exact:true}).click();await page.getByRole('button',{name:'＋ 路径',exact:true}).click();await page.getByLabel('路径 1 第 1 跳',{exact:true}).selectOption('router');
 await page.getByRole('button',{name:'＋ 中转',exact:true}).click();await page.getByLabel('路径 1 第 2 跳',{exact:true}).selectOption('router');
 await page.locator('#srv-grant-form').getByRole('button',{name:'授权',exact:true}).click();await page.getByText('请选择不重复的中转节点',{exact:true}).waitFor();assert.equal((await page.evaluate(()=>writes)).length,0);
 await page.getByRole('button',{name:'移除末跳',exact:true}).click();await page.locator('#srv-grant-form').getByRole('button',{name:'授权',exact:true}).click();await page.locator('#srv-grant').waitFor({state:'hidden'});
 let writes=await page.evaluate(()=>window.writes);assert.deepEqual(writes.map(v=>v.path),['/resources/packet-routes/activate','/resources/grants']);assert.deepEqual(writes.at(-1).body.packet_paths,[['consumer','router','provider']]);
 await page.locator('[data-tab=use]').click();await page.getByRole('button',{name:'新增接入',exact:true}).click();await page.getByLabel('转发路径',{exact:true}).selectOption('a'.repeat(64));await page.getByRole('button',{name:'预览',exact:true}).click();await page.getByLabel('转发路径',{exact:true}).selectOption('');assert(await page.getByRole('button',{name:'启用接入',exact:true}).isDisabled());await page.getByLabel('转发路径',{exact:true}).selectOption('a'.repeat(64));await page.getByRole('button',{name:'预览',exact:true}).click();await page.getByRole('button',{name:'启用接入',exact:true}).click();await page.locator('#srv-use').waitFor({state:'hidden'});writes=await page.evaluate(()=>window.writes);assert.equal(writes.at(-1).body.binding.access.packet_route,'a'.repeat(64));
 await page.setViewportSize({width:390,height:844});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));assert.deepEqual(errors,[]);console.log('Packet route UI passed: ordered authorization, loop rejection, schema gate, explicit selection and preview invalidation.');
} finally {await browser.close();server.close()}
