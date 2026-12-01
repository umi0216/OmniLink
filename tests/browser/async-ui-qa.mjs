// Browser regressions for late responses, authority visibility and target isolation.
import {chromium} from '../../.local/qa/node_modules/playwright/index.mjs';
import {createServer} from 'node:http';
import {readFile,mkdir} from 'node:fs/promises';
import assert from 'node:assert/strict';
const root=new URL('../../',import.meta.url),files=new Map();
for(const p of ['shared/ingresses.js','shared/certificates.js','console/operations.js','shared/style.css','console/workspace.css'])files.set('/'+p,await readFile(new URL('internal/webui/static/'+p,root)));
const server=createServer((req,res)=>{res.setHeader('Content-Type',req.url.endsWith('.js')?'text/javascript':req.url.endsWith('.css')?'text/css':'text/html');res.end(files.get(req.url)||'<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><link rel="stylesheet" href="/shared/style.css"><link rel="stylesheet" href="/console/workspace.css"><main class="card-body" id="panel"></main></html>')});
await new Promise(r=>server.listen(0,'127.0.0.1',r));const browser=await chromium.launch({headless:true}),page=await browser.newPage({viewport:{width:1100,height:900}}),errors=[];page.on('pageerror',e=>errors.push(e.message));
const base='http://127.0.0.1:'+server.address().port;
try {
 await page.goto(base);await page.addScriptTag({url:'/shared/ingresses.js'});
 await page.evaluate(()=>{
  window.nodes=[{id:'a',name:'Node A',online:true},{id:'b',name:'Node B',online:true}];window.writes=[];
  window.api=async(path,options={})=>{
   if(options.method){writes.push({path,body:JSON.parse(options.body)});return {ok:true}}
   if(path.endsWith('/ingresses')){if(window.delayRead)await new Promise(r=>window.releaseRead=r);return {rules:[{id:'rule',name:path.includes('/a/')?'A service':'B service',listen:'0.0.0.0:18088',path:'/',enabled:true,backends:[{target:'127.0.0.1:8080',scheme:'http',weight:1}],tls:true,managed_tls:true,certificate_asset:'unavailable-certificate'}]}}
   if(path.endsWith('/services'))return {services:[]};if(path==='/peers')return {rules:[]};if(path.endsWith('/tls'))return {entries:[]};throw Error(path);
  };NodeIngress.mount(document.querySelector('#panel'),nodes,api);
 });
 await page.getByText('A service',{exact:true}).waitFor();
 await page.evaluate(()=>{window.delayRead=true;NodeIngress.mount(document.querySelector('#panel'),nodes,api)});await page.waitForFunction(()=>!!window.releaseRead);
 await page.locator('#ingress-node').selectOption('b');assert.equal(await page.getByText('A service',{exact:true}).count(),0);assert(await page.getByRole('button',{name:'新建入口',exact:true}).isDisabled());
 await page.evaluate(()=>{window.delayRead=false;window.releaseRead()});await page.getByText('B service',{exact:true}).waitFor();
 await page.getByRole('button',{name:'编辑',exact:true}).click();assert.equal(await page.locator('[name=certificate_asset]').inputValue(),'unavailable-certificate');await page.getByRole('button',{name:'保存',exact:true}).click();await page.getByText('原证书不可用，请重新选择',{exact:true}).waitFor();assert.equal(await page.evaluate(()=>writes.length),0);
 await page.locator('[name=certificate_asset]').selectOption('legacy');await page.getByRole('button',{name:'保存',exact:true}).click();await page.locator('#ingress-editor').waitFor({state:'hidden'});assert.equal(await page.evaluate(()=>writes.at(-1).path),'/managed/b/ingresses/rule');
 await mkdir(new URL('.local/ui-audit',root),{recursive:true});await page.screenshot({path:new URL('.local/ui-audit/04-ingress-host.png',root).pathname});
 // Polling preserves expanded grant details and does not hide an authority read error.
 await page.goto(base);await page.addScriptTag({url:'/shared/certificates.js'});
 await page.evaluate(()=>{window.panel=CertificateControl.create({admin:true});window.api=async path=>{if(path==='/local/tls')return {entries:[],received:[]};if(path==='/resources/certificates'){if(window.authorityError)throw Error('暂时不可达');return {assets:[],grants:[]}}throw Error(path)};panel.mount(document.querySelector('#panel'),api)});
 await page.getByText('暂无证书',{exact:true}).waitFor();await page.locator('details summary').click();await page.evaluate(()=>panel.refresh());assert(await page.locator('details').evaluate(d=>d.open));
 await page.evaluate(async()=>{window.authorityError=true;await panel.refresh()});await page.getByText('共享授权读取失败：暂时不可达',{exact:true}).waitFor();await page.screenshot({path:new URL('.local/ui-audit/05-certificate-error.png',root).pathname});
 // Leaving a page while a request is pending cannot paint the previous mount.
 await page.evaluate(()=>{panel.unmount();window.releaseTLS=null;let first=true;window.nextAPI=async path=>{if(path==='/local/tls'){if(first){first=false;return new Promise(r=>window.releaseTLS=r)}return {entries:[],received:[]}}return {assets:[],grants:[]}};panel.mount(document.querySelector('#panel'),nextAPI);panel.unmount();panel.mount(document.querySelector('#panel'),nextAPI)});
 await page.evaluate(()=>releaseTLS({entries:[],received:[]}));await page.getByText('暂无证书',{exact:true}).waitFor();
 // Folder requests complete out of order; only the latest path may be displayed.
 await page.goto(base);await page.addScriptTag({url:'/console/operations.js'});
 await page.evaluate(()=>{window.nodes=[{id:'a',name:'Node A',online:true},{id:'b',name:'Node B',online:true}];window.api=async path=>{if(path.endsWith('/info'))return {uid:1000,directory:'transfer',max_file_bytes:1024};if(path.includes('/files')){const wanted=new URL('http://test'+path).searchParams.get('path');if(wanted==='slow')await new Promise(r=>window.releaseFolder=r);return {path:wanted,entries:[{name:wanted+'-file',regular:true,size:1}]}}throw Error(path)};RemoteOperations.mount(document.querySelector('#panel'),nodes,api,'test')});
 await page.getByText('.-file',{exact:true}).waitFor();await page.getByLabel('相对目录',{exact:true}).fill('slow');await page.getByRole('button',{name:'打开目录',exact:true}).click();await page.waitForFunction(()=>!!window.releaseFolder);
 await page.getByLabel('相对目录',{exact:true}).fill('fast');await page.getByRole('button',{name:'打开目录',exact:true}).click();await page.getByText('fast-file',{exact:true}).waitFor();await page.evaluate(()=>releaseFolder());await page.waitForFunction(()=>document.querySelector('#ops-path').value==='fast');assert.equal(await page.getByText('slow-file',{exact:true}).count(),0);assert.equal(await page.getByRole('link',{name:'下载',exact:true}).getAttribute('href'),'/api/operations/a/file?path=fast%2Ffast-file');
 await page.getByRole('button',{name:'复制到节点',exact:true}).click();await page.evaluate(()=>{document.querySelector('#ops-node').value='b';document.querySelector('#ops-node').dispatchEvent(new Event('change'))});assert.equal(await page.locator('#ops-copy-dialog').evaluate(d=>d.open),false);
 await page.setViewportSize({width:390,height:844});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));assert.deepEqual(errors,[]);
 console.log(JSON.stringify({passed:true,host_switch:true,missing_certificate_explicit:true,authority_errors:true,disclosure_preserved:true,remount:true,directory_response_order:true,copy_target_isolation:true}));
}finally{await browser.close();await new Promise(r=>server.close(r))}
