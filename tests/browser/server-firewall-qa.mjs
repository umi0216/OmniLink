// Real DOM interactions; the fake API never touches a host firewall.
import {chromium} from '../../.local/qa/node_modules/playwright/index.mjs';
import {createServer} from 'node:http';
import {readFile,mkdir} from 'node:fs/promises';
import assert from 'node:assert/strict';
const root=new URL('../../internal/webui/static/',import.meta.url),files=new Map();
for(const p of ['shared/style.css','console/workspace.css','shared/server-firewall.css','shared/server-firewall.js'])files.set('/'+p,await readFile(new URL(p,root)));
const html='<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/shared/style.css"><link rel="stylesheet" href="/console/workspace.css"><link rel="stylesheet" href="/shared/server-firewall.css"><main id="panel" style="padding:20px"></main><script src="/shared/server-firewall.js"></script></html>';
const server=createServer((req,res)=>{res.setHeader('Content-Type',req.url.endsWith('.js')?'text/javascript':req.url.endsWith('.css')?'text/css':'text/html');res.end(files.get(req.url)||html)});await new Promise(r=>server.listen(0,'127.0.0.1',r));
const browser=await chromium.launch({headless:true}),page=await browser.newPage({viewport:{width:1200,height:1000}}),errors=[];page.on('pageerror',e=>errors.push(e.stack));
try{
 await page.goto('http://127.0.0.1:'+server.address().port);
 await page.evaluate(()=>{
  window.calls=[];window.holdPlan=false;window.offline=false;
  window.state={available:true,revision:0,policy:{enabled:false,input:'accept',output:'accept',forward:'accept',rules:[]}};
  window.api=async(path,o={})=>{if(offline)throw Error('助手不可达');const b=o.body?JSON.parse(o.body):null;calls.push({path,body:b});
   if(path==='/server-firewall')return structuredClone(state);
   if(path.endsWith('/plan')){if(holdPlan)await new Promise(r=>window.releasePlan=r);return {...b,id:'signed',expires_at:new Date(Date.now()+120000).toISOString()}}
   if(path.endsWith('/apply')){if(window.holdApply)await new Promise(r=>window.releaseApply=r);state.revision++;state.pending={next:{policy:b.policy,token:'token'},plan_id:b.id,deadline:new Date(Date.now()+120000).toISOString()};return structuredClone(state)}
   if(path.endsWith('/confirm')){if(b.token!=='token')throw Error('token');state.revision++;state.policy=state.pending.next.policy;delete state.pending;return structuredClone(state)}
   if(path.endsWith('/rollback')){if(b.token!=='token')throw Error('token');state.revision++;delete state.pending;return structuredClone(state)}
   throw Error(path)
  };
  window.panel=ServerFirewallControl.create();panel.mount(document.querySelector('#panel'),api);
 });
 await page.locator('[data-sf-edit]:enabled').click();await page.locator('[name=policy_enabled]').check();await page.locator('[data-sf-form] > .dialog-body > .form-grid [name=input]').selectOption('drop');await page.locator('[data-sf-management]').click();await page.locator('[data-sf-add]').click();
 const row=page.locator('[data-sf-rules] > details').last();await row.locator('[name=name]').fill('<img src=x onerror=alert(1)>');await row.locator('[name=family]').selectOption('ipv4');await row.locator('[name=source]').fill('192.0.2.10');await row.locator('[name=protocol]').selectOption('udp');await row.locator('[name=ports]').fill('8000-8100, 9000');await row.locator('[name=action]').selectOption('drop');
 await page.locator('[data-sf-plan]').click();await page.locator('[data-sf-apply]:enabled').waitFor();
 const planned=await page.evaluate(()=>calls.filter(x=>x.path.endsWith('/plan')).at(-1).body);assert.equal(planned.policy.enabled,true);assert.equal(planned.policy.input,'drop');assert.equal(planned.policy.rules[1].source,'192.0.2.10/32');assert.deepEqual(planned.policy.rules[1].ports,['8000-8100','9000']);
 await row.locator('[name=ports]').fill('8000-8101');assert(await page.locator('[data-sf-apply]').isDisabled());
 await page.evaluate(()=>holdPlan=true);await page.locator('[data-sf-plan]').click();await page.waitForFunction(()=>!!window.releasePlan);await row.locator('[name=source]').fill('192.0.2.11');await page.evaluate(()=>{holdPlan=false;releasePlan()});await page.locator('[data-sf-plan]:enabled').waitFor();assert(await page.locator('[data-sf-apply]').isDisabled(),'late preview enabled apply');
 await row.locator('[data-rule-up]').click();await page.locator('[data-sf-plan]').click();await page.evaluate(()=>holdApply=true);await page.locator('[data-sf-apply]:enabled').click();await page.waitForFunction(()=>!!window.releaseApply);assert(await page.locator('[name=policy_enabled]').isDisabled());assert(await row.locator('[name=source]').isDisabled());await page.keyboard.press('Escape');assert(await page.locator('[data-sf-dialog]').isVisible());await page.evaluate(()=>{holdApply=false;releaseApply()});await page.locator('[data-sf-dialog]').waitFor({state:'hidden'});assert(await page.locator('[data-sf-confirm]').isDisabled());assert.equal(await page.locator('[data-sf-status] img').count(),0);
 await page.locator('[data-sf-verified]').check();await page.locator('[data-sf-confirm]:enabled').click();await page.locator('[data-sf-edit]:enabled').waitFor();assert.equal(await page.locator('[data-sf-state]').innerText(),'已启用');assert.equal(await page.evaluate(()=>state.policy.rules[0].source),'192.0.2.11/32');
 // Disabling is a reversible trial, not immediate destruction of the saved rules.
 await page.locator('[data-sf-edit]').click();await page.locator('[name=policy_enabled]').uncheck();await page.locator('[data-sf-plan]').click();await page.locator('[data-sf-apply]:enabled').click();await page.locator('[data-sf-rollback]:enabled').click();await page.locator('[data-sf-edit]:enabled').waitFor();assert.equal(await page.locator('[data-sf-state]').innerText(),'已启用');
 const download=page.waitForEvent('download');await page.locator('[data-sf-export]').click();assert.equal((await download).suggestedFilename(),'omnilink-host-firewall.json');
 await page.evaluate(async()=>{offline=true;await panel.refresh()});assert(await page.locator('[data-sf-edit]').isDisabled());assert.match(await page.locator('[data-sf-error]').innerText(),/不可达/);await page.evaluate(async()=>{offline=false;await panel.refresh()});
 await page.setViewportSize({width:390,height:844});await page.locator('[data-sf-edit]').click();await page.locator('[data-sf-rules] summary').first().click();assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));await mkdir('.local/server-firewall',{recursive:true});await page.screenshot({path:'.local/server-firewall/mobile.png',fullPage:true});await page.keyboard.press('Escape');assert(!await page.locator('[data-sf-dialog]').isVisible());
 // A reply belonging to the old mount must not activate the new editor.
 await page.locator('[data-sf-edit]').click();await page.evaluate(()=>{holdPlan=true;releasePlan=null});await page.locator('[data-sf-plan]').click();await page.waitForFunction(()=>!!window.releasePlan);await page.evaluate(()=>{panel.unmount();panel.mount(document.querySelector('#panel'),api);holdPlan=false;releasePlan()});await page.locator('[data-sf-edit]:enabled').click();assert(await page.locator('[data-sf-apply]').isDisabled());
 assert.deepEqual(errors,[]);console.log('host firewall editor, ordering, signed previews, stale replies, confirm/rollback, failures and mobile passed');
}finally{await browser.close();await new Promise(r=>server.close(r))}
