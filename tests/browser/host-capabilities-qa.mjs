// Real DOM controllers with deterministic API responses; no host network writes.
import {chromium} from '../../.local/qa/node_modules/playwright/index.mjs';
import {createServer} from 'node:http';
import {readFile,mkdir} from 'node:fs/promises';
import assert from 'node:assert/strict';
const root=new URL('../../internal/webui/static/',import.meta.url),files=new Map();
for(const p of ['shared/style.css','console/workspace.css','shared/host-network.js','shared/logs.js'])files.set('/'+p,await readFile(new URL(p,root)));
const html='<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/shared/style.css"><link rel="stylesheet" href="/console/workspace.css"><main style="padding:20px"><div id="host"></div><div id="logs"></div></main><script src="/shared/host-network.js"></script><script src="/shared/logs.js"></script></html>';
const server=createServer((req,res)=>{res.setHeader('Content-Type',req.url.endsWith('.js')?'text/javascript':req.url.endsWith('.css')?'text/css':'text/html');res.end(files.get(req.url)||html)});
await new Promise(r=>server.listen(0,'127.0.0.1',r));const browser=await chromium.launch({headless:true}),page=await browser.newPage({viewport:{width:1200,height:900}}),errors=[];page.on('pageerror',e=>errors.push(e.stack));
try {
 await page.goto('http://127.0.0.1:'+server.address().port);
 await page.evaluate(()=>{
  window.calls=[];window.transactions=[];window.holdPlan=false;window.pendingPlan=null;
  window.api=async(path,options={})=>{const body=options.body?JSON.parse(options.body):null;calls.push({path,body});
   if(path==='/network')return {available:true,capabilities:[{kind:'host-network',available:true},{kind:'dhcp',available:true}],transactions};
   if(path==='/system')return {interfaces:[{name:'eth0',up:true},{name:'eth1',up:true}]};
   if(path==='/network/plan'){const result={id:'signed',request:body,expires_at:new Date(Date.now()+60000).toISOString()};if(holdPlan)return new Promise(resolve=>pendingPlan=()=>resolve(result));return result}
   if(path==='/network/apply'){transactions=[{transaction:'token',owner:body.request.owner,owned:body.request.resources,phase:'pending',confirm_before:new Date(Date.now()+30000).toISOString()}];return transactions[0]}
   if(path==='/network/confirm'){transactions[0].phase='confirmed';delete transactions[0].confirm_before;return transactions[0]}
   if(path==='/network/recover'){transactions=[];return {}}
   if(path==='/network/host-import')return {rules:[{direction:'input',family:'ipv4',protocol:'tcp',ports:[443],action:'accept'}]};
   if(path==='/network/host-export')return {text:'iptables -A INPUT -i ol-lan -p tcp --dport 443 -j ACCEPT\n'};
   if(path.startsWith('/logs?')){const q=new URLSearchParams(path.split('?')[1]);return {rows:[{id:q.get('before')==='5'?4:6,at:new Date().toISOString(),kind:q.get('kind'),level:'WARN',message:'<script>test</script>',source:'192.0.2.20',service:'private-test',path:'/app',method:'GET',status:200}],next:q.get('before')==='5'?0:5,persistent:true,retention:'bounded'}};
   throw Error('unknown '+path)
  };
  window.host=HostNetworkControl.create();host.mount(document.querySelector('#host'),api);
  window.logs=LogControl.create();logs.mount(document.querySelector('#logs'),api,[{action:'create',detail:'network',at:new Date().toISOString()}]);
 });
 await page.locator('[data-host-new]:enabled').click();
 await page.locator('[name=parent]').selectOption('eth0');await page.locator('[name=addresses]').fill('192.0.2.1/24\nfd42:100::1/64');
 await page.locator('[data-host-zone] summary').first().click();await page.locator('[data-host-rule-add]').click();
 await page.locator('[data-host-rules] [name=ports]').fill('80 443');
 await page.locator('[data-host-nat-section] summary').click();await page.locator('[data-host-nat-add]').click();await page.locator('[data-host-nat] [name=source]').fill('192.0.2.0/24');await page.locator('[data-host-nat] [name=egress]').selectOption('eth1');
 await page.locator('[data-host-dhcp-section] summary').click();await page.locator('[name=dhcp]').check();await page.locator('[name=start]').fill('192.0.2.100');await page.locator('[name=end]').fill('192.0.2.150');await page.locator('[name=router]').fill('192.0.2.1');
 await page.locator('[data-host-form] [type=submit]').click();await page.locator('[data-host-apply]:enabled').waitFor();
 let request=await page.evaluate(()=>calls.findLast(c=>c.path==='/network/plan').body);assert.equal(request.resources[0].spec.kind,'vlan');assert.equal(request.resources[0].spec.nat[0].kind,'masquerade');assert.deepEqual(request.resources[0].spec.zone.rules[0].ports,[80,443]);assert.equal(request.resources[0].spec.dhcp.start,'192.0.2.100');assert.equal(request.owner.network,'local-system');
 // Edits invalidate signed preview; late response cannot re-enable apply.
 await page.locator('[name=mtu]').fill('1400');assert(await page.locator('[data-host-apply]').isDisabled());
 await page.evaluate(()=>holdPlan=true);await page.locator('[data-host-form] [type=submit]').click();await page.waitForFunction(()=>!!pendingPlan);await page.locator('[name=mtu]').fill('1450');await page.evaluate(()=>{holdPlan=false;pendingPlan()});await page.locator('[data-host-form] [type=submit]:enabled').waitFor();assert(await page.locator('[data-host-apply]').isDisabled());
 await page.locator('[data-host-form] [type=submit]').click();await page.locator('[data-host-apply]:enabled').click();await page.locator('[data-host-dialog]').waitFor({state:'hidden'});await page.locator('[data-host-confirm]').click();await page.getByText('已应用',{exact:true}).waitFor();
 page.once('dialog',d=>d.accept());await page.locator('[data-host-recover]').click();await page.getByText('暂无受管网络',{exact:true}).waitFor();
 await page.locator('[data-host-new]').click();await page.locator('[name=kind]').selectOption('bridge');assert(await page.locator('[data-host-vlan]').isHidden());await page.locator('[name=addresses]').fill('192.0.2.1/24');
 await page.locator('[data-host-zone] summary').first().click();await page.getByText('iptables 导入 / 导出',{exact:true}).click();await page.locator('[name=iptables]').fill('iptables -A INPUT -i ol-lan -p tcp --dport 443 -j ACCEPT');await page.locator('[data-host-import]').click();await page.locator('[data-host-rules] [name=ports]').waitFor();assert.equal(await page.locator('[data-host-rules] [name=ports]').inputValue(),'443');
 const downloadPromise=page.waitForEvent('download');await page.locator('[data-host-export]').click();assert.equal((await downloadPromise).suggestedFilename(),'omnilink-filter.rules');
 await mkdir(new URL('../../.local/capability-completion/screenshots/',import.meta.url),{recursive:true});
 await page.screenshot({path:new URL('../../.local/capability-completion/screenshots/host-editor.png',import.meta.url).pathname,fullPage:true});
 await page.setViewportSize({width:390,height:844});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));await page.screenshot({path:new URL('../../.local/capability-completion/screenshots/host-mobile.png',import.meta.url).pathname,fullPage:true});await page.locator('[data-host-close]').click();
 await page.locator('[data-log-kind=access]').click();await page.getByRole('cell').filter({hasText:'192.0.2.20'}).waitFor();await page.locator('[data-log-more]').click();await page.waitForFunction(()=>calls.some(c=>c.path.includes('before=5')));assert(await page.locator('[data-log-more]').isDisabled());
 await page.locator('[data-log-kind=runtime]').click();await page.getByText('<script>test</script>',{exact:true}).waitFor();assert.equal(await page.locator('[data-log-list] script').count(),0);await page.locator('[data-log-kind=runtime]').focus();await page.keyboard.press('Home');assert.equal(await page.locator('[data-log-kind=operation]').getAttribute('aria-selected'),'true');
 await page.locator('[data-log-kind=access]').click();const logDownload=page.waitForEvent('download');await page.locator('[data-log-export]').click();assert.equal((await logDownload).suggestedFilename(),'omnilink-access-logs.json');
 await page.evaluate(()=>{host.unmount();logs.unmount()});assert.deepEqual(errors,[]);console.log('host network preview/edit/apply/confirm/recover, DHCP/NAT payloads, iptables translation, log paging/export, keyboard/mobile passed');
} finally {await browser.close();await new Promise(r=>server.close(r))}
