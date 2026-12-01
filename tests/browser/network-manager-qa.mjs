import {chromium} from '../../.local/qa/node_modules/playwright/index.mjs';
import {createServer} from 'node:http';
import {readFile,mkdir} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import assert from 'node:assert/strict';
const root=new URL('../../',import.meta.url),files=new Map();
for(const path of ['shared/routing.js','shared/dns.js','shared/route-policy.js','shared/network.js','shared/style.css','console/workspace.css'])files.set('/'+path,await readFile(new URL('internal/webui/static/'+path,root)));
const server=createServer((req,res)=>{if(files.has(req.url)){res.setHeader('Content-Type',req.url.endsWith('.js')?'application/javascript':'text/css');res.end(files.get(req.url));return;}res.setHeader('Content-Type','text/html');res.end('<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><link rel="stylesheet" href="/shared/style.css"><link rel="stylesheet" href="/console/workspace.css"><div id="panel"></div><script src="/shared/route-policy.js"></script><script src="/shared/dns.js"></script><script src="/shared/routing.js"></script><script src="/shared/network.js"></script></html>');});
await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
const browser=await chromium.launch({headless:true});const page=await browser.newPage({viewport:{width:1100,height:850}});const errors=[];page.on('pageerror',e=>errors.push(e.message));
try{
 await page.goto('http://127.0.0.1:'+server.address().port);
 await page.evaluate(()=>{
  window.calls=[];window.netStatus={available:true,transactions:[]};window.panel=NetworkManagement.create();
  window.api=async(path,options={})=>{const body=options.body?JSON.parse(options.body):null;calls.push({path,body});
   if(path==='/network')return structuredClone(netStatus);
   if(path==='/bindings')return{bindings:[{name:'出口 A',enabled:true,consumer:'B',ref:{network:'n',id:'b',revision:'r'},access:{mode:'packet-listener',protocol:'ip',families:['ipv4','ipv6']}},...(window.dnsBindings||[])]};
   if(path==='/bindings/plan')return{preview_only:true,access:body.binding.access};
   if(path==='/bindings/dns-b'){dnsBindings[0]={...body.binding,ref:{...body.binding.ref,revision:'dns-next'}};return dnsBindings[0];}
   if(path==='/network/plan')return{id:'plan',request:body};
   if(path==='/network/apply'){netStatus.transactions=[{owner:body.request.owner,applied_revision:'r',transaction:'token',selection:body.request.selection,phase:'pending',confirm_before:new Date(Date.now()+60000).toISOString(),owned:body.request.resources}];return netStatus.transactions[0];}
   if(path==='/network/confirm'){netStatus.transactions[0].phase='confirmed';delete netStatus.transactions[0].confirm_before;return netStatus.transactions[0];}
   if(path==='/network/recover'){netStatus.transactions=[];return{phase:'idle'};}
   throw Error('unexpected request '+path);
  };panel.mount(document.querySelector('#panel'),api);
 });
 await page.getByRole('button',{name:'＋ 配置',exact:true}).click();
 assert.equal(await page.getByRole('checkbox',{name:/内核守卫/}).isDisabled(),true);
 await page.getByLabel('接口',{exact:true}).fill('ol-qa');await page.getByLabel('接入',{exact:true}).selectOption('0');await page.getByLabel('目标网段').fill('198.19.0.0/24');
 await page.getByRole('button',{name:'预览',exact:true}).click();await page.getByText('4 项变更 · 应用后需确认').waitFor();
 const planned=await page.evaluate(()=>calls.find(c=>c.path==='/network/plan').body);
 assert.deepEqual(planned.owner,{network:'n',node:'B',binding:'b'});assert.equal(planned.resources[2].spec.bypass_service,true);assert.equal(planned.resources[1].spec.routes[1].blackhole,true);
 await page.getByLabel('MTU',{exact:true}).fill('1300');assert.equal(await page.getByRole('button',{name:'应用',exact:true}).isDisabled(),true);
 await page.getByRole('button',{name:'预览',exact:true}).click();await page.getByRole('button',{name:'应用',exact:true}).click();await page.getByRole('button',{name:'确认保留',exact:true}).waitFor();
 assert.equal(await page.evaluate(()=>calls.some(c=>c.path==='/network/confirm')),false,'application must not auto-confirm');
 await page.getByRole('button',{name:'确认保留',exact:true}).click();await page.getByText('已应用',{exact:true}).waitFor();
 await page.evaluate(async()=>{netStatus.transactions[0].error='<img src=x onerror="window.injected=1">';await panel.refresh();});assert.equal(await page.locator('#panel img').count(),0);
 await mkdir(new URL('.local/screenshots/',root),{recursive:true});await page.screenshot({path:fileURLToPath(new URL('.local/screenshots/network-manager-desktop.png',root)),fullPage:true,animations:'disabled'});
 await page.getByRole('button',{name:'撤回',exact:true}).click();await page.getByText('暂无配置',{exact:true}).waitFor();
 await page.getByRole('button',{name:'＋ 配置',exact:true}).click();await page.getByLabel('接入',{exact:true}).selectOption('0');await page.getByLabel('接口 IP · 可多填').fill('198.18.99.2/32 fd42:40::2/128');await page.getByLabel('目标网段').fill('198.19.0.0/24\nfd42:41::/64');await page.getByRole('button',{name:'预览',exact:true}).click();await page.getByText('6 项变更 · 应用后需确认').waitFor();
 const dual=await page.evaluate(()=>calls.filter(c=>c.path==='/network/plan').at(-1).body);assert.equal(dual.resources[0].spec.mtu,1280);assert.deepEqual(dual.resources.filter(r=>r.spec.bypass_service).map(r=>r.spec.family),['ipv4','ipv6']);assert.equal(dual.resources[1].spec.routes.length,4);await page.getByRole('button',{name:'关闭网络配置'}).click();
 await page.evaluate(async()=>{netStatus.capabilities=[{kind:'firewall',available:true}];await panel.refresh();});
 await page.getByRole('button',{name:'＋ 配置',exact:true}).click();await page.getByRole('checkbox',{name:/内核守卫/}).check();await page.getByRole('button',{name:'预览',exact:true}).click();await page.getByText('内核守卫需要包接入和目标网段',{exact:true}).waitFor();
 await page.getByLabel('接入',{exact:true}).selectOption('0');await page.getByLabel('目标网段').fill('8.8.8.0/24');await page.getByRole('button',{name:'预览',exact:true}).click();await page.getByText('4 项变更 · 应用后需确认').waitFor();
 const guard=await page.evaluate(()=>calls.filter(c=>c.path==='/network/plan').at(-1).body);assert.equal(guard.kernel_guard,true);assert.equal(guard.resources.some(r=>r.kind==='firewall'),false,'browser must not author ACLs or leases');await page.getByRole('button',{name:'关闭网络配置'}).click();
 // Destination policy editor reuses the signed network transaction flow.
 await page.getByRole('button',{name:'＋ 路由策略',exact:true}).click();
 await page.getByLabel('接入',{exact:true}).selectOption('0');await page.getByLabel('接口 IP · 可多填').fill('198.18.99.2/32 fd42:40::2/128');
 await page.getByLabel('目标 IP / 网段 1',{exact:true}).fill('0.0.0.0/0');await page.getByRole('button',{name:'预览',exact:true}).click();await page.getByText('默认路由请使用默认出口模式',{exact:true}).waitFor();
 await page.getByLabel('目标 IP / 网段 1',{exact:true}).fill('8.8.8.8');await page.getByRole('button',{name:'＋ 添加网段',exact:true}).click();await page.getByLabel('目标 IP / 网段 2',{exact:true}).fill('8.8.8.0/24');await page.getByRole('button',{name:'预览',exact:true}).click();await page.getByText('目标网段重复或重叠',{exact:true}).waitFor();
 await page.getByLabel('目标 IP / 网段 2',{exact:true}).fill('2606:4700::/32');await page.getByRole('button',{name:'预览',exact:true}).click();await page.getByText('6 项变更 · 应用后需确认').waitFor();
 const visual=await page.evaluate(()=>calls.filter(c=>c.path==='/network/plan').at(-1).body);assert.equal(visual.resources[1].spec.routes[0].destination,'8.8.8.8/32');assert.equal(visual.resources[1].spec.routes[2].destination,'2606:4700::/32');assert.equal(visual.resources[0].spec.kind,undefined);assert.equal(visual.resources[0].kind,'tun');
 await page.getByText('匹配条件',{exact:true}).click();await page.getByLabel('本机账号 UID',{exact:true}).fill('1001');assert(await page.getByRole('button',{name:'应用',exact:true}).isDisabled());await page.getByRole('button',{name:'预览',exact:true}).click();let selected=await page.evaluate(()=>calls.filter(c=>c.path==='/network/plan').at(-1).body);assert(selected.resources.filter(r=>r.kind==='rule'&&!r.spec.bypass_service).every(r=>r.spec.uid===1001));assert(selected.resources.filter(r=>r.spec.bypass_service).every(r=>r.spec.uid===undefined));await page.getByLabel('源 IP / 网段',{exact:true}).fill('198.18.99.2/32');await page.getByRole('button',{name:'预览',exact:true}).click();await page.getByText('源与目标需使用同一地址族',{exact:true}).waitFor();await page.getByLabel('源 IP / 网段',{exact:true}).fill('');await page.getByRole('button',{name:'预览',exact:true}).click();
 assert.match(await page.locator('[data-route-path]').innerText(),/出口 A/);await page.screenshot({path:fileURLToPath(new URL('.local/screenshots/visual-routes-desktop.png',root)),fullPage:true,animations:'disabled'});
 await page.setViewportSize({width:390,height:844});await page.locator('[data-route-path]').scrollIntoViewIfNeeded();await page.screenshot({path:fileURLToPath(new URL('.local/screenshots/visual-routes-mobile.png',root)),fullPage:true,animations:'disabled'});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
 await page.getByRole('button',{name:'应用',exact:true}).click();await page.getByRole('button',{name:'确认保留',exact:true}).click();await page.getByRole('button',{name:'＋ 路由策略',exact:true}).click();assert.equal(await page.locator('select[name="binding"] option[value="0"]').isDisabled(),true,'owned binding must not be offered as a second transaction');await page.getByRole('button',{name:'关闭网络配置'}).click();await page.getByRole('button',{name:'撤回',exact:true}).click();
 // Global capture is a distinct intent: dual-stack, mandatory guard, explicit
 // bypass, preferred authorized sources, and local-only policy selection.
 await page.evaluate(async()=>{netStatus.capabilities.push({kind:'capture',available:true});await panel.refresh();});
 await page.getByRole('button',{name:'＋ 路由策略',exact:true}).click();await page.getByLabel('接入',{exact:true}).selectOption('0');await page.getByLabel('接口 IP · 可多填').fill('198.18.99.2/32 fd42:40::2/128');await page.getByLabel('范围',{exact:true}).selectOption('default');
 await page.getByLabel('直连例外',{exact:true}).fill('192.0.2.8');
 assert(await page.getByRole('checkbox',{name:/内核守卫/}).isChecked());assert(await page.getByRole('checkbox',{name:/内核守卫/}).isDisabled());
 await page.getByRole('button',{name:'预览',exact:true}).click();await page.getByRole('button',{name:'应用',exact:true}).waitFor({state:'visible'});
 const capture=await page.evaluate(()=>calls.filter(c=>c.path==='/network/plan').at(-1).body);
 assert.deepEqual(capture.capture,{bypass:['192.0.2.8/32'],peers:[]});assert.equal(capture.kernel_guard,true);
 assert.deepEqual(capture.resources.find(r=>r.kind==='route').spec.routes.filter(r=>!r.blackhole).map(r=>r.source),['198.18.99.2','fd42:40::2']);
 assert(capture.resources.filter(r=>r.kind==='rule'&&!r.spec.bypass_service).every(r=>r.spec.local_only&&r.spec.priority>=29000));
 assert(capture.resources.some(r=>r.spec.bypass_destination&&r.spec.destination==='192.0.2.8/32'));
 await page.getByLabel('直连例外',{exact:true}).fill('192.0.2.9');assert(await page.getByRole('button',{name:'应用',exact:true}).isDisabled());
 await page.screenshot({path:fileURLToPath(new URL('.local/screenshots/default-capture-mobile.png',root)),fullPage:true,animations:'disabled'});
 await page.getByLabel('范围',{exact:true}).selectOption('');assert(await page.locator('[data-capture-bypass]').isHidden());assert.equal(await page.getByRole('checkbox',{name:/内核守卫/}).isDisabled(),false);
 await page.getByRole('button',{name:'关闭网络配置'}).click();
 const checks=await page.evaluate(()=>{
  const good=['192.0.2.1','2001:0db8:0000:0000:0000:0000:0000:0001/128','::/128','2001:db8::/32'].map(x=>RoutePolicy.parse(x).text);
  const bad=['1.2.3.999','1.2.3.01','2001:db8::1/64','2001:::1','::ffff:c000:201','::/0','8.8.8.8/no','10.0.0.0/8/2'].map(x=>{try{RoutePolicy.parse(x);return false;}catch{return true;}});
  return {good,bad};
 });assert.deepEqual(checks.good,['192.0.2.1/32','2001:db8::1/128','::/128','2001:db8::/32']);assert.ok(checks.bad.every(Boolean));
 await page.evaluate(async()=>{dnsBindings=[{name:'受管 DNS',enabled:true,consumer:'B',ref:{network:'n',id:'dns-b',revision:'dns-r'},access:{mode:'dns',protocol:'tls',listen:'127.0.0.1:11053',dns:{upstream:'8.8.8.8:853'}}}];netStatus.capabilities.push({kind:'dns',available:true});await panel.refresh();});
 await page.getByRole('button',{name:'配置接管',exact:true}).click();await page.getByLabel('DNS 接入',{exact:true}).selectOption('0');await page.getByLabel('DNS 账号 UID',{exact:true}).fill('1001');await page.getByRole('button',{name:'预览',exact:true}).click();await page.getByRole('button',{name:'应用',exact:true}).waitFor({state:'visible'});
 const dns=await page.evaluate(()=>calls.findLast(c=>c.path==='/network/plan').body);assert.equal(dns.owner.binding,'dns-b');assert.deepEqual(dns.resources,[{kind:'dns',id:'dns',spec:{port:11053,uid:1001}}]);assert(dns.kernel_guard);
 await page.getByLabel('DNS 账号 UID',{exact:true}).fill('1002');assert(await page.getByRole('button',{name:'应用',exact:true}).isDisabled());await page.getByRole('button',{name:'预览',exact:true}).click();await page.locator('[data-dns-apply]:enabled').click();await page.getByRole('button',{name:'确认保留',exact:true}).waitFor();await page.getByRole('button',{name:'确认保留',exact:true}).click();await page.getByRole('button',{name:'撤回',exact:true}).click();
 // A source-protected domain interface and the DNS binding policy are distinct
 // configuration steps; neither browser action can submit a live lease/selector.
 await page.evaluate(async()=>{netStatus.capabilities.push({kind:'selection',available:true});await panel.refresh();});
 await page.getByRole('button',{name:'＋ 路由策略',exact:true}).click();await page.getByLabel('接入',{exact:true}).selectOption('0');await page.getByLabel('范围',{exact:true}).selectOption('domains');await page.getByLabel('接口 IP · 可多填').fill('198.18.99.2/32 fd42:40::2/128');
 await page.getByRole('button',{name:'预览',exact:true}).click();await page.locator('[data-net-apply]:enabled').waitFor();
 const domainInterface=await page.evaluate(()=>calls.findLast(c=>c.path==='/network/plan').body);
 assert.deepEqual(domainInterface.capture,{scope:'sources',sources:['198.18.99.2/32','fd42:40::2/128']});assert.equal(domainInterface.selection.capacity,64);assert(domainInterface.resources.filter(r=>r.spec.source).every(r=>r.spec.local_only));
 await page.locator('[data-net-apply]').click();await page.getByRole('button',{name:'确认保留',exact:true}).click();
 await page.getByRole('button',{name:'配置',exact:true}).click();await page.getByLabel('解析入口',{exact:true}).selectOption('0');await page.getByRole('button',{name:'＋ 规则',exact:true}).click();await page.getByLabel('域名规则',{exact:true}).fill('*.example.com');await page.getByLabel('域名出口',{exact:true}).selectOption('0');
 await page.getByRole('button',{name:'预览',exact:true}).click();await page.locator('[data-domain-save]:enabled').waitFor();await page.getByLabel('域名规则',{exact:true}).fill('app.example.com');assert(await page.locator('[data-domain-save]').isDisabled());await page.getByRole('button',{name:'预览',exact:true}).click();await page.locator('[data-domain-save]:enabled').waitFor();
 await page.screenshot({path:fileURLToPath(new URL('.local/screenshots/domain-routing-mobile.png',root)),fullPage:true,animations:'disabled'});assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false);
 await page.locator('[data-domain-save]').click();await page.getByText('app.example.com → 出口 A',{exact:true}).waitFor();
 const domainSave=await page.evaluate(()=>calls.findLast(c=>c.path==='/bindings/dns-b').body);assert.equal(domainSave.expected_revision,'dns-r');assert.deepEqual(domainSave.binding.access.dns.routes,[{pattern:'app.example.com',binding:{network:'n',id:'b',revision:'r'}}]);assert.equal(await page.evaluate(()=>calls.some(c=>['/network/lease','/network/select'].includes(c.path))),false);
 await page.getByRole('button',{name:'撤回',exact:true}).click();
 await page.getByRole('button',{name:'＋ 路由策略',exact:true}).click();await page.getByLabel('目标 IP / 网段 1',{exact:true}).fill('8.8.8.8');assert.equal(await page.locator('[data-route-family]').innerText(),'IPv4');await page.getByRole('button',{name:'关闭网络配置'}).click();
 await page.setViewportSize({width:390,height:844});await page.getByRole('button',{name:'＋ 配置',exact:true}).click();await page.getByRole('checkbox',{name:/内核守卫/}).scrollIntoViewIfNeeded();await page.screenshot({path:fileURLToPath(new URL('.local/screenshots/network-manager-mobile.png',root)),fullPage:true,animations:'disabled'});
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>innerWidth),false,'mobile page overflow');
 await page.getByRole('button',{name:'关闭网络配置'}).click();
 // Filtering the view must keep the original transaction identity for actions.
 await page.evaluate(async()=>{netStatus={available:true,transactions:[
  {owner:{network:'n',node:'B',binding:'dns-only'},transaction:'dns-token',phase:'confirmed',owned:[{kind:'dns',spec:{}}]},
  {owner:{network:'n',node:'B',binding:'route-only'},transaction:'route-token',phase:'confirmed',owned:[{kind:'route',spec:{destination:'198.18.0.0/24'}}]},
  {owner:{network:'n',node:'B',binding:'interface-only'},transaction:'interface-token',phase:'confirmed',owned:[{kind:'tun',spec:{name:'ol-separate'}}]}
 ]};await panel.refresh();panel.setSection('interfaces')});
 assert.equal(await page.locator('[data-dns-management]').isVisible(),false);assert.equal(await page.locator('[data-domain-management]').isVisible(),false);
 assert.equal(await page.locator('[data-net-list] tbody tr').count(),1);assert.match(await page.locator('[data-net-list]').innerText(),/ol-separate/);
 await page.locator('[data-net-recover]').click();assert.equal(await page.evaluate(()=>calls.findLast(c=>c.path==='/network/recover').body.transaction),'interface-token');
 await page.evaluate(()=>panel.setSection('dns'));assert.equal(await page.locator('[data-network-overview]').isVisible(),false);assert.equal(await page.locator('[data-dns-management]').isVisible(),true);assert.equal(await page.locator('[data-domain-management]').isVisible(),false);
 await page.evaluate(async()=>{netStatus.transactions=[{owner:{network:'n',node:'B',binding:'dns-only'},transaction:'dns-token',phase:'confirmed',owned:[{kind:'dns',spec:{}}]},{owner:{network:'n',node:'B',binding:'route-only'},transaction:'route-token',phase:'confirmed',owned:[{kind:'route',spec:{}}]}];await panel.refresh()});
 assert.equal(await page.locator('[data-network-overview]').isVisible(),true);assert.equal(await page.locator('[data-net-list] tbody tr').count(),1);assert.match(await page.locator('[data-net-list]').innerText(),/dns-only/);await page.locator('[data-net-recover]').click();assert.equal(await page.evaluate(()=>calls.findLast(c=>c.path==='/network/recover').body.transaction),'dns-token');
 await page.evaluate(()=>panel.setSection('domains'));assert.equal(await page.locator('[data-dns-management]').isVisible(),false);assert.equal(await page.locator('[data-domain-management]').isVisible(),true);
 await page.evaluate(()=>panel.setSection('all'));
 await page.evaluate(async()=>{netStatus={available:false,transactions:[]};await panel.refresh();});assert.equal(await page.getByRole('button',{name:'＋ 配置',exact:true}).isDisabled(),true);
 assert.deepEqual(errors,[]);console.log('network-manager browser flow passed');
}finally{await browser.close();await new Promise(resolve=>server.close(resolve));}
