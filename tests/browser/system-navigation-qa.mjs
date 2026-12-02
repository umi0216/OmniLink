// Local display isolation regression; child controllers are inert fixtures.
import {chromium} from '../../.local/qa/node_modules/playwright/index.mjs';
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import assert from 'node:assert/strict';
const root=new URL('../../internal/webui/static/',import.meta.url),files=new Map();
for(const p of ['shared/style.css','console/workspace.css','shared/navigation.css','shared/navigation.js','console/system.js'])files.set('/'+p,await readFile(new URL(p,root)));
const html='<!doctype html><html lang="zh-CN"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/shared/style.css"><link rel="stylesheet" href="/console/workspace.css"><link rel="stylesheet" href="/shared/navigation.css"><main id="panel"></main><script src="/shared/navigation.js"></script></html>';
const server=createServer((req,res)=>{res.setHeader('Content-Type',req.url.endsWith('.js')?'text/javascript':req.url.endsWith('.css')?'text/css':'text/html');res.end(files.get(req.url)||html)});
await new Promise(r=>server.listen(0,'127.0.0.1',r));const browser=await chromium.launch({headless:true}),page=await browser.newPage({viewport:{width:1200,height:850}}),errors=[];page.on('pageerror',e=>errors.push(e.message));
try{
 await page.goto('http://127.0.0.1:'+server.address().port);
 await page.evaluate(()=>{
  const child=label=>({create:()=>{let root;return{mount:r=>{root=r;r.textContent=label},unmount(){},refresh(){},setSection:value=>{root.textContent=label+' '+value}}}});
  window.ServerFirewallControl=child('server');window.HostNetworkControl=child('host');window.AccountSettings=child('account');window.CertificateControl=child('panel');window.NetworkManagement=child('network');window.TopologyControl=child('topology');window.MeshControl=child('mesh');window.FrameControl=child('frames');
  window.api=async()=>({interfaces:[{name:'eth0',kind:'物理接口',up:true,addresses:['192.0.2.1/24']}],tun_device:true,routes4:{available:true,data:[]},routes6:{available:true,data:[]},rules4:{available:true,data:[]},rules6:{available:true,data:[]},firewall:{available:true,data:{nftables:[]}}});
 });
 await page.addScriptTag({url:'/console/system.js'});await page.evaluate(()=>SystemManagement.mount(document.querySelector('#panel'),api));await page.locator('#system-body table').waitFor();
 const matrix={account:['system-account'],interfaces:['host-network-manager','system-body'],vlan:['host-network-manager'],dhcp:['host-network-manager'],panel:['system-panel'],topology:['system-topology'],mesh:['system-mesh'],frames:['system-frames'],tun:['network-manager','system-body'],routes:['network-manager','system-body'],dns:['network-manager'],domains:['network-manager'],firewall:['server-firewall-manager'],modules:['system-body']};
 for(const [tab,expected] of Object.entries(matrix)){
  await page.locator('[data-system-tab="'+tab+'"]').click();
  assert.deepEqual(await page.locator('#system-content > div').evaluateAll(nodes=>nodes.filter(n=>!n.hidden).map(n=>n.id).sort()),expected.sort(),tab+' leaked another category');
  assert.equal(await page.locator('[role=tab][aria-selected=true]').count(),1);
 }
 await page.locator('[data-system-tab=firewall]').click();
 for(const [scope,expected] of [['server',['server-firewall-manager']],['omnilink',['network-manager','host-network-manager']],['snapshot',['system-body']]]){
  await page.locator('[data-firewall-view='+scope+']').click();
  assert.deepEqual(await page.locator('#system-content > div').evaluateAll(nodes=>nodes.filter(n=>!n.hidden).map(n=>n.id).sort()),expected.sort(),'firewall scopes overlap');
 }
 await page.locator('[data-system-tab=routes]').click();assert.equal(await page.locator('#system-body table').first().isVisible(),false,'system route snapshots should start collapsed');
 await page.locator('[data-system-tab=interfaces]').focus();await page.keyboard.press('ArrowDown');assert.equal(await page.locator('[data-system-tab=vlan]').getAttribute('aria-selected'),'true');
 await page.evaluate(()=>SystemManagement.mount(document.querySelector('#panel'),api));assert.equal(await page.locator('[data-system-tab=vlan]').getAttribute('aria-selected'),'true');
 await page.setViewportSize({width:390,height:844});assert.equal(await page.locator('[role=tablist]').isVisible(),false);await page.locator('.subpage-toggle').click();await page.locator('[data-system-tab=dns]').click();assert.equal(await page.locator('.subpage-toggle').getAttribute('aria-expanded'),'false');assert.equal(await page.locator('#system-mesh').isVisible(),false);assert.equal(await page.locator('#network-manager').innerText(),'network dns');assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
 assert.deepEqual(errors,[]);console.log('system categories, route disclosure, refresh, keyboard and mobile navigation passed');
}finally{await browser.close();await new Promise(r=>server.close(r))}
