import {chromium} from '../../.local/qa/node_modules/playwright/index.mjs';
import {createServer} from 'node:http';
import {readFile} from 'node:fs/promises';
import assert from 'node:assert/strict';
const root=new URL('../../internal/webui/static/',import.meta.url),files=new Map();
for(const p of ['shared/style.css','console/workspace.css','console/cluster.js'])files.set('/'+p,await readFile(new URL(p,root)));
const html='<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="/shared/style.css"><link rel="stylesheet" href="/console/workspace.css"><main id="panel" style="padding:18px"></main><script src="/console/cluster.js"></script>';
const server=createServer((req,res)=>{res.setHeader('Content-Type',req.url.endsWith('.js')?'text/javascript':req.url.endsWith('.css')?'text/css':'text/html');res.end(files.get(req.url)||html)});await new Promise(r=>server.listen(0,'127.0.0.1',r));
const browser=await chromium.launch({headless:true}),page=await browser.newPage({viewport:{width:1100,height:800}}),errors=[];page.on('pageerror',e=>errors.push(e.message));page.on('dialog',d=>d.accept());
try{
 await page.goto('http://127.0.0.1:'+server.address().port);
 const a='raft-111111111111111111111111deadbeef',b='raft-222222222222222222222222deadbeef';
 await page.evaluate(({a,b})=>{
  window.calls=[];window.s={enabled:true,active_active:true,id:a,leader_id:a,members:[{id:a},{id:b,leadership_eligible:true},{id:'constructor'}],connected_members:[b,'constructor'],member_names:{[a]:'同名办公室',[b]:'同名办公室'},stats:{}};
  window.api=async(path,o)=>{calls.push({path,body:o?.body?JSON.parse(o.body):null});return structuredClone(s)};
  ClusterView.mount(document.querySelector('#panel'),api);
 },{a,b});
 await page.locator('.voter').first().waitFor();assert.deepEqual(await page.locator('.voter strong').allTextContents(),['同名办公室','同名办公室','constructor']);
 const ids=await page.locator('[data-member-id]').allTextContents();assert.notEqual(ids[0],ids[1]);assert.equal(await page.locator('[data-member-id]').first().getAttribute('title'),a);
 await page.locator('[data-transfer="'+b+'"]').click();await page.waitForFunction(()=>calls.some(c=>c.path==='/cluster/transfer'));assert.equal(await page.evaluate(()=>calls.find(c=>c.path==='/cluster/transfer').body.id),b);
 await page.evaluate(({b})=>{s.member_names[b]='<img src=x onerror=alert(1)>';ClusterView.mount(document.querySelector('#panel'),api)},{b});
 await page.waitForFunction(()=>document.querySelectorAll('.voter strong')[1].textContent.startsWith('<img'));assert.equal(await page.locator('.voter img').count(),0);assert.equal(await page.locator('[data-transfer="'+b+'"]').count(),1);
 await page.setViewportSize({width:390,height:844});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
 assert.deepEqual(errors,[]);console.log('member names, duplicate labels, short-ID collisions, stable action IDs, escaping and mobile passed');
}finally{await browser.close();await new Promise(r=>server.close(r))}
