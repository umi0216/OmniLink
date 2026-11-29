// Configure an explicit Vite test fixture, validate IP-only handling, then restore it.
import {chromium} from '../../.local/qa/node_modules/playwright/index.mjs';
import {readFile,writeFile,mkdir} from 'node:fs/promises';
import assert from 'node:assert/strict';
if(!process.env.QA_RULE_NAME||!process.env.QA_BACKEND_URL||process.env.QA_ALLOW_RULE_UPDATE!=='1')throw new Error('Explicit fixture required: QA_RULE_NAME, QA_BACKEND_URL and QA_ALLOW_RULE_UPDATE=1');
const root=new URL('../../',import.meta.url);
const inventory=JSON.parse(await readFile(new URL(process.env.QA_INVENTORY||'.local/current-inventory.json',root),'utf8'));
const credentials=JSON.parse(await readFile(new URL(process.env.QA_CREDENTIALS||'.local/deploy-secrets.json',root),'utf8'));
const browser=await chromium.launch({headless:true,channel:'chromium'});
const context=await browser.newContext({ignoreHTTPSErrors:true,viewport:{width:1440,height:1000}});
const page=await context.newPage();let testID='',originalRule=null,report=null;
try{
 await page.goto(`https://${inventory.gateway.public_ip}:8443/#proxies`,{waitUntil:'networkidle'});
 await page.getByLabel('用户名',{exact:true}).fill('admin');await page.getByLabel('密码',{exact:true}).fill(credentials.admin_password);
 await page.getByRole('button',{name:'登录控制台',exact:true}).click();
 await page.locator('#last-refresh').filter({hasText:'刚刚更新'}).waitFor();
 let state=await page.evaluate(async()=>await(await fetch('/api/state')).json());
 const rule=state.rules.find(r=>r.name===process.env.QA_RULE_NAME);assert(rule,'QA_RULE_NAME rule missing');assert.equal(rule.backends[0].target,process.env.QA_BACKEND_URL);
 await writeFile(new URL('.local/ip-entry-rule-before.json',root),JSON.stringify(rule,null,2),{mode:0o600});
 originalRule=rule;
 const row=page.getByRole('row').filter({has:page.getByText(process.env.QA_RULE_NAME,{exact:true})});await row.getByRole('button',{name:'编辑',exact:true}).click();
 const form=page.locator('#proxy-form');await form.locator('[name=ip_port]').selectOption('9443');await form.getByLabel('启用 IP 标准 HTTPS 443 入口',{exact:true}).check();
 await form.getByRole('button',{name:'保存配置',exact:true}).click();await page.locator('#editor').waitFor({state:'hidden'});
 const dedicatedURL=`https://${inventory.gateway.public_ip}:9443/`,url=`https://${inventory.gateway.public_ip}/`;
 await row.getByRole('link',{name:dedicatedURL,exact:true}).waitFor();await row.getByRole('link',{name:url,exact:true}).waitFor();
 // Validate a duplicate port is rejected, then save an IP-only DISABLED test rule.
 state=await page.evaluate(async()=>await(await fetch('/api/state')).json());
 const free=state.ip_entry_ports.find(p=>!state.rules.some(r=>r.ip_port===p));assert(free,'No unused test port');
 const name='IP 入口验收（停用）'+Date.now();
 await page.getByRole('button',{name:'＋ 新建代理',exact:true}).click();
 await form.getByLabel('规则名称',{exact:true}).fill(name);await form.getByLabel('目标地址',{exact:true}).fill(rule.backends[0].target);
 await form.getByLabel('启用此规则',{exact:true}).uncheck();await form.locator('[name=ip_port]').selectOption('9443');
 await form.getByRole('button',{name:'保存配置',exact:true}).click();await page.locator('#proxy-error').filter({hasText:'IP 入口端口已被其他规则使用'}).waitFor();
 await form.locator('[name=ip_port]').selectOption(String(free));await form.getByRole('button',{name:'保存配置',exact:true}).click();await page.locator('#editor').waitFor({state:'hidden'});
 state=await page.evaluate(async()=>await(await fetch('/api/state')).json());const saved=state.rules.find(r=>r.name===name);testID=saved.id;
 assert.equal(saved.domains.length,0);assert.equal(saved.enabled,false);assert.equal(saved.ip_port,free);
 await page.evaluate(async id=>{const s=await(await fetch('/api/session')).json();const r=await fetch('/api/proxies/'+id,{method:'DELETE',headers:{'Content-Type':'application/json','X-CSRF-Token':s.csrf_token},body:'{}'});if(!r.ok)throw new Error('QA rule cleanup failed');},testID);testID='';
 await page.getByRole('button',{name:'刷新数据',exact:true}).click();
 await mkdir(new URL('.local/screenshots/',root),{recursive:true});
 await page.screenshot({path:new URL('.local/screenshots/ip-entry-console.png',root).pathname,fullPage:true,animations:'disabled'});
 const erp=await context.newPage();const errors=[];let hmr=false;
 erp.on('pageerror',e=>errors.push(e.message));erp.on('websocket',ws=>ws.on('framereceived',f=>{if(String(f.payload).includes('"type":"connected"'))hmr=true;}));
 const response=await erp.goto(url,{waitUntil:'domcontentloaded',timeout:30000});assert.equal(response.status(),200);
 await erp.waitForFunction(()=>document.querySelector('#app')?.innerText.trim().length>0,null,{timeout:60000});
 assert.equal(new URL(erp.url()).hostname,inventory.gateway.public_ip);assert.equal(new URL(erp.url()).port,'');
 await erp.screenshot({path:new URL('.local/screenshots/erp-ip-entry.png',root).pathname,fullPage:true,animations:'disabled'});
 assert.equal(errors.length,0,errors.join('\n'));assert(hmr,'ERP hot-reload WebSocket did not connect');
 const dedicated=await context.request.get(dedicatedURL);assert.equal(dedicated.status(),200);
 report={passed:true,url,dedicated_url:dedicatedURL,status:response.status(),app_rendered:true,hmr_connected:hmr,ip_only_form:true,duplicate_port_rejected:true,test_rule_removed:true};
}catch(error){await page.screenshot({path:new URL('.local/screenshots/ip-entry-failure.png',root).pathname,fullPage:true}).catch(()=>{});throw error;
}finally{
 try{
  // Attempt both cleanups even when either one fails; never report a clean pass then.
  const cleanup=await Promise.allSettled([
   testID ? page.evaluate(async id=>{const s=await(await fetch('/api/session')).json();const r=await fetch('/api/proxies/'+id,{method:'DELETE',headers:{'Content-Type':'application/json','X-CSRF-Token':s.csrf_token},body:'{}'});if(!r.ok)throw new Error('Temporary rule cleanup failed');},testID) : Promise.resolve(),
   originalRule ? page.evaluate(async rule=>{const s=await(await fetch('/api/session')).json();const r=await fetch('/api/proxies/'+rule.id,{method:'PUT',headers:{'Content-Type':'application/json','X-CSRF-Token':s.csrf_token},body:JSON.stringify(rule)});if(!r.ok)throw new Error('Original rule restore failed; use .local/ip-entry-rule-before.json');},originalRule) : Promise.resolve()
  ]);
  for(const result of cleanup)if(result.status==='rejected')throw result.reason;
 }finally{await browser.close();}
}
console.log(JSON.stringify({...report,original_rule_restored:true}));
