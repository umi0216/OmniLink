// Read the real active DNS job and check its UI without submitting/cancelling it.
import {chromium} from '../../.local/qa/node_modules/playwright/index.mjs';
import {readFile,mkdir} from 'node:fs/promises';
import assert from 'node:assert/strict';
const root=new URL('../../',import.meta.url);
const inventory=JSON.parse(await readFile(new URL(process.env.QA_INVENTORY||'.local/current-inventory.json',root),'utf8'));
const credentials=JSON.parse(await readFile(new URL(process.env.QA_CREDENTIALS||'.local/deploy-secrets.json',root),'utf8'));
const browser=await chromium.launch({headless:true,channel:'chromium'});
try{
 const context=await browser.newContext({ignoreHTTPSErrors:true,viewport:{width:1440,height:1000}});
 const page=await context.newPage();const errors=[];page.on('pageerror',e=>errors.push(e.message));
 await page.goto(`https://${inventory.gateway.public_ip}:8443/#certificates`,{waitUntil:'networkidle'});
 await page.getByLabel('用户名',{exact:true}).fill('admin');await page.getByLabel('密码',{exact:true}).fill(credentials.admin_password);
 await page.getByRole('button',{name:'登录控制台',exact:true}).click();
 await page.locator('#last-refresh').filter({hasText:'刚刚更新'}).waitFor();
 const state=await page.evaluate(async()=>await(await fetch('/api/state')).json());
 const cert=state.certificates.find(c=>c.status==='waiting_dns'&&c.method==='dns_manual');
 assert(cert,'No real waiting DNS task was returned by the Gateway');assert(cert.challenge?.record_value,'TXT value missing from real API');
 const row=page.getByRole('row').filter({hasText:cert.domain});await row.getByRole('button',{name:'查看 TXT / 继续',exact:true}).click();
 await page.locator('#dns-record-fields').waitFor({state:'visible'});
 assert.equal(await page.locator('#dns-record-name').inputValue(),cert.challenge.record_name);
 assert.equal(await page.locator('#dns-record-value').inputValue(),cert.challenge.record_value);
 assert(await page.locator('#confirm-dns-job').isEnabled());assert.equal(errors.length,0);
 await mkdir(new URL('.local/screenshots/',root),{recursive:true});
 await page.screenshot({path:new URL('.local/screenshots/dns-live-restored.png',root).pathname,fullPage:true,animations:'disabled'});
 console.log(JSON.stringify({passed:true,domain:cert.domain,status:cert.status,record_name:cert.challenge.record_name,txt_visible:true,confirm_enabled:true,fixture:false}));
}finally{await browser.close();}
