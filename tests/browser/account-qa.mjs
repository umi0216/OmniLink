// Run only against a disposable, freshly initialized node; this rotates its account.
import {chromium} from '../../.local/qa/node_modules/playwright/index.mjs';
import assert from 'node:assert/strict';
const url=process.env.OMNILINK_QA_URL,user=process.env.OMNILINK_QA_USER,password=process.env.OMNILINK_QA_PASSWORD;
if(!url||!user||!password||process.env.OMNILINK_QA_DISPOSABLE!=='yes')throw Error('Disposable node and explicit QA credentials required');
const browser=await chromium.launch({headless:true}),context=await browser.newContext({ignoreHTTPSErrors:true,viewport:{width:1280,height:900}}),other=await browser.newContext({ignoreHTTPSErrors:true}),page=await context.newPage(),peer=await other.newPage(),errors=[];
page.on('pageerror',e=>errors.push(e.message));
async function login(p,u,pw){await p.goto(url);await p.locator('#client-login-form input[name=username]').fill(u);await p.locator('#client-login-form input[name=password]').fill(pw);await p.locator('#client-login-form button').click();await p.locator('#client-main').waitFor({state:'visible'});}
try{
 await login(page,user,password);await login(peer,user,password);
 await page.locator('summary').filter({hasText:'账号与节点'}).click();
 if(process.env.OMNILINK_QA_RAFT_ID){assert.match(await page.locator('[data-raft-identity]').innerText(),new RegExp(process.env.OMNILINK_QA_RAFT_ID));assert.match(await page.locator('[data-raft-identity]').innerText(),/未启用/);assert.equal(await page.locator('[data-raft-identity] input').count(),0);}
 await page.locator('[data-node-profile] input[name=name]').fill('QA 自定义节点');await page.locator('[data-node-profile] button').click();await page.locator('[data-node-profile] [data-feedback]').filter({hasText:'已保存'}).waitFor();
 await page.locator('#client-name').filter({hasText:'QA 自定义节点'}).waitFor();assert.equal(await page.locator('#client-join-form input[name=name]').inputValue(),'QA 自定义节点');
 // Automatic status refresh must not overwrite an account form being edited.
 const account=page.locator('[data-account]');await account.locator('[name=username]').fill('qa-updated');await page.waitForTimeout(3200);assert.equal(await account.locator('[name=username]').inputValue(),'qa-updated');
 await account.locator('[name=current_password]').fill('wrong-password');await account.locator('[name=password]').fill(password+'-new');await account.locator('[name=confirmation]').fill(password+'-new');await account.locator('button').click();await account.locator('[data-feedback]').filter({hasText:'当前密码'}).waitFor();
 await page.setViewportSize({width:390,height:844});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth+1));
 await account.locator('[name=current_password]').fill(password);await account.locator('button').click();await page.locator('#client-login').waitFor({state:'visible'});assert.equal(await page.locator('#client-login-form input[name=username]').inputValue(),'qa-updated');
 const revoked=await other.request.get(url+'/api/session');assert.equal(revoked.status(),401,'old browser session survived rotation');
 await login(page,'qa-updated',password+'-new');await page.locator('#client-name').filter({hasText:'QA 自定义节点'}).waitFor();
 if(process.env.OMNILINK_QA_RAFT_ID){const profile=await (await context.request.get(url+'/api/profile')).json();assert.equal(profile.raft_member_id,process.env.OMNILINK_QA_RAFT_ID);assert.equal(profile.raft_enabled,false);}
 assert.deepEqual(errors,[]);console.log('Account/name forms, wrong password, mobile, refresh preservation, session revocation and re-login passed');
}finally{await browser.close()}
