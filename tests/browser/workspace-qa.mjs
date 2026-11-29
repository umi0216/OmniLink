// Local UI regression with simulated API responses; never contacts deployed nodes.
import {chromium} from '../../.local/qa/node_modules/playwright/index.mjs';
import {createServer} from 'node:http';
import {readFile,mkdir} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import path from 'node:path';
import assert from 'node:assert/strict';
const root=fileURLToPath(new URL('../../',import.meta.url)),assets=path.join(root,'internal/webui/static');
const server=createServer(async(req,res)=>{try{let pathname=new URL(req.url,'http://localhost').pathname;if(pathname==='/')pathname='/console/index.html';const file=path.resolve(assets,'.'+pathname);if(!file.startsWith(assets+path.sep))throw Error('outside assets');const body=await readFile(file);res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; style-src-elem 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'");res.setHeader('Content-Type',file.endsWith('.js')?'application/javascript':file.endsWith('.css')?'text/css':file.endsWith('.svg')?'image/svg+xml':'text/html');res.end(body);}catch{res.writeHead(404);res.end();}});
await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
const origin=`http://127.0.0.1:${server.address().port}`;
const browser=await chromium.launch({headless:true,channel:'chromium'});
const screenshots=path.join(root,'.local/ui-navigation');await mkdir(screenshots,{recursive:true});
const errors=[],writes=[];let declarations=[{id:'local-web',kind:'tcp',name:'本机应用',target:'127.0.0.1:8080',enabled:true}],rules=[],ingresses=[];
const nodes=[{id:'self',name:'本机节点',online:true,managed:true,address:'https://203.0.113.10',connection:'WireGuard'}, {id:'edge',name:'边缘节点',online:true,managed:true,address:'https://203.0.113.20',connection:'ICE'}, {id:'offline',name:'离线节点',online:false,managed:true,address:'https://203.0.113.30'}];
const state={local_node:{available:true,joined:true,id:'self',name:'本机节点'},nodes,rules:[],certificates:[{domain:'app.example.com',status:'issued',method:'dns_alidns',message:'证书签发完成',auto_renew:true}],events:[{action:'proxy.save',detail:'开发环境',at:'2026-01-01T00:00:00Z'},{action:'certificate.issued',detail:'app.example.com',at:'2026-01-01T01:00:00Z'}],requests:1284,public_ip:'203.0.113.10',probes:{},ip_entry_ports:[9443,9444]};
const clusterState={enabled:true,active_active:true,id:'self',state:'Follower',leader_id:'witness',leader:{},endpoints:[{url:'https://console.example.com'}],stats:{applied_index:'142',commit_index:'142'},members:[{id:'self',leadership_eligible:true},{id:'edge',leadership_eligible:true},{id:'witness',leadership_eligible:true}],connected_voters:['edge','witness']};
const context=await browser.newContext({viewport:{width:1440,height:1050}});
await context.route('**/api/**',async route=>{const req=route.request(),url=new URL(req.url()),key=url.pathname.replace('/api',''),method=req.method();let body={};if(method!=='GET')body=req.postDataJSON()||{};if(method!=='GET')writes.push({key,method,body});let data={};
 if(key==='/session')data={csrf_token:'fixture'};
 else if(key==='/state')data=state;
 else if(key==='/metrics')data={samples:Array.from({length:61},(_,i)=>({at:new Date(Date.now()-(60-i)*5000).toISOString(),cpu_percent:28+Math.sin(i/4)*12,memory_percent:42+i/20,default_interface:'eth0',network:{eth0:{rx_bps:100000+i*2000,tx_bps:30000+i*100},lo:{rx_bps:0,tx_bps:0}},business:{requests:i*10,active:2,online:3,latency_ms:12+i%7},rps:2})),interval_seconds:5,retention_seconds:3600};
 else if(key==='/system')data={read_only:true,tun_device:true,interfaces:[{name:'eth0',kind:'网络接口',up:true,mac:'02:00:00:00:00:01',mtu:1500,addresses:['203.0.113.10/24']},{name:'tun0',kind:'tun',up:true,mac:'',mtu:1380,addresses:['10.9.0.1/32']}],routes4:{available:true,data:[{dst:'default',gateway:'203.0.113.1',dev:'eth0'}]},routes6:{available:true,data:[]},rules4:{available:true,data:[{priority:32766,table:'main'}]},rules6:{available:true,data:[]},firewall:{available:false,error:'需要系统读取权限'}};

 else if(key==='/cluster')data=clusterState;
 else if(key==='/cluster/transfer'){clusterState.leader_id=body.id;clusterState.state=body.id==='self'?'Leader':'Follower';data={ok:true};}
 else if(key==='/local/services'&&method==='POST'){declarations.push({...body,id:'new-service'});data={ok:true};}
 else if(key.startsWith('/local/services/')&&method==='DELETE'){declarations=declarations.filter(s=>s.id!==key.split('/').at(-1));data={ok:true};}
 else if(key==='/local/services')data={services:declarations,statuses:[],ingress_peers:[]};
 else if(key==='/peers'&&method==='POST'){rules.push({...body,id:'new-grant',revision:'1'});data={ok:true};}
 else if(key==='/peers')data={rules,catalog:{self:{services:declarations,statuses:[]},edge:{services:[{id:'exit',name:'公网出口',kind:'exit',hosts:['*'],ports:[80,443],enabled:true}],statuses:[]}}};
 else if(key==='/local/ingresses'&&method==='POST'){ingresses.push({...body,id:'ingress'});data={ok:true};}
 else if(key==='/local/ingresses')data={rules:ingresses};
 else if(key.endsWith('/info'))data={uid:999,directory:'/var/lib/omnilink/transfers',max_file_bytes:536870912};
 else if(key.endsWith('/files'))data={path:'.',entries:[]};
 else if(key==='/logout')data={ok:true};
 else {await route.fulfill({status:404,json:{error:'Unknown fixture route '+key}});return;}
 await route.fulfill({json:data});
});
const page=await context.newPage();page.on('pageerror',e=>errors.push(e.message));page.on('console',m=>{if(m.type()==='error'&&/content security policy/i.test(m.text()))errors.push(m.text());});
try{
 await page.goto(origin);await page.locator('#nav a').first().waitFor();
 assert.deepEqual(await page.locator('#nav a>span:first-of-type').allTextContents(),['概览','域名与证书','日志管理','反向代理','节点管理','节点服务','远程服务','系统管理']);
 await page.locator('.voter').first().waitFor();assert.equal(await page.locator('[data-transfer="self"]').count(),1);assert.equal(await page.locator('[data-transfer="witness"]').count(),0);page.once('dialog',d=>d.accept());await page.locator('[data-transfer="self"]').click();await page.waitForFunction(()=>document.querySelector('.voter.leader strong')?.textContent==='self');assert.equal(writes.at(-1).body.id,'self');await page.locator('#plot-traffic svg').waitFor();assert.equal(await page.locator('.metric-stat strong').first().evaluate(e=>getComputedStyle(e).color),'rgb(128, 199, 255)');await page.locator('#metric-range').selectOption('5');await page.locator('#metric-pause').click();assert.equal(await page.locator('#metric-status').textContent(),'已暂停');await page.locator('#metric-pause').click();await page.screenshot({path:path.join(screenshots,'overview.png'),fullPage:true,animations:'disabled'});
 await page.locator('#nav a[href="#system"]').click();await page.getByRole('cell',{name:/^eth0/}).waitFor();await page.getByRole('tab',{name:'TUN / TAP'}).click();assert.equal(await page.getByRole('button',{name:'启停 · 待开发'}).isDisabled(),true);await page.getByRole('tab',{name:'防火墙'}).click();await page.getByRole('heading',{name:'需要系统读取权限'}).waitFor();assert.equal(await page.getByRole('button',{name:'编辑规则 · 待开发'}).isDisabled(),true);await page.screenshot({path:path.join(screenshots,'system.png'),fullPage:true,animations:'disabled'});
 await page.locator('#nav a[href="#nodes"]').click();await page.locator('.node-tile').first().waitFor();assert.equal(await page.locator('.node-tile').count(),1);assert.match(await page.locator('.node-tile').innerText(),/边缘节点/);
 await page.locator('#nav a[href="#services"]').click();await page.getByRole('heading',{name:'本机应用',exact:true}).waitFor();
 await page.getByRole('button',{name:'声明服务',exact:true}).click();await page.locator('#service-form [name=name]').fill('测试出口');await page.locator('#service-form [name=kind]').selectOption('exit');
 await page.evaluate(()=>refresh(true));assert.equal(await page.locator('#service-form [name=name]').inputValue(),'测试出口');
 await page.locator('#service-form [type=submit]').click();await page.getByRole('heading',{name:'测试出口',exact:true}).waitFor();assert.equal(writes.at(-1).key,'/local/services');assert.equal(writes.at(-1).body.kind,'exit');
 await page.getByRole('button',{name:'声明服务',exact:true}).click();await page.locator('#service-form [name=kind]').selectOption('network-exit');assert.equal(await page.locator('#service-form [name=hosts]').inputValue(),'*');await page.locator('#service-form [name=name]').fill('整机出口');await page.locator('#service-form [type=submit]').click();await page.locator('#service-editor').waitFor({state:'hidden'});assert.deepEqual(writes.at(-1).body.hosts,['*']);
 await page.getByRole('tab',{name:'发现服务'}).click();await page.getByRole('button',{name:'接入',exact:true}).click();await page.locator('#use-form [name=protocol]').selectOption('socks5');await page.getByRole('button',{name:'接入本机'}).click();await page.locator('#use-editor').waitFor({state:'hidden'});assert.equal(writes.at(-1).body.consumer,'self');assert.equal(writes.at(-1).body.provider,'edge');
 await page.screenshot({path:path.join(screenshots,'services.png'),fullPage:true,animations:'disabled'});
 await page.getByRole('tab',{name:'本机反代'}).click();await page.getByRole('button',{name:'新建入口'}).click();assert.equal(await page.locator('[aria-label="入口证书"]').isDisabled(),true);await page.locator('#ingress-form [name=name]').fill('本机入口');await page.locator('#ingress-form [type=submit]').click();await page.locator('#ingress-editor').waitFor({state:'hidden'});assert.equal(writes.at(-1).key,'/local/ingresses');
 await page.locator('#nav a[href="#audit"]').click();await page.getByRole('searchbox',{name:'搜索日志'}).fill('开发');assert.equal(await page.locator('.audit-list li:visible').count(),1);
 await page.locator('#nav a[href="#certificates"]').click();await page.locator('#dns-providers summary').click();await page.getByRole('button',{name:'配置阿里云 API'}).waitFor();assert.match(await page.locator('#content').innerText(),/证书共享 · 待开发/);
 await page.locator('#nav a[href="#operations"]').click();await page.locator('#ops-identity').filter({hasText:'999'}).waitFor();assert.equal(await page.locator('#ops-node option').count(),1);
 for(const alias of ['cluster','peers','ingresses']){await page.evaluate(hash=>location.hash=hash,alias);await page.waitForFunction(expected=>document.querySelector('#nav a.active')?.getAttribute('href')===expected,alias==='cluster'?'#overview':'#services');assert.equal(await page.locator('#nav a.active').getAttribute('href'),alias==='cluster'?'#overview':'#services');}
 await page.setViewportSize({width:390,height:844});await page.evaluate(()=>location.hash='nodes');await page.locator('.node-tile').waitFor();await page.locator('#mobile-menu').click();await page.locator('#nav a[href="#nodes"]').click();await page.locator('.node-tile').first().waitFor();assert.equal(await page.locator('.sidebar').evaluate(el=>el.classList.contains('open')),false);await page.screenshot({path:path.join(screenshots,'mobile.png'),fullPage:true,animations:'disabled'});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
 await page.evaluate(()=>location.hash='overview');await page.locator('#plot-traffic svg').waitFor();await page.screenshot({path:path.join(screenshots,'mobile-performance.png'),fullPage:true,animations:'disabled'});assert(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));
 assert.deepEqual(errors,[]);console.log(JSON.stringify({passed:true,navigation:8,online_other_nodes:true,local_declaration:true,consume_as_self:true,local_ingress:true,placeholders:true,mobile:true,errors}));
}finally{await browser.close();await new Promise(resolve=>server.close(resolve));}
