// node shot.mjs <file.dc.html> <plan.json>  : renders with the real runtime in headless Edge via CDP
import {spawn} from 'node:child_process';import fs from 'node:fs';import http from 'node:http';import path from 'node:path';
const [,,file,planF]=process.argv;const dir=path.dirname(path.resolve(process.argv[1]));
const plan=JSON.parse(fs.readFileSync(planF,'utf8'));
const srv=http.createServer((q,r)=>{const u=decodeURIComponent(q.url.split('?')[0]);const f=u==='/support.js'?dir+'/render/support.js':dir+'/project'+u;
 if(!fs.existsSync(f)){r.writeHead(404);return r.end()}r.writeHead(200,{'content-type':f.endsWith('.js')?'text/javascript':'text/html; charset=utf-8'});r.end(fs.readFileSync(f))}).listen(8799);
const prof=dir+'/edgeprof';
const p=spawn('C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe',['--headless=new','--remote-debugging-port=9333','--user-data-dir='+prof,'--no-first-run','--hide-scrollbars','about:blank'],{stdio:'ignore'});
const sleep=ms=>new Promise(r=>setTimeout(r,ms));let t;for(let i=0;i<60;i++){try{t=(await (await fetch('http://127.0.0.1:9333/json')).json()).find(x=>x.type==='page');if(t)break}catch{}await sleep(250)}
const ws=new WebSocket(t.webSocketDebuggerUrl);await new Promise(r=>ws.onopen=r);let id=0;const pend={};
ws.onmessage=e=>{const m=JSON.parse(e.data);if(m.id)pend[m.id]?.(m);else if(m.method==='Runtime.exceptionThrown')console.log('EXC',m.params.exceptionDetails.exception?.description?.slice(0,400)||m.params.exceptionDetails.text);else if(m.method==='Runtime.consoleAPICalled'&&['error','warning'].includes(m.params.type))console.log('CON',m.params.args.map(a=>a.value||a.description).join(' ').slice(0,400))};
const cmd=(method,params={})=>new Promise(r=>{const i=++id;pend[i]=r;ws.send(JSON.stringify({id:i,method,params}))});
await cmd('Page.enable');await cmd('Runtime.enable');
const ev=async x=>{const r=await cmd('Runtime.evaluate',{expression:x,awaitPromise:true,returnByValue:true});if(r.result.exceptionDetails)console.log('EVAL',r.result.exceptionDetails.exception?.description);return r.result.result?.value};
for(const s of plan){const [w,h]=s.size||[1440,900];await cmd('Emulation.setDeviceMetricsOverride',{width:w,height:h,deviceScaleFactor:s.dpr||1,mobile:false});
 if(s.load!==false){await cmd('Page.navigate',{url:'http://127.0.0.1:8799/'+path.basename(file)});await sleep(s.boot||2500)}
 for(const a of s.do||[]){if(a.click!==undefined){const ok=await ev(`(()=>{const q=${JSON.stringify(a.click)};const e=[...document.querySelectorAll('button,a,[role=tab],[role=option]')].filter(b=>b.offsetParent!==null||b.getClientRects().length).find(b=>(b.getAttribute('aria-label')||'')===q||b.textContent.trim().replace(/\\s+/g,' ')===q)||[...document.querySelectorAll('button,a')].find(b=>b.textContent.includes(q));if(!e)return false;e.click();return true})()`);if(!ok)console.log('NOCLICK',a.click)}if(a.js)console.log(JSON.stringify(await ev(a.js)));await sleep(a.wait??500)}
 if(s.out){const r=await cmd('Page.captureScreenshot',{format:'png',...(s.clip?{clip:{...s.clip,scale:1}}:{})});fs.writeFileSync(dir+'/shots/'+s.out,Buffer.from(r.result.data,'base64'));console.log('shot',s.out)}}
await cmd('Browser.close').catch(()=>{});p.kill();srv.close();process.exit(0);
