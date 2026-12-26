/* SPDX-License-Identifier: MIT
   Opt-in real Chromium tests with all network intercepted by Playwright.
   Only synthetic HTTP relay responses, not actual Telegram. */
const {chromium}=require("playwright");
const fs=require("node:fs");
const assert=require("node:assert/strict");
const fixtures=JSON.parse(fs.readFileSync(process.argv[2],"utf8"));
const token="A".repeat(43),sid="B".repeat(42)+"A",host="proxy.example.com";
function body(type,id,payload=[]){const b=Buffer.alloc(8+payload.length);b[0]=type;b[1]=id>>>16;b[2]=id>>>8;b[3]=id;b.writeUInt32BE(payload.length,4);b.set(payload,8);return b;}
function frames(b){const out=[];for(let at=0;at<b.length;){const n=b.readUInt32BE(at+4);out.push({type:b[at],id:(b[at+1]<<16)|(b[at+2]<<8)|b[at+3],bytes:b.subarray(at,at+8+n)});at+=8+n;}return out;}
async function main(){
 const browser=await chromium.launch({executablePath:process.env.CHROMIUM || "/usr/bin/chromium",headless:true,args:["--no-sandbox","--disable-dev-shm-usage","--disable-background-networking","--host-resolver-rules=MAP * ~NOTFOUND"]});
 try{
  for(const [mode,fixture] of Object.entries(fixtures)){
   for(const kind of ["native","parent"]){
    const c=await browser.newContext({serviceWorkers:"block"});
    const q=new Map();let closed=false,upcount=0,deleted=0,extraneous=0;
    try{
     if(kind==="native")await c.addInitScript(()=>{
      window.received=[];
      window.TelegramWebProxy={postMessage(v){window.received.push(v instanceof ArrayBuffer?Array.from(new Uint8Array(v)):JSON.parse(v));}};
      window.send=v=>window.TelegramWebProxy.onmessage({data:Array.isArray(v)?new Uint8Array(v).buffer:JSON.stringify(v)});
     });
     await c.route("**/*",async route=>{
      const r=route.request(),url=new URL(r.url()),headers=r.headers();
      if(url.hostname==="127.0.0.1"&&url.port==="18888"&&kind==="parent"){
       await route.fulfill({status:200,contentType:"text/html",body:`<!doctype html><iframe id="proxy"></iframe><script>
       window.received=[];const frame=document.getElementById("proxy");
       frame.addEventListener("load",()=>{const m=new MessageChannel();window.p=m.port1;
       p.onmessage=e=>received.push(e.data instanceof ArrayBuffer?Array.from(new Uint8Array(e.data)):e.data);p.start();
       frame.contentWindow.postMessage({t:"tproxy-init",v:1},"https://proxy.example.com",[m.port2]);},{once:true});
       window.send=v=>p.postMessage(Array.isArray(v)?new Uint8Array(v).buffer:v);
       frame.src="https://proxy.example.com/?bridge=${token}";
       </script>`});return;
      }
      if(url.hostname!==host||url.protocol!=="https:"){extraneous++;await route.abort();return;}
      if(url.pathname==="/"&&r.method()==="GET"){
       await route.fulfill({status:200,headers:fixture.headers,body:fixture.html});return;
      }
      // This intercepted backend is synthetic and does not connect to any TCP service.
      const sub=Number(headers["x-lane-id"]||0);
      if(r.method()==="DELETE"){deleted++;closed=true;await route.fulfill({status:204});return;}
      if(url.pathname==="/api/v1/session"){
       assert.equal(headers.authorization,"Bearer "+token);
       assert.deepEqual(r.postDataBuffer(),body(16,0,[1]));
       await route.fulfill({status:200,contentType:"application/octet-stream",headers:{"X-Session-Token":sid,"X-Carrier-Mode":mode,"X-Down-Cursor":"0"},body:body(17,0)});return;
      }
      assert.equal(headers.authorization,"Bearer "+sid);
      if(url.pathname==="/api/v1/up"){
       upcount++;
       const all=frames(r.postDataBuffer());
       if(mode==="https-lanes")assert(all.every(f=>f.id===sub));
       const p=q.get(sub)||[];for(const f of all)if(f.type===2)p.push(f.bytes);q.set(sub,p);
       await route.fulfill({status:204,headers:{"X-Up-Ack":headers["x-up-seq"]}});return;
      }
      assert.equal(url.pathname,"/api/v1/down");
      await new Promise(resolve=>setTimeout(resolve,30));
      const pending=q.get(sub)||[];
      if(closed||!pending.length){await route.fulfill({status:204,headers:{"X-Down-Cursor":headers["x-down-cursor"]}}).catch(()=>{});return;}
      await route.fulfill({status:200,contentType:"application/octet-stream",headers:{"X-Down-Cursor":String(Number(headers["x-down-cursor"])+1)},body:Buffer.concat(pending.splice(0))}).catch(()=>{});
     });
     const page=await c.newPage();
     await page.goto(kind==="native"?"https://"+host+"/?bridge="+token+"#android="+token:"http://127.0.0.1:18888/");
     if(kind==="native"){
      await page.waitForFunction(()=>received.some(v=>v.t==="tproxy-android-init"));
      assert.equal(page.url(),"https://"+host+"/");
     }else{
      await page.waitForFunction(()=>!!window.p);
      await page.waitForFunction(()=>document.getElementById("proxy").contentWindow!==null);
     }
     await page.evaluate(v=>send(v),Array.from(body(16,0,[1])));
     await page.waitForFunction(()=>received.some(v=>Array.isArray(v)&&v[0]===17),{},{timeout:4000});
     const data=Buffer.concat([body(1,7),body(2,7,[42])]);
     await page.evaluate(v=>send(v),Array.from(data));
     await page.waitForFunction(()=>received.some(v=>Array.isArray(v)&&v[0]===2&&v.includes(42)),{},{timeout:4000});
     assert(upcount>0);assert.equal(extraneous,0);
     await page.evaluate(()=>send({t:"close"}));
     const until=Date.now()+1500;while(!deleted&&Date.now()<until)await new Promise(r=>setTimeout(r,20));
     assert.equal(deleted,1);
     console.log("Chromium",mode,kind,"PASS");
    }finally{closed=true;await c.close();}
   }
  }
 }finally{await browser.close();}
}
main().catch(e=>{console.error(e);process.exitCode=1;});
