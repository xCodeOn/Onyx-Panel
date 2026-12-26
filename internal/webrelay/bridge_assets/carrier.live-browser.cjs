/* SPDX-License-Identifier: MIT
   Opt-in isolated browser against real candidate Go relay TLS listener and
   inert loopback TCP echo, never external Telegram or an actual VPS. */
const {chromium}=require("playwright");
const assert=require("node:assert/strict");
const mode=process.argv[2],port=Number(process.argv[3]),cap=process.argv[4],spki=process.argv[5],parentURL=process.argv[6];
const host="proxy.localhost",nonce="A".repeat(43);
assert(port>=1024&&port<=65535);
function frame(type,id=0,payload=[]){const b=Buffer.alloc(8+payload.length);b[0]=type;b[1]=id>>>16;b[2]=id>>>8;b[3]=id;b.writeUInt32BE(payload.length,4);b.set(payload,8);return b;}
function frames(b){const out=[];for(let at=0;at<b.length;){const n=((b[at+4]<<24)|(b[at+5]<<16)|(b[at+6]<<8)|b[at+7])>>>0;out.push({type:b[at],id:(b[at+1]<<16)|(b[at+2]<<8)|b[at+3],payload:b.slice(at+8,at+8+n)});at+=8+n;}return out;}
async function main(){
 const browser=await chromium.launch({executablePath:process.env.CHROMIUM || "/usr/bin/chromium",headless:true,args:["--no-sandbox","--disable-dev-shm-usage","--disable-background-networking","--no-proxy-server","--ignore-certificate-errors-spki-list="+spki,"--host-resolver-rules=MAP "+host+" 127.0.0.1:"+port+", EXCLUDE 127.0.0.1, MAP * ~NOTFOUND"]});
 try{
  for(const kind of ["native","parent"]){
   // Test-only TLS certificate in Go's ephemeral httptest.Server. Browser
   // resolver hard-pins synthetic host to numeric loopback fixture port.
   const c=await browser.newContext({serviceWorkers:"block"});
   let extraneous=0;
   try{
    if(kind==="native")await c.addInitScript(()=>{
     window.received=[];
     window.TelegramWebProxy={postMessage(v){window.received.push(v instanceof ArrayBuffer?Array.from(new Uint8Array(v)):JSON.parse(v));}};
     window.send=v=>window.TelegramWebProxy.onmessage({data:Array.isArray(v)?new Uint8Array(v).buffer:JSON.stringify(v)});
    });
    await c.route("**/*",async route=>{
     const r=route.request(),url=new URL(r.url());
     if(url.origin===parentURL&&kind==="parent"){await route.continue();return;}
     if(url.hostname!==host||url.protocol!=="https:"){extraneous++;await route.abort();return;}
     await route.continue();
    });
    const page=await c.newPage();
    page.on("console",m=>{if(m.type()==="error")console.error("fixture browser",m.text().replaceAll(cap,"[cap]"));});
    page.on("requestfailed",r=>{if(r.failure()?.errorText!=="net::ERR_ABORTED")console.error("fixture request failure",new URL(r.url()).pathname,r.failure()?.errorText);});
    await page.goto(kind==="native"?"https://"+host+"/?bridge="+cap+"#android="+nonce:parentURL+"/");
    if(kind==="native"){
     await page.waitForFunction(()=>received.some(v=>v.t==="tproxy-android-init"),{},{timeout:5000});
     assert.equal(page.url(),"https://"+host+"/");
    }else await page.waitForFunction(()=>!!window.p,{},{timeout:5000});
    await page.evaluate(v=>send(v),Array.from(frame(16,0,[1])));
    await page.waitForFunction(()=>received.some(v=>Array.isArray(v)&&v[0]===17),{},{timeout:5000});
    await page.evaluate(v=>send(v),Array.from(Buffer.concat([frame(1,7),frame(1,8),frame(2,7,[42]),frame(2,8,[67])])));
    await page.waitForFunction(()=>received.filter(Array.isArray).flat().includes(42)&&received.filter(Array.isArray).flat().includes(67),{},{timeout:5000});
    const output=await page.evaluate(()=>received.filter(Array.isArray));const parsed=output.flatMap(frames);
    assert(parsed.some(f=>f.type===2&&f.id===7&&f.payload[0]===42));
    assert(parsed.some(f=>f.type===2&&f.id===8&&f.payload[0]===67));
    if(mode.endsWith("lanes")){
     await page.evaluate(v=>send(v),Array.from(Buffer.concat([frame(3,7),frame(2,8,[93])])));
     await page.waitForFunction(()=>received.filter(Array.isArray).flat().includes(93),{},{timeout:5000});
     const again=await page.evaluate(()=>received.filter(Array.isArray));assert(again.flatMap(frames).some(f=>f.type===2&&f.id===8&&f.payload[0]===93));
    }
    assert.equal(extraneous,0);
    await page.evaluate(()=>send({t:"close"}));
    await page.waitForTimeout(100);
    console.log("Chromium real candidate TLS",mode,kind,"PASS");
   }finally{await c.close();}
  }
 }finally{await browser.close();}
}
main().catch(e=>{console.error(e);process.exitCode=1;});
