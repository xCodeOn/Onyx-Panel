/* SPDX-License-Identifier: MIT
   Independent synthetic carrier/WebView harness; no real Telegram or network. */
const test=require("node:test");
const assert=require("node:assert/strict");
const vm=require("node:vm");
const fs=require("node:fs");
const path=require("node:path");
const source=fs.readFileSync(path.join(__dirname,"carrier.js"),"utf8");
const bootstrap="A".repeat(43),sid="B".repeat(42)+"A",host="proxy.example.com";
function frame(type,id=0,payload=[]) {
 const b=new Uint8Array(8+payload.length);
 b.set([type,id>>>16,(id>>>8)&255,id&255],0);
 new DataView(b.buffer).setUint32(4,payload.length);
 b.set(payload,8);return b;
}
function join(...frames){
 const b=new Uint8Array(frames.reduce((n,f)=>n+f.length,0));let at=0;
 for(const f of frames){b.set(f,at);at+=f.length;}return b;
}
function split(value){
 const b=new Uint8Array(value),out=[];
 for(let at=0;at<b.length;){
  const n=new DataView(b.buffer,b.byteOffset+at+4,4).getUint32(0);
  out.push({type:b[at],id:(b[at+1]<<16)|(b[at+2]<<8)|b[at+3],bytes:b.slice(at,at+8+n)});at+=8+n;
 }
 return out;
}
function until(fn,ms=3000){return new Promise((resolve,reject)=>{
 const start=Date.now();
 function check(){if(fn())resolve();else if(Date.now()-start>ms)reject(Error("condition timeout"));else setTimeout(check,5);}
 check();
});}
function response(status,body,headers={}){
 if(status===200)headers={"Content-Type":"application/octet-stream",...headers};
 return new Response(body,{status,headers});
}
function fixture(mode,boundary,retry=false,holdCreate=false,limits={batch:2097152,frame:1048576}){
 const received=[],requests=[],sockets=[],listeners=new Map(),pending=new Map();
 let scrubbed="",closed=0,retried=false,attempt=null,deleted=0,releaseCreate;
 const hold=holdCreate?new Promise(resolve=>{releaseCreate=resolve;}):null;
 const native={postMessage(v){received.push(v);}};
 const parent={};
 const win={
  addEventListener(name,fn){listeners.set(name,fn);},
  removeEventListener(name,fn){if(listeners.get(name)===fn)listeners.delete(name);}
 };
 win.parent=boundary==="native"?win:parent;
 function push(lane,b){
  const q=pending.get(lane)||[];q.push(b);pending.set(lane,q);
 }
 function echo(b,lane){
  for(const f of split(b)){
   if(f.type===2)push(lane,f.bytes);
   if(f.type===3)push(lane,f.bytes);
  }
 }
 async function fetch(url,opt){
  requests.push({url,opt});
  assert.equal(opt.mode,"same-origin");
  assert.equal(opt.credentials,"omit");
  assert.equal(opt.cache,"no-store");
  assert.equal(opt.redirect,"error");
  assert.equal(opt.referrerPolicy,"no-referrer");
  if(opt.method==="DELETE"){assert.equal(opt.keepalive,true);deleted++;return response(204,null);}
  if(url==="/api/v1/session"){
   assert.equal(opt.headers.Authorization,"Bearer "+bootstrap);
   assert.deepEqual(Array.from(opt.body),Array.from(frame(16,0,[1])));if(hold)await hold;
   return response(200,frame(17),{"X-Session-Token":sid,"X-Carrier-Mode":mode,"X-Down-Cursor":"0"});
  }
  assert.equal(opt.headers.Authorization,"Bearer "+sid);
  const lane=Number(opt.headers["X-Lane-ID"]||0);
  if(url==="/api/v1/up"){
   if(retry&&lane===0&&!retried) {
    retried=true;attempt={bytes:Array.from(opt.body),seq:opt.headers["X-Up-Seq"]};
    return response(503,null,{"Retry-After":"0"});
   }
   if(attempt){assert.deepEqual(Array.from(opt.body),attempt.bytes);assert.equal(opt.headers["X-Up-Seq"],attempt.seq);attempt=null;}
   assert.equal(opt.headers["Content-Type"],"application/octet-stream");
   assert(opt.body.byteLength<=limits.batch);assert(split(opt.body).every(f=>f.bytes.length<=limits.frame+8));
   if(lane)assert(split(opt.body).every(f=>f.id===lane));
   echo(opt.body,lane);
   return response(204,null,{"X-Up-Ack":opt.headers["X-Up-Seq"]});
  }
  assert.equal(url,"/api/v1/down");
  await new Promise(resolve=>setTimeout(resolve,10));
  if(opt.signal.aborted)throw Error("aborted");
  const cur=Number(opt.headers["X-Down-Cursor"]),q=pending.get(lane)||[];
  if(!q.length)return response(204,null,{"X-Down-Cursor":String(cur)});
  let n=0,size=0;while(n<q.length&&size+q[n].length<=limits.batch)size+=q[n++].length;const b=join(...q.splice(0,n));return response(200,b,{"X-Down-Cursor":String(cur+1)});
 }
 class WS {
  static OPEN=1;
  constructor(url,protocol){
   this.protocol=protocol;this.url=url;this.readyState=0;this.bufferedAmount=0;this.sent=[];
   sockets.push(this);
   assert.equal(url,"wss://"+host+"/api/v1/ws");
   assert(protocol===("tproxy-v1."+sid)||protocol.startsWith("tproxy-lane-v1."+sid+"."));
   setTimeout(()=>{if(this.readyState===0){this.readyState=1;this.onopen();}},5);
  }
  send(b){
   this.sent.push(b.slice());
   const all=split(b),reply=all.filter(f=>f.type===2).map(f=>f.bytes);
   if(reply.length)setTimeout(()=>{if(this.readyState===1)this.onmessage({data:join(...reply).buffer});},5);
  }
  close(){if(this.readyState===3)return;this.readyState=3;closed++;if(this.onclose)this.onclose();}
 }
 const port={postMessage(v){received.push(v);},start(){}};
 const context={window:win,location:{protocol:"https:",hostname:host,port:"",hash:boundary==="native"?"#android="+bootstrap:"",pathname:"/"},
  history:{replaceState(a,b,p){scrubbed=p;}},TelegramWebProxy:native,
  Uint8Array,ArrayBuffer,DataView,AbortController,fetch,WebSocket:WS,setTimeout,clearTimeout,console};
 vm.runInNewContext("(()=>{const mode="+JSON.stringify(mode)+",bootstrap="+JSON.stringify(bootstrap)+",expectedHost="+JSON.stringify(host)+",batchLimit="+limits.batch+",frameLimit="+limits.frame+";"+source+"})();",context);
 if(boundary==="parent"){
  const receiver=listeners.get("message");
  assert(receiver);
  receiver({source:{},origin:"http://127.0.0.1:1234",data:{t:"tproxy-init",v:1},ports:[port]});
  assert.equal(port.onmessage,undefined);
  receiver({source:parent,origin:"http://evil.example:1234",data:{t:"tproxy-init",v:1},ports:[port]});
  assert.equal(port.onmessage,undefined);
  receiver({source:parent,origin:"http://127.0.0.1:1234",data:{t:"tproxy-init",v:1},ports:[port]});
  assert.equal(typeof port.onmessage,"function");
  assert.equal(listeners.has("message"),false);
 }else{
  assert.equal(typeof received[0],"string");
  assert.deepEqual(JSON.parse(received[0]),{t:"tproxy-android-init",v:1,nonce:bootstrap});
 }
 assert.equal(scrubbed,"/");
 return {
  send(value){(boundary==="native"?native:port).onmessage({data:value});},
  received,requests,sockets,
  binary(){return received.filter(v=>v instanceof ArrayBuffer).flatMap(split)},
  controls(){return received.filter(v=>!(v instanceof ArrayBuffer)).map(v=>typeof v==="string"?JSON.parse(v):v);},
  deleted:()=>deleted,closed:()=>closed,releaseCreate,
 };
}
for(const mode of ["https","https-lanes","websocket","websocket-lanes"]){
 for(const boundary of ["native","parent"]){
  test(mode+" through "+boundary,async()=>{
   const f=fixture(mode,boundary,mode==="https");
   try{
    f.send(frame(16,0,[1]).buffer);
    await until(()=>f.binary().some(v=>v.type===17));
    f.send(join(frame(1,11),frame(1,12),frame(2,11,[7,8]),frame(2,12,[9,10])).buffer);
    await until(()=>f.binary().filter(v=>v.type===2).length===2);
    const out=f.binary().filter(v=>v.type===2);
    assert.deepEqual(out.map(v=>v.id).sort(),[11,12]);
    if(boundary==="native")for(const v of f.received.filter(v=>v instanceof ArrayBuffer))assert.equal(split(v).length,1);
    if(mode==="websocket-lanes"){
     assert.equal(f.sockets.length,2);
     f.sockets.find(s=>s.protocol.endsWith(".11")).close();
     await until(()=>f.binary().some(v=>v.type===3&&v.id===11));
     f.send(frame(2,12,[77]).buffer);
     await until(()=>f.binary().some(v=>v.type===2&&v.id===12&&v.bytes[8]===77));
     assert(!f.controls().some(v=>v.t==="close"));
    }
    const statuses=f.controls().filter(v=>v.t==="status");
    assert(statuses.some(v=>v.state==="connected"));
    if(mode==="https")assert(statuses.some(v=>v.state==="reconnecting"));
   }finally{
    f.send(boundary==="native"?JSON.stringify({t:"close"}):{t:"close"});
    await until(()=>f.deleted()===1);
   }
  });
 }
}
test("reject malformed frame before session",()=>{
 const f=fixture("https","native");
 f.send(new Uint8Array([0x10]).buffer);
 assert(f.controls().some(v=>v.t==="close"));
 assert.equal(f.requests.length,0);
});

test("late creation response after app close deletes allocated session once",async()=>{
 const f=fixture("https","native",false,true);
 f.send(frame(16,0,[1]).buffer);
 await until(()=>f.requests.length===1);
 f.send(JSON.stringify({t:"close"}));
 f.releaseCreate();
 await until(()=>f.deleted()===1);
 assert(!f.binary().some(v=>v.type===17));
 assert.equal(f.requests.filter(v=>v.opt.method==="DELETE").length,1);
});
test("global pending byte bound rejects oversized native batch",async()=>{
 const f=fixture("https","native");
 f.send(frame(16,0,[1]).buffer);
 await until(()=>f.binary().some(v=>v.type===17));
 f.send(new ArrayBuffer(32*1048576+1));
 await until(()=>f.deleted()===1);
 assert(f.controls().some(v=>v.t==="close"));
});

test("configured tiny frame/batch limits split opaque DATA without changing bytes",async()=>{
 const f=fixture("https","native",false,false,{batch:20,frame:8});
 f.send(frame(16,0,[1]).buffer);
 try{
  await until(()=>f.binary().some(v=>v.type===17));
  const data=Array.from({length:15},(_,i)=>i);
  f.send(join(frame(1,11),frame(2,11,data)).buffer);
  await until(()=>f.binary().filter(v=>v.type===2).length===2);
  assert.deepEqual(f.binary().filter(v=>v.type===2).flatMap(v=>Array.from(v.bytes.slice(8))),data);
 }finally{f.send(JSON.stringify({t:"close"}));await until(()=>f.deleted()===1);}
});
