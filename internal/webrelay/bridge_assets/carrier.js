/* SPDX-License-Identifier: MIT */
/* Original carrier based on the publicly documented WEB proxy v1 interface.
   DATA is opaque throughout. All transport destinations are fixed same-origin. */
"use strict";
const PROTOCOL_FRAME = 1048576, MAX_FRAME = frameLimit, MAX_BATCH = batchLimit, MAX_FRAMES = 4096;
const MAX_PENDING = 32 * 1048576, MAX_ITEMS = 16384, LANE_BYTES = 8 * 1048576, LANE_ITEMS = 1024;
const MAX_LANES = 4096;
const laneMode = mode === "https-lanes" || mode === "websocket-lanes";
const wsMode = mode === "websocket" || mode === "websocket-lanes";
const authPattern = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;
let output = null, nativePort = false, bound = false, terminated = false, creating = false, ready = false;
let token = "", deletedToken = "", pendingBytes = 0, pendingItems = 0, state = "";
const controllers = new Set(), lanes = new Map(), retired = new Uint8Array(1 << 21);
function seen(id) { return !!(retired[id >>> 3] & (1 << (id & 7))); }
function remember(id) { retired[id >>> 3] |= (1 << (id & 7)); }
function sleep(ms) { return new Promise(resolve => setTimeout(resolve, ms)); }
function object(v) { return v !== null && typeof v === "object"; }
function exact(v, keys) { return object(v) && Object.keys(v).sort().join(",") === keys; }
function message(v) { if(!bound||!output)return false; try{output(v);return true;}catch(_){if(!terminated)finish(true);return false;} }
function status(s) { if (state !== s) { state = s; message({t:"status",state:s}); } }
function traffic(up,down) { if (up || down) message({t:"traffic",up,down}); }
function bytes(v) {
 if (v instanceof ArrayBuffer) return new Uint8Array(v);
 if (ArrayBuffer.isView(v)) return new Uint8Array(v.buffer, v.byteOffset, v.byteLength);
 throw Error("binary");
}
function frames(v, incoming) {
 const b = bytes(v);
 if (!b.length || b.length > (incoming?MAX_PENDING:MAX_BATCH)) throw Error("batch");
 const out = [];
 for (let at=0; at<b.length;) {
  if (out.length===(incoming?MAX_ITEMS:MAX_FRAMES) || b.length-at<8) throw Error("frame");
  const t=b[at], id=(b[at+1]<<16)|(b[at+2]<<8)|b[at+3];
  const n=new DataView(b.buffer,b.byteOffset+at+4,4).getUint32(0);
  if(n>(incoming?PROTOCOL_FRAME:MAX_FRAME)||n>b.length-at-8) throw Error("length");
  let valid=false;
  switch(t) {
   case 1: valid=incoming&&id!==0&&n===0;break;
   case 2: valid=id!==0&&n>0;break;
   case 3: valid=id!==0&&n===0;break;
   case 4: valid=id!==0&&n===4&&new DataView(b.buffer,b.byteOffset+at+8,4).getUint32(0)!==0;break;
   case 5: valid=!incoming&&id===0;break;
   case 6: valid=incoming&&id===0;break;
   case 16: valid=incoming&&id===0&&n===1&&b[at+8]===1;break;
   case 17: valid=!incoming&&id===0&&n===0;break;
   case 31: valid=!incoming&&id===0;break;
  }
  if(!valid) throw Error("type");
  out.push({t,id,b:b.slice(at,at+8+n)});at+=8+n;
 }
 return out;
}
function makeClose(id) { return new Uint8Array([3,id>>>16,(id>>>8)&255,id&255,0,0,0,0]); }
function emitBinary(b) {
 if(nativePort){for(const f of frames(b,false))if(!message(f.b.buffer))throw Error("client delivery");}
 else if(!message(b.slice().buffer))throw Error("client delivery");
}
function options(method, bearer, headers, body, signal) {
 return {method,headers:{Authorization:"Bearer "+bearer,...headers},body,mode:"same-origin",
   credentials:"omit",cache:"no-store",redirect:"error",referrerPolicy:"no-referrer",signal};
}
async function boundedBody(response, limit) {
 if(response.status===204&&response.body===null)return new Uint8Array(0);
 const length=response.headers.get("Content-Length");
 if(length!==null && (!/^\d+$/.test(length)||Number(length)>limit)) throw Error("response length");
 if(response.body && typeof response.body.getReader==="function") {
  const rd=response.body.getReader(), chunks=[]; let size=0;
  try {
   for(;;) {
    const item=await rd.read();if(item.done)break;
    size+=item.value.byteLength;if(size>limit||chunks.length>=16384){await rd.cancel();throw Error("response size");}
    if(item.value.byteLength) chunks.push(item.value);
   }
  } finally {rd.releaseLock();}
  const b=new Uint8Array(size);let offset=0;
  for(const item of chunks){b.set(item,offset);offset+=item.byteLength;}
  return b;
 }
 // A legacy engine lacking stream readers can accept only a known bounded
 // response length, and still validates actual bytes before delivery.
 if(length===null) throw Error("response length required");
 const b=new Uint8Array(await response.arrayBuffer());
 if(b.length>limit)throw Error("response size");
 return b;
}
async function exchange(path,method,bearer,headers,body,limit,deadline,maxRetry,busyRetry) {
 let started=Date.now(), attempts=0, busy=false;
 for(;;) {
  if(terminated)throw Error("closed");
  const allowance=(busy?90000:maxRetry)-(Date.now()-started);
  if(allowance<=0)throw Error("retry deadline");
  const controller=new AbortController();controllers.add(controller);
  const timeout=setTimeout(()=>controller.abort(),Math.min(deadline,allowance));
  let delay=0, transient=false;
  try {
   const r=await fetch(path,options(method,bearer,headers,body,controller.signal));
   if(r.status===503||r.status===502||r.status===504) {
    busy=busy||r.status===503;
    const raw=r.headers.get("Retry-After");
    delay=raw!==null&&/^\d+$/.test(raw)?Math.max(100,Number(raw)*1000):1000;
    transient=true;
    if(r.body) await r.body.cancel();
   } else {
    if(r.status!==200&&r.status!==204){if(r.body)await r.body.cancel();throw Object.assign(Error("response status"),{permanent:true});}
    if(r.status===200&&r.headers.get("Content-Type")!=="application/octet-stream")throw Object.assign(Error("response type"),{permanent:true});
    let b;
    try{b=await boundedBody(r,limit);}catch(e){if(!controller.signal.aborted)throw Object.assign(Error("response body"),{permanent:true});throw e;}
    if(ready)status("connected");
    return {status:r.status,headers:r.headers,b};
   }
  } catch(e) {
   if(e.permanent||terminated)throw e;
   transient=true;delay=Math.min(3000,250*(2**Math.min(attempts,4)));
  } finally {clearTimeout(timeout);controllers.delete(controller);}
  if(!transient)throw Error("network");
  if(busy && !busyRetry) busy=false;
  delay+=Math.floor(Math.random()*80);
  const remaining=(busy?90000:maxRetry)-(Date.now()-started);
  if(remaining<=0||delay>remaining||!Number.isFinite(delay))throw Error("retry deadline");
  status("reconnecting");++attempts;await sleep(delay);
 }
}
function buffered() {
 let n=0;
 for(const lane of lanes.values())if(lane.ws)n+=lane.ws.bufferedAmount;
 return n;
}
function bufferedItems(){let count=0;for(const lane of lanes.values()){if(lane.ws&&lane.ws.bufferedAmount)count+=lane.sentItems;else lane.sentItems=0;}return count;}
function reserve(lane,b) {
 if(pendingBytes+b.byteLength+buffered()>MAX_PENDING || pendingItems+bufferedItems()>=MAX_ITEMS ||
  (laneMode&&(lane.bytes+b.byteLength+(lane.ws?lane.ws.bufferedAmount:0)>LANE_BYTES||lane.items+lane.sentItems>=LANE_ITEMS)))throw Error("queue limit");
 pendingBytes+=b.byteLength;pendingItems++;lane.bytes+=b.byteLength;lane.items++;lane.queue.push(b);
}
function release(lane,batch) {
 pendingBytes-=batch.size;pendingItems-=batch.count;lane.bytes-=batch.size;lane.items-=batch.count;
}
function take(lane) {
 let size=0,count=0;
 while(count<lane.queue.length&&count<MAX_FRAMES&&size+lane.queue[count].byteLength<=MAX_BATCH)size+=lane.queue[count++].byteLength;
 if(!count)throw Error("batch queue");
 const b=new Uint8Array(size);let at=0;
 for(const item of lane.queue.splice(0,count)){b.set(item,at);at+=item.byteLength;}
 return {b,size,count};
}
function laneAlive(lane){return !terminated&&!lane.dead;}
function makeLane(id) {
 if(lanes.size>=MAX_LANES)throw Error("lane limit");
 const lane={id,queue:[],bytes:0,items:0,up:1,down:0,ws:null,pumping:false,polling:false,dead:false,established:false,localClosed:false,remoteClosed:false,closeSent:false,sentItems:0};
 lanes.set(id,lane);return lane;
}
function discard(lane,notify) {
 if(lane.dead)return;
 lane.dead=true;
 if(notify&&!lane.localClosed&&!lane.remoteClosed&&lane.id)message(makeClose(lane.id).buffer);
 // Only queued frames are removed here. A pending HTTPS operation releases
 // its own charges once it finishes.
 for(const b of lane.queue){pendingBytes-=b.byteLength;pendingItems--;lane.bytes-=b.byteLength;lane.items--;}
 lane.queue=[];
 if(lane.ws) {
  try{lane.ws.close();}catch(_){}
 }
 lanes.delete(lane.id);
}
function parentFail(){finish(true);}
function isClosed(v,id) {
 const parsed=frames(v,false);
 if(parsed.some(f=>f.t===17||f.t===31))throw Error("unexpected control");
 if(laneMode&&parsed.some(f=>f.id!==id))throw Error("cross lane");
 return parsed.some(f=>f.t===3);
}
async function httpSend(lane) {
 if(lane.pumping||!laneAlive(lane))return;
 lane.pumping=true;
 try {
  while(laneAlive(lane)&&lane.queue.length) {
   const batch=take(lane), hdr={"Content-Type":"application/octet-stream","X-Up-Seq":String(lane.up)};
   if(laneMode)hdr["X-Lane-ID"]=String(lane.id);
   try {
    const res=await exchange("/api/v1/up","POST",token,hdr,batch.b,0,35000,30000,true);
    if(res.status!==204||res.b.byteLength||res.headers.get("X-Up-Ack")!==String(lane.up))throw Error("ack");
    if(!laneAlive(lane))return;
    if(lane.up>=Number.MAX_SAFE_INTEGER)throw Error("sequence");
    lane.up++;traffic(batch.size,0);
   } finally {release(lane,batch);}
  }
 } catch(_){if(laneAlive(lane))parentFail();}
 finally {lane.pumping=false;}
}
async function httpPoll(lane) {
 if(lane.polling||!laneAlive(lane))return;lane.polling=true;
 try {
  while(laneAlive(lane)) {
   const hdr={"X-Down-Cursor":String(lane.down)};
   if(laneMode)hdr["X-Lane-ID"]=String(lane.id);
   const res=await exchange("/api/v1/down","POST",token,hdr,undefined,MAX_BATCH,45000,30000,false);
   if(!laneAlive(lane))return;
   const cursor=res.headers.get("X-Down-Cursor");
   if(res.status===200) {
    if(lane.down>=Number.MAX_SAFE_INTEGER||cursor!==String(lane.down+1)||!res.b.length||res.headers.has("X-Lane-Closed"))throw Error("cursor");
    if(isClosed(res.b,lane.id)&&laneMode)lane.remoteClosed=true;
    emitBinary(res.b);lane.down++;traffic(0,res.b.length);
   } else {
    if(cursor!==String(lane.down)||res.b.length)throw Error("cursor");
    if(res.headers.get("X-Lane-Closed")==="1") {
     if(!laneMode||!lane.id)throw Error("unexpected lane close");
     discard(lane,false);return;
    }
    await sleep(12);
   }
  }
 } catch(_){if(laneAlive(lane))parentFail();}
 finally{lane.polling=false;}
}
function openSocket(lane) {
 return new Promise((resolve,reject)=>{
  const protocol=laneMode?"tproxy-lane-v1."+token+"."+lane.id:"tproxy-v1."+token;
  let ws;
  try{ws=new WebSocket("wss://"+expectedHost+"/api/v1/ws",protocol);}
  catch(e){reject(e);return;}
  lane.ws=ws;ws.binaryType="arraybuffer";
  const timer=setTimeout(()=>{if(!lane.established){reject(Error("socket deadline"));try{ws.close();}catch(_){}}},10000);
  ws.onopen=()=>{
   clearTimeout(timer);
   if(!laneAlive(lane)||ws.protocol!==protocol){reject(Error("subprotocol"));try{ws.close();}catch(_){}return;}
   lane.established=true;resolve();
  };
  ws.onmessage=e=>{
   if(!laneAlive(lane))return;
   try {
    const b=bytes(e.data);
    const closed=isClosed(b,lane.id);
    if(laneMode&&closed)lane.remoteClosed=true;
    emitBinary(b);traffic(0,b.length);
    if(laneMode&&closed)discard(lane,false);
   }catch(_){parentFail();}
  };
  ws.onerror=()=>{if(!lane.established){clearTimeout(timer);reject(Error("socket open"));try{ws.close();}catch(_){}}};
  ws.onclose=()=>{
   clearTimeout(timer);
   if(!lane.established){reject(Error("socket open"));return;}
   if(!laneAlive(lane))return;
   if(laneMode)discard(lane,true);else parentFail();
  };
 });
}
async function socketSend(lane) {
 if(lane.pumping||!laneAlive(lane))return;
 lane.pumping=true;
 try {
  if(!lane.ws)await openSocket(lane);
  let blockedAt=0;
  while(laneAlive(lane)&&lane.queue.length) {
   if(lane.ws.readyState!==WebSocket.OPEN)throw Error("socket closed");
   if(lane.ws.bufferedAmount!==0) {
    if(!blockedAt)blockedAt=Date.now();
    if(Date.now()-blockedAt>30000)throw Error("socket backpressure");
    await sleep(10);continue;
   }
   blockedAt=0;
   const batch=take(lane);
   try {
    lane.ws.send(batch.b);lane.sentItems=batch.count;traffic(batch.size,0);
   } finally {release(lane,batch);}
  }
  // An intentional CLOSE is already ordered behind preceding frames by
  // WebSocket. The peer owns the final lane-close handshake.
 }catch(_){if(laneAlive(lane)){if(laneMode&&lane.established){discard(lane,true);}else parentFail();}}
 finally{lane.pumping=false;}
}
function queueFrame(f) {
 if(!laneMode) {const lane=lanes.get(0);if(!lane)throw Error("lane");reserve(lane,f.b);wsMode?socketSend(lane):httpSend(lane);return;}
 if(!f.id&&wsMode){if(f.t===6)return;throw Error("zero lane");}
 let lane=lanes.get(f.id),fresh=false;
 if(!lane) {
  if(f.id&&seen(f.id)) {if(f.t===1) throw Error("stream reused");return;}
  if(f.id&&f.t!==1)throw Error("stream unopened");
  if(!f.id&&f.t!==6)throw Error("session control");
  lane=makeLane(f.id);if(f.id)remember(f.id);fresh=true;
 } else if(f.t===1)throw Error("duplicate open");
 if(lane.localClosed||lane.remoteClosed)return;
 if(f.t===3)lane.localClosed=true;
 reserve(lane,f.b);
 if(wsMode)socketSend(lane);else {
  httpSend(lane);
  // A new HTTP lane must OPEN first. Starting a poll prior to its first
  // upload acknowledgement could race lane creation on the relay.
  if(fresh)startLanePoll(lane);
 }
}
async function startLanePoll(lane) {
 // Uplink can retry 503 and delayed flows. The relay's acknowledgement is
 // authoritative, not client scheduling order.
 while(laneAlive(lane)&&lane.up===1)await sleep(12);
 if(laneAlive(lane)&&lane.id)httpPoll(lane);
}
async function openSession(hello) {
 creating=true;status("connecting");
 try {
  const res=await exchange("/api/v1/session","POST",bootstrap,{"Content-Type":"application/octet-stream"},hello,64,10000,30000,true);
  const sid=res.headers.get("X-Session-Token");
  if(res.status!==200||!sid||!authPattern.test(sid)||res.headers.get("X-Carrier-Mode")!==mode||res.headers.get("X-Down-Cursor")!=="0")throw Error("session");
  token=sid;
  if(terminated){deleteSession(sid);return;}
  const welcome=frames(res.b,false);
  if(welcome.length!==1||welcome[0].t!==17)throw Error("welcome");
  if(!laneMode) {
   const lane=makeLane(0);
   if(wsMode)await openSocket(lane);
   else httpPoll(lane);
  }
  if(terminated)return;
  ready=true;status("connected");emitBinary(res.b);traffic(hello.byteLength,res.b.byteLength);
 }catch(_){parentFail();}
}
function receive(value) {
 if(terminated)return;
 try {
  let v=value;
  if(typeof v==="string"){v=JSON.parse(v);}
  if(exact(v,"t")&&v.t==="close"){finish(false);return;}
  const size=bytes(v).byteLength;
  if(size+pendingBytes+buffered()>MAX_PENDING)throw Error("queue limit");
  const fs=frames(v,true);
  if(!creating){
   if(fs.length!==1||fs[0].t!==16)throw Error("hello");
   openSession(fs[0].b);return;
  }
  if(!ready||fs.some(f=>f.t===16))throw Error("session not ready");
  for(const f of fs){
   const size=f.b.byteLength-8;
   if(size<=MAX_FRAME){queueFrame(f);continue;}
   if(f.t!==2)throw Error("control size");
   // Splitting only the opaque byte stream into smaller DATA envelopes
   // respects the operator's frame ceiling without changing byte order,
   // shared stream id or flow-control credit.
   for(let at=8;at<f.b.length;at+=MAX_FRAME){
    const n=Math.min(MAX_FRAME,f.b.length-at),b=new Uint8Array(8+n);
    b.set(f.b.subarray(0,4));new DataView(b.buffer).setUint32(4,n);b.set(f.b.subarray(at,at+n),8);
    queueFrame({t:2,id:f.id,b});
   }
  }
 }catch(_){parentFail();}
}
function deleteSession(sid){
 if(!sid||deletedToken===sid)return;deletedToken=sid;
 const c=new AbortController(),timer=setTimeout(()=>c.abort(),2000);
 fetch("/api/v1/session",{...options("DELETE",sid,{},undefined,c.signal),keepalive:true}).catch(()=>{}).finally(()=>clearTimeout(timer));
}
function finish(failed) {
 if(terminated)return;terminated=true;
 for(const c of controllers)c.abort();
 for(const lane of Array.from(lanes.values()))discard(lane,false);
 if(failed){status("failed");message({t:"close"});}
 deleteSession(token);
}
function acceptNative(nonce,obj) {
 nativePort=true;bound=true;output=v=>obj.postMessage(v instanceof ArrayBuffer?v:JSON.stringify(v));
 obj.onmessage=e=>receive(object(e)&&"data" in e?e.data:e);
 message({t:"tproxy-android-init",v:1,nonce});
}
function acceptParent(event) {
 if(bound||window.parent===window||event.source!==window.parent||!/^http:\/\/127\.0\.0\.1:[1-9][0-9]{0,4}$/.test(event.origin))return;
 if(Number(event.origin.slice(event.origin.lastIndexOf(":")+1))>65535)return;
 if(!exact(event.data,"t,v")||event.data.t!=="tproxy-init"||event.data.v!==1||!event.ports||event.ports.length!==1)return;
 bound=true;
 window.removeEventListener("message",acceptParent);
 const port=event.ports[0];
 output=v=>{if(v instanceof ArrayBuffer)port.postMessage(v,[v]);else port.postMessage(v);};
 port.onmessage=e=>receive(e.data);port.start();
}
// No cookie/storage use, logging, external scripts, or cross-origin fetch.
if(location.protocol==="https:"&&location.hostname===expectedHost&&(!location.port||location.port==="443")){
 const match=/^#android=([A-Za-z0-9_-]{43})$/.exec(location.hash);
 try {
  history.replaceState(null,"",location.pathname);
  if(match&&authPattern.test(match[1])&&globalThis.TelegramWebProxy&&typeof globalThis.TelegramWebProxy.postMessage==="function"&&window.parent===window)acceptNative(match[1],globalThis.TelegramWebProxy);
  else if(window.parent!==window)window.addEventListener("message",acceptParent);
  window.addEventListener("pagehide",()=>finish(false),{once:true});
 }catch(_){/* Invalid document boundary: remain inert. */}
}
