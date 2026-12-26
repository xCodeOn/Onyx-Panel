#!/usr/bin/env python3
"""Bounded concurrent loopback workload against the actual native executable.
No external network, real credentials or installed services. Reports exact
payload and aggregate accounting plus observed process RSS (Linux only)."""
import argparse
import concurrent.futures
import json
import os
import secrets
import subprocess
import tempfile
import threading
import time
from pathlib import Path

from acceptance import (Backend, HOST, KEYS, MODES, WS, authenticated, bootstrap,
                        down, frame, frames, free_port, http, require, up)


def rss(pid):
    try:
        for line in Path(f'/proc/{pid}/status').read_text().splitlines():
            if line.startswith('VmRSS:'): return int(line.split()[1])
    except (OSError,ValueError):pass
    return 0


def roundtrip(port, index, mode, label, size):
    token=bootstrap(port,KEYS[index],mode)
    body=secrets.token_bytes(size)
    sid=17
    packet=frame(1,sid)+frame(2,sid,body)
    output=bytearray()
    if mode.startswith('https'):
        lane=sid if mode=='https-lanes' else None
        code,h,_=up(port,token,packet,1,lane)
        require(code==204 and h.get('x-up-ack')=='1','stress HTTP upload')
        cursor=0
        deadline=time.monotonic()+15
        while len(output)<len(label)+size and time.monotonic()<deadline:
            code,h,b=down(port,token,cursor,lane)
            require(code in (200,204),'stress HTTP download')
            nxt=int(h['x-down-cursor'])
            require(nxt==cursor+(code==200),'stress cursor')
            cursor=nxt
            for kind,stream,data in frames(b):
                require(stream==sid,'stress stream id')
                if kind==2:output.extend(data)
        code,_,_=up(port,token,frame(3,sid),2,lane)
        require(code==204,'stress HTTP close')
    else:
        subprotocol='tproxy-lane-v1.'+token+'.'+str(sid) if mode=='websocket-lanes' else 'tproxy-v1.'+token
        ws=WS(port,subprotocol)
        try:
            ws.send(packet)
            while len(output)<len(label)+size:
                opcode,b=ws.receive()
                require(opcode==2,'stress WS binary')
                for kind,stream,data in frames(b):
                    require(stream==sid,'stress WS stream id')
                    if kind==2:output.extend(data)
            ws.send(frame(3,sid))
        finally:ws.close()
    require(output==label+body,'stress byte-exact mapped backend echo')
    code,_,_=http(port,'DELETE','/api/v1/session',b'',authenticated(token))
    require(code in (200,204,404,410),'stress session cleanup')
    return size,len(output)


def main():
    p=argparse.ArgumentParser();p.add_argument('binary',type=Path);p.add_argument('--per-mode',type=int,default=10);p.add_argument('--bytes',type=int,default=65536);args=p.parse_args()
    require(1<=args.per_mode<=20 and 1<=args.bytes<=262144,'bounded workload limits')
    backends=[Backend(('profile-'+mode+':').encode()) for mode in MODES]
    for backend in backends:threading.Thread(target=backend.serve_forever,daemon=True).start()
    try:
        with tempfile.TemporaryDirectory(prefix='onyx-relay-stress-') as td:
            root=Path(td);site=root/'site';site.mkdir();(site/'index.html').write_text('operator fixture')
            profiles=[dict(name='panel:'+format(i+1,'016x'),secret=KEYS[i].hex(),backend=f'127.0.0.1:{backend.server_address[1]}',carrier_mode=mode) for i,(backend,mode) in enumerate(zip(backends,MODES))]
            pf=root/'profiles.json';pf.write_text(json.dumps({'profiles':profiles}));pf.chmod(0o600)
            port,admin=free_port(),free_port()
            while admin==port:admin=free_port()
            conf=root/'config.json';conf.write_text(json.dumps(dict(public_hostname=HOST,listen=f'127.0.0.1:{port}',admin_listen=f'127.0.0.1:{admin}',public_dir=str(site),profiles_file=str(pf))));conf.chmod(0o600)
            env={'PATH':'/usr/bin:/bin','HOME':td,'LANG':'C','TZ':'UTC'}
            process=subprocess.Popen([str(args.binary.resolve()),'-config',str(conf)],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            try:
                for _ in range(70):
                    try:
                        if http(port,'GET','/')[0]==200:break
                    except OSError:time.sleep(.1)
                else:raise AssertionError('stress server failed to start')
                baseline=rss(process.pid);peak=[baseline];done=threading.Event()
                def sample():
                    while not done.wait(.01):peak[0]=max(peak[0],rss(process.pid))
                thread=threading.Thread(target=sample,daemon=True);thread.start();start=time.monotonic()
                tasks=[(i,mode,backends[i].label) for i,mode in enumerate(MODES) for _ in range(args.per_mode)]
                try:
                    with concurrent.futures.ThreadPoolExecutor(max_workers=min(16,len(tasks))) as pool:
                        futures=[pool.submit(roundtrip,port,i,mode,label,args.bytes) for i,mode,label in tasks]
                        result=[f.result(timeout=45) for f in futures]
                finally:done.set();thread.join(timeout=1)
                elapsed=time.monotonic()-start
                expected_up=sum(x for x,_ in result);expected_down=sum(y for _,y in result)
                for i,backend in enumerate(backends):
                    with backend.guard:
                        require(backend.connections==args.per_mode and len(backend.received)==args.per_mode*args.bytes,f'backend isolation {MODES[i]}')
                code,_,metric=http(admin,'GET','/metrics');require(code==200,'private metrics')
                rows={k:int(v) for line in metric.decode().splitlines() if not line.startswith('#') and len(line.split())==2 for k,v in [line.split()] if v.isdigit()}
                require(rows.get('tproxy_bytes_up_total')==expected_up and rows.get('tproxy_bytes_down_total')==expected_down,'stress exact byte counters')
                require(rows.get('tproxy_streams')==0 and rows.get('tproxy_sessions')==0,'all stress streams and sessions reclaimed')
                print(json.dumps(dict(pass_count=len(tasks),fail_count=0,per_mode=args.per_mode,up=expected_up,down=expected_down,seconds=round(elapsed,3),baseline_rss_kib=baseline,peak_rss_kib=peak[0],final_rss_kib=rss(process.pid),live_streams=rows.get('tproxy_streams'),live_sessions=rows.get('tproxy_sessions')),sort_keys=True))
            finally:
                process.terminate()
                try:process.wait(timeout=5)
                except subprocess.TimeoutExpired:process.kill();process.wait(timeout=2)
    finally:
        for backend in backends:backend.shutdown();backend.server_close()


if __name__=='__main__':main()
