#!/usr/bin/env python3
"""Bounded HTTP load test using the real isolated Onyx native panel.
All identities/keys are synthetic and created in a temporary fixture root.
Never run against a live server or use existing user data. No tunnel/public
network claims. Tests authenticated views, exact external UI fonts and
resource reclamation under alternating concurrent workloads.
"""
import argparse
import concurrent.futures
import gzip
import hashlib
import http.client
import json
import math
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE=Path(__file__).resolve().parent
ROOT=HERE.parent.parent
FONT_PINS={'dashboard-sans-normal.woff2':'43a9849d3ae4e9e76d48a3f183293bb61c4fdcee4cb3adcd2244a310df469dc8','dashboard-sans-semibold.woff2':'d54c21d9b4e267f10998803d5707e47232e61fef55a1778d47d445df4e759345'}
PATHS=('/clients-state',)*4+('/dashboard-data',)*2+('/users','/login','/dashboard','/__static/app.css','/__font/dashboard-sans-normal.woff2','/__font/dashboard-sans-semibold.woff2')


def require(ok,label):
    if not ok:raise AssertionError(label)


def resources(pid):
    p=Path('/proc')/str(pid)
    status=dict(l.split(':',1) for l in (p/'status').read_text().splitlines())
    a=(p/'stat').read_text().rsplit(')',1)[1].split()
    return dict(rss_kib=int(status['VmRSS'].split()[0]),hwm_kib=int(status['VmHWM'].split()[0]),threads=int(status['Threads']),fds=len(list((p/'fd').iterdir())),cpu_s=(int(a[11])+int(a[12]))/os.sysconf('SC_CLK_TCK'))


def request(port,path,cookie):
    start=time.perf_counter();conn=http.client.HTTPConnection('127.0.0.1',port,timeout=12)
    error=None
    try:
        conn.request('GET','/panel-test'+path,headers={'Accept-Encoding':'gzip','Accept-Language':'ru-RU','Connection':'close','Cookie':cookie,'X-Onyx-Async':'1'})
        res=conn.getresponse();data=res.read();raw=gzip.decompress(data) if res.getheader('Content-Encoding')=='gzip' else data
        if res.status!=200 or not raw:error='status-or-empty:'+str(res.status)
        elif path=='/clients-state' and len(json.loads(raw).get('clients',[]))!=40:error='client-count'
        elif path=='/users' and raw.count(b'<tr data-client ')!=40:error='users-count'
        elif path=='/dashboard-data' and not json.loads(raw).get('html'):error='dashboard-shape'
        elif path.startswith('/__font/'):
            digest=FONT_PINS[path.rsplit('/',1)[1]]
            if hashlib.sha256(raw).hexdigest()!=digest or res.getheader('ETag')!='"'+digest+'"' or res.getheader('Content-Type')!='font/woff2':error='font-identity'
    except Exception as e:error=type(e).__name__
    finally:conn.close()
    return (time.perf_counter()-start)*1000,error,path


def main():
    p=argparse.ArgumentParser();p.add_argument('binary',type=Path);p.add_argument('--rounds',type=int,default=10);p.add_argument('--requests',type=int,default=600);p.add_argument('--concurrency',type=int,default=24);p.add_argument('--output',type=Path);args=p.parse_args()
    require(1<=args.rounds<=20 and 12<=args.requests<=2000 and 1<=args.concurrency<=64,'bounded workload parameters')
    binary=args.binary.resolve();require(binary.is_file(),'isolated panel binary required')
    with tempfile.TemporaryDirectory(prefix='onyx-panel-load-') as td:
        work=Path(td);subprocess.run([sys.executable,str(HERE/'make-fixtures.py'),td],check=True,stdout=subprocess.DEVNULL)
        fixture=json.loads((work/'fixture.json').read_text());root=work/'go';fonts=root/'usr/local/share/onyx-panel/fonts';fonts.mkdir(parents=True,mode=0o755)
        for name,digest in FONT_PINS.items():
            source=ROOT/'font-component'/name;raw=source.read_bytes();require(hashlib.sha256(raw).hexdigest()==digest,'fixture font identity');(fonts/name).write_bytes(raw);(fonts/name).chmod(0o644)
        with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
        cmd=[str(binary),'--root',str(root),'--listen',f'127.0.0.1:{port}','--panel-path','/panel-test','--domain','example.test']
        log=work/'panel.log';env={'PATH':'/usr/bin:/bin','HOME':td,'LANG':'C','TZ':'UTC'}
        with log.open('wb') as out:
            proc=subprocess.Popen(cmd,stdout=out,stderr=out,env=env)
            try:
                for _ in range(100):
                    if proc.poll() is not None:raise AssertionError('panel failed to start: '+log.read_text(errors='replace')[-600:])
                    if request(port,'/login',fixture['cookie'])[1] is None:break
                    time.sleep(.05)
                else:raise AssertionError('fixture readiness timeout')
                initial=resources(proc.pid);batches=[];errors=[]
                for i in range(args.rounds):
                    concurrency=1 if i==0 else (args.concurrency if i%2 else max(1,args.concurrency//2))
                    t0=time.perf_counter();before=resources(proc.pid)
                    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
                        values=list(pool.map(lambda n:request(port,PATHS[n%len(PATHS)],fixture['cookie']),range(args.requests)))
                    elapsed=time.perf_counter()-t0;after=resources(proc.pid);time.sleep(.4);settled=resources(proc.pid)
                    good=sorted(ms for ms,e,_ in values if e is None);bad=[(e,p) for _,e,p in values if e is not None];errors.extend(bad)
                    pct=lambda f:round(good[math.ceil(len(good)*f)-1],3) if good else None
                    row=dict(round=i+1,concurrency=concurrency,requests=len(values),errors=len(bad),seconds=round(elapsed,3),rps=round(len(good)/elapsed,2),p50_ms=pct(.5),p95_ms=pct(.95),p99_ms=pct(.99),cpu_s=round(after['cpu_s']-before['cpu_s'],3),rss_after_kib=settled['rss_kib'],peak_rss_kib=after['hwm_kib'],fds_after=settled['fds'],threads_after=settled['threads'])
                    batches.append(row);print(json.dumps(row),flush=True)
                final=resources(proc.pid)
                report=dict(scope='isolated private loopback; synthetic 48 profiles/8 subscriptions; HTTP only',initial=initial,final=final,total_requests=sum(b['requests'] for b in batches),errors=len(errors),failure_examples=errors[:12],batches=batches)
                if args.output:args.output.write_text(json.dumps(report,indent=2))
                print(json.dumps({k:v for k,v in report.items() if k!='batches'}),flush=True)
                require(not errors,'HTTP load errors observed')
                require(final['fds']<=initial['fds']+4,'unexpected descriptor growth')
            finally:
                proc.terminate()
                try:proc.wait(timeout=5)
                except subprocess.TimeoutExpired:proc.kill();proc.wait(timeout=2)

if __name__=='__main__':main()
