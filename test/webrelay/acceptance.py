#!/usr/bin/env python3
"""Independent executable acceptance test for the native Onyx WEB relay.

Uses only loopback, synthetic keys, and inert labelled TCP echo services. Run
from a disposable offline network namespace; never use an installed panel or
production config. No Telegram client or public TLS qualification is implied.
"""
import argparse
import base64
import hashlib
import hmac
from http.client import HTTPConnection, HTTPSConnection
import json
import os
import re
import secrets
import socket
import socketserver
import ssl
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path

HOST = 'relay.fixture.test'
MODES = ('https', 'https-lanes', 'websocket', 'websocket-lanes')
KEYS = [bytes([n])*16 for n in range(1, 5)]
TLS_PORT = None
TLS_CONTEXT = None


def require(condition, label):
    if not condition:
        raise AssertionError(label)


def frame(kind, stream=0, payload=b''):
    return bytes([kind]) + stream.to_bytes(3, 'big') + struct.pack('!I', len(payload)) + payload


def frames(body):
    result = []
    while body:
        require(len(body) >= 8, 'truncated frame header')
        kind, stream, length = body[0], int.from_bytes(body[1:4], 'big'), int.from_bytes(body[4:8], 'big')
        require(length <= 1048576 and len(body) >= 8+length, 'invalid frame length')
        result.append((kind, stream, body[8:8+length]))
        body = body[8+length:]
    return result


def capability(key):
    return base64.urlsafe_b64encode(hmac.digest(key, b'tdesktop-web-proxy-bridge-v1\n'+HOST.encode(), 'sha256')).rstrip(b'=').decode()


class Backend(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    def __init__(self, label):
        self.label = label
        self.connections = 0
        self.received = bytearray()
        self.guard = threading.Lock()
        super().__init__(('127.0.0.1', 0), Handler)


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        with self.server.guard:
            self.server.connections += 1
        first = True
        self.request.settimeout(8)
        try:
            while True:
                data = self.request.recv(65536)
                if not data:
                    return
                with self.server.guard:
                    self.server.received.extend(data)
                self.request.sendall((self.server.label if first else b'')+data)
                first = False
        except (OSError, TimeoutError):
            pass


def http(port, method, path, body=b'', headers=None, timeout=5):
    if port == TLS_PORT:
        # Explicit loopback destination but verify the fixture DNS authority
        # via TLS SNI and the private test CA; never resolve HOST externally.
        class LocalHTTPS(HTTPSConnection):
            def connect(self):
                raw=socket.create_connection(('127.0.0.1',self.port),self.timeout)
                self.sock=self._context.wrap_socket(raw,server_hostname=HOST)
        c=LocalHTTPS(HOST,port,timeout=timeout,context=TLS_CONTEXT)
    else:
        c = HTTPConnection('127.0.0.1', port, timeout=timeout)
    try:
        h = {'Host': HOST, 'Connection': 'close'}
        if headers:
            h.update(headers)
        c.request(method, path, body=body, headers=h)
        r = c.getresponse()
        data = r.read(4 << 20)
        return r.status, {k.lower(): v for k,v in r.getheaders()}, data
    finally:
        c.close()


def authenticated(token, **headers):
    return {'Authorization': 'Bearer '+token, 'Content-Type': 'application/octet-stream', **headers}


def bootstrap(port, key, mode):
    code, h, html = http(port, 'GET', '/?bridge='+capability(key))
    require(code == 200 and b'operator fixture' not in html, 'authentic bridge selection')
    csp = h.get('content-security-policy', '')
    require('allow-same-origin' in csp and 'frame-ancestors http://127.0.0.1:*' in csp and 'nonce-' in csp, 'bridge CSP')
    require(h.get('cache-control') == 'no-store' and 'x-frame-options' not in h, 'bridge headers')
    match = re.search(rb'bootstrap\s*=\s*["\']([A-Za-z0-9_-]{43})["\']', html)
    require(match is not None, 'bootstrap embedded in original bridge')
    bt = match.group(1).decode()
    hello = frame(0x10,0,b'\x01')
    code,h,b = http(port,'POST','/api/v1/session',hello,authenticated(bt))
    require(code == 200 and frames(b) == [(0x11,0,b'')], 'session handshake')
    require(h.get('x-carrier-mode') == mode and h.get('x-down-cursor') == '0','carrier negotiation')
    token = h.get('x-session-token','')
    require(len(token)==43 and token != bt, 'distinct session bearer')
    replay, rh, rb = http(port,'POST','/api/v1/session',hello,authenticated(bt))
    require(replay==200 and rh.get('x-session-token')==token and rb==b,'idempotent bootstrap retry')
    return token


def up(port, token, body, seq, lane=None):
    h=authenticated(token, **{'X-Up-Seq':str(seq)})
    if lane is not None:
        h['X-Lane-ID']=str(lane)
    return http(port,'POST','/api/v1/up',body,h)


def down(port, token, cursor, lane=None):
    h=authenticated(token, **{'X-Down-Cursor':str(cursor)})
    if lane is not None:
        h['X-Lane-ID']=str(lane)
    return http(port,'POST','/api/v1/down',b'',h,timeout=25)


def http_carrier(port, token, backend, mode):
    lane = 7 if mode=='https-lanes' else None
    stream = 7
    payload = b'onyx-acceptance-echo-'+mode.encode()
    packet = frame(1,stream)+frame(2,stream,payload)
    code,h,b = up(port,token,packet,1,lane)
    require(code == 204 and h.get('x-up-ack')=='1' and not b,'initial upload')
    code,h,b = up(port,token,packet,1,lane)
    require(code==204 and h.get('x-up-ack')=='1','identical upload replay')
    cursor=0; output=bytearray(); end=time.monotonic()+12
    while len(output)<len(backend.label+payload) and time.monotonic()<end:
        code,h,b=down(port,token,cursor,lane)
        require(code in (200,204),'download response')
        new=int(h.get('x-down-cursor','-1'))
        if code==204:
            require(new==cursor and not b,'empty cursor unchanged')
            continue
        require(new==cursor+1,'next cursor')
        rc,rh,rb=down(port,token,cursor,lane)
        require(rc==200 and rb==b and rh.get('x-down-cursor')==str(new),'byte-exact down replay')
        for kind,sid,data in frames(b):
            require(sid==stream,'stream isolated')
            if kind==2: output.extend(data)
        cursor=new
    require(output==backend.label+payload,'actual labelled TCP echo')
    with backend.guard:
        require(backend.connections==1 and backend.received==payload,'no duplicate or cross-profile backend write')
    code,_,_=up(port,token,frame(3,stream),2,lane)
    require(code==204,'close accepted')
    code,_,_=http(port,'DELETE','/api/v1/session',b'',authenticated(token))
    require(code in (200,204),'delete session')


class WS:
    def __init__(self, port, proto):
        self.sock=socket.create_connection(('127.0.0.1',port),timeout=7)
        if port==TLS_PORT:self.sock=TLS_CONTEXT.wrap_socket(self.sock,server_hostname=HOST)
        self.sock.settimeout(7)
        self.reader=self.sock.makefile('rb')
        key=base64.b64encode(secrets.token_bytes(16)).decode()
        request=(f'GET /api/v1/ws HTTP/1.1\r\nHost: {HOST}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Protocol: {proto}\r\nOrigin: https://{HOST}\r\n\r\n').encode()
        self.sock.sendall(request)
        status=self.reader.readline(4096)
        require(b' 101 ' in status,'websocket upgrade')
        header={}
        while True:
            line=self.reader.readline(4096)
            if line in (b'\r\n',b''): break
            k,v=line.decode().split(':',1);header[k.lower()]=v.strip()
        require(header.get('sec-websocket-protocol')==proto,'subprotocol echoed exactly')
        accept=base64.b64encode(hashlib.sha1((key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest()).decode()
        require(header.get('sec-websocket-accept')==accept,'websocket accept')
    def send(self, body, opcode=2):
        n=len(body); mask=secrets.token_bytes(4)
        h=bytes([0x80|opcode])
        if n<126: h+=bytes([0x80|n])
        elif n<65536: h+=bytes([0x80|126])+struct.pack('!H',n)
        else: h+=bytes([0x80|127])+struct.pack('!Q',n)
        self.sock.sendall(h+mask+bytes(v^mask[i%4] for i,v in enumerate(body)))
    def receive(self):
        h=self.reader.read(2)
        require(len(h)==2 and not h[1]&0x80,'websocket server frame')
        op=h[0]&15;n=h[1]&127
        if n==126:n=struct.unpack('!H',self.reader.read(2))[0]
        if n==127:n=struct.unpack('!Q',self.reader.read(8))[0]
        require(n<=4<<20,'websocket bounded message')
        b=self.reader.read(n);require(len(b)==n,'websocket truncated')
        if op==9:self.send(b,10);return self.receive()
        return op,b
    def close(self):
        try:self.send(struct.pack('!H',1000),8)
        except OSError:pass
        self.reader.close();self.sock.close()


def ws_carrier(port, token, backend, mode):
    stream=9
    proto=('tproxy-lane-v1.'+token+'.'+str(stream)) if mode=='websocket-lanes' else ('tproxy-v1.'+token)
    ws=WS(port,proto)
    payload=b'onyx-acceptance-echo-'+mode.encode()
    try:
        ws.send(frame(1,stream)+frame(2,stream,payload))
        output=bytearray()
        while len(output)<len(backend.label+payload):
            op,b=ws.receive();require(op==2,'binary relay response')
            for kind,sid,data in frames(b):
                require(sid==stream,'websocket stream isolation')
                if kind==2:output.extend(data)
        require(output==backend.label+payload,'actual labelled websocket TCP echo')
        with backend.guard:
            require(backend.connections==1 and backend.received==payload,'exact socket/backend bytes')
        ws.send(frame(3,stream))
    finally:ws.close()
    code,_,_=http(port,'DELETE','/api/v1/session',b'',authenticated(token))
    require(code in (200,204,404,410),'websocket parent cleanup')


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0));return s.getsockname()[1]


def main():
    global TLS_PORT,TLS_CONTEXT
    p=argparse.ArgumentParser();p.add_argument('binary',type=Path);p.add_argument('--caddy',type=Path,help='verified pinned Caddy executable, optional local reverse-proxy pass');p.add_argument('--tls',action='store_true',help='local trusted TLS certificate, requires --caddy (no ACME)');args=p.parse_args()
    require(not args.tls or args.caddy is not None,'--tls requires pinned Caddy executable')
    binary=args.binary.resolve();require(binary.is_file(),'native relay executable required')
    backends=[Backend(('profile-'+mode+':').encode()) for mode in MODES]
    for backend in backends: threading.Thread(target=backend.serve_forever,daemon=True).start()
    try:
        with tempfile.TemporaryDirectory(prefix='onyx-relay-e2e-') as td:
            root=Path(td);site=root/'site';site.mkdir();(site/'index.html').write_text('operator fixture')
            profiles=[dict(name='panel:'+format(i+1,'016x'),secret=KEYS[i].hex(),backend=f'127.0.0.1:{backend.server_address[1]}',carrier_mode=mode) for i,(backend,mode) in enumerate(zip(backends,MODES))]
            pf=root/'profiles.json';pf.write_text(json.dumps({'profiles':profiles}));pf.chmod(0o600)
            port,admin=free_port(),free_port()
            while admin==port:admin=free_port()
            key=root/'token.key';key.write_bytes(secrets.token_bytes(32));key.chmod(0o600)
            conf=root/'config.json';conf.write_text(json.dumps(dict(public_hostname=HOST,listen=f'127.0.0.1:{port}',admin_listen=f'127.0.0.1:{admin}',public_dir=str(site),profiles_file=str(pf),token_key_file=str(key))));conf.chmod(0o600)
            env={'PATH':'/usr/bin:/bin','HOME':td,'LANG':'C','TZ':'UTC'}
            checked=subprocess.run([str(binary),'-config',str(conf),'-check'],env=env,capture_output=True,timeout=10)
            require(checked.returncode==0,'native executable -check failed: '+checked.stderr.decode(errors='replace')[:400])
            log=root/'runtime.log'
            with log.open('wb') as out:
                process=subprocess.Popen([str(binary),'-config',str(conf)],env=env,stdout=out,stderr=out)
                proxy=None; proxy_log=None
                try:
                    for _ in range(70):
                        try:
                            code,h,b=http(port,'GET','/');
                            if code==200:break
                        except OSError:time.sleep(.1)
                    else: raise AssertionError('native server did not start')
                    public=port
                    if args.caddy:
                        # Same narrow matcher/header treatment as the real
                        # bootstrap Caddyfile, but HTTP on private loopback; no
                        # external DNS/ACME, no system service or host changes.
                        public=free_port()
                        while public in (port,admin):public=free_port()
                        caddy=root/'Caddyfile'
                        scheme='http';tls_directive=''
                        if args.tls:
                            cert=root/'fixture.pem';priv=root/'fixture-key.pem'
                            subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN='+HOST,'-addext','subjectAltName=DNS:'+HOST,'-keyout',str(priv),'-out',str(cert)],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=8)
                            priv.chmod(0o600)
                            TLS_PORT=public;TLS_CONTEXT=ssl.create_default_context(cafile=str(cert));scheme='https'
                            tls_directive=' tls '+str(cert)+' '+str(priv)+'\n'
                        caddy.write_text('''{
 admin off
 auto_https off
}
%s://:%d {
 bind 127.0.0.1
%s
 @web_bridge {
  path /
  method GET
  query bridge=*
 }
 handle @web_bridge {
  reverse_proxy 127.0.0.1:%d {
   header_down Referrer-Policy "no-referrer"
   header_down X-Content-Type-Options "nosniff"
  }
 }
 handle {
  reverse_proxy 127.0.0.1:%d {
   header_down Content-Security-Policy "sandbox allow-scripts; default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'none'; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
   header_down Referrer-Policy "no-referrer"
   header_down X-Content-Type-Options "nosniff"
  }
 }
}
'''%(scheme,public,tls_directive,port,port))
                        proxy_log=(root/'caddy.log').open('wb')
                        proxy=subprocess.Popen([str(args.caddy.resolve()),'run','--config',str(caddy),'--adapter','caddyfile'],env=env,stdout=proxy_log,stderr=proxy_log)
                        for _ in range(70):
                            try:
                                code,h,b=http(public,'GET','/')
                                if code==200:break
                            except OSError:time.sleep(.1)
                        else:raise AssertionError('local Caddy proxy did not start')
                        print('real local Caddy route/header test enabled'+(' with verified TLS/SNI' if args.tls else ''),flush=True)
                    require(b==b'operator fixture' and 'sandbox allow-scripts' in h.get('content-security-policy','') and 'allow-same-origin' not in h.get('content-security-policy',''),'ordinary public site sandbox')
                    code,h,b=http(public,'GET','/?bridge='+'A'*43)
                    require(code==200 and b==b'operator fixture' and 'allow-same-origin' not in h.get('content-security-policy',''),'invalid bridge indistinguishable')
                    code,_,_=http(public,'POST','/api/v1/session',frame(0x10,0,b'\x01'),authenticated('A'*43))
                    require(code==404,'invalid bearer refused')
                    code,_,_=http(admin,'GET','/healthz')
                    require(code==200,'private health listener')
                    code,_,_=http(public,'GET','/metrics')
                    require(code==404,'admin metrics unavailable on public listener')
                    code,_,_=http(admin,'GET','/metrics',headers={'X-Forwarded-For':'127.0.0.1'})
                    require(code==404,'forwarded private admin request rejected')
                    for i,mode in enumerate(MODES):
                        token=bootstrap(public,KEYS[i],mode)
                        if mode.startswith('https'):http_carrier(public,token,backends[i],mode)
                        else:ws_carrier(public,token,backends[i],mode)
                        print(f'{mode}: actual TCP transit/profile isolation PASS',flush=True)
                    code,_,metric=http(admin,'GET','/metrics')
                    require(code==200,'private metrics')
                    rows={}
                    for line in metric.decode().splitlines():
                        if line and not line.startswith('#'):
                            pair=line.split()
                            if len(pair)==2 and pair[1].isdigit():rows[pair[0]]=int(pair[1])
                    expected_up=sum(len(b.received) for b in backends)
                    expected_down=sum(len(b.label)+len(b.received) for b in backends)
                    require(rows.get('tproxy_bytes_up_total')==expected_up and rows.get('tproxy_bytes_down_total')==expected_down,'byte-exact aggregate counters')
                    require(all(k.hex().encode() not in metric for k in KEYS),'no profile credentials in metrics')
                    print('private admin and byte-exact counters PASS',flush=True)
                    require(process.poll() is None,'relay process remains healthy')
                finally:
                    if proxy is not None:
                        proxy.terminate()
                        try:proxy.wait(timeout=5)
                        except subprocess.TimeoutExpired:proxy.kill();proxy.wait(timeout=2)
                    if proxy_log is not None:proxy_log.close()
                    process.terminate()
                    try:process.wait(timeout=5)
                    except subprocess.TimeoutExpired:process.kill();process.wait(timeout=2)
                    # The logs are test-only, with synthetic fixtures. Preserve
                    # failure context without including request credentials.
                    if process.returncode not in (0,-15):
                        print('relay exit:',process.returncode, log.read_text(errors='replace')[-1000:])
            print('4/4 carrier acceptance PASS; inert local fixtures only (not real Telegram/public TLS)')
    finally:
        for backend in backends:backend.shutdown();backend.server_close()


if __name__=='__main__':main()
