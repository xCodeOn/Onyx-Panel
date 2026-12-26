#!/usr/bin/env python3
"""Run immutable baseline Python suites from disposable copy; no privileged processes,
external network, real Onyx data or writes outside copy/temp directory.
This is a local QA harness, not a Linux host or VPS integration test.
"""
import json, os, pathlib, shutil, subprocess, sys, tempfile, time
SUITES=("check_heredocs.py","test_modules.py","test_features_21.py","test_server.py","test_static.py","test_i18n.py")
BASE=pathlib.Path(sys.argv[1]).resolve()
OUTPUT=pathlib.Path(sys.argv[2]).resolve()
OUTPUT.mkdir(parents=True,exist_ok=True)
SANDBOX=r"""
import errno, ipaddress, os, pathlib, runpy, socket, subprocess, sys
root=pathlib.Path(os.environ["ONYX_QA_ROOT"]).resolve()
protected=("/etc/onyx-panel","/etc/tproxy-server","/var/lib/onyx-panel","/opt/onyx-panel","/srv/tproxy-site","/root","/home")
def absolute(value):
    if isinstance(value,(str,bytes,os.PathLike)):return pathlib.Path(os.fsdecode(value)).resolve()
    return None
def check_write(path):
    p=absolute(path)
    if p is not None and not p.is_relative_to(root) and p!=pathlib.Path("/dev/null"):
        raise PermissionError(errno.EACCES,"QA blocked host write",str(p))
def check_read(path):
    p=absolute(path)
    if p is not None and not p.is_relative_to(root) and any(str(p)==x or str(p).startswith(x+"/") for x in protected):
        raise FileNotFoundError(errno.ENOENT,"QA hides installed data",str(p))
def hook(event,args):
    if event=="open":
        path,mode,flags=args
        if isinstance(flags,int) and flags&(os.O_WRONLY|os.O_RDWR|os.O_CREAT|os.O_APPEND|os.O_TRUNC):check_write(path)
        else:check_read(path)
    elif event in ("os.remove","os.rmdir","os.mkdir","os.chmod","os.chown","os.truncate","os.utime","os.symlink"):check_write(args[0])
    elif event in ("os.rename","os.link"):check_write(args[0]);check_write(args[1])
    elif event in ("subprocess.Popen","os.system","os.exec","os.posix_spawn","os.fork","os.forkpty"):raise FileNotFoundError(errno.ENOENT,"QA disables external commands")
    elif event in ("socket.connect","socket.bind"):
        addr=args[1]
        if not isinstance(addr,tuple) or not ipaddress.ip_address(addr[0]).is_loopback:raise PermissionError("QA only allows loopback network")
    elif event=="socket.getaddrinfo":
        if args[0] not in ("127.0.0.1","::1","localhost",None):raise PermissionError("QA disables external DNS")
    elif event in ("socket.gethostbyname","socket.gethostbyaddr"):
        if args[0] not in ("127.0.0.1","::1","localhost"):raise PermissionError("QA disables external DNS")
# Baseline test_modules runs a honeypot only against 127.0.0.1, but actual code
# binds 0.0.0.0. Constrain its listen address to loopback in this harness.
original_bind=socket.socket.bind
def bind_loopback(sock,address):
    if isinstance(address,tuple) and address[0]=="0.0.0.0":address=("127.0.0.1",*address[1:])
    return original_bind(sock,address)
socket.socket.bind=bind_loopback
# One baseline test calls speedtest with /nonexistent/xray. Legacy _Probe
# retains its port after failed Popen, so it attempts curl on the dead SOCKS
# port anyway. Simulate that specific connection-refused result rather than
# starting a process or connecting to any remote service.
real_run=subprocess.run
def safe_run(command,*args,**kwargs):
    if isinstance(command,(list,tuple)) and command and command[0]=="curl" and "--socks5-hostname" in command and command[command.index("--socks5-hostname")+1].startswith("127.0.0.1:"):
        return subprocess.CompletedProcess(command,7,"","QA: synthetic loopback connection refused")
    return real_run(command,*args,**kwargs)
subprocess.run=safe_run
sys.addaudithook(hook)
sys.argv=[sys.argv[1]]
runpy.run_path(sys.argv[0],run_name="__main__")
"""
results=[]
with tempfile.TemporaryDirectory(prefix="onyx-baseline-qa-") as td:
    root=pathlib.Path(td)
    copy=root/"source"
    shutil.copytree(BASE,copy,ignore=shutil.ignore_patterns(".git","__pycache__","logs","*.log"))
    scratch=root/"temp";scratch.mkdir()
    # Upstream test uses disposable-looking fixed /tmp fixture names.
    # Redirect those literal test paths into this harness; baseline source untouched.
    fixed=copy/"tests"/"test_modules.py"
    fixture_source=fixed.read_text().replace("'/tmp/","'"+str(scratch)+"/")
    # Upstream test tears down its dispatcher mock before two subsequent
    # create_mailru_document() assertions. Extend the SAME mock over these
    # two tests, then restore it. The original source and assertions stay intact.
    marker="_of._mailru_call = _mr_cmd_exists"
    end="# отключение аккаунта стирает токены и старые файлы сессии"
    assert fixture_source.count(marker)==1 and fixture_source.count(end)==1
    fixture_source=fixture_source.replace(marker,"_of.urllib.request.urlopen = _fake_dispatcher_urlopen\n"+marker).replace(end,"_of.urllib.request.urlopen = _real_urlopen_2\n"+end)
    fixed.write_text(fixture_source)
    wrapper=root/"guard.py";wrapper.write_text(SANDBOX)
    for suite in SUITES:
        env={"PATH":"/usr/bin:/bin","TMPDIR":str(scratch),"HOME":str(root),"ONYX_QA_ROOT":str(root),"PYTHONDONTWRITEBYTECODE":"1","LANG":"C.UTF-8"}
        t=time.monotonic()
        try:
            p=subprocess.run([sys.executable,str(wrapper),str(copy/"tests"/suite)],cwd=copy,env=env,capture_output=True,text=True,timeout=90)
            code=p.returncode
            # redact ephemeral scratch paths for deterministic evidence, no secrets.
            logs=(p.stdout+p.stderr).replace(str(root),"<QA_ROOT>")
        except subprocess.TimeoutExpired as e:
            code=124;logs="Suite exceeded 90-second limit"
        (OUTPUT/(suite+".log")).write_text(logs)
        results.append({"suite":suite,"passed":code==0,"exit_code":code,"elapsed_seconds":round(time.monotonic()-t,3)})
        print(suite,code,flush=True)
(OUTPUT/"baseline-results.json").write_text(json.dumps({"scope":"isolated baseline Python tests; subprocesses disabled, loopback only, no real device state","suites":results},indent=2)+"\n")
sys.exit(0 if all(x["passed"] for x in results) else 1)
