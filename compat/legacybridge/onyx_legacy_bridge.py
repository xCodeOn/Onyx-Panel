"""First-party, optional 3.1.5 maintenance bridge. Not auto-installed.

The current native updater denies all production plans. Nothing here opens
that gate. Legacy UI admission uses an exact independently pinned native plan,
and native execution is isolated in a dedicated separately installed unit.
"""
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import time
import uuid

TARGET = 'v4.0.0'
VERSION = TARGET[1:]
OLD_VERSION = '3.1.5'
UNIT = 'onyx-panel-migration.service'
OLD_UNIT = 'onyx-panel-web-update.service'
STATE = '/var/lib/onyx-panel-update'
BRIDGE_STATE = '/var/lib/onyx-legacy-bridge'
CONFIG = '/etc/onyx-panel-legacy-bridge/config.json'
UPDATER = '/usr/local/lib/onyx-legacy-bridge/onyx-updater'
PACKAGE = '/var/lib/onyx-legacy-bridge/package'
KEY = '/etc/onyx-panel-legacy-bridge/release.pub'
QUAL = '/etc/onyx-panel-legacy-bridge/qualification.json'
QUAL_SIG = '/etc/onyx-panel-legacy-bridge/qualification.sig'
QUAL_KEY = '/etc/onyx-panel-legacy-bridge/qualification.pub'
NATIVE = '/var/lib/onyx-panel-migration'
RELEASES = '/opt/onyx-next'
SHA = re.compile(r'[a-f0-9]{64}\Z')
ENV = {'PATH':'/usr/bin:/usr/sbin:/bin:/sbin','HOME':'/root','LANG':'C','LC_ALL':'C',
       'SYSTEMD_COLORS':'0','SYSTEMD_PAGER':'cat'}
PENDING = {'queued','queue_uncertain','running','recovery_required'}
TERMINAL = {'done','rolled_back','schedule_failed'}
MESSAGES = {
    'queued':'Миграция поставлена в очередь отдельной службы.',
    'queue_uncertain':'Состояние службы миграции не подтверждено; повтор запрещён.',
    'running':'Выполняется проверенная транзакция миграции.',
    'recovery_required':'Результат не подтверждён; требуется проверка журнала восстановления через SSH.',
    'done':'Миграция завершена; новая панель прошла проверку.',
    'rolled_back':'Миграция прервана; прежняя панель восстановлена.',
    'schedule_failed':'Служба миграции не приняла задачу.',
}

class Refuse(ValueError):
    pass

def sha(data):
    return hashlib.sha256(data).hexdigest()

def unique(pairs):
    out={}
    for k,v in pairs:
        if k in out: raise Refuse('duplicate key')
        out[k]=v
    return out

def decode(raw):
    obj=json.loads(raw,object_pairs_hook=unique)
    if not isinstance(obj,dict): raise Refuse('object required')
    return obj

def secure_path(path,directory=False):
    """Fixed root-owned paths, no writable parents/links."""
    if os.geteuid()!=0 or not path.startswith('/') or str(Path(path))!=path:
        raise Refuse('root and fixed canonical path required')
    for p in (*reversed(Path(path).parents),Path(path)):
        st=p.lstat()
        if st.st_uid!=0 or st.st_mode & 0o022:
            raise Refuse('untrusted path ownership/mode')
        if p!=Path(path) or directory:
            if not stat.S_ISDIR(st.st_mode): raise Refuse('untrusted directory')
        elif not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:
            raise Refuse('untrusted file')
    return Path(path)

def open_file(path,limit):
    p=secure_path(path)
    fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        st=os.fstat(fd)
        if st.st_uid!=0 or st.st_mode & 0o022 or not stat.S_ISREG(st.st_mode) or st.st_nlink!=1 or not 0<st.st_size<=limit:
            raise Refuse('untrusted file')
        data=[]; size=0
        while True:
            chunk=os.read(fd,min(65536,limit+1-size))
            if not chunk: break
            data.append(chunk);size+=len(chunk)
            if size>limit: raise Refuse('oversized file')
        b=b''.join(data)
        if len(b)!=st.st_size: raise Refuse('file size changed')
        os.lseek(fd,0,os.SEEK_SET)
        return fd,b
    except BaseException:
        os.close(fd); raise

def read(path,limit=1<<20):
    fd,b=open_file(path,limit)
    os.close(fd)
    return b

def identity(cfg):
    fields={'release_id','binary_sha256','updater_sha256','release_key_sha256','qualification_key_sha256'}
    if set(cfg)!=fields or not all(isinstance(v,str) and SHA.fullmatch(v) for v in cfg.values()):
        raise Refuse('invalid bridge configuration')
    if cfg['release_key_sha256']==cfg['qualification_key_sha256']:
        raise Refuse('independent signing keys required')
    return cfg

def config():
    cfg=identity(decode(read(CONFIG,32768)))
    for p,key in ((KEY,'release_key_sha256'),(QUAL_KEY,'qualification_key_sha256')):
        raw=read(p,32)
        if len(raw)!=32 or sha(raw)!=cfg[key]:
            raise Refuse('independent public key does not match pin')
    secure_path(PACKAGE,True)
    secure_path(PACKAGE+'/files',True)
    for p in (QUAL,QUAL_SIG,PACKAGE+'/manifest.json',PACKAGE+'/manifest.sig'):
        secure_path(p)
    return cfg

def native_call(cfg,action,*,timeout):
    fd,b=open_file(UPDATER,128<<20)
    try:
        if sha(b)!=cfg['updater_sha256']: raise Refuse('native updater does not match independent pin')
        args=[f'/proc/self/fd/{fd}',action,'--package',PACKAGE,'--public-key',KEY,
              '--qualification',QUAL,'--qualification-signature',QUAL_SIG,
              '--qualification-key',QUAL_KEY]
        if action=='install-plan':
            args+=['--prefix','/','--expect','migrate-3.1.5']
        elif action!='migrate-release':
            raise Refuse('unexpected native command')
        # Native caller gets already pinned executable inode and fixed args.
        result=subprocess.run(args,env=ENV,cwd='/',stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
                              pass_fds=(fd,),timeout=timeout)
        if result.returncode or len(result.stdout)>1<<20:
            raise Refuse('native command refused or failed')
        return decode(result.stdout)
    finally:
        os.close(fd)

def validate_plan(plan,cfg):
    release=plan.get('release')
    host=plan.get('host')
    if not (plan.get('production_allowed') is True and plan.get('qualification_verified') is True
            and plan.get('panel_artifact_found') is True and plan.get('mode')=='migrate-3.1.5'
            and plan.get('blockers')==[] and isinstance(host,dict) and host.get('fixture') is False
            and isinstance(release,dict) and release.get('to')==VERSION and release.get('from')==''
            and release.get('release_id')==cfg['release_id'] and release.get('noop') is False):
        raise Refuse('Нет независимого допуска к производственной миграции.')
    artifacts=release.get('download')
    if not isinstance(artifacts,list) or len([a for a in artifacts if isinstance(a,dict)
         and a.get('path')=='bin/onyx-panel' and a.get('sha256')==cfg['binary_sha256']
         and a.get('mode')==493])!=1:
        raise Refuse('native panel digest not matched by qualified plan')

def preflight():
    cfg=config()
    validate_plan(native_call(cfg,'install-plan',timeout=120),cfg)
    return cfg

def status_path():
    root=secure_path(BRIDGE_STATE,True)
    if stat.S_IMODE(root.stat().st_mode)!=0o700:
        raise Refuse('private migration state directory required')
    # Deliberately outside native mutable-state rollback trees.
    return root/'migration-bridge.json'

def receipt():
    p=status_path()
    try:
        if stat.S_IMODE(p.lstat().st_mode)!=0o600: raise Refuse('private migration receipt required')
        raw=read(str(p),32768)
    except FileNotFoundError: return None
    obj=decode(raw)
    if (set(obj)!={'job_id','release_id','binary_sha256','phase','started','finished'} or
            obj['phase'] not in PENDING | TERMINAL or
            not isinstance(obj['job_id'],str) or not re.fullmatch(r'[a-f0-9]{32}',obj['job_id']) or
            not all(isinstance(obj[k],str) and SHA.fullmatch(obj[k]) for k in ('release_id','binary_sha256')) or
            type(obj['started']) is not int or type(obj['finished']) is not int):
        raise Refuse('invalid migration receipt; preserve data')
    return obj

def save(obj):
    p=status_path()
    fd,tmp=tempfile.mkstemp(dir=p.parent,prefix='.migration-bridge-')
    try:
        with os.fdopen(fd,'wb') as out:
            os.fchmod(out.fileno(),0o600)
            out.write(json.dumps(obj,separators=(',',':'),sort_keys=True).encode()+b'\n')
            out.flush(); os.fsync(out.fileno())
        os.replace(tmp,p)
        d=os.open(p.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try: os.fsync(d)
        finally: os.close(d)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def public_status(base):
    obj=receipt()
    if obj is None: return base
    status=dict(base)
    phase=obj['phase']
    status.update(target=TARGET,phase='queued' if phase=='queued' else
                  'running' if phase in {'queue_uncertain','running'} else
                  'done' if phase=='done' else 'failed',
                  migration_phase=phase,started=obj['started'],finished=obj['finished'],
                  message=MESSAGES[phase],can_install=False,available=False)
    return status

def old_inactive():
    r=subprocess.run(['/usr/bin/systemctl','--no-pager','--no-ask-password','show','--all',
                      '--property=LoadState','--property=ActiveState','--property=MainPID',
                      '--property=Job',OLD_UNIT],env=ENV,capture_output=True,text=True,timeout=10)
    if r.returncode: return False
    pairs=[line.split('=',1) for line in r.stdout.splitlines()]
    if any(len(p)!=2 for p in pairs) or len(pairs)!=4: return False
    p=dict(pairs)
    return set(p)=={'LoadState','ActiveState','MainPID','Job'} and (
        p['LoadState'],p['ActiveState'],p['MainPID'],p['Job']) in (
            ('loaded','inactive','0','0'),('loaded','inactive','0',''))

def status_or_refuse(base):
    try: return public_status(base)
    except (OSError,ValueError):
        return dict(base,phase='failed',migration_phase='recovery_required',
                    message=MESSAGES['recovery_required'],can_install=False,available=False)

def catalog_locked(base):
    """Signed operator-staged migration discovery, not GitHub tag enumeration.

    Called by patched old worker under its existing action.lock. This bridge
    intentionally never scans legacy v* tags. A normal public semantic tag
    without the old updater's leading v is safe from legacy auto-discovery.
    The canonical internal TARGET is exposed only for an exact, currently
    qualified local signed native package; admission repeats all checks.
    """
    existing=receipt()
    if existing is not None:
        return public_status(base)
    current=int(time.time())
    status={'legacy_bridge_catalog':True,'phase':'checked','checked':current,
            'latest':'','releases':[],'available':False,'can_install':False,
            'message':'Подтверждённый пакет миграции ещё недоступен.'}
    try:
        if not old_inactive():
            raise Refuse('legacy updater active')
        cfg=preflight()
    except (OSError,ValueError,subprocess.TimeoutExpired):
        return status
    status.update(latest=TARGET,releases=[TARGET],available=True,can_install=True,
                  message='Подписанный пакет миграции подтверждён.',
                  release_id=cfg['release_id'],binary_sha256=cfg['binary_sha256'])
    return status

def catalog_status(base,current):
    """Never use historical legacy catalog results for bridge admission."""
    status=status_or_refuse(base)
    status['current']=current
    if 'migration_phase' in status:
        return status
    now=int(time.time())
    # This cached display isn't authority: admit_locked re-surveys the
    # actual independent native plan before any receipt or service action.
    checked=base.get('checked')
    valid=(base.get('legacy_bridge_catalog') is True and current==OLD_VERSION
           and type(checked) is int and 0<=now-checked<=600
           and base.get('latest')==TARGET and base.get('releases')==[TARGET]
           and base.get('can_install') is True
           and isinstance(base.get('release_id'),str) and SHA.fullmatch(base['release_id'])
           and isinstance(base.get('binary_sha256'),str) and SHA.fullmatch(base['binary_sha256']))
    if valid:
        return dict(status,phase='checked',latest=TARGET,releases=[TARGET],available=True,can_install=True)
    return dict(status,phase='checked',latest='',releases=[],available=False,can_install=False,
                message='Проверьте подписанный пакет миграции.')

def admit_locked(target,base):
    """Called under original authenticated Python action.lock, before old scheduling."""
    if target!=TARGET: raise Refuse('Мост поддерживает только точную миграцию v4.0.0.')
    if receipt() is not None: raise Refuse('Миграция уже запрошена; повтор запрещён.')
    cfg=preflight()
    if (base.get('legacy_bridge_catalog') is not True or
        (base.get('release_id'),base.get('binary_sha256')) !=
        (cfg['release_id'],cfg['binary_sha256'])):
        raise Refuse('Подписанный пакет изменился; сначала проверьте его заново.')
    if not old_inactive(): raise Refuse('Прежняя служба обновления ещё активна.')
    obj={'job_id':uuid.uuid4().hex,'release_id':cfg['release_id'],'binary_sha256':cfg['binary_sha256'],
         'phase':'queued','started':int(time.time()),'finished':0}
    save(obj)
    try:
        r=subprocess.run(['/usr/bin/systemctl','start','--no-block',UNIT],env=ENV,
                         stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
        if r.returncode: raise Refuse('migration job scheduling not confirmed')
    except (OSError,subprocess.TimeoutExpired,Refuse):
        # Dedicated unit admission could be uncertain. Never release reservation.
        obj['phase']='queue_uncertain';save(obj)
    return public_status(base)

@contextlib.contextmanager
def action_lock():
    # Exactly the existing legacy worker action.lock, not a second lock.
    p=secure_path(STATE,True)/'action.lock'
    fd=os.open(p,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        st=os.fstat(fd)
        if st.st_uid!=0 or stat.S_IMODE(st.st_mode)!=0o600 or not stat.S_ISREG(st.st_mode) or st.st_nlink!=1:
            raise Refuse('unsafe action lock')
        fcntl.flock(fd,fcntl.LOCK_EX); yield
    finally: os.close(fd)

def panel_pid():
    r=subprocess.run(['/usr/bin/systemctl','--no-pager','--no-ask-password','show','--all',
                      '--property=LoadState','--property=ActiveState','--property=MainPID',
                      'onyx-panel.service'],env=ENV,capture_output=True,text=True,timeout=10)
    if r.returncode:return None
    parts=[line.split('=',1) for line in r.stdout.splitlines()]
    if any(len(p)!=2 for p in parts) or len(parts)!=3:return None
    m=dict(parts)
    if set(m)!={'LoadState','ActiveState','MainPID'} or m['LoadState']!='loaded' or m['ActiveState']!='active':
        return None
    if not re.fullmatch(r'[1-9][0-9]{0,9}',m['MainPID']):return None
    return int(m['MainPID'])

def terminal_archive(obj,phase):
    # Archive exists only after native verified health, maintenance restore,
    # terminal state transition. A still-pending marker always blocks status.
    try:
        if os.path.lexists(NATIVE+'/release-migration.json'): return False
        p=decode(read(NATIVE+'/migration-'+phase+'.json'))
        if not (p.get('phase')==phase and p.get('release_id')==obj['release_id']
                and p.get('target')==VERSION and p.get('binary_hash')==obj['binary_sha256']):
            return False
        field='new_unit_hash' if phase=='committed' else 'old_unit_hash'
        if sha(read('/etc/systemd/system/onyx-panel.service'))!=p.get(field):
            return False
        pid=panel_pid()
        if pid is None:return False
        if phase=='rolledback':
            return (read('/etc/onyx-panel/version',256).decode().strip()==OLD_VERSION
                    and not os.path.lexists(RELEASES+'/current') and panel_pid()==pid)
        expected='releases/'+obj['release_id']
        path=RELEASES+'/'+expected+'/bin/onyx-panel'
        if os.readlink(RELEASES+'/current')!=expected or sha(read(path,128<<20))!=obj['binary_sha256']:
            return False
        return os.path.samestat(os.stat('/proc/'+str(pid)+'/exe'),os.stat(path)) and panel_pid()==pid
    except (OSError,ValueError,subprocess.TimeoutExpired): return False

def committed_report(obj,r):
    return (r.get('source')==OLD_VERSION and r.get('target')==VERSION and
            r.get('release_id')==obj['release_id'] and r.get('fixture') is False and
            r.get('preflight') is True and r.get('snapshot_verified') is True and
            r.get('committed') is True and r.get('rolled_back') is False and
            r.get('release_imported') is True and r.get('maintenance_quiesced') is True
            and r.get('maintenance_restored') is True)

def job():
    with action_lock():
        obj=receipt()
        if obj is None or obj['phase'] not in ('queued','queue_uncertain'):
            raise Refuse('migration job not admitted')
        try:
            if not old_inactive(): raise Refuse('old web update still active')
            cfg=preflight()
            if (obj['release_id'],obj['binary_sha256'])!=(cfg['release_id'],cfg['binary_sha256']):
                raise Refuse('migration identity changed')
        except (OSError,ValueError,subprocess.TimeoutExpired):
            # The dedicated unit is exiting; don't leave an eternal queue.
            # No native call happened, but absent verified terminal proof the
            # one-time admission must remain blocked for operator review.
            obj['phase']='recovery_required';obj['finished']=int(time.time());save(obj)
            raise
        # A previous archive could not prove this job. Refuse even if exact.
        if any(os.path.lexists(NATIVE+'/'+n) for n in ('migration-committed.json','migration-rolledback.json','release-migration.json')):
            obj['phase']='recovery_required';save(obj)
            raise Refuse('existing native receipt requires operator review')
        obj['phase']='running';save(obj)
    phase='recovery_required'
    try:
        report=native_call(cfg,'migrate-release',timeout=None)
        if committed_report(obj,report) and terminal_archive(obj,'committed'):
            # Native final health + archived receipt plus current unit,
            # pointer and process executable identity all verified.
            phase='done'
    except (OSError,ValueError,subprocess.TimeoutExpired):
        # Native CLI discards report on exit failure; a root-owned terminal
        # rollback archive is stronger than an error string. Native engine
        # archives only after its verified restoration.
        if terminal_archive(obj,'rolledback'):
            phase='rolled_back'
    with action_lock():
        current=receipt()
        if current!=obj: raise Refuse('migration receipt changed; preserve evidence')
        obj['phase']=phase;obj['finished']=int(time.time());save(obj)
    return 0 if phase=='done' else 78

def main():
    if os.geteuid()!=0 or sys.argv[1:] not in (['preflight'],['job']):
        raise Refuse('fixed root-only bridge commands required')
    if sys.argv[1]=='preflight':
        preflight();print('Qualified native plan verified. No changes.')
        return 0
    return job()

if __name__=='__main__':
    try: sys.exit(main())
    except (OSError,ValueError,subprocess.TimeoutExpired) as e:
        print('Onyx migration bridge: refused:',type(e).__name__,file=sys.stderr)
        sys.exit(78)
