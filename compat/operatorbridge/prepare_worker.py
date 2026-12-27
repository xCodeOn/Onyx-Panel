"""Generate a patched worker from exact existing 3.1.5 source; never install."""
import hashlib
from pathlib import Path
import sys
import os
import stat

ORIGINAL_SHA='a6143305b885a9ad1492f547375f20a605d442b10581ba554274f680d51f71bb'

def patched_source(raw):
    if hashlib.sha256(raw).hexdigest()!=ORIGINAL_SHA:
        raise ValueError('legacy worker is not the exact reviewed 3.1.5 source')
    text=raw.decode('utf-8')
    before='from onyx_metrics import atomic_json, read_state\n'
    after=before+'import onyx_operator_bridge as migration_bridge\n'
    if text.count(before)!=1: raise ValueError('reviewed patch import context mismatch')
    text=text.replace(before,after,1)
    def replace(name,next_marker,body):
        nonlocal text
        marker='def '+name
        if text.count(marker)!=1: raise ValueError('reviewed patch function mismatch')
        start=text.index(marker)
        end=text.index(next_marker,start)
        text=text[:start]+body+text[end:]
    replace('get_status(_cached=True):','\n\n# ---- Bell notifications','''def get_status(_cached=True):
    # Independent migration receipt and signed bridge catalog are
    # authoritative, never old cached tag-discovery results.
    return migration_bridge.catalog_status(read_state(STATUS), current_version())
''')
    replace('check_release():','\n\ndef start_update(','''def check_release():
    with _lock():
        _STATUS_CACHE["ts"] = 0.0
        state = migration_bridge.catalog_locked(read_state(STATUS))
        if "migration_phase" not in state:
            atomic_json(STATUS, state)
        return get_status(_cached=False)
''')
    replace("start_update(target=''):", '\n\ndef run_update():','''def start_update(target=''):
    with _lock():
        _STATUS_CACHE["ts"] = 0.0
        state = get_status(_cached=False)
        if state.get('phase') in ('running', 'queued') or unit_running():
            raise ValueError('Обновление уже выполняется.')
        releases=state.get('releases',[])
        target=str(target or state.get('latest',''))
        if not state.get('can_install') or target not in releases:
            raise ValueError('Сначала подтвердите подписанный пакет миграции.')
        if target.lstrip('v') == current_version().lstrip('v'):
            raise ValueError('Эта версия уже установлена.')
        # Independent native plan is rechecked by admit_locked before
        # scheduling the separate migration unit. Never start the old updater.
        return migration_bridge.admit_locked(target, state)
''')
    replace('run_update():','\n\nif __name__','''def run_update():
    # Pre-existing or unexpected legacy worker invocation must refuse.
    raise ValueError("Старое обновление отключено: используется отдельная служба миграции.")
''')
    compile(text,'onyx_update.py','exec')
    return text.encode()

def main():
    if len(sys.argv)!=3: raise SystemExit('usage: prepare_worker.py ORIGINAL-3.1.5.py NEW-PRIVATE-DIRECTORY/onyx_update.py')
    original,out=map(Path,sys.argv[1:])
    # Staging only, never overwrite a file. Output strictly in private /tmp.
    parent=out.parent
    if not parent.is_absolute() or parent.parent!=Path('/tmp') or parent.resolve()!=parent:
        raise SystemExit('output must be beneath a new private /tmp directory')
    st=parent.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid!=os.getuid() or stat.S_IMODE(st.st_mode)!=0o700:
        raise SystemExit('private mode 0700 output directory required')
    if out.name!='onyx_update.py': raise SystemExit('fixed staging filename required')
    data=patched_source(original.read_bytes())
    fd=os.open(out,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(data)
    print(hashlib.sha256(data).hexdigest(),out)

if __name__=='__main__':main()
