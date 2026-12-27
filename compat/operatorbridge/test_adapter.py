"""Tests use in-process mocks only; never invoke real systemd/production CLI."""
from contextlib import nullcontext
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch, Mock

import onyx_operator_bridge as b
from prepare_worker import patched_source

IDENT={'target':'4.0.2','operator_authorization_id':'6'*64,'release_id':'1'*64,'binary_sha256':'2'*64,'updater_sha256':'3'*64,
       'release_key_sha256':'4'*64,'qualification_key_sha256':'5'*64}

EXPIRY=int(time.time())+3600
IDENT['expires_at']=EXPIRY
def plan():
    return {k:IDENT[k] for k in (*b.IDENTITY_KEYS,'expires_at')}

def approved_catalog():
    return {'operator_bridge_catalog':True,'migration_target':IDENT['target'],'operator_authorization_id':IDENT['operator_authorization_id'],'expires_at':EXPIRY,'phase':'checked','checked':int(time.time()),'latest':'v4.0.2',
            'releases':['v4.0.2'],'available':True,'can_install':True,
            'release_id':IDENT['release_id'],'binary_sha256':IDENT['binary_sha256']}

def obj(phase='queued'):
    return {'target':IDENT['target'],'operator_authorization_id':IDENT['operator_authorization_id'],'job_id':'a'*32,'release_id':IDENT['release_id'],'binary_sha256':IDENT['binary_sha256'],
            'phase':phase,'started':1,'finished':0}

def report():
    return {'operator_accepted':True,'operator_authorization_id':IDENT['operator_authorization_id'],'source':'3.1.5','target':'4.0.2','release_id':IDENT['release_id'],'fixture':False,
            'preflight':True,'snapshot_verified':True,'committed':True,'rolled_back':False,
            'release_imported':True,'maintenance_quiesced':True,'maintenance_restored':True}

class AdapterTests(unittest.TestCase):
    def test_exact_plan_fields(self):
        b.validate_plan(plan(),IDENT)
        for key,value in (('target','4.0.3'),('release_id','f'*64),
                          ('binary_sha256','f'*64),('operator_authorization_id','f'*64),
                          ('expires_at',1),('production_allowed',True)):
            p=plan();p[key]=value
            with self.subTest(key=key),self.assertRaises(b.Refuse):b.validate_plan(p,IDENT)

    def test_current_production_gate_refusal_schedules_nothing(self):
        p=plan();p['production_allowed']=False
        with patch.object(b,'receipt',return_value=None),patch.object(b,'require_bootstrap'),patch.object(b,'config',return_value=IDENT), \
             patch.object(b,'native_call',return_value=p),patch.object(b,'save') as save, \
             patch.object(b.subprocess,'run') as run:
            with self.assertRaises(b.Refuse):b.admit_locked('v4.0.2',approved_catalog())
            save.assert_not_called();run.assert_not_called()

    def test_catalog_identity_change_refused_before_scheduling(self):
        with patch.object(b,'receipt',return_value=None),patch.object(b,'preflight',return_value=IDENT), \
             patch.object(b,'save') as save,patch.object(b.subprocess,'run') as run:
            with self.assertRaises(b.Refuse):
                b.admit_locked('v4.0.2',dict(approved_catalog(),release_id='9'*64))
            save.assert_not_called();run.assert_not_called()

    def test_legacy_and_unknown_targets_rejected(self):
        for target in ('v3.1.5','v3.1.6','v4.0.2-rc.1','v4.0.1',''):
            with self.subTest(target=target),patch.object(b,'receipt',return_value=None),patch.object(b,'preflight',return_value=IDENT):
                with self.assertRaises(b.Refuse):b.admit_locked(target,{})

    def test_queue_no_false_done(self):
        state=[]
        with patch.object(b,'receipt',side_effect=lambda: dict(state[-1]) if state else None), \
             patch.object(b,'preflight',return_value=IDENT),patch.object(b,'service_ready',return_value=True),patch.object(b,'old_inactive',return_value=True), \
             patch.object(b,'save',side_effect=lambda row:state.append(dict(row))), \
             patch.object(b.subprocess,'run',return_value=subprocess.CompletedProcess([],0)) as run:
            answer=b.admit_locked('v4.0.2',approved_catalog())
            self.assertEqual(answer['phase'],'queued')
            self.assertFalse(answer['can_install'])
            self.assertEqual(run.call_args.args[0],['/usr/bin/systemctl','start','--no-block',b.UNIT])
            with self.assertRaises(b.Refuse):b.admit_locked('v4.0.2',approved_catalog())

    def test_ambiguous_schedule_never_reports_success(self):
        state=[]
        with patch.object(b,'receipt',side_effect=lambda:dict(state[-1]) if state else None), \
             patch.object(b,'preflight',return_value=IDENT),patch.object(b,'service_ready',return_value=True),patch.object(b,'old_inactive',return_value=True), \
             patch.object(b,'save',side_effect=lambda row:state.append(dict(row))), \
             patch.object(b.subprocess,'run',side_effect=subprocess.TimeoutExpired([],10)):
            result=b.admit_locked('v4.0.2',approved_catalog())
            self.assertEqual(result['migration_phase'],'queue_uncertain')
            self.assertEqual(result['phase'],'running')

    def test_old_unit_admission(self):
        good='LoadState=loaded\nActiveState=inactive\nMainPID=0\nJob=0\n'
        for raw,expected in ((good,True),(good.replace('Job=0','Job='),True),
                             (good.replace('inactive','active'),False),
                             (good.replace('MainPID=0','MainPID=22'),False),
                             (good.replace('Job=0','Job=3'),False),
                             (good+'Job=0\n',False)):
            with self.subTest(raw=raw),patch.object(b.subprocess,'run',return_value=subprocess.CompletedProcess([],0,raw,'')):
                self.assertEqual(b.old_inactive(),expected)

    def test_service_exact_configuration_and_owner_pid(self):
        self.assertEqual(b.UNIT_CONTENT, Path(__file__).with_name(b.UNIT+'.example').read_bytes())
        values={'LoadState':'loaded','ActiveState':'inactive','MainPID':'0','Job':'',
                'UnitFileState':'static','FragmentPath':'/etc/systemd/system/'+b.UNIT,
                'DropInPaths':'','NeedDaemonReload':'no',
                'ExecStart':'{ path=/usr/bin/python3 ; argv[]=/usr/bin/python3 -I -S /usr/local/lib/onyx-operator-bridge/onyx_operator_bridge.py job ; ignore_errors=no ; start_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }'}
        def ready(v,idle=True):
            raw=''.join(k+'='+w+'\n' for k,w in v.items())
            with patch.object(b,'read',return_value=b.UNIT_CONTENT),patch.object(b.subprocess,'run',return_value=subprocess.CompletedProcess([],0,raw,'')):
                return b.service_ready(idle=idle)
        self.assertTrue(ready(values))
        self.assertTrue(ready(dict(values,ActiveState='activating',MainPID=str(os.getpid()),Job='42'),False))
        for k,v in (('DropInPaths','/etc/drop.conf'),('NeedDaemonReload','yes'),
                    ('FragmentPath','/tmp/unit'),('ExecStart',values['ExecStart'].replace('python3','bash')),
                    ('MainPID','1'),('Job','99'),('UnitFileState','enabled')):
            with self.subTest(k=k): self.assertFalse(ready(dict(values,**{k:v})))
        self.assertFalse(ready(dict(values,ActiveState='activating',MainPID='1'),False))
        with patch.object(b,'read',return_value=b'wrong'),patch.object(b.subprocess,'run') as run:
            self.assertFalse(b.service_ready(idle=True))
            run.assert_not_called()

    def test_uncommitted_bootstrap_refuses_native_check(self):
        for error in (FileNotFoundError(),b.Refuse('swapped')):
            with self.subTest(error=error),patch.object(b,'require_bootstrap',side_effect=error),patch.object(b,'native_call') as native:
                with self.assertRaises((OSError,b.Refuse)): b.preflight()
                native.assert_not_called()
        with patch.object(b,'receipt',return_value=None),patch.object(b,'require_bootstrap',side_effect=b.Refuse('swapped')):
            self.assertFalse(b.catalog_status(approved_catalog(),'3.1.5')['can_install'])

    def test_bootstrap_exact_committed_journal_and_component_pins(self):
        import json
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);p=root/'install-state.json'
            d={x:b.sha(b'abc') for x in ('worker_sha256','shim_sha256','adapter_sha256','unit_sha256')}
            def check(phase,expect,changed=False):
                p.write_text(json.dumps(dict(d,phase=phase)));p.chmod(0o600)
                def read(path,limit):
                    return p.read_bytes() if path==str(p) else b'wrong' if changed else b'abc'
                with patch.object(b,'secure_path',return_value=root),patch.object(b,'read',side_effect=read):
                    if expect: self.assertEqual(b.require_bootstrap()['phase'],'committed')
                    else:
                        with self.assertRaises(b.Refuse):b.require_bootstrap()
            for phase in ('prepared','quiescing','swapped','recovery_required'): check(phase,False)
            check('committed',True)
            check('committed',False,True)

    def test_exact_native_only_commands(self):
        with patch.object(b,'open_file') as f:
            with self.assertRaises(b.Refuse): b.native_call(IDENT,'install',timeout=1)
            f.assert_not_called()

    def test_job_status_all_phases(self):
        for phase,expected in (('queued','queued'),('queue_uncertain','running'),('running','running'),
                               ('recovery_required','failed'),('rolled_back','failed'),
                               ('schedule_failed','failed'),('done','done')):
            with self.subTest(phase=phase),patch.object(b,'receipt',return_value=obj(phase)):
                response=b.public_status({'phase':'done','can_install':True})
                self.assertEqual(response['phase'],expected)
                self.assertFalse(response['can_install'])

    def test_corrupt_status_fails_closed(self):
        with patch.object(b,'receipt',side_effect=b.Refuse('bad')):
            self.assertEqual(b.status_or_refuse({'phase':'done'})['phase'],'failed')

    def test_job_old_worker_rejected_before_native(self):
        with patch.object(b,'action_lock',side_effect=nullcontext),patch.object(b,'receipt',return_value=obj()), \
             patch.object(b,'old_inactive',return_value=False),patch.object(b,'save') as save,patch.object(b,'native_call') as native:
            with self.assertRaises(b.Refuse):b.job()
            native.assert_not_called()
            self.assertEqual(save.call_args.args[0]['phase'],'recovery_required')

    def exercise_job(self,native,archive):
        state=[obj()]
        with patch.object(b,'action_lock',side_effect=nullcontext), \
             patch.object(b,'receipt',side_effect=lambda:dict(state[-1])), \
             patch.object(b,'save',side_effect=lambda row:state.append(dict(row))), \
             patch.object(b,'service_ready',return_value=True),patch.object(b,'old_inactive',return_value=True),patch.object(b,'preflight',return_value=IDENT), \
             patch.object(b.os.path,'lexists',return_value=False), \
             patch.object(b,'native_call',side_effect=native if isinstance(native,Exception) else None,
                          return_value=None if isinstance(native,Exception) else native), \
             patch.object(b,'terminal_archive',side_effect=lambda row,phase:archive==phase):
            code=b.job()
        return code,state[-1]['phase']

    def test_job_requires_exact_commit_and_archive(self):
        self.assertEqual(self.exercise_job(report(),'committed'),(0,'done'))
        self.assertEqual(self.exercise_job(report(),None),(78,'recovery_required'))
        for k,v in (('fixture',True),('committed',False),('snapshot_verified',False),('operator_accepted',False),('operator_authorization_id','wrong'),('release_id','wrong')):
            r=report();r[k]=v
            with self.subTest(key=k):
                self.assertEqual(self.exercise_job(r,'committed'),(78,'recovery_required'))

    def test_job_failure_only_verified_archive_marks_rollback(self):
        self.assertEqual(self.exercise_job(b.Refuse('failure'),'rolledback'),(78,'rolled_back'))
        self.assertEqual(self.exercise_job(b.Refuse('failure'),None),(78,'recovery_required'))

    def test_wrong_config_key_pins_rejected(self):
        with self.assertRaises(b.Refuse):b.identity(dict({k:v for k,v in IDENT.items() if k!='expires_at'},qualification_key_sha256=IDENT['release_key_sha256']))

class ActualWorkerPatchTests(unittest.TestCase):
    def setUp(self):
        baseline=Path(__file__).resolve().parents[3]/'legacy'
        if not (baseline/'onyx_update.py').is_file():
            self.skipTest('exact original baseline not included in candidate source ZIP')
        source=patched_source((baseline/'onyx_update.py').read_bytes())
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup);self.root=Path(temp.name)
        file=self.root/'patched_worker.py';file.write_bytes(source)
        spec=importlib.util.spec_from_file_location('patched_worker',file)
        self.worker=importlib.util.module_from_spec(spec)
        with patch.object(sys,'path',[str(baseline),*sys.path]):
            spec.loader.exec_module(self.worker)
        self.worker.ROOT=self.root
        self.worker.STATUS=self.root/'status.json';self.worker.NOTES=self.root/'notes.json'
        self.worker.VERSION=self.root/'version';self.worker.VERSION.write_text('3.1.5')
        gate=patch.object(b,'require_bootstrap');gate.start();self.addCleanup(gate.stop)
        self.base=approved_catalog()
        self.worker.atomic_json(self.worker.STATUS,self.base)

    def test_original_digest_mismatch_refused(self):
        with self.assertRaises(ValueError):patched_source(b'wrong')

    def test_patch_staging_entry_point_is_private_and_never_overwrites(self):
        baseline=Path(__file__).resolve().parents[3]/'legacy'/'onyx_update.py'
        tool=Path(__file__).with_name('prepare_worker.py').resolve()
        with tempfile.TemporaryDirectory(dir='/tmp',prefix='onyx-stage-test-') as tmp:
            output=Path(tmp)/'onyx_update.py'
            cmd=[sys.executable,'-I','-S',str(tool),str(baseline),str(output)]
            first=subprocess.run(cmd,capture_output=True,text=True,timeout=10)
            self.assertEqual(first.returncode,0,first.stderr)
            exact=patched_source(baseline.read_bytes())
            self.assertEqual(output.read_bytes(),exact)
            self.assertEqual(output.stat().st_mode & 0o777,0o600)
            repeat=subprocess.run(cmd,capture_output=True,text=True,timeout=10)
            self.assertNotEqual(repeat.returncode,0)
            self.assertEqual(output.read_bytes(),exact)
            wrong=Path(tmp)/'wrong.py';wrong.write_bytes(b'wrong')
            output.unlink()
            refused=subprocess.run([sys.executable,'-I','-S',str(tool),str(wrong),str(output)],
                                   capture_output=True,text=True,timeout=10)
            self.assertNotEqual(refused.returncode,0)
            self.assertFalse(output.exists())

    def test_worker_actual_start_update_uses_bridge_not_old_unit(self):
        with patch.object(b,'status_or_refuse',side_effect=lambda base:base), \
             patch.object(self.worker,'unit_running',return_value=False), \
             patch.object(self.worker,'announce_finished'), \
             patch.object(b,'admit_locked',return_value={'phase':'queued'}) as admit, \
             patch.object(self.worker.subprocess,'run') as run:
            self.assertEqual(self.worker.start_update('v4.0.2')['phase'],'queued')
            self.assertEqual(admit.call_args.args[0],'v4.0.2')
            run.assert_not_called()

    def test_old_worker_run_refused_before_any_subprocess(self):
        with patch.object(self.worker.subprocess,'run') as run:
            with self.assertRaises(ValueError):self.worker.run_update()
            run.assert_not_called()

    def test_worker_check_release_uses_signed_local_plan_not_git_tags(self):
        with patch.object(b,'receipt',return_value=None),patch.object(b,'service_ready',return_value=True),patch.object(b,'old_inactive',return_value=True), \
             patch.object(b,'preflight',return_value=IDENT),patch.object(self.worker.subprocess,'run') as run:
            result=self.worker.check_release()
            self.assertEqual(result['releases'],['v4.0.2'])
            self.assertTrue(result['available'])
            self.assertEqual(result['release_id'],IDENT['release_id'])
            self.assertEqual(self.worker.read_state(self.worker.STATUS)['release_id'],IDENT['release_id'])
            run.assert_not_called()

    def test_worker_check_release_unqualified_removes_old_availability(self):
        with patch.object(b,'receipt',return_value=None),patch.object(b,'service_ready',return_value=True),patch.object(b,'old_inactive',return_value=True), \
             patch.object(b,'preflight',side_effect=b.Refuse('gate false')), \
             patch.object(self.worker,'unit_running',return_value=False),patch.object(self.worker.subprocess,'run') as run:
            result=self.worker.check_release()
            self.assertEqual(result['releases'],[])
            self.assertFalse(result['can_install'])
            with self.assertRaises(ValueError):self.worker.start_update('v4.0.2')
            run.assert_not_called()

    def test_stale_or_legacy_cached_catalog_rejected(self):
        for state in ({'phase':'checked','checked':int(time.time()),'latest':'v4.0.2','releases':['v4.0.2']},
                      dict(approved_catalog(),checked=int(time.time())-601)):
            with self.subTest(state=state),patch.object(b,'receipt',return_value=None),patch.object(self.worker,'unit_running',return_value=False):
                self.worker.atomic_json(self.worker.STATUS,state)
                self.assertFalse(self.worker.get_status()['can_install'])
                with self.assertRaises(ValueError):self.worker.start_update('v4.0.2')

    def test_migration_receipt_overrides_cached_old_status(self):
        self.worker._STATUS_CACHE={'ts':time.time(),'data':{'phase':'done'}}
        with patch.object(b,'status_or_refuse',return_value={'phase':'queued','migration_phase':'queued'}):
            answer=self.worker.get_status()
            self.assertEqual(answer['phase'],'queued')
            self.assertEqual(answer['current'],'3.1.5')

if __name__=='__main__':unittest.main(verbosity=2)
