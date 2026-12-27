"""Private inert fixtures only; no systemd, live old paths, real updater or keys."""
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import os

loader=importlib.machinery.SourceFileLoader('bridge_installer',str(Path(__file__).with_name('install-bridge')))
spec=importlib.util.spec_from_loader(loader.name,loader)
b=importlib.util.module_from_spec(spec);loader.exec_module(b)

class Fixtures(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.old=self.root/'old';self.state=self.root/'state';self.conf=self.root/'conf';self.lib=self.root/'lib';self.unitdir=self.root/'units'
        self.old.mkdir();self.unitdir.mkdir()
        self.worker=self.old/'onyx_update.py';self.cli=self.root/'old-cli';self.adapter=self.old/'onyx_operator_bridge.py'
        self.unit=self.unitdir/'onyx-panel-operator-migration.service';self.version=self.root/'version'
        self.orig=b'old worker';self.old_cli=b'old executable';self.worker.write_bytes(self.orig);self.cli.write_bytes(self.old_cli)
        self.worker.chmod(0o644);self.cli.chmod(0o755)
        self.version.write_text('3.1.5\n')
        p=patch.multiple(b,OLD=self.old,STATE=self.state,CONF=self.conf,LIB=self.lib,UNITDIR=self.unitdir,
                         PACKAGE=self.state/'package',JOURNAL=self.state/'install-state.json',OLD_WORKER=self.worker,
                         OLD_CLI=self.cli,NEW_ADAPTER=self.adapter,UNIT=self.unit,LEGACY_VERSION=self.version,
                         PINS={self.worker:b.sha(self.orig),self.cli:b.sha(self.old_cli)})
        p.start();self.addCleanup(p.stop)
        # Keep real atomic/manifest logic, substitute only root ownership guard.
        def secure(p,directory=False):
            p=Path(p)
            if not p.is_relative_to(self.root) and p!=self.root: raise AssertionError('outside fixture')
            if p.resolve(strict=True)!=p: raise b.Refuse('symbolic path')
            if directory and not p.is_dir(): raise b.Refuse('not directory')
            if not directory and (not p.is_file() or p.stat().st_nlink!=1): raise b.Refuse('not regular file')
            return p
        p=patch.object(b,'secure',secure);p.start();self.addCleanup(p.stop)
        # read root UID guard is deliberately not changed in production; fixture uses equivalent bounded regular reads.
        def read(p,limit=1<<20):
            p=secure(p);data=p.read_bytes()
            if len(data)>limit: raise b.Refuse('oversized')
            return data
        p=patch.object(b,'read',read);p.start();self.addCleanup(p.stop)

    def test_atomic_no_replace_unknown(self):
        p=self.root/'file'
        b.atomic(p,b'new',new=True)
        self.assertEqual(p.read_bytes(),b'new')
        with self.assertRaises(b.Refuse): b.atomic(p,b'other',new=True)
        self.assertEqual(p.read_bytes(),b'new')
        b.atomic(p,b'replaced')
        self.assertEqual(p.read_bytes(),b'replaced')

    def package(self,entries):
        p=self.root/'src';p.mkdir();(p/'files').mkdir()
        for x in entries:
            if x['path']=='nested/item':
                (p/'files/nested').mkdir();(p/'files/nested/item').write_bytes(b'abc')
            elif x['path']=='item':
                (p/'files/item').write_bytes(b'abc')
        (p/'manifest.json').write_text(json.dumps({'format':1,'version':'4.0.2','sequence':1,'files':entries}))
        (p/'manifest.sig').write_bytes(b'x'*64)
        return p

    def artifact(self,path='item',**kw):
        return dict({'path':path,'sha256':b.sha(b'abc'),'size':3,'mode':0o644},**kw)

    def test_stage_valid(self):
        p=self.package([self.artifact('nested/item')])
        self.state.mkdir()
        identity=b.stage_package(p)
        self.assertEqual(identity,b.sha((p/'manifest.json').read_bytes()))
        self.assertEqual((b.PACKAGE/'files/nested/item').read_bytes(),b'abc')

    def test_bad_path(self):
        p=self.package([self.artifact('../evil')])
        self.state.mkdir()
        with self.assertRaises(b.Refuse):b.stage_package(p)
        self.assertFalse(b.PACKAGE.exists())

    def test_bad_hash(self):
        p=self.package([self.artifact(sha256='0'*64)])
        self.state.mkdir()
        with self.assertRaises(b.Refuse):b.stage_package(p)
        self.assertFalse((b.PACKAGE/'manifest.json').exists())

    def test_symlink_artifact_refused(self):
        p=self.package([self.artifact()])
        (p/'files/item').unlink()
        (p/'files/item').symlink_to(self.worker)
        self.state.mkdir()
        with self.assertRaises(b.Refuse):b.stage_package(p)

    def prepared(self):
        self.state.mkdir()
        (self.state/'old-worker.py').write_bytes(self.orig)
        (self.state/'old-updater.sh').write_bytes(self.old_cli)
        self.worker.write_bytes(b'patched');self.cli.write_bytes(b'shim')
        self.adapter.write_bytes(b'adapter');self.unit.write_bytes(b'unit')
        d=dict(worker_sha256=b.sha(b'patched'),shim_sha256=b.sha(b'shim'),adapter_sha256=b.sha(b'adapter'),unit_sha256=b.sha(b'unit'))
        b.journal(d,'swapped')
        return d

    def test_rollback_restores_both_and_removes_only_ours(self):
        d=self.prepared()
        sentinel=self.old/'user-data';sentinel.write_text('keep')
        with patch.object(b,'assert_quiet'),patch.object(b,'systemctl') as ctl,patch.object(b,'health') as health:
            b.recover(d,'/test')
        self.assertEqual(self.worker.read_bytes(),self.orig)
        self.assertEqual(self.cli.read_bytes(),self.old_cli)
        self.assertFalse(self.adapter.exists());self.assertFalse(self.unit.exists())
        self.assertEqual(sentinel.read_text(),'keep')
        self.assertEqual([x.args for x in ctl.call_args_list],[('stop',b.PANEL_UNIT),('daemon-reload',),('start',b.PANEL_UNIT)])
        health.assert_called_once_with('/test')
        self.assertEqual(b.decode(b.JOURNAL.read_bytes())['phase'],'rolled_back')

    def test_rollback_refuses_unknown_worker(self):
        d=self.prepared();self.worker.write_bytes(b'owner override')
        with patch.object(b,'assert_quiet'),patch.object(b,'systemctl'),patch.object(b,'health'):
            with self.assertRaises(b.Refuse):b.recover(d,'/test')
        self.assertEqual(self.worker.read_bytes(),b'owner override')

    def test_rollback_refuses_after_dispatch(self):
        d=self.prepared();(self.state/'migration-bridge.json').write_text('{}')
        with patch.object(b,'systemctl') as ctl:
            with self.assertRaises(b.Refuse):b.recover(d,'/test')
        ctl.assert_not_called()

    def test_exact_stock_embedded_identity_and_modes(self):
        panel=self.old/'panel.py'
        original='7c223d52ee70e5086b08a5fc662cc10ce758193ecb21076a7c64c40dc88cd22b'
        embedded='d5aec3105491d182eff7d318d8450bf1bd8c44100ed6acade4fa3a5ae4412fef'
        with patch.object(b,'PINS',{panel:original}):
            self.assertTrue(b.legacy_identity_allowed(panel,original,0o644))
            self.assertTrue(b.legacy_identity_allowed(panel,embedded,0o600))
            self.assertTrue(b.legacy_identity_allowed(panel,embedded,0o644))
            self.assertFalse(b.legacy_identity_allowed(panel,'f'*64,0o600))
            self.assertFalse(b.legacy_identity_allowed(panel,'f'*64,0o644))
            self.assertFalse(b.legacy_identity_allowed(panel,embedded,0o666))
            self.assertFalse(b.legacy_identity_allowed(panel,original,0o666))

    def test_unknown_pinned_file(self):
        self.worker.write_bytes(b'changed')
        with self.assertRaises(b.Refuse):b.verify_original()

    def activation(self,ready=True,second=None):
        from types import SimpleNamespace
        from contextlib import ExitStack
        self.addCleanup((stack:=ExitStack()).close)
        pkg=self.package([self.artifact()])
        r=self.root/'r.pub';q=self.root/'q.pub';u=self.root/'updater'
        r.write_bytes(b'r'*32);q.write_bytes(b'q'*32);u.write_bytes(b'fake inert updater')
        for n in (b.WEB_UNIT,b.PANEL_UNIT):
            (self.unitdir/n).write_text('inert unit')
        source={
            'prepare_worker.py':b'def patched_source(raw): return b"patched"',
            'onyx_operator_bridge.py':f'def service_ready(*,idle): return {ready!r}'.encode(),
            'onyx-panel-update.example':b'shim',
            'onyx-panel-operator-migration.service.example':b'unit',
        }
        cfg=dict(target='4.0.2',release_id=b.sha((pkg/'manifest.json').read_bytes()),
                 binary_sha256='1'*64,operator_authorization_id='2'*64,expires_at=4000000000)
        stack.enter_context(patch.object(b,'source_file',source.__getitem__))
        stack.enter_context(patch.object(b,'assert_quiet'))
        stack.enter_context(patch.object(b,'idle'))
        ctl=stack.enter_context(patch.object(b,'systemctl'))
        stack.enter_context(patch.object(b,'health'))
        stack.enter_context(patch.object(b,'native_check',side_effect=[cfg,second if second is not None else cfg]))
        stack.enter_context(patch.object(b.sys.stdin,'isatty',return_value=True))
        stack.enter_context(patch('builtins.input',return_value='ENABLE PANEL UPDATE'))
        args=SimpleNamespace(package=pkg,release_key=r,qualification_key=q,updater=u,updater_sha256=b.sha(u.read_bytes()))
        return args,ctl,cfg

    def test_activation_committed_only_after_readiness(self):
        args,ctl,cfg=self.activation()
        b.install(args,'/test')
        self.assertEqual(self.worker.read_bytes(),b'patched')
        self.assertEqual(self.cli.read_bytes(),b'shim')
        self.assertEqual(self.adapter.read_bytes(),(self.lib/'onyx_operator_bridge.py').read_bytes())
        self.assertEqual(b.decode(b.JOURNAL.read_bytes())['phase'],'committed')
        self.assertEqual(b.decode((self.conf/'config.json').read_bytes())['release_id'],cfg['release_id'])
        self.assertEqual([x.args for x in ctl.call_args_list],[('stop',b.PANEL_UNIT),('daemon-reload',),('start',b.PANEL_UNIT)])

    def test_activation_readiness_failure_rolls_back(self):
        args,ctl,_=self.activation(ready=False)
        with self.assertRaises(b.Refuse):b.install(args,'/test')
        self.assertEqual(self.worker.read_bytes(),self.orig)
        self.assertEqual(self.cli.read_bytes(),self.old_cli)
        self.assertFalse(self.unit.exists());self.assertFalse(self.adapter.exists())
        self.assertEqual(b.decode(b.JOURNAL.read_bytes())['phase'],'rolled_back')
        self.assertEqual(ctl.call_args_list[-1].args,('start',b.PANEL_UNIT))

    def test_refused_native_acceptance_never_stops_old_panel(self):
        args,ctl,_=self.activation()
        with patch.object(b,'native_check',side_effect=b.Refuse('not authorized')):
            with self.assertRaises(b.Refuse):b.install(args,'/test')
        ctl.assert_not_called()
        self.assertEqual(self.worker.read_bytes(),self.orig)
        self.assertEqual(self.cli.read_bytes(),self.old_cli)
        self.assertEqual(b.decode(b.JOURNAL.read_bytes())['phase'],'prepared')

    def test_duplicate_json_refused(self):
        with self.assertRaises(b.Refuse): b.decode(b'{"x":1,"x":2}')

if __name__=='__main__':unittest.main()
