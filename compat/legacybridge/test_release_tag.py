"""Actual frozen 3.1.5 tag selection against a disposable local Git repo.

Only execute the exact pure selection/version expressions from update.sh,
never execute that legacy installer or any host-mutating update operation.
"""
import importlib.util
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

BASELINE=Path(__file__).resolve().parents[3]/'baseline'

class LegacyTagTests(unittest.TestCase):
    def setUp(self):
        if not (BASELINE/'onyx_update.py').is_file() or not (BASELINE/'update.sh').is_file():
            self.skipTest('exact frozen original baseline not part of candidate ZIP')
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup);self.root=Path(temp.name)
        self.repo=self.root/'fixture-git'
        self.repo.mkdir()
        def git(*args):
            return subprocess.check_output(['git','-C',str(self.repo),*args],stderr=subprocess.DEVNULL,text=True)
        self.git=git
        git('init','-q')
        git('-c','user.name=Fixture','-c','user.email=fixture@example.test','commit','--allow-empty','-qm','inert fixture')
        for tag in ('v3.1.4','v3.1.5','v4.0.0-rc.1','v4.0.0-rc1','v4.0.0-verified','4.0.0'):
            git('tag',tag)
        self.shell=(BASELINE/'update.sh').read_text()
        # Pull exact pure shell assignment from the frozen baseline; no
        # installer code, locks, apt, systemctl, or source fetching involved.
        match=re.search(r'RELEASE_REF="\$\(timeout 20 git ls-remote --tags --refs "\$REPOSITORY" \'v\[0-9\]\*\' \|\n\s*awk -F/ \'\{print \$3\}\' \| grep -E \'\^v\[0-9\]\+\\\.\[0-9\]\+\\\.\[0-9\]\+\$\' \| sort -V \| tail -n1\)"',self.shell)
        self.assertIsNotNone(match,'exact old shell selection changed')
        self.selection=match.group(0)
        spec=importlib.util.spec_from_file_location('frozen_legacy_tag_worker',BASELINE/'onyx_update.py')
        self.worker=importlib.util.module_from_spec(spec)
        with patch.object(sys,'path',[str(BASELINE),*sys.path]):
            spec.loader.exec_module(self.worker)
        self.worker.ROOT=self.root/'legacy-state'; self.worker.ROOT.mkdir(mode=0o700)
        self.worker.STATUS=self.worker.ROOT/'status.json';self.worker.NOTES=self.worker.ROOT/'notes.json'
        self.worker.VERSION=self.worker.ROOT/'version';self.worker.VERSION.write_text('3.1.5\n')
        self.worker.REPO=self.repo.as_uri()

    def legacy_shell_latest(self):
        run=subprocess.run(['/usr/bin/bash','-c',self.selection+'\nprintf "%s\\n" "$RELEASE_REF"'],
                           env={'PATH':'/usr/bin:/bin','REPOSITORY':self.repo.as_uri(),'LANG':'C'},
                           capture_output=True,text=True,timeout=10,check=True)
        return run.stdout.strip()

    def legacy_python_latest(self):
        # Actual frozen Python check_release and actual local git-subprocess.
        # External presentation notifications are stubs; no network.
        self.worker.atomic_json(self.worker.STATUS,{})
        self.worker._STATUS_CACHE={'ts':0,'data':None}
        with patch.object(self.worker,'prune_available'),patch.object(self.worker,'add_note'), \
             patch.object(self.worker,'announce_finished'):
            return self.worker.check_release()

    def test_normal_no_v_numeric_hidden_from_both_legacy_discoveries(self):
        all_tags=self.git('tag','--list')
        self.assertIn('4.0.0',all_tags.splitlines())
        self.assertIn('v4.0.0-rc.1',all_tags.splitlines())
        refs=subprocess.check_output(['git','ls-remote','--tags','--refs',self.repo.as_uri(),'v[0-9]*'],text=True)
        self.assertIn('refs/tags/v4.0.0-rc.1',refs)
        self.assertIn('refs/tags/v4.0.0-verified',refs)
        self.assertNotIn('refs/tags/4.0.0',refs)
        self.assertEqual(self.legacy_shell_latest(),'v3.1.5')
        result=self.legacy_python_latest()
        self.assertEqual(result['latest'],'v3.1.5')
        self.assertNotIn('v4.0.0',result['releases'])
        self.assertNotIn('4.0.0',result['releases'])
        self.assertNotIn('v4.0.0-rc.1',result['releases'])
        self.assertNotIn('v4.0.0-verified',result['releases'])
        self.assertFalse(result['available'])

    def test_v_prefixed_numeric_negative_control_exposes_it_immediately(self):
        self.git('tag','v4.0.0')
        self.assertEqual(self.legacy_shell_latest(),'v4.0.0')
        result=self.legacy_python_latest()
        self.assertEqual(result['latest'],'v4.0.0')
        self.assertTrue(result['available'])

    def test_manual_arbitrary_ref_offline_fallback_still_unsafe(self):
        # Reproduce exact version-string assignment (without running shell
        # updater) when repository is unavailable and caller supplies a ref.
        snippet='UPDATE_VERSION="${RELEASE_REF#v}"\n[[ -n "$REPOSITORY" || -n "$RELEASE_REF" ]] || UPDATE_VERSION="$LOCAL_VERSION"'
        self.assertIn(snippet,self.shell)
        for ref,expected in (('','3.1.5'),('4.0.0','4.0.0'),('v4.0.0','4.0.0')):
            with self.subTest(ref=ref):
                result=subprocess.check_output(['/usr/bin/bash','-c',snippet+'\nprintf "%s\\n" "$UPDATE_VERSION"'],
                  env={'PATH':'/usr/bin:/bin','REPOSITORY':'','RELEASE_REF':ref,'LOCAL_VERSION':'3.1.5'},text=True)
                self.assertEqual(result.strip(),expected)

if __name__=='__main__':unittest.main(verbosity=2)
