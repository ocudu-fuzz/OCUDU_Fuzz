"""Runner failure propagation regression tests; no OCUDU build required."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent

class FailureTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.build = self.base / 'build'
        (self.build / 'harnesses').mkdir(parents=True)
        self.binary = self.base / 'mock'
        self.binary.write_text('#!/usr/bin/env python3\nprint("stat::number_of_executed_units: 100")\n')
        self.binary.chmod(0o755)
        self.manifest(self.binary)
    def manifest(self, binary):
        (self.build / 'harnesses/manifest.tsv').write_text('name\tlayer\tpath\nmock_fuzzer\trlc\t%s\n' % binary)
    def runner(self):
        return subprocess.run([sys.executable, str(ROOT/'runner/run.py'), '--build-dir',str(self.build),'--out',str(self.base/'runs'),'--run-id','test','--time','2','--grace','0'],capture_output=True,text=True)
    def test_missing_binary(self):
        self.manifest(self.base/'missing')
        p=self.runner()
        self.assertEqual(p.returncode,2,p.stderr)
        r=json.loads((self.base/'runs/test/results.jsonl').read_text().splitlines()[0])
        self.assertEqual(r['class'],'infra_error')
    def test_wall_timeout(self):
        self.binary.write_text('#!/usr/bin/env python3\nimport time\ntime.sleep(10)\n')
        p=self.runner()
        self.assertEqual(p.returncode,2,p.stdout+p.stderr)
        s=json.loads((self.base/'runs/test/summary.json').read_text())[0]
        self.assertTrue(s['warnings'])
    def test_report_cut_by_wall_timeout(self):
        # WSL2 (PR #32): the sanitizer prints its header, then hangs before the stack trace -> killed (124).
        self.binary.write_text('#!/usr/bin/env python3\nimport time\n'
                               'print("==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1 at pc 0x2 bp 0x3 sp 0x4")\n'
                               'print("READ of size 1 at 0x1 thread T0", flush=True)\ntime.sleep(10)\n')
        p=self.runner()
        self.assertEqual(p.returncode,1,p.stdout+p.stderr)  # new finding, not an infrastructure error
        self.assertIn('report cut off',p.stdout)
        r=json.loads((self.base/'runs/test/results.jsonl').read_text().splitlines()[0])
        self.assertEqual((r['exit_code'],r['class'],r['kind'],r['stack_hash']),(124,'sanitizer','asan:heap-buffer-overflow',None))
        s=json.loads((self.base/'runs/test/summary.json').read_text())[0]
        self.assertEqual([f['kind'] for f in s['findings']],['asan:heap-buffer-overflow'])
        self.assertFalse([w for w in s['warnings'] if w.startswith('incomplete_run')])
        m=subprocess.run([sys.executable,str(ROOT/'runner/metrics.py'),str(self.base/'runs/test')],capture_output=True,text=True)
        self.assertEqual(m.returncode,0,m.stderr)
        t=json.loads((self.base/'runs/test/metrics.json').read_text())['targets']['mock_fuzzer']
        self.assertEqual((t['unique_crash'],t['unique_crash_new']),(1,1))
        self.assertEqual(t['new_findings'],[[None,'asan:heap-buffer-overflow','']])
    def test_normal_run(self):
        p=self.runner()
        self.assertEqual(p.returncode,0,p.stderr)
        s=json.loads((self.base/'runs/test/summary.json').read_text())[0]
        self.assertEqual(s['cases'],100)
    def experiment(self, failure):
        repo=self.base/'repo'
        shutil.copytree(ROOT/'runner',repo/'runner')
        shutil.copytree(ROOT/'oracle',repo/'oracle')
        (repo/'runner'/('%s.py'%failure)).write_text('raise SystemExit(7)\n')
        cfg=self.base/'config.json'
        cfg.write_text(json.dumps({'name':'test','reps':1,'budget':{'seconds':2},'arms':{'baseline':{'mock':'mock_fuzzer'}}}))
        cmd=[sys.executable,str(repo/'runner/experiment.py'),str(cfg),'--build-dir',str(self.build),'--out',str(self.base/'exp')]
        if failure=='coverage':cmd.append('--coverage')
        p=subprocess.run(cmd,capture_output=True,text=True)
        self.assertEqual(p.returncode,2,p.stdout+p.stderr)
        index=json.loads(next((self.base/'exp').glob('*/experiment.json')).read_text())
        self.assertEqual(index['status'],'failed')
        self.assertNotIn('finished_at',index)
    def test_metrics_failure(self): self.experiment('metrics')
    def test_coverage_failure(self): self.experiment('coverage')

if __name__=='__main__':unittest.main()
