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
    CUT_REPORT=('#!/usr/bin/env python3\nimport time\n'
                'print("==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1 at pc 0x2 bp 0x3 sp 0x4")\n'
                'print("READ of size 1 at 0x1 thread T0", flush=True)\ntime.sleep(10)\n')
    def test_report_cut_by_wall_timeout(self):
        # WSL2 (PR #32): the sanitizer prints its header, then hangs before the stack trace -> killed (124).
        self.binary.write_text(self.CUT_REPORT)
        p=self.runner()
        self.assertEqual(p.returncode,1,p.stdout+p.stderr)  # new finding, not an infrastructure error
        self.assertIn('killed at deadline+grace',p.stdout)  # exit 124: campaign ended at the kill
        r=json.loads((self.base/'runs/test/results.jsonl').read_text().splitlines()[0])
        self.assertEqual((r['exit_code'],r['class'],r['kind'],r['stack_hash'],r['timing_valid']),
                         (124,'sanitizer','asan:heap-buffer-overflow',None,False))
        s=json.loads((self.base/'runs/test/summary.json').read_text())[0]
        self.assertEqual([f['kind'] for f in s['findings']],['asan:heap-buffer-overflow'])
        self.assertFalse([w for w in s['warnings'] if w.startswith('incomplete_run')])
        self.assertEqual((s['timing_valid'],s['first_finding_s'],s['first_new_finding_s'],s['exec_per_sec']),
                         (False,None,None,None))
        m=subprocess.run([sys.executable,str(ROOT/'runner/metrics.py'),str(self.base/'runs/test')],capture_output=True,text=True)
        self.assertEqual(m.returncode,0,m.stderr)
        t=json.loads((self.base/'runs/test/metrics.json').read_text())['targets']['mock_fuzzer']
        self.assertEqual((t['unique_crash'],t['unique_crash_new'],t['crash_found']),(1,1,True))
        self.assertEqual((t['first_crash_s'],t['first_new_crash_s'],t['exec_per_sec']),(None,None,None))
        self.assertIn('report_despite_kill',t['timing_invalid'])
        self.assertEqual(t['new_findings'],[[None,'asan:heap-buffer-overflow','']])
    def test_summary_lists_the_salvaged_exit_code(self):
        self.binary.write_text(self.CUT_REPORT)
        self.runner()
        s=json.loads((self.base/'runs/test/summary.json').read_text())[0]
        self.assertEqual(s['salvaged_exit_codes'],[124])
    def test_kill_before_deadline_is_not_reported_as_campaign_end(self):
        # -9 (e.g. OOM killer) before the deadline: the runner restarts as for any finding; do not claim the campaign ended
        self.binary.write_text(self.CUT_REPORT.replace('import time\n','import time\nprint("#2 INITED cov: 1 ft: 1 corp: 1/1b exec/s: 0 rss: 30Mb")\n')
                               .replace('time.sleep(10)','import os,signal; os.kill(os.getpid(),signal.SIGKILL)'))
        p=self.runner()
        self.assertIn('report cut off by kill (-9/137)',p.stdout)
        self.assertNotIn('campaign ended',p.stdout)
        s=json.loads((self.base/'runs/test/summary.json').read_text())[0]
        self.assertEqual(s['salvaged_exit_codes'],[-9])
    def test_normal_run_has_valid_timing(self):
        p=self.runner()
        self.assertEqual(p.returncode,0,p.stderr)
        r=json.loads((self.base/'runs/test/results.jsonl').read_text().splitlines()[0])
        self.assertTrue(r['timing_valid'])
    def salvaged_experiment(self, *extra):
        # experiment.py runs run.py with the default 30 s grace; the mock kills itself (-9) right after the header.
        # INITED: the crash happens while fuzzing, not while loading the corpus (no startup-crash stop).
        self.binary.write_text(self.CUT_REPORT.replace('import time\n','import time\nprint("#2 INITED cov: 1 ft: 1 corp: 1/1b exec/s: 0 rss: 30Mb")\n')
                               .replace('time.sleep(10)','import os,signal; os.kill(os.getpid(),signal.SIGKILL)'))
        cfg=self.base/'config.json'
        cfg.write_text(json.dumps({'name':'cut','reps':1,'budget':{'seconds':2},'arms':{'baseline':{'mock':'mock_fuzzer'}}}))
        p=subprocess.run([sys.executable,str(ROOT/'runner/experiment.py'),str(cfg),'--build-dir',str(self.build),
                          '--out',str(self.base/'exp'),'--allow-empty-seeds']+list(extra),capture_output=True,text=True,timeout=120)  # no seed corpus here; the test is about salvage, not seeds
        return p,json.loads(next((self.base/'exp').glob('*/experiment.json')).read_text())
    def test_experiment_fails_on_salvaged_finding_by_default(self):
        p,index=self.salvaged_experiment()
        self.assertEqual(p.returncode,2,p.stdout+p.stderr)
        self.assertEqual(index['status'],'failed')
        self.assertIn('report_despite_kill',index['error'])
        self.assertFalse(index['allow_salvaged'])
        self.assertEqual(index['runs'][0]['salvaged_targets'],['mock_fuzzer'])
        # the mock kills itself with -9 and is restarted: not a truncated campaign
        self.assertIn('killed with -9/137',index['error'])
        self.assertEqual(index['runs'][0]['truncated_targets'],[])
    def test_experiment_allow_salvaged_completes_and_records_it(self):
        p,index=self.salvaged_experiment('--allow-salvaged')
        self.assertEqual(p.returncode,0,p.stdout+p.stderr)
        self.assertEqual(index['status'],'completed')
        self.assertTrue(index['allow_salvaged'])
        self.assertEqual(index['runs'][0]['salvaged_targets'],['mock_fuzzer'])
        metrics=json.loads(next((self.base/'exp').glob('*/metrics.json')).read_text())
        self.assertIsNone(metrics['rows'][0]['first_crash_s'])
        self.assertIn('시간 지표 무효',next((self.base/'exp').glob('*/metrics.md')).read_text())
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
        cmd.append('--allow-empty-seeds')  # these mock experiments have no seed corpus; the failure under test is another
        p=subprocess.run(cmd,capture_output=True,text=True)
        self.assertEqual(p.returncode,2,p.stdout+p.stderr)
        index=json.loads(next((self.base/'exp').glob('*/experiment.json')).read_text())
        self.assertEqual(index['status'],'failed')
        self.assertNotIn('finished_at',index)
    def test_metrics_failure(self): self.experiment('metrics')
    def test_coverage_failure(self): self.experiment('coverage')

if __name__=='__main__':unittest.main()
