import contextlib
import io
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from appsec import core, scanner
from appsec.cli import main

ROOT = Path(__file__).resolve().parents[1]


class CoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name)

    def test_policy_validation_paths(self):
        original = (ROOT / 'appsec.yaml').read_text()
        cases = [
            (original.replace('version: 1', 'version: 2'), 'policy.version'),
            (original.replace('version: 1', 'version: true'), 'policy.version'),
            (original.replace('mandatory: true', 'mandatory: false'), 'mandatory'),
            (original.replace('mandatory: true', 'mandatory: "true"'), 'mandatory'),
            (original.replace('mandatory: true', 'mandatory: true\n    mandatory: true'), 'policy.controls.secrets.no_findings.mandatory'),
            (original.replace('secrets.no_findings:', 'unknown:'), 'policy.controls'),
            (original.replace('scope: committed-tree', 'scope: [committed-tree]'), 'scope'),
            (original.replace('application: security-as-code', 'application: 12'), 'policy.application'),
        ]
        for text, field in cases:
            with self.subTest(field=field):
                f = self.path / 'policy.yaml'; f.write_text(text)
                with self.assertRaisesRegex(core.InputError, field):
                    core.policy(f)
        self.assertEqual(core.policy(ROOT / 'appsec.yaml')['version'], 1)

    def test_fixtures_and_malformed(self):
        for name in ('clean', 'finding', 'interrupted', 'wrong-commit'):
            self.assertIsNotNone(core.read_evidence(ROOT / f'fixtures/{name}.json'))
        f = self.path / 'e.json'
        clean = json.loads((ROOT / 'fixtures/clean.json').read_text())
        for value in ({**clean, 'Secret': 'must-not-export'}, {**clean, 'findings': None}, {**clean, 'commit': []}, None):
            f.write_text(json.dumps(value))
            self.assertIsNone(core.read_evidence(f))
        f.write_text('{"version":1,"version":1}')
        self.assertIsNone(core.read_evidence(f))

    def make_repo(self):
        repo = self.path / 'repo'; repo.mkdir()
        def git(*args):
            return subprocess.check_output(['git', '-C', str(repo), *args], stderr=subprocess.DEVNULL).decode().strip()
        git('init'); git('config', 'user.email', 'test@example.invalid'); git('config', 'user.name', 'Test')
        (repo / 'file.txt').write_text('committed content')
        (repo / '.gitattributes').write_text('file.txt export-ignore\n')
        git('add', '.'); git('commit', '-m', 'fixture')
        sha = git('rev-parse', 'HEAD')
        (repo / 'file.txt').write_text('dirty working tree')
        return repo, sha

    def test_scanner_sanitizes_and_scans_commit(self):
        repo, sha = self.make_repo()
        synthetic = 'APPSEC_TEST_' + 'Z' * 20
        actual_run = subprocess.run
        def fake_run(argv, **kw):
            if argv[0] != 'fake-gitleaks':
                return actual_run(argv, **kw)
            if argv[1] == 'version':
                return subprocess.CompletedProcess(argv, 0, b'8.24.2\n', b'')
            tree = Path(argv[2])
            self.assertEqual((tree / 'file.txt').read_text(), 'committed content')
            self.assertTrue(argv[argv.index('--report-path') + 1].startswith('/proc/self/fd/'))
            self.assertEqual(len(kw['pass_fds']), 1)
            report = json.dumps([{'File':str(tree / synthetic), 'StartLine':1,'EndLine':1,'Secret':synthetic,'Match':synthetic,'Line':synthetic}]).encode()
            return subprocess.CompletedProcess(argv, 42, report, synthetic.encode())
        with patch('subprocess.run', side_effect=fake_run):
            e = scanner.scan(repo, sha, 'example/repository', 'fake-gitleaks')
            out = self.path / 'export'
            output = io.StringIO()
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
                code = main(['audit','--repo',str(repo),'--commit',sha,
                             '--repository-id','example/repository','--policy',str(ROOT/'appsec.yaml'),
                             '--gitleaks','fake-gitleaks','--opa',str(self.path/'missing-opa'),
                             '--out',str(out),'--format','json'])
            self.assertEqual(code, 2)
            self.assertNotIn(synthetic, output.getvalue())
            for artifact in out.iterdir():
                self.assertNotIn(synthetic, artifact.read_text())
        self.assertEqual(e['status'], 'complete')
        self.assertEqual(e['commit'], sha)
        self.assertNotIn(synthetic, json.dumps(e))
        self.assertEqual(set(e['findings'][0]), {'path_sha256','start_line','end_line'})

    def test_scanner_failures_never_complete(self):
        repo, sha = self.make_repo()
        actual_run = subprocess.run
        for exit_code in (1, 42, 0):
            def fake_run(argv, exit_code=exit_code, **kw):
                if argv[0] != 'fake-gitleaks': return actual_run(argv, **kw)
                if argv[1] == 'version': return subprocess.CompletedProcess(argv, 0, b'8.24.2', b'')
                # No report, including on a nominal success, is not a clean scan.
                return subprocess.CompletedProcess(argv, exit_code, b'SECRET', b'SECRET')
            with patch('subprocess.run', side_effect=fake_run):
                self.assertEqual(scanner.scan(repo, sha, 'example/repository', 'fake-gitleaks')['status'], 'error')

    def test_cli_artifact_survives_evaluator_failure(self):
        out = self.path / 'run'
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = main(['evaluate', '--policy',str(ROOT/'appsec.yaml'),
                         '--repository-id','example/repository','--commit','a'*40,
                         '--evidence',str(ROOT/'fixtures/clean.json'),
                         '--opa',str(self.path/'missing-opa'),'--out',str(out),'--format','json'])
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(stdout.getvalue())['decision'], 'unknown')
        self.assertEqual(json.loads((out/'run.json').read_text())['result'], json.loads(stdout.getvalue()))
        self.assertIsNotNone(core.read_evidence(out/'evidence.json'))

    def test_cli_errors_do_not_echo_bad_input(self):
        f = self.path / 'bad.yaml'; f.write_text('version: [SECRET_UNSAFE')
        output = io.StringIO()
        with contextlib.redirect_stderr(output):
            self.assertEqual(main(['validate','--policy',str(f),'--format','json']), 2)
        self.assertNotIn('SECRET_UNSAFE', output.getvalue())


@unittest.skipUnless(shutil.which('opa'), 'OPA binary unavailable')
class OpaTests(unittest.TestCase):
    def test_cases(self):
        p = core.policy(ROOT / 'appsec.yaml')
        t = core.target('example/repository', 'a'*40)
        for name, expected in [('clean','pass'),('finding','fail'),('interrupted','unknown'),('wrong-commit','unknown')]:
            with self.subTest(name=name):
                e = core.read_evidence(ROOT / f'fixtures/{name}.json')
                self.assertEqual(core.evaluate(p,t,e)['decision'], expected)
        self.assertEqual(core.evaluate(p,t,None)['decision'], 'unknown')


@unittest.skipUnless(shutil.which('opa') and shutil.which('gitleaks'), 'real OPA and Gitleaks required')
class IntegrationTests(unittest.TestCase):
    setUp = CoreTests.setUp
    make_repo = CoreTests.make_repo
    def test_fresh_replay_and_no_disclosure(self):
        repo, sha = self.make_repo()
        synthetic = 'APPSEC_TEST_' + 'Z'*20
        for finding in (False, True):
            if finding:
                (repo / 'secret.txt').write_text(synthetic)
                subprocess.run(['git','-C',str(repo),'add','secret.txt'], check=True, capture_output=True)
                subprocess.run(['git','-C',str(repo),'commit','-m','synthetic'], check=True, capture_output=True)
                sha = scanner.git(repo,'rev-parse','HEAD').decode().strip()
            out = self.path / ('finding' if finding else 'clean')
            common = ['--policy',str(ROOT/'appsec.yaml'),'--repository-id','example/repository','--commit',sha,'--format','json']
            fresh = io.StringIO()
            with contextlib.redirect_stdout(fresh):
                self.assertEqual(main(['audit', '--repo',str(repo),'--out',str(out),*common]), int(finding))
            replay = io.StringIO()
            with contextlib.redirect_stdout(replay):
                self.assertEqual(main(['evaluate','--evidence',str(out/'evidence.json'),*common]), int(finding))
            self.assertEqual(json.loads(fresh.getvalue()), json.loads(replay.getvalue()))
            self.assertNotIn(synthetic, fresh.getvalue()+replay.getvalue()+''.join(p.read_text() for p in out.iterdir()))


if __name__ == '__main__':
    unittest.main()
