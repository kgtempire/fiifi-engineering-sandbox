"""PoC 2: an unauthorised or altered release is rejected; a correctly authorised synthetic release is accepted once.
Uses a throwaway TEST key made for each run (never the Director's key)."""
import datetime, hashlib, io, json, os, subprocess, sys, tarfile, tempfile, unittest, uuid

HERE = os.path.dirname(os.path.abspath(__file__)); V = os.path.join(HERE, '..', 'release', 'verify.py')

class Verifier(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); j = lambda *p: os.path.join(self.d, *p)
        for name in ('director', 'intruder'):
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-C', name, '-f', j(name)], check=True)
        open(j('allowed_signers'), 'w').write('director namespaces="fiifi-release" ' + open(j('director.pub')).read())
        self.sha = 'a' * 40; self.mig = b'ALTER TABLE wallets ADD COLUMN note TEXT;'
        self.art = j('release.tar.gz'); self._tar(self.art, self.sha, self.mig)
        self.state = j('state')

    def _tar(self, path, commit, mig):
        with tarfile.open(path, 'w:gz') as t:
            for n, data in (('COMMIT', commit.encode()), ('migrations/001.sql', mig)):
                ti = tarfile.TarInfo(n); ti.size = len(data); ti.mtime = 0; t.addfile(ti, io.BytesIO(data))

    def manifest(self, **over):
        now = datetime.datetime.now(datetime.timezone.utc); ev = lambda **x: dict({'commit_sha': self.sha, 'result': 'success'}, **x)
        m = {'release_id': str(uuid.uuid4()), 'version': '0.0.1-poc', 'commit_sha': self.sha, 'artefact_sha256': hashlib.sha256(open(self.art, 'rb').read()).hexdigest(),
             'ci': ev(run='synthetic'), 'codex_review': ev(result='PASS', reviewer='chatgpt-codex-connector[bot]'), 'claude_review': ev(result='PASS'), 'staging': ev(result='accepted'),
             'migrations': [{'file': 'migrations/001.sql', 'sha256': hashlib.sha256(self.mig).hexdigest()}], 'backup_ready': True,
             'approved_at': now.isoformat(), 'expires_at': (now + datetime.timedelta(hours=1)).isoformat()}
        m.update(over); return m

    def run_v(self, m, key='director', raw=None, artefact=None):
        p = os.path.join(self.d, 'm.json'); open(p, 'wb').write(raw if raw is not None else json.dumps(m, sort_keys=True).encode())
        if os.path.exists(p + '.sig'): os.remove(p + '.sig')
        if key: subprocess.run(['ssh-keygen', '-q', '-Y', 'sign', '-f', os.path.join(self.d, key), '-n', 'fiifi-release', p], check=True, capture_output=True)
        else: open(p + '.sig', 'w').write('')
        r = subprocess.run([sys.executable, V, '--manifest', p, '--sig', p + '.sig', '--artefact', artefact or self.art, '--signers', os.path.join(self.d, 'allowed_signers'), '--state', self.state], capture_output=True, text=True)
        return r.returncode, r.stdout.strip()

    def test_authorised_release_accepted_once_then_replay_rejected(self):
        m = self.manifest(); self.assertEqual(self.run_v(m), (0, 'ACCEPTED ' + m['release_id']))
        code, out = self.run_v(m); self.assertEqual(code, 1); self.assertIn('replay', out)

    def test_artefact_read_once_and_verified_bytes_handed_on(self):
        # Codex review PR #9 (P1): the path is opened exactly once; a file swapped in afterwards cannot be what gets deployed.
        import builtins, unittest.mock
        m = self.manifest(); p = os.path.join(self.d, 'm.json'); open(p, 'wb').write(json.dumps(m, sort_keys=True).encode())
        subprocess.run(['ssh-keygen', '-q', '-Y', 'sign', '-f', os.path.join(self.d, 'director'), '-n', 'fiifi-release', p], check=True, capture_output=True)
        sys.path.insert(0, os.path.dirname(V)); import verify
        opened = []; real_open = builtins.open; real_taropen = verify.tarfile.open
        def spy(f, *a, **k):
            if f == self.art: opened.append(f)
            return real_open(f, *a, **k)
        def no_path_tar(*a, **k):
            self.assertNotIn(self.art, a); self.assertIn('fileobj', k); return real_taropen(*a, **k)
        out = os.path.join(self.d, 'verified.tar.gz')
        args = type('A', (), dict(manifest=p, sig=p + '.sig', artefact=self.art, signers=os.path.join(self.d, 'allowed_signers'), state=self.state, out=out))
        with unittest.mock.patch('builtins.open', spy), unittest.mock.patch.object(verify.tarfile, 'open', no_path_tar):
            self.assertEqual(verify.verify(args), m['release_id'])
        self.assertEqual(opened, [self.art])
        self.assertEqual(hashlib.sha256(open(out, 'rb').read()).hexdigest(), m['artefact_sha256'])

    def test_unsigned_release_rejected(self):
        code, out = self.run_v(self.manifest(), key=None); self.assertEqual(code, 1); self.assertIn('REJECTED', out)

    def test_release_signed_by_another_key_rejected(self):
        code, out = self.run_v(self.manifest(), key='intruder'); self.assertEqual(code, 1); self.assertIn('signature', out)

    def test_manifest_altered_after_signing_rejected(self):
        m = self.manifest(); p = os.path.join(self.d, 'm.json'); self.run_v(m, key='director')   # consumes; re-sign a fresh one below
        m2 = self.manifest(); raw = json.dumps(m2, sort_keys=True).encode(); open(p, 'wb').write(raw)
        subprocess.run(['ssh-keygen', '-q', '-Y', 'sign', '-f', os.path.join(self.d, 'director'), '-n', 'fiifi-release', p], check=True, capture_output=True, input=b'y\n')
        open(p, 'wb').write(raw.replace(b'0.0.1-poc', b'0.0.2-poc'))
        r = subprocess.run([sys.executable, V, '--manifest', p, '--sig', p + '.sig', '--artefact', self.art, '--signers', os.path.join(self.d, 'allowed_signers'), '--state', self.state], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1); self.assertIn('signature', r.stdout)

    def test_substituted_artefact_rejected(self):
        other = os.path.join(self.d, 'other.tar.gz'); self._tar(other, self.sha, self.mig + b' -- extra')
        code, out = self.run_v(self.manifest(), artefact=other); self.assertEqual(code, 1); self.assertIn('artefact hash', out)

    def test_wrong_commit_or_unreviewed_or_unstaged_or_no_backup_rejected(self):
        for over, word in ((dict(commit_sha='b' * 40), 'approved commit'), (dict(codex_review={'commit_sha': 'a' * 40, 'result': 'PASS', 'reviewer': 'kgtempire'}), 'Codex reviewer'),
                           (dict(staging={'commit_sha': 'a' * 40, 'result': 'failed'}), 'staging'), (dict(backup_ready=False), 'backups'),
                           (dict(expires_at='2000-01-01T00:00:00+00:00'), 'expired')):
            code, out = self.run_v(self.manifest(**over)); self.assertEqual(code, 1, over); self.assertIn(word, out)

if __name__ == '__main__':
    unittest.main()
