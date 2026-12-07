#!/usr/bin/env python3
"""Isolated release verifier (FEP PoC 2). Same checks the production server guard will make, run against synthetic releases.

    verify.py --manifest m.json --sig m.json.sig --artefact a.tar.gz --signers allowed_signers --state DIR [--out verified.tar.gz]
The artefact is read ONCE into memory; the hash and every content check use those bytes, and only those bytes are written to
--out for deployment (Codex review PR #9: no re-opening the mutable path). Exit 0 and "ACCEPTED <release_id>" only when every check passes; otherwise exit 1 and "REJECTED: <reason>". Fails closed:
any error, missing field or unreadable file is a rejection. The release id is recorded as consumed BEFORE acceptance (no replay).
"""
import argparse, datetime, hashlib, io, json, os, subprocess, sys, tarfile

NAMESPACE = 'fiifi-release'
REQUIRED = ['release_id', 'version', 'commit_sha', 'artefact_sha256', 'ci', 'codex_review', 'claude_review', 'staging', 'migrations', 'backup_ready', 'approved_at', 'expires_at']

class Reject(Exception): pass

def verify(a):
    raw = open(a.manifest, 'rb').read()
    # 1. Director signature over the exact manifest bytes (ssh-keygen; identity "director", namespace fiifi-release)
    r = subprocess.run(['ssh-keygen', '-Y', 'verify', '-f', a.signers, '-I', 'director', '-n', NAMESPACE, '-s', a.sig], input=raw, capture_output=True)
    if r.returncode != 0: raise Reject('signature not valid for the Director identity')
    m = json.loads(raw)
    missing = [k for k in REQUIRED if k not in m]
    if missing: raise Reject('manifest missing ' + ', '.join(missing))
    now = datetime.datetime.now(datetime.timezone.utc)
    if datetime.datetime.fromisoformat(m['expires_at']) <= now: raise Reject('authorisation expired')
    # 2. Artefact: one immutable snapshot (read once); exact bytes, built from exactly the approved commit
    with open(a.artefact, 'rb') as f: blob = f.read()
    if hashlib.sha256(blob).hexdigest() != m['artefact_sha256']: raise Reject('artefact hash does not match the approved release')
    with tarfile.open(fileobj=io.BytesIO(blob)) as t:
        commit = t.extractfile('COMMIT').read().decode().strip()
        names = set(t.getnames())
        for mig in m['migrations']:
            if mig['file'] not in names: raise Reject('migration %s missing from artefact' % mig['file'])
            if hashlib.sha256(t.extractfile(mig['file']).read()).hexdigest() != mig['sha256']: raise Reject('migration %s changed' % mig['file'])
    if commit != m['commit_sha']: raise Reject('artefact was not built from the approved commit')
    # 3. Evidence, each for the same commit
    for k in ('ci', 'codex_review', 'claude_review', 'staging'):
        ev = m[k]
        if ev.get('commit_sha') != m['commit_sha']: raise Reject('%s evidence is for a different commit' % k)
        if ev.get('result') not in ('success', 'PASS', 'accepted'): raise Reject('%s evidence is not a pass' % k)
    if m['codex_review'].get('reviewer') != 'chatgpt-codex-connector[bot]': raise Reject('independent review not by the Codex reviewer identity')
    if m['backup_ready'] is not True: raise Reject('backups not ready')
    # 4. No replay: record the id first (O_EXCL), so two copies of the same approval cannot both proceed
    os.makedirs(a.state, exist_ok=True)
    try: fd = os.open(os.path.join(a.state, 'consumed-' + str(m['release_id'])), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    except FileExistsError: raise Reject('release id already used (replay)')
    os.write(fd, raw); os.close(fd)
    if a.out:   # hand the deployer the verified bytes, never the original path
        fd = os.open(a.out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600); os.write(fd, blob); os.close(fd)
    return m['release_id']

def main():
    p = argparse.ArgumentParser()
    for x in ('manifest', 'sig', 'artefact', 'signers', 'state'): p.add_argument('--' + x, required=True)
    p.add_argument('--out')
    a = p.parse_args()
    try: print('ACCEPTED', verify(a)); return 0
    except Reject as e: print('REJECTED:', e); return 1
    except Exception as e: print('REJECTED: verifier error (%s)' % type(e).__name__); return 1

if __name__ == '__main__': sys.exit(main())
