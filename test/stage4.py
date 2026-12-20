#!/usr/bin/env python3
"""Strict verification, read-only plans and safe CRL replacement."""
import os
import shlex
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from workspace import copy_sources, snapshot

SOURCE = Path(__file__).resolve().parent.parent


class Revocation(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='certnify-stage4-')
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name) / 'work'
        copy_sources(SOURCE, self.work)
        self.backend = shutil.which(os.environ.get('OPENSSL', 'openssl'))
        self.env = {'PATH': os.environ['PATH'], 'OPENSSL': self.backend, 'LC_ALL': 'C'}
        self.make('root', 'CN=CRL Root')
        self.make('int-web', 'CN=CRL Issuer')
        self.make('server', 'CN=leaf.example')
        self.ca = self.work / 'intm-web-ca'

    def run_cmd(self, cmd, success=True, **env):
        r = subprocess.run(cmd, cwd=self.work, env=dict(self.env, **env), capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode == 0, success, r.stdout + r.stderr)
        return r

    def make(self, *args, success=True, **env):
        return self.run_cmd(['make', *args, 'KEY_ALG=EC'], success, **env)

    def wrapper(self, body):
        p = self.work / 'probe-openssl'
        p.write_text('#!/bin/bash\n' + body + '\nexec ' + shlex.quote(self.backend) + ' "$@"\n')
        p.chmod(0o700)
        return str(p)

    def verify(self, success=True, mode='normal', **env):
        return self.make('verify', 'KIND=web', 'CN=leaf.example', 'VERIFY_CRL=1', 'VERIFY_MODE=' + mode, success=success, **env)

    def crls(self):
        self.make('crl-root')
        self.make('crl', 'KIND=web')

    def test_strict_coverage(self):
        self.verify(False)
        self.make('crl-root')
        self.verify(False, mode='info')  # Missing required coverage is an input error.
        root = self.work / 'root/crl/ca.crl.pem'
        saved = root.read_bytes(); root.unlink()
        self.make('crl', 'KIND=web')
        self.verify(False, mode='tolerate_revoked')
        root.write_bytes(saved)
        self.assertIn('VERIFY STATUS: OK', self.verify().stdout)
        self.make('revoke', 'KIND=web', 'CN=leaf.example')
        self.assertIn('VERIFY STATUS: REVOKED', self.verify(False).stdout)
        self.verify(mode='tolerate_revoked')
        self.verify(mode='info')
        self.make('revoke-intermediate', 'KIND=web')
        self.assertIn('VERIFY STATUS: REVOKED', self.verify(mode='info').stdout)

    def test_root_revoked_display_crl_states(self):
        self.make('crl-root')
        crl = self.work / 'root/crl/ca.crl.pem'
        valid = crl.read_bytes()
        commands = [['make', 'crl-root-revoked', 'KIND=web'],
                    ['bash', 'bin/crl.sh', 'root-revoked']]
        for state in ['empty', 'missing', 'malformed', 'revoked']:
            if state == 'missing':
                crl.unlink()
            elif state == 'malformed':
                crl.write_text('invalid CRL\n')
            elif state == 'revoked':
                crl.write_bytes(valid)
                self.make('revoke-intermediate', 'KIND=web')
            for command in commands:
                with self.subTest(state=state, command=command):
                    before = snapshot(self.work)
                    result = self.run_cmd(command, state in ['empty', 'revoked'], KIND='web')
                    self.assertEqual(before, snapshot(self.work))
                    if state == 'revoked':
                        self.assertIn('Serial Number:', result.stdout)
                    else:
                        self.assertNotIn('Serial Number:', result.stdout)
                    if state in ['missing', 'malformed']:
                        self.assertTrue(result.stderr)
                        self.assertNotIn('Local state durably synchronized', result.stderr)

    def test_root_revoked_display_preserves_backend_failure(self):
        self.make('crl-root')
        wrapper = self.wrapper('if [[ "$1" == crl && " $* " == *" -text "* ]]; then printf "Revoked Certificates:\\n    Serial Number: 1000\\n"; exit 9; fi')
        for command in [['make', 'crl-root-revoked', 'KIND=web'],
                        ['bash', 'bin/crl.sh', 'root-revoked']]:
            with self.subTest(command=command):
                before = snapshot(self.work)
                result = self.run_cmd(command, False, KIND='web', OPENSSL=wrapper)
                self.assertEqual(before, snapshot(self.work))
                self.assertIn('Serial Number:', result.stdout)
                if command[0] == 'bash':
                    self.assertEqual(result.returncode, 9)

    def test_invalid_crls_never_tolerated(self):
        self.crls()
        crl = self.ca / 'crl/ca.crl.pem'
        valid = crl.read_bytes()
        crl.chmod(0o600)  # Corrupt only this disposable read-only fixture.
        crl.write_bytes((self.work / 'root/crl/ca.crl.pem').read_bytes())
        self.verify(False, mode='info')
        crl.write_bytes(valid)
        self.run_cmd([self.backend, 'crl', '-in', str(crl), '-badsig', '-out', 'bad.crl'])
        crl.write_bytes((self.work / 'bad.crl').read_bytes())
        self.verify(False, mode='tolerate_revoked')
        for start, end in [('20000101000000Z', '20000102000000Z'), ('20990101000000Z', '20990102000000Z')]:
            self.run_cmd([self.backend, 'ca', '-batch', '-config', str(self.ca / 'openssl.cnf'), '-gencrl', '-crl_lastupdate', start, '-crl_nextupdate', end, '-out', str(crl)])
            self.verify(False, mode='info')
        crl.write_text('malformed\n')
        self.verify(False)

    def test_backend_status_overrides_misleading_output(self):
        self.crls()
        wrapper = self.wrapper('if [[ "$1" == verify && " $* " == *" -verbose "* ]]; then printf "%s: OK\\n" "${!#}"; exit 9; fi')
        r = self.make('verify', 'KIND=web', 'CN=leaf.example', success=False, OPENSSL=wrapper)
        self.assertIn('VERIFY STATUS: ERROR', r.stdout)
        self.make('verify', 'KIND=web', 'CN=leaf.example', 'VERIFY_MODE=tolerate_revoked', success=False, OPENSSL=wrapper)
        self.make('verify', 'KIND=web', 'CN=leaf.example', 'VERIFY_MODE=info', OPENSSL=wrapper)
        path = self.ca / 'certs/certificate revoked [.*].pem'
        shutil.copyfile(self.ca / 'certs/leaf.example.cert.pem', path)
        self.make('verify', 'KIND=web', 'FILE=' + str(path), success=False, OPENSSL=wrapper)
        path.write_text('not a certificate')
        self.make('verify', 'KIND=web', 'FILE=' + str(path), success=False)

    def test_expired_chain_failure_is_not_tolerated(self):
        self.crls()
        self.run_cmd([self.backend, 'ca', '-batch', '-config', str(self.ca / 'openssl.cnf'),
                      '-in', str(self.ca / 'csr/leaf.example.csr.pem'), '-subj', '/CN=expired.example',
                      '-extensions', 'server_ec', '-startdate', '20000101000000Z', '-enddate', '20010101000000Z',
                      '-out', str(self.ca / 'certs/expired.example.cert.pem')])
        for mode, success in [('normal', False), ('tolerate_revoked', False), ('info', True)]:
            r = self.make('verify', 'KIND=web', 'CN=expired.example', 'VERIFY_MODE=' + mode, 'VERIFY_CRL=1', success=success)
            self.assertIn('VERIFY STATUS: ERROR', r.stdout)

    def test_dry_runs_leave_no_lock_or_state(self):
        self.crls()
        shutil.rmtree(self.work / '.locks')
        (self.work / 'batch.tsv').write_text('1000\t2030-01-01T00:00:00Z\tplan.example\t\n')
        before = snapshot(self.work)
        self.make('revoke', 'KIND=web', 'CN=leaf.example', 'DRY_RUN=1')
        self.make('revoke-intermediate', 'KIND=web', 'DRY_RUN=1')
        self.make('revoke-intm-and-leafs', 'KIND=web', 'DRY_RUN=1')
        self.make('reissue-leafs-web', 'REISSUE_MODE=cn-only', 'INPUT=batch.tsv', 'DRY_RUN=1')
        self.assertEqual(before, snapshot(self.work))
        self.assertFalse((self.work / '.locks').exists())

    def test_idempotence_refresh_and_invalid_release(self):
        self.crls()
        for target in [('revoke', 'KIND=web', 'CN=leaf.example'), ('revoke-intermediate', 'KIND=web'), ('revoke-intm-and-leafs', 'KIND=web')]:
            before = snapshot(self.work)
            self.make(*target, 'REASON=removeFromCRL', success=False)
            self.make(*target, 'REASON=privilegeWithdrawn', 'MAP_PRIV_WITHDRAWN_TO=removeFromCRL', success=False)
            self.assertEqual(before, snapshot(self.work))
        self.make('revoke', 'KIND=web', 'CN=leaf.example', 'CRL_UPDATE=0')
        before = snapshot(self.ca)
        self.make('revoke', 'KIND=web', 'CN=leaf.example', 'CRL_UPDATE=0')
        self.assertEqual(before, snapshot(self.ca))
        counter = (self.ca / 'crlnumber').read_text()
        self.make('revoke', 'KIND=web', 'CN=leaf.example', 'CRL_UPDATE=1')
        self.assertNotEqual(counter, (self.ca / 'crlnumber').read_text())
        self.make('revoke-intermediate', 'KIND=web', 'CRL_UPDATE=0')
        before = snapshot(self.work)
        self.make('revoke-intermediate', 'KIND=web', 'CRL_UPDATE=0')
        self.assertEqual(before, snapshot(self.work))
        self.make('revoke-intm-and-leafs', 'KIND=web', 'LEAF_STATUSES=R', 'CRL_UPDATE=1')

    def test_failed_generation_preserves_installed_crls(self):
        self.crls()
        self.run_cmd(['bash', 'bin/intm-publish-final-crl.sh'], KIND='web', ALLOW_REMAINING_LEAFS='1')
        self.assertTrue((self.ca / 'crl/ca.crl.pem').is_symlink())
        self.verify()  # The normal final-CRL path also installs a valid list.
        old = (self.ca / 'crl/ca.crl.pem').read_bytes()
        for mode in ['exit 17', 'for ((i=1;i<=$#;i++)); do if [[ "${!i}" == -out ]]; then j=$((i+1)); echo junk > "${!j}"; fi; done; exit 0']:
            wrapper = self.wrapper('if [[ " $* " == *" -gencrl "* ]]; then ' + mode + '; fi')
            self.make('crl', 'KIND=web', success=False, OPENSSL=wrapper)
            self.assertEqual(old, (self.ca / 'crl/ca.crl.pem').read_bytes())
            self.assertEqual(list((self.ca / 'crl').glob('.crl.*')), [])
            self.make('server', 'CN=blocked.example', 'REFRESH_CRL_BEFORE_ISSUE=1', success=False, OPENSSL=wrapper)
            self.assertFalse((self.ca / 'certs/blocked.example.cert.pem').exists())
            self.assertEqual(old, (self.ca / 'crl/ca.crl.pem').read_bytes())
            self.run_cmd(['bash', 'bin/intm-publish-final-crl.sh'], False, KIND='web', ALLOW_REMAINING_LEAFS='1', OPENSSL=wrapper)
            self.assertEqual(old, (self.ca / 'crl/ca.crl.pem').read_bytes())
            self.assertEqual(list((self.ca / 'crl').glob('.crl.*')), [])

    def test_committed_revocation_then_crl_failure(self):
        self.crls()
        old = (self.ca / 'crl/ca.crl.pem').read_bytes()
        wrapper = self.wrapper('if [[ " $* " == *" -gencrl "* ]]; then exit 17; fi')
        r = self.make('revoke', 'KIND=web', 'CN=leaf.example', success=False, OPENSSL=wrapper)
        self.assertIn('Revocation is committed', r.stderr)
        self.assertTrue((self.ca / 'index.txt').read_text().startswith('R\t'))
        self.assertEqual(old, (self.ca / 'crl/ca.crl.pem').read_bytes())
        self.make('revoke', 'KIND=web', 'CN=leaf.example')
        self.assertIn('VERIFY STATUS: REVOKED', self.verify(mode='info').stdout)

    def test_updatedb_failure_aborts_issuance(self):
        wrapper = self.wrapper('if [[ " $* " == *" -updatedb "* ]]; then exit 18; fi')
        before = (self.ca / 'index.txt').read_bytes(), (self.ca / 'serial').read_bytes()
        self.make('server', 'CN=not-issued.example', success=False, OPENSSL=wrapper)
        self.assertEqual(before, ((self.ca / 'index.txt').read_bytes(), (self.ca / 'serial').read_bytes()))
        self.assertFalse((self.ca / 'certs/not-issued.example.cert.pem').exists())

    def statuses(self):
        rows = (self.work / 'root/index.txt').read_text().splitlines()
        return {row.split('\t')[3]: row.split('\t')[0] for row in rows}

    def root_crl_serials(self):
        text = self.run_cmd([self.backend, 'crl', '-in', 'root/crl/ca.crl.pem', '-noout', '-text']).stdout
        return [line.split(':')[1].strip() for line in text.splitlines() if 'Serial Number:' in line]

    def public(self, path):
        return self.run_cmd([self.backend, 'x509', '-in', str(path), '-noout', '-pubkey']).stdout

    def test_compromised_leaf_key_is_never_reused_silently(self):
        # An ordinary revocation keeps the documented key reuse.
        old = self.public(self.ca / 'newcerts/1000.pem')
        self.make('revoke', 'KIND=web', 'CN=leaf.example', 'REASON=superseded')
        self.make('server', 'CN=leaf.example')
        self.assertEqual(old, self.public(self.ca / 'newcerts/1001.pem'))
        self.make('revoke', 'KIND=web', 'CN=leaf.example', 'REASON=keyCompromise')
        before = snapshot(self.ca)
        r = self.make('server', 'CN=leaf.example', success=False)
        self.assertIn('FORCE_NEW_KEY=1', r.stderr)
        self.assertIn('serial=1001', r.stderr)
        self.assertEqual(before, snapshot(self.ca))
        # Rotation preserves the canonical key, which therefore stays refused.
        self.make('server', 'CN=leaf.example', 'FORCE_NEW_KEY=rotate')
        self.make('server', 'CN=leaf.example', 'ALLOW_DUPLICATE_CN=1', success=False)
        self.make('server', 'CN=leaf.example', 'ALLOW_DUPLICATE_CN=1', 'FORCE_NEW_KEY=1')
        for serial in ('1002', '1003'):
            self.assertNotEqual(old, self.public(self.ca / ('newcerts/' + serial + '.pem')))
        # The replacement key is clean, and other names are unaffected.
        self.make('server', 'CN=leaf.example', 'ALLOW_DUPLICATE_CN=1')
        self.assertEqual(self.public(self.ca / 'newcerts/1003.pem'), self.public(self.ca / 'newcerts/1004.pem'))
        self.make('server', 'CN=other.example')

    def test_decimal_lookalike_serials_stay_distinct_for_leaves(self):
        # AWK reads both 1000 and 10E2 as one thousand unless text is forced.
        (self.ca / 'serial').write_text('10E2\n')
        self.make('server', 'CN=lookalike.example')
        def rows():
            lines = (self.ca / 'index.txt').read_text().splitlines()
            return {f[3]: (f[0], f[4]) for f in (line.split('\t') for line in lines)}
        self.assertEqual(rows(), {'1000': ('V', 'newcerts/1000.pem'), '10E2': ('V', 'newcerts/10E2.pem')})
        initial = (self.ca / 'index.txt').read_text()
        for order in (('10E2', '1000'), ('1000', '10E2')):
            with self.subTest(order=order):
                (self.ca / 'index.txt').write_text(initial)
                self.make('revoke', 'KIND=web', 'SERIAL=' + order[0], 'REASON=keyCompromise')
                self.assertEqual(rows()[order[0]], ('R', 'unknown'))
                self.assertEqual(rows()[order[1]], ('V', 'newcerts/' + order[1] + '.pem'))
                r = self.make('revoke', 'KIND=web', 'SERIAL=' + order[1], 'REASON=keyCompromise')
                self.assertNotIn('already revoked', r.stdout + r.stderr)
                self.assertEqual({status for status, _ in rows().values()}, {'R'})
                crl = self.run_cmd([self.backend, 'crl', '-in', str(self.ca / 'crl/ca.crl.pem'), '-noout', '-text']).stdout
                self.assertEqual({line.split(':')[1].strip() for line in crl.splitlines() if 'Serial Number:' in line},
                                 {'1000', '10E2'})
        # Bulk revocation checks each committed row the same way.
        (self.ca / 'index.txt').write_text(initial)
        r = self.make('revoke-intm-and-leafs', 'KIND=web')
        self.assertIn('completed=2', r.stdout + r.stderr)
        self.assertEqual({status for status, _ in rows().values()}, {'R'})

    def test_decimal_lookalike_serials_stay_distinct_for_intermediates(self):
        (self.work / 'root/serial').write_text('10E2\n')
        self.make('int-auth', 'CN=Lookalike CA')
        self.make('revoke-intermediate', 'KIND=web', 'REASON=superseded')
        self.assertEqual(self.statuses(), {'1000': 'R', '10E2': 'V'})
        # The other intermediate still issues, until its own row is revoked.
        self.make('user', 'CN=alice@example.test', 'SAN_EMAIL=alice@example.test')
        self.make('revoke-intermediate', 'KIND=auth', 'REASON=superseded')
        self.assertEqual(self.statuses(), {'1000': 'R', '10E2': 'R'})
        (self.work / 'intm-auth-ca/.disabled').unlink()
        r = self.make('user', 'CN=bob@example.test', 'SAN_EMAIL=bob@example.test', success=False)
        self.assertIn('is revoked in root', r.stderr)

    def test_missing_evidence_of_compromised_leaf_fails_closed(self):
        self.make('revoke', 'KIND=web', 'CN=leaf.example', 'REASON=keyCompromise')
        (self.ca / 'newcerts/1000.pem').unlink()
        before = snapshot(self.ca)
        r = self.make('server', 'CN=leaf.example', success=False)
        self.assertIn('Cannot compare', r.stderr)
        self.assertEqual(before, snapshot(self.ca))
        self.make('server', 'CN=leaf.example', 'FORCE_NEW_KEY=1')

    def test_intermediate_compromise_revokes_every_certificate_of_the_key(self):
        self.make('int-auth', 'CN=Unrelated CA')
        self.make('int-web', 'CN=CRL Issuer', 'FORCE_REISSUE=1')
        self.assertEqual(self.public(self.work / 'root/newcerts/1000.pem'), self.public(self.work / 'root/newcerts/1002.pem'))
        before = snapshot(self.work)
        for target in ('revoke-intermediate', 'revoke-intm-and-leafs'):
            r = self.make(target, 'KIND=web', 'REASON=keyCompromise', 'DRY_RUN=1')
            self.assertIn('[SAME-KEY] serial=1000 status=planned', r.stdout)
            self.assertNotIn('serial=1001', r.stdout)
            r = self.make(target, 'KIND=web', 'REASON=superseded', 'DRY_RUN=1')
            self.assertNotIn('SAME-KEY', r.stdout)
        self.assertEqual(before, snapshot(self.work))
        r = self.make('revoke-intermediate', 'KIND=web', 'REASON=keyCompromise')
        self.assertIn('[SAME-KEY] serial=1000 status=completed', r.stdout)
        self.assertEqual(self.statuses(), {'1000': 'R', '1001': 'V', '1002': 'R'})
        self.assertEqual(self.root_crl_serials(), ['1000', '1002'])
        self.assertTrue((self.ca / '.disabled').exists())
        # A completed response is idempotent.
        index = (self.work / 'root/index.txt').read_bytes()
        self.make('revoke-intermediate', 'KIND=web', 'REASON=keyCompromise')
        self.assertEqual(index, (self.work / 'root/index.txt').read_bytes())

    def test_ordinary_intermediate_revocation_then_compromise_completes_siblings(self):
        self.make('int-web', 'CN=CRL Issuer', 'FORCE_REISSUE=1')
        self.make('revoke-intermediate', 'KIND=web', 'REASON=superseded')
        self.assertEqual(self.statuses(), {'1000': 'V', '1001': 'R'})
        self.make('revoke-intm-and-leafs', 'KIND=web', 'REASON=keyCompromise')
        self.assertEqual(self.statuses(), {'1000': 'R', '1001': 'R'})
        self.assertTrue((self.ca / 'index.txt').read_text().startswith('R\t'))

    def test_previous_intermediate_is_selected_by_serial(self):
        self.make('int-auth', 'CN=Unrelated CA')
        self.make('int-web', 'CN=CRL Issuer', 'ROTATE_KEY=1')
        before = snapshot(self.work)
        for serial in ('1001', '9999', 'zz'):  # Other authority, unknown, malformed.
            self.make('revoke-intermediate', 'KIND=web', 'SERIAL=' + serial, success=False)
        self.make('revoke-intm-and-leafs', 'KIND=web', 'SERIAL=1000', success=False)
        self.assertEqual((self.work / 'root/index.txt').read_text().count('R\t'), 0)
        r = self.make('revoke-intermediate', 'KIND=web', 'SERIAL=1000', 'DRY_RUN=1')
        self.assertIn('serial=1000', r.stdout)
        self.assertNotIn('issuance would be disabled', r.stdout)
        # Failed admissions may touch only private recovery receipts.
        after = snapshot(self.work)
        self.assertEqual({k: v for k, v in before.items() if not k.startswith('.')},
                         {k: v for k, v in after.items() if not k.startswith('.')})
        self.make('revoke-intermediate', 'KIND=web', 'SERIAL=1000', 'REASON=keyCompromise')
        self.assertEqual(self.statuses(), {'1000': 'R', '1001': 'V', '1002': 'V'})
        self.assertFalse((self.ca / '.disabled').exists())
        self.make('server', 'CN=current.example')

    def test_serial_compromise_of_shared_key_disables_the_current_intermediate(self):
        self.make('int-web', 'CN=CRL Issuer', 'FORCE_REISSUE=1')
        self.make('revoke-intermediate', 'KIND=web', 'SERIAL=1000', 'REASON=keyCompromise')
        self.assertEqual(self.statuses(), {'1000': 'R', '1001': 'R'})
        self.assertTrue((self.ca / '.disabled').exists())
        self.make('server', 'CN=blocked.example', success=False)
        self.make('int-web', 'CN=CRL Issuer')
        self.assertNotEqual(self.public(self.work / 'root/newcerts/1001.pem'), self.public(self.ca / 'certs/ca.cert.pem'))

    def test_incomplete_compromise_response_is_reported(self):
        self.make('int-auth', 'CN=Unrelated CA')
        self.make('int-web', 'CN=CRL Issuer', 'FORCE_REISSUE=1')
        saved = self.work / 'root/newcerts/1001.pem'
        data = saved.read_bytes(); saved.unlink()
        r = self.make('revoke-intermediate', 'KIND=web', 'REASON=keyCompromise', success=False)
        self.assertIn('[SAME-KEY] serial=1001 status=unresolved', r.stderr)
        # Known certificates are still revoked, disabled and published.
        self.assertEqual(self.statuses(), {'1000': 'R', '1001': 'V', '1002': 'R'})
        self.assertEqual(self.root_crl_serials(), ['1000', '1002'])
        self.assertTrue((self.ca / '.disabled').exists())
        saved.write_bytes(data)
        self.make('revoke-intermediate', 'KIND=web', 'REASON=keyCompromise')


if __name__ == '__main__':
    unittest.main(verbosity=2)
