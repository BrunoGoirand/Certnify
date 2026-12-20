#!/usr/bin/env python3
"""Preserving migration regressions, exclusively in disposable workspaces."""
import os
import contextlib
import importlib.util
import io
import json
import shutil
import shlex
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path
from workspace import copy_sources, snapshot

SOURCE = Path(__file__).resolve().parent.parent


class Migration(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='certnify-stage9-')
        self.addCleanup(self.temp.cleanup)
        self.work = Path(self.temp.name) / 'work'
        copy_sources(SOURCE, self.work)
        self.backend = shutil.which(os.environ.get('OPENSSL', 'openssl'))
        self.env = dict(PATH=os.environ['PATH'], OPENSSL=self.backend, LC_ALL='C', KEY_ALG='EC')
        self.run_cmd(['make', 'root', 'CN=Migration Root'])
        self.run_cmd(['make', 'int-web', 'CN=Migration Web'])
        self.ca = self.work / 'intm-web-ca'

    def run_cmd(self, command, success=True, **env):
        r = subprocess.run(command, cwd=self.work, env=dict(self.env, **env),
                           capture_output=True, text=True, timeout=90)
        self.assertEqual(r.returncode == 0, success, r.stdout + r.stderr)
        return r

    def rollover(self, kind='web'):
        self.run_cmd(['make', 'rollover-' + kind, 'INT_CN=Replacement CA'])
        self.legacy = next(self.work.glob('intm-' + kind + '-ca-legacy-*'))
        self.run_cmd(['make', 'list-leafs-' + kind])
        return self.legacy

    def cert(self, path, *args):
        return self.run_cmd([self.backend, 'x509', '-in', str(path), '-noout', *args]).stdout

    def test_complete_subject_sans_curve_fresh_key_dry_run_and_retry(self):
        self.run_cmd(['make', 'server', 'CN=app.example', 'C=FR', 'O=Équipe / R&D',
                      'OU=Ops + QA', 'KEY_CURVE=secp384r1',
                      'SAN=DNS:app.example,DNS:www.example,IP:2001:db8::1,email:ops@example.test,URI:urn:example:service'])
        old = self.ca / 'newcerts/1000.pem'
        subject = self.cert(old, '-subject', '-nameopt', 'RFC2253')
        sans = self.cert(old, '-ext', 'subjectAltName')
        public = self.cert(old, '-pubkey')
        self.rollover()
        # Source private leaf keys are not necessary for migration.
        (self.legacy / 'private/app.example.key.pem').rename(self.work / 'saved-old-key.pem')
        before = snapshot(self.work)
        r = self.run_cmd(['make', 'reissue-leafs-web', 'DRY_RUN=1'])
        self.assertIn('status=planned', r.stdout)
        self.assertEqual(before, snapshot(self.work))
        r = self.run_cmd(['make', 'reissue-leafs-web'], SAN_DNS='wrong.example', KEY_ALG='RSA', O='Wrong org')
        self.assertIn('SANs come from the source certificate', r.stderr)
        self.assertNotIn('CN-only', r.stderr)
        new = self.ca / 'newcerts/1000.pem'
        self.assertEqual(subject, self.cert(new, '-subject', '-nameopt', 'RFC2253'))
        self.assertEqual(sans, self.cert(new, '-ext', 'subjectAltName'))
        self.assertNotEqual(public, self.cert(new, '-pubkey'))
        self.assertIn('secp384r1', self.cert(new, '-text'))
        before = snapshot(self.work)
        r = self.run_cmd(['make', 'reissue-leafs-web'])
        self.assertIn('already_completed=1', r.stdout)
        self.assertEqual(before, snapshot(self.work))

    def test_rsa_and_eddsa_profile_variants(self):
        self.run_cmd(['make', 'int-smime', 'CN=Mail CA'])
        self.run_cmd(['make', 'email', 'CN=encrypt@example.test', 'SMIME_MODE=encrypt', 'KEY_ALG=RSA', 'KEY_SIZE=2048'])
        self.run_cmd(['make', 'email', 'CN=sign@example.test', 'SMIME_MODE=sign', 'KEY_ALG=Ed25519'])
        old = self.work / 'intm-smime-ca'
        expected = {s: self.cert(old / ('newcerts/' + s + '.pem'), '-ext', 'keyUsage,extendedKeyUsage,subjectAltName') for s in ['1000', '1001']}
        self.rollover('smime')
        self.run_cmd(['make', 'reissue-leafs-smime'])
        for serial, profile in [('1000', 'smime_encrypt'), ('1001', 'smime_sign')]:
            cert = old / ('newcerts/' + serial + '.pem')
            self.assertEqual(expected[serial], self.cert(cert, '-ext', 'keyUsage,extendedKeyUsage,subjectAltName'))
            self.assertIn('EXT_SECTION=' + profile, (old / ('issuers/' + serial + '.policy')).read_text())
        self.assertIn('Public-Key: (2048 bit)', self.cert(old / 'newcerts/1000.pem', '-text'))
        self.assertIn('ED25519', self.cert(old / 'newcerts/1001.pem', '-text'))

    def test_mixed_batch_preserves_classical_and_post_quantum_algorithms(self):
        names = ['RSA', 'EC', 'Ed25519', 'ML-DSA-65', 'ML-DSA-44', 'SLH-DSA-SHA2-128F']
        for name in names:
            self.run_cmd(['make', 'server', 'CN=' + name.lower() + '.example', 'KEY_ALG=' + name, 'KEY_SIZE=2048'])
        fields = ('-ext', 'keyUsage,extendedKeyUsage,subjectAltName')
        serials = ['%04X' % (0x1000 + i) for i in range(len(names))]
        paths = [self.ca / ('newcerts/' + serial + '.pem') for serial in serials]
        def algorithm(path):
            return next(line.split(':')[1].strip() for line in self.cert(path, '-text').splitlines()
                        if 'Public Key Algorithm:' in line)
        old = [(algorithm(p), self.cert(p, *fields), self.cert(p, '-pubkey')) for p in paths]
        self.rollover()
        before = snapshot(self.work)
        # A backend without ML-DSA-65 must fail before the classical rows are issued.
        backend = self.work.parent / 'backend'
        backend.write_text('#!/bin/bash\nif [[ "$1" == genpkey && " $* " == *" ML-DSA-65 "* ]]; then exit 76; fi\n'
                           'exec ' + shlex.quote(self.backend) + ' "$@"\n')
        backend.chmod(0o700)
        result = self.run_cmd(['make', 'reissue-leafs-web'], False, OPENSSL=str(backend))
        self.assertIn('cannot generate and sign with ML-DSA-65', result.stderr)
        self.assertEqual(before, snapshot(self.work))
        result = self.run_cmd(['make', 'reissue-leafs-web', 'DRY_RUN=1'])
        self.assertEqual(result.stdout.count('status=planned'), len(names))
        self.assertEqual(before, snapshot(self.work))
        self.run_cmd(['make', 'reissue-leafs-web'])
        # Reissuance order is the inventory's, so compare by subject.
        new = {self.cert(p, '-subject'): p for p in (self.ca / 'newcerts').glob('*.pem')}
        self.assertEqual(len(new), len(names))
        for serial, (alg, extensions, public) in zip(serials, old):
            path = new[self.cert(self.legacy / ('newcerts/' + serial + '.pem'), '-subject')]
            self.assertEqual(algorithm(path), alg)
            self.assertEqual(self.cert(path, *fields), extensions)
            self.assertNotEqual(self.cert(path, '-pubkey'), public)

    def test_decimal_lookalike_serials_migrate_separately(self):
        self.run_cmd(['make', 'server', 'CN=first.example', 'DAYS=200'])
        (self.ca / 'serial').write_text('10E2\n')
        self.run_cmd(['make', 'server', 'CN=second.example', 'DAYS=300'])
        self.rollover()
        r = self.run_cmd(['make', 'reissue-leafs-web'])
        for serial in ('1000', '10E2'):
            self.assertIn('serial=' + serial + ' status=completed', r.stdout)

    def test_missing_metadata_stale_inventory_and_policy_drift_fail_without_mutation(self):
        self.run_cmd(['make', 'server', 'CN=first.example'])
        self.run_cmd(['make', 'server', 'CN=second.example'])
        self.rollover()
        policy = self.legacy / 'issuers/1001.policy'
        policy.rename(policy.with_suffix('.saved'))
        before = snapshot(self.work)
        r = self.run_cmd(['make', 'reissue-leafs-web'], False)
        self.assertIn('Missing original profile record', r.stderr)
        self.assertEqual(before, snapshot(self.work))
        policy.with_suffix('.saved').rename(policy)
        config = self.ca / 'openssl.cnf'
        original = config.read_text()
        config.chmod(0o600)
        # Fragment spacing is intentionally handled independently of production parser.
        import re
        config.write_text(re.sub(r'extendedKeyUsage\s*=\s*serverAuth', 'extendedKeyUsage = clientAuth', original))
        before = snapshot(self.work)
        r = self.run_cmd(['make', 'reissue-leafs-web'], False)
        self.assertIn('would change SANs/profile', r.stderr)
        self.assertEqual(before, snapshot(self.work))
        config.write_text(original)
        backend = self.work / 'failing-asn1.sh'
        backend.write_text('#!/bin/bash\nfor arg; do [[ "$arg" != -strparse ]] || exit 55; done\nexec ' +
                           shlex.quote(self.backend) + ' "$@"\n')
        backend.chmod(0o700)
        before = snapshot(self.work)
        r = self.run_cmd(['make', 'reissue-leafs-web', 'DRY_RUN=1'], False, OPENSSL=str(backend))
        self.assertIn('Cannot decode original subject', r.stderr)
        self.assertEqual(before, snapshot(self.work))
        backend.write_text('#!/bin/bash\nfor arg; do [[ "$arg" != -x509toreq ]] || exit 56; done\nexec ' +
                           shlex.quote(self.backend) + ' "$@"\n')
        before = snapshot(self.work)
        r = self.run_cmd(['make', 'reissue-leafs-web', 'DRY_RUN=1'], False, OPENSSL=str(backend))
        self.assertIn('migration requires certificate-to-CSR subjectAltName copying', r.stderr)
        self.assertNotIn('requires OpenSSL 3.x', r.stderr)
        self.assertEqual(before, snapshot(self.work))
        inventory = next((self.work / 'out').glob('web-leafs-*.tsv'))
        inventory.write_text(inventory.read_text().replace('first.example', 'wrong.example'))
        before = snapshot(self.work)
        self.run_cmd(['make', 'reissue-leafs-web', 'DRY_RUN=1'], False)
        self.assertEqual(before, snapshot(self.work))

    def test_custom_profile_critical_san_and_extended_subject(self):
        profile = """
[ migration_profile ]
basicConstraints = critical, CA:false
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid,issuer
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = critical,DNS:custom.example
"""
        config = self.ca / 'openssl.cnf'
        config.chmod(0o600)
        config.write_text(config.read_text().replace('[ req_distinguished_name ]',
            '[ req_distinguished_name ]\nST = Île-de-France\nL = Paris\n0.OU = First\n1.OU = Second') + profile)
        self.run_cmd(['make', 'server', 'CN=Équipe / app', 'SAN_DNS=custom.example',
                      'PROFILE=migration_profile', 'KEY_CURVE=secp521r1'])
        old = self.ca / 'newcerts/1000.pem'
        subject = self.cert(old, '-subject', '-nameopt', 'RFC2253')
        self.assertIn('ST=', subject)
        self.assertEqual(subject.count('OU='), 2)
        self.assertIn('critical', self.cert(old, '-ext', 'subjectAltName'))
        self.rollover()
        before = snapshot(self.work)
        self.run_cmd(['make', 'reissue-leafs-web'], False)
        self.assertEqual(before, snapshot(self.work))
        config.chmod(0o600)
        config.write_text(config.read_text() + profile)
        self.run_cmd(['make', 'reissue-leafs-web'])
        new = self.ca / 'newcerts/1000.pem'
        self.assertEqual(subject, self.cert(new, '-subject', '-nameopt', 'RFC2253'))
        self.assertIn('critical', self.cert(new, '-ext', 'subjectAltName'))
        self.assertIn('secp521r1', self.cert(new, '-text'))

    def test_absent_san_stays_absent_and_legacy_mode_is_explicit(self):
        self.run_cmd(['make', 'int-code', 'CN=Code CA'])
        self.run_cmd(['make', 'code', 'CN=Release Team', 'KEY_ALG=Ed448'])
        self.rollover('code')
        self.run_cmd(['make', 'reissue-leafs-code'])
        self.assertNotIn('Subject Alternative Name', self.cert(self.work / 'intm-code-ca/newcerts/1000.pem', '-text'))
        (self.work / 'manual.tsv').write_text('1000\t2030-01-01T00:00:00Z\tmanual.example\tunknown\n')
        self.run_cmd(['make', 'reissue-leafs-web', 'INPUT=manual.tsv'], False)
        r = self.run_cmd(['make', 'reissue-leafs-web', 'INPUT=manual.tsv', 'REISSUE_MODE=cn-only'])
        self.assertIn('CN-only', r.stderr)


class BackendTools(unittest.TestCase):
    """Tool orchestration with mocked crypto work; real backends run separately."""

    def load_tool(self, name):
        spec = importlib.util.spec_from_file_location(name, SOURCE / 'test' / (name + '.py'))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    def test_matrix_selection_and_migration_failure_status(self):
        matrix = self.load_tool('openssl-matrix')
        for version, classical, pqc, fail in [('3.5.9', 7, True, False), ('4.1.0', 7, True, False),
                                              ('3.0.18', 7, False, False), ('1.1.1w', 6, False, False),
                                              ('4.1.0', 7, True, True)]:
            with self.subTest(version=version, fail=fail):
                def run(command, **kwargs):
                    return mock.Mock(returncode=int(not pqc and 'genpkey' in command))

                def process(command, **kwargs):
                    result = mock.MagicMock()
                    result.__enter__.return_value = result
                    result.returncode = int(fail and command[-1] == matrix.MIGRATION[1])
                    result.communicate.return_value = ('', '')
                    return result

                output = io.StringIO()
                # /bin/sh supplies only a real path/hash for the CLI identity
                # plumbing; all backend and test-process execution is mocked.
                with mock.patch.object(sys, 'argv', ['matrix', '--backend', '/bin/sh']), \
                     mock.patch.object(matrix.subprocess, 'check_output', return_value='OpenSSL ' + version), \
                     mock.patch.object(matrix.platform, 'platform', return_value='test-platform'), \
                     mock.patch.object(matrix.subprocess, 'run', side_effect=run), \
                     mock.patch.object(matrix.subprocess, 'Popen', side_effect=process), \
                     contextlib.redirect_stdout(output):
                    status = matrix.main()
                records = [json.loads(line) for line in output.getvalue().splitlines()]
                tests = [row for row in records if row['type'] == 'test']
                skipped = [row for row in records if row['type'] == 'not_applicable']
                groups = [row['group'] for row in tests]
                self.assertEqual([groups.count(g) for g in ('classical', 'default', 'optional')],
                                 [classical, int(pqc), 3 * int(pqc)])
                self.assertEqual(len(skipped), int(version == '1.1.1w') + 4 * int(not pqc))
                self.assertEqual([row['available'] for row in records if row['type'] == 'capability'], [pqc] * 4)
                migration = [row for row in tests if row['test'] == list(matrix.MIGRATION)]
                self.assertEqual([row['passed'] for row in migration], [not fail] * (classical - 6))
                self.assertEqual(status, int(fail))
                self.assertEqual(records[-1]['passed'], not fail)
                self.assertEqual(records[-1]['failures'], int(fail))

    def test_benchmark_admission_selection_and_sample_failure(self):
        benchmark = self.load_tool('benchmark-durability')
        for version, admitted, sample_failure in [('3.5.9', True, False),
                ('4.1.0', True, False), ('1.1.1w', True, False),
                ('4.2.0', False, False), ('4.1.0-beta1', False, False),
                ('4.1.0', False, False), ('4.1.0', True, True)]:
            with self.subTest(version=version, admitted=admitted, failure=sample_failure):
                with mock.patch.object(sys, 'argv', ['benchmark', '--rows', '1', '--history-files', '0', '--repeat', '1']), \
                     mock.patch.object(benchmark.shutil, 'which', return_value='/bin/sh'), \
                     mock.patch.object(benchmark.platform, 'platform', return_value='test-platform'), \
                     mock.patch.object(benchmark.subprocess, 'check_output', side_effect=[sys.executable, 'OpenSSL ' + version]), \
                     mock.patch.object(benchmark.subprocess, 'run', return_value=mock.Mock(returncode=0 if admitted else 1)) as admission, \
                     mock.patch.object(benchmark, 'sample', return_value={'rows': 1}) as sample, \
                     contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    if not admitted or version == '1.1.1w':
                        with self.assertRaises(SystemExit) as error:
                            benchmark.main()
                        self.assertEqual(error.exception.code, 2)
                        sample.assert_not_called()
                    elif sample_failure:
                        sample.side_effect = RuntimeError('Fixture command failed')
                        with self.assertRaisesRegex(RuntimeError, 'Fixture command failed'):
                            benchmark.main()
                    else:
                        benchmark.main()
                        sample.assert_called_once()
                    admission.assert_called_once()
                    self.assertEqual(admission.call_args[0][0],
                                     ['/bin/bash', '-c', 'source bin/pki-env.sh'])

    def test_benchmark_invalid_arguments_never_probe_or_sample(self):
        benchmark = self.load_tool('benchmark-durability')
        for arguments in [['--repeat', '0'], ['--rows', '0'],
                          ['--history-files', '-1'], ['--record-bytes', '0']]:
            with self.subTest(arguments=arguments):
                with mock.patch.object(sys, 'argv', ['benchmark'] + arguments), \
                     mock.patch.object(benchmark.subprocess, 'check_output') as probe, \
                     mock.patch.object(benchmark, 'sample') as sample, \
                     contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as error:
                        benchmark.main()
                    self.assertEqual(error.exception.code, 2)
                    probe.assert_not_called()
                    sample.assert_not_called()


if __name__ == '__main__':
    unittest.main()
