#!/usr/bin/env python3
"""Release integration tests use manifest-only sources and local bare remotes."""
import json
import os
from pathlib import Path
import pty
import select
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from workspace import copy_sources

SOURCE = Path(__file__).resolve().parents[1]


class Release(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='certnify-release-')
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name).resolve()
        self.root = base / 'engine'
        self.remote = base / 'remote.git'
        copy_sources(SOURCE, self.root)
        self.env = {'PATH': os.environ['PATH'], 'GIT_CONFIG_GLOBAL': os.devnull,
                    'GIT_CONFIG_NOSYSTEM': '1', 'GIT_TERMINAL_PROMPT': '0'}
        self.git('init', '--quiet')
        self.git('config', 'user.name', 'Fixture')
        self.git('config', 'user.email', 'fixture@example.test')
        self.git('config', 'commit.gpgsign', 'false')
        self.git('config', 'tag.gpgsign', 'false')
        (self.root / 'VERSION').write_text('2.7.9\n')
        self.git('add', '.')
        self.git('commit', '-qm', 'Fixture')
        self.git('init', '--bare', '--quiet', str(self.remote))
        self.git('remote', 'add', 'origin', str(self.remote))
        self.head = self.git('rev-parse', 'HEAD')

    def git(self, *args):
        return subprocess.check_output(['git', '-C', str(self.root), *args],
                                       env=self.env, text=True).strip()

    def run_release(self, *args):
        return subprocess.run([sys.executable, '-B', 'tools/release.py', *args],
                              cwd=self.root, env=self.env, capture_output=True, text=True)

    def ssh(self, body):
        """Local stand-in for ssh: no network; "$command" is the remote command."""
        script = Path(self.tmp.name) / 'ssh'
        script.write_text('#!/bin/bash\nfor command in "$@"; do :; done\n' + body + '\neval "$command"\n')
        script.chmod(0o700)
        self.env.update(GIT_SSH_COMMAND=str(script), GIT_SSH_VARIANT='simple')

    def assert_stopped(self, pidfile):
        pid = int(pidfile.read_text())
        for _ in range(50):
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            time.sleep(0.1)
        os.kill(pid, signal.SIGKILL)
        self.fail('A transport descendant survived')

    def test_credentials_never_reach_either_stream(self):
        self.ssh('')
        cases = [('ssh://user:fixture-word@host.example' + str(self.remote), 0),
                 ('https://user:fixture-word@127.0.0.1:1/org/repo.git?key=fixture-word#fixture-word', 1),
                 ('https://user:part/fixture-word@127.0.0.1:1/org/repo.git', 1)]
        for url, status in cases:
            with self.subTest(url=url):
                self.git('remote', 'set-url', 'origin', url)
                result = self.run_release('patch', '--dry-run')
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertNotIn('fixture-word', result.stdout + result.stderr)
                if status == 0:
                    self.assertEqual(json.loads(result.stdout)['destination'],
                                     'ssh://***@host.example' + str(self.remote))
        self.git('remote', 'set-url', 'origin', cases[0][0])
        result = self.run_release('patch')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('fixture-word', result.stdout + result.stderr)

    def test_blocked_preview_is_bounded_and_releases_lock(self):
        pidfile = Path(self.tmp.name) / 'pid'
        self.ssh('sleep 300 & echo $! > "%s"; wait' % pidfile)
        self.git('remote', 'set-url', 'origin', 'ssh://host.example' + str(self.remote))
        started = time.monotonic()
        result = self.run_release('patch', '--dry-run', '--timeout', '2')
        self.assertLess(time.monotonic() - started, 30)
        self.assertEqual(result.returncode, 1)
        self.assertIn('git ls-remote exceeded 2 seconds', result.stderr)
        self.assertNotIn('UNCERTAIN', result.stderr)
        self.assert_stopped(pidfile)
        self.assertFalse((self.root / '.release.lock').exists())
        self.assertEqual(self.git('rev-parse', 'HEAD'), self.head)

    def test_blocked_push_reports_uncertain_remote(self):
        pidfile = Path(self.tmp.name) / 'pid'
        # The push takes effect, but its acknowledgement never comes back.
        self.ssh('if [[ "$command" == *receive-pack* ]]; then eval "$command"; '
                 'sleep 300 & echo $! > "%s"; wait; fi' % pidfile)
        self.git('remote', 'set-url', 'origin', 'ssh://host.example' + str(self.remote))
        result = self.run_release('patch', '--timeout', '5')
        self.assertEqual(result.returncode, 1)
        self.assertIn('git push exceeded 5 seconds', result.stderr)
        self.assertIn('remote state is UNCERTAIN', result.stderr)
        self.assertIn('No automatic rollback', result.stderr)
        self.assertNotIn('Published', result.stdout)
        self.assert_stopped(pidfile)
        self.assertFalse((self.root / '.release.lock').exists())
        local = self.git('rev-parse', 'refs/tags/v2.7.10')
        self.assertIn(local, result.stderr)
        self.assertIn(local, self.git('ls-remote', '--tags', str(self.remote)))

    def test_transport_can_still_prompt_on_the_terminal(self):
        self.ssh('read -r answer < /dev/tty; [[ "$answer" == yes ]] || exit 9')
        self.git('remote', 'set-url', 'origin', 'ssh://host.example' + str(self.remote))
        pid, terminal = pty.fork()
        if pid == 0:
            try:
                os.chdir(str(self.root))
                os.execve(sys.executable, [sys.executable, '-B', 'tools/release.py', 'patch',
                                           '--dry-run', '--timeout', '20'], self.env)
            finally:
                os._exit(127)
        os.write(terminal, b'yes\n')
        shown = b''
        deadline = time.monotonic() + 40
        while time.monotonic() < deadline:
            if select.select([terminal], [], [], 0.5)[0]:
                try:
                    block = os.read(terminal, 4096)
                except OSError:
                    break
                if not block:
                    break
                shown += block
        _, status = os.waitpid(pid, 0)
        os.close(terminal)
        self.assertEqual(status, 0, shown)
        self.assertIn(b'"new": "2.7.10"', shown)

    def test_preview_and_all_levels(self):
        for level, expected in [('patch', '2.7.10'), ('minor', '2.8.0'), ('major', '3.0.0')]:
            preview = self.run_release(level, '--dry-run')
            self.assertEqual(preview.returncode, 0, preview.stderr)
            self.assertEqual(self.git('rev-parse', 'HEAD'), self.head)
            self.assertEqual((self.root / 'VERSION').read_text(), '2.7.9\n')
            self.assertEqual(self.git('tag', '--list', 'v' + expected), '')
            self.assertEqual(self.git('ls-remote', 'origin', 'refs/tags/v' + expected), '')
            result = self.run_release(level)
            self.assertEqual(result.returncode, 0, result.stderr)
            tag = 'v' + expected
            self.assertEqual(self.git('show', tag + ':VERSION'), expected)
            self.assertEqual(self.git('cat-file', '-t', tag), 'tag')
            self.assertIn(self.git('rev-parse', tag), self.git('ls-remote', 'origin', 'refs/tags/' + tag))
            self.assertEqual(self.git('ls-remote', '--heads', 'origin'), '')
            self.assertEqual(self.git('status', '--porcelain'), '')
            self.git('reset', '--hard', self.head)  # Disposable fixture only.

    def test_dirty_invalid_level_and_existing_tag_do_not_bump(self):
        (self.root / 'unreviewed').write_text('keep')
        self.assertNotEqual(self.run_release('patch').returncode, 0)
        (self.root / 'unreviewed').unlink()
        self.assertNotEqual(self.run_release('invalid').returncode, 0)
        self.git('tag', 'v2.7.10')
        self.assertNotEqual(self.run_release('patch').returncode, 0)
        self.git('push', 'origin', 'refs/tags/v2.7.10')
        self.git('tag', '-d', 'v2.7.10')
        self.assertNotEqual(self.run_release('patch').returncode, 0)
        self.assertEqual(self.git('rev-parse', 'HEAD'), self.head)
        self.assertEqual((self.root / 'VERSION').read_text(), '2.7.9\n')

    def test_rejected_push_preserves_local_release(self):
        hook = self.remote / 'hooks/pre-receive'
        hook.write_text('#!/bin/sh\nexit 1\n')
        hook.chmod(0o700)
        result = self.run_release('patch')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('No automatic rollback', result.stderr)
        self.assertEqual(self.git('show', 'v2.7.10:VERSION'), '2.7.10')
        self.assertEqual(self.git('ls-remote', '--tags', 'origin'), '')
        self.assertFalse((self.root / '.release.lock').exists())


if __name__ == '__main__':
    unittest.main()
