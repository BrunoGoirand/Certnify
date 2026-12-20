#!/usr/bin/env python3
"""Publish a version commit and annotated tag to origin; --dry-run previews only."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile

from version import bump, maintenance_lock, read_version

ROOT = Path(__file__).resolve().parents[1]
REMOTE_TIMEOUT = 120


def git(*args):
    return subprocess.check_output(['git', '-C', str(ROOT), *args], text=True).strip()


def redact(text):
    """Hide URL credentials, queries and fragments; keep scheme, host and path."""
    def clean(match):
        scheme, rest = match.groups()
        base = re.split(r'[?#]', rest, maxsplit=1)[0]
        # Cut at the last "@": an unescaped "/" or "@" in a password must not
        # expose its tail, even if an "@" in a path then hides the host as well.
        credentials, at, location = base.rpartition('@')
        return scheme + ('***@' if at else '') + location + ('?***' if base != rest else '')
    return re.sub(r'([A-Za-z][A-Za-z0-9+.-]*://)([^\s\'"]*)', clean, text)


@contextmanager
def foreground(process):
    """Lend the terminal to the child group so SSH or Git can still prompt."""
    try:
        terminal = os.open('/dev/tty', os.O_RDWR | os.O_CLOEXEC)
    except OSError:
        yield
        return
    previous = None
    try:
        if os.tcgetpgrp(terminal) == os.getpgrp():
            # Taking the terminal back from the background raises SIGTTOU.
            previous = signal.signal(signal.SIGTTOU, signal.SIG_IGN)
            try:
                os.tcsetpgrp(terminal, process.pid)
                os.killpg(process.pid, signal.SIGCONT)
            except OSError:
                pass  # The child has already exited.
        yield
    finally:
        if previous is not None:
            os.tcsetpgrp(terminal, os.getpgrp())
            signal.signal(signal.SIGTTOU, previous)
        os.close(terminal)


def stop_group(process):
    """Stop Git with its transport helpers, which outlive a killed parent."""
    for number in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(process.pid, number)
        except OSError:
            break
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    process.wait()


def remote_git(timeout, destination, *args):
    """Run one bounded network command; never report its raw arguments or output."""
    def shown(stream):
        stream.seek(0)
        text = stream.read().decode('utf-8', errors='replace')
        return redact(text.replace(destination, redact(destination))).strip()

    # Files, not pipes: a surviving helper holding a pipe would block the read.
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile() as errors:
        process = subprocess.Popen(['git', '-C', str(ROOT), *args], stdout=output,
                                   stderr=errors, preexec_fn=os.setpgrp)
        try:
            with foreground(process):
                status = process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            stop_group(process)
            raise ValueError('git {} exceeded {} seconds and was stopped'.format(args[0], timeout))
        except BaseException:
            stop_group(process)
            raise
        detail = shown(errors)
        if status:
            raise ValueError('git {} failed with status {}{}'.format(
                args[0], status, ': ' + detail if detail else ''))
        if detail:
            print(detail, file=sys.stderr)
        output.seek(0)
        return output.read().decode('utf-8').strip()


def release(level, dry_run=False, timeout=REMOTE_TIMEOUT):
    if Path(git('rev-parse', '--show-toplevel')).resolve() != ROOT:
        raise ValueError('Run from a standalone engine Git checkout')
    git('symbolic-ref', '--quiet', 'HEAD')
    if git('status', '--porcelain', '--untracked-files=normal'):
        raise ValueError('Commit reviewed changes and changelog first; checkout must be clean')
    old = read_version(ROOT)
    if git('show', 'HEAD:VERSION') != old:
        raise ValueError('VERSION differs from HEAD')
    parts = list(map(int, old.split('.')))
    index = {'major': 0, 'minor': 1, 'patch': 2}[level]
    parts[index] += 1
    parts[index + 1:] = [0] * (2 - index)
    new = '.'.join(map(str, parts))
    tag = 'v' + new
    ref = 'refs/tags/' + tag
    if git('tag', '--list', tag):
        raise ValueError('Local tag already exists: ' + tag)
    destinations = git('remote', 'get-url', '--push', '--all', 'origin').splitlines()
    if len(destinations) != 1 or destinations[0].startswith('-'):
        raise ValueError('origin must have exactly one push destination')
    destination = destinations[0]
    if remote_git(timeout, destination, 'ls-remote', '--tags', destination, ref):
        raise ValueError('Remote tag already exists: ' + tag)
    git('var', 'GIT_AUTHOR_IDENT')
    git('var', 'GIT_COMMITTER_IDENT')
    print(json.dumps(dict(old=old, new=new, tag=tag, destination=redact(destination),
                          dry_run=dry_run, effects='Commit VERSION, annotate and push only this tag')), flush=True)
    if dry_run:
        return
    head = git('rev-parse', 'HEAD')
    bump(ROOT, level)
    if read_version(ROOT) != new:
        raise ValueError('Version changed concurrently; stop and inspect')
    git('commit', '--only', '-m', 'Release ' + tag, '--', 'VERSION')
    if (git('rev-parse', 'HEAD^') != head or git('show', 'HEAD:VERSION') != new
            or git('diff', '--name-only', head, 'HEAD') != 'VERSION'
            or git('status', '--porcelain', '--untracked-files=normal')):
        raise ValueError('Unexpected release commit or working tree; stop and inspect')
    git('tag', '-a', tag, '-m', 'Release ' + tag)
    object_id = git('rev-parse', ref)
    # Once the push starts, only the remote can tell whether it took effect.
    uncertain = ('; remote state is UNCERTAIN, publication may have succeeded: check '
                 # Origin may fetch from a mirror; name the push destination without showing it.
                 '\'git ls-remote --tags "$(git remote get-url --push origin)" ' + ref + '\' for '
                 + object_id + ' before any retry')
    try:
        remote_git(timeout, destination, 'push', '--no-follow-tags', destination, ref + ':' + ref)
        published = remote_git(timeout, destination, 'ls-remote', '--tags', destination, ref)
    except KeyboardInterrupt:
        raise ValueError('Interrupted during publication' + uncertain)
    except (OSError, ValueError) as error:
        raise ValueError(str(error) + uncertain)
    if published.split() != [object_id, ref]:
        raise ValueError('Remote tag verification failed' + uncertain)
    print('Published ' + tag, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('level', choices=('major', 'minor', 'patch'))
    parser.add_argument('--dry-run', action='store_true', help='Preview without changing VERSION, committing or publishing')
    parser.add_argument('--timeout', type=int, default=REMOTE_TIMEOUT, metavar='SECONDS',
                        help='Limit for each remote Git command, prompts included (default: %(default)s)')
    args = parser.parse_args()
    if args.timeout < 1:
        parser.error('--timeout must be a positive number of seconds')
    lock = ROOT / '.release.lock'
    owned = False
    try:
        # Empty directories are not Git changes. Only this invocation removes its lock.
        lock.mkdir()
        owned = True
        # Held from the first read of VERSION, so no standalone bump can interleave.
        with maintenance_lock(ROOT):
            release(args.level, args.dry_run, args.timeout)
        return 0
    except (OSError, ValueError, subprocess.CalledProcessError, KeyboardInterrupt) as error:
        print('Release stopped: ' + redact(str(error))
              + '\nPreserve partial state; inspect VERSION, HEAD and local/remote tags before any retry.'
                ' No automatic rollback or retry.', file=sys.stderr)
        return 1
    finally:
        if owned:
            lock.rmdir()


if __name__ == '__main__':
    sys.exit(main())
