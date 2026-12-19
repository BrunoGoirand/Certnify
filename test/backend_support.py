"""Feature selection for backend tools, after the runtime admission gate."""
from pathlib import Path
import re
import subprocess
import tempfile


def supports_preserving_migration(version):
    # This selects a test/benchmark, not a substitute for require_openssl.
    # Admission validates the complete banner and executable/library agreement.
    fields = version.split()
    return (len(fields) >= 2 and fields[0] == 'OpenSSL'
            and re.fullmatch(r'(3\.[0-9]+|4\.1)\.[0-9]+', fields[1]) is not None)


def supports_signing(backend, algorithm, env):
    """Observe key generation and CSR signing; a version number proves neither."""
    with tempfile.TemporaryDirectory(prefix='certnify-capability-') as directory:
        key, config = Path(directory) / 'key.pem', Path(directory) / 'req.cnf'
        config.write_text('[req]\ndistinguished_name = dn\n[dn]\n')
        for command in (['genpkey', '-algorithm', algorithm, '-out', str(key)],
                        ['req', '-new', '-sha256', '-config', str(config), '-subj', '/CN=capability',
                         '-key', str(key), '-out', str(Path(directory) / 'request.pem')]):
            if subprocess.run([backend, *command], env=env, capture_output=True, timeout=60).returncode:
                return False
    return True
