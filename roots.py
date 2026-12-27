"""Build the BoldHTTPS trust resources from enabled Debian/Ubuntu Mozilla roots."""
import hashlib
import os
from pathlib import Path
import re
import ssl
import sys

source = Path('/usr/share/ca-certificates/mozilla')
enabled = Path('/etc/ssl/certs')
names = ('Certainly_Root_', 'Amazon_Root_CA_', 'DigiCert_', 'GTS_Root_', 'ISRG_Root_',
         'GlobalSign_', 'Sectigo_Public_Server_Authentication_Root_', 'USERTrust_',
         'Go_Daddy_Root_Certificate_Authority_')


def refresh(out):
    roots = []
    # Firefox is a selector only. Never grant trust to an arbitrary export.
    extra = os.environ.get('EXTRA_ROOT_PEM')
    wanted = ssl.PEM_cert_to_DER_cert(Path(extra).read_text()) if extra else None
    for path in sorted(source.glob('*.crt')):
        link = enabled / (path.stem + '.pem')
        if not (link.exists() and link.samefile(path)):
            continue
        data = ssl.PEM_cert_to_DER_cert(path.read_text())
        if path.name.startswith(names) or data == wanted:
            roots.append((path.name, data))
    if extra and not any(data == wanted for _, data in roots):
        sys.exit('Export does not match an enabled Mozilla root on this computer.')
    if not 10 <= len(roots) <= 255:
        sys.exit('Unexpected root count. Check ca-certificates and enabled Mozilla roots.')
    out.mkdir(parents=True, exist_ok=True)
    count = out / 'ca.count'
    if count.exists():
        count.unlink()  # Incomplete refresh must not be used by a build.
    for path in out.glob('ca*.der'):
        if re.fullmatch(r'ca[0-9]+\.der', path.name):
            path.unlink()
    for i, (name, data) in enumerate(roots):
        (out / ('ca%d.der' % i)).write_bytes(data)
        print('%s  %s' % (hashlib.sha256(data).hexdigest(), name))
    count.write_bytes(bytes([len(roots)]))
    print('Bundled %d enabled Mozilla roots' % len(roots), file=sys.stderr)


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit('Usage: python3 roots.py CLASSES_OR_RESOURCES_DIRECTORY')
    refresh(Path(sys.argv[1]))
