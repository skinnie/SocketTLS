"""Check both the Eclipse snapshot and the freshly built JAR."""
import hashlib
import os
from pathlib import Path
import zipfile


def check(read, manifest):
    count = read('ca.count')
    assert len(count) == 1 and count[0] >= 10
    hashes = [line.split()[0] for line in manifest.splitlines()]
    assert len(hashes) == count[0]
    for i, expected in enumerate(hashes):
        assert hashlib.sha256(read('ca%d.der' % i)).hexdigest() == expected
    return count[0]


print('Snapshot roots verified:', check(lambda name: (Path('resources') / name).read_bytes(),
                                        Path('roots.sha256').read_text()))
with zipfile.ZipFile(os.environ['JAR']) as jar:
    assert not any(name.endswith('.bin') for name in jar.namelist())
    for name in ('LICENSE', 'CREDITS.md', 'licenses/BouncyCastle.txt', 'licenses/MPL-2.0.txt'):
        assert jar.read('META-INF/' + Path(name).name) == Path(name).read_bytes()
    print('JAR roots verified:', check(jar.read, jar.read('META-INF/roots.sha256').decode()))
with zipfile.ZipFile(Path(os.environ['JAR']).with_suffix('.zip')) as kit:
    assert kit.testzip() is None
    assert kit.read('sockettls.jar') == Path(os.environ['JAR']).read_bytes()
    assert not any(name.endswith('.bin') for name in kit.namelist())
    for name in ('setup_https.html', 'setup_https.py', 'README.md', 'CREDITS.md', 'LICENSE',
                 'licenses/BouncyCastle.txt', 'licenses/MPL-2.0.txt'):
        assert kit.read(name) == Path(name).read_bytes()
