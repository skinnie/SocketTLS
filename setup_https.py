"""Create one private setup file per fresh installation. Python 3.6+."""
import os
import secrets
import sys
from pathlib import Path


def main():
    if len(sys.argv) != 2:
        sys.exit('Usage: python setup_https.py "path to mounted memory card"')
    folder = Path(sys.argv[1]) / 'BlackBerry'
    if not folder.is_dir():
        sys.exit('Select the root of the memory card containing the BlackBerry folder.')
    target = folder / 'boldhttps.bin'
    try:
        data = secrets.token_bytes(48)
        flags = os.O_CREAT | os.O_WRONLY | os.O_EXCL | getattr(os, 'O_BINARY', 0)
        fd = os.open(target, flags, 0o600)
        try:
            with os.fdopen(fd, 'wb') as f:
                if f.write(data) != len(data):
                    raise OSError('Incomplete write')
                f.flush()
                os.fsync(f.fileno())
        except OSError:
            target.unlink()
            raise
    except FileExistsError:
        sys.exit('BlackBerry/boldhttps.bin already exists. Nothing overwritten.')
    except OSError as error:
        sys.exit('Setup failed. Check card access and free space. {}'.format(error))
    print('Created {}. Keep it private. Eject and disconnect USB, then launch your app.'.format(target))


if __name__ == '__main__':
    main()
