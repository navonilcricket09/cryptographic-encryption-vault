"""Educational encrypted archive demonstration using a fixed sample directory."""
import argparse
import getpass
import hashlib
import io
import os
from pathlib import Path
import zipfile
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag

ROOT = Path(__file__).resolve().parent
SAMPLES = {'notes.txt': b'Fictional vault notes.\n', 'records/example.txt': b'Example record 42.\n'}


def wrap(key, password):
    salt, nonce = os.urandom(16), os.urandom(12)
    derived = derive(password, salt)
    return salt + nonce + AESGCM(derived).encrypt(nonce, key, b'vault-key-v1')


def derive(password, salt):
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt,
                      iterations=600000).derive(password.encode())


def unwrap(blob, password):
    if len(blob) != 76:
        raise ValueError('Invalid key backup format')
    return AESGCM(derive(password, blob[:16])).decrypt(blob[16:28], blob[28:], b'vault-key-v1')


def archive(folder):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as z:
        for path in sorted(folder.rglob('*')):
            if path.is_symlink():
                raise ValueError('Links are not supported')
            if path.is_file():
                name = path.relative_to(folder).as_posix()
                if name not in SAMPLES or path.stat().st_size > 4096:
                    raise ValueError('Only designated demonstration files are supported')
                z.writestr(name, path.read_bytes())
        if set(z.namelist()) != set(SAMPLES):
            raise ValueError('Missing demonstration files')
    return buffer.getvalue()


def seal(data, password, recovery):
    key, nonce = AESGCM.generate_key(bit_length=256), os.urandom(12)
    return wrap(key, password) + nonce + AESGCM(key).encrypt(nonce, data, b'vault-data-v1'), wrap(key, recovery)


def open_vault(blob, password, backup=None):
    key = unwrap(blob[:76] if backup is None else backup, password)
    return AESGCM(key).decrypt(blob[76:88], blob[88:], b'vault-data-v1')


def restore(data, destination):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        if sorted(z.namelist()) != sorted(SAMPLES) or any(i.file_size > 4096 for i in z.infolist()):
            raise ValueError('Unexpected archive contents')
        files = {name: z.read(name) for name in SAMPLES}
    destination.mkdir(exist_ok=False)
    for name, content in files.items():
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as f:
            f.write(content)


def write_new(path, data):
    with path.open('xb') as f:
        f.write(data)


def ask(label):
    value = getpass.getpass(label)
    if len(value) < 16:
        raise ValueError('Use at least 16 characters')
    return value


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('action', choices=['setup', 'encrypt', 'restore', 'recover', 'verify'])
    args = p.parse_args()
    src, vault, backup = ROOT/'demo_input', ROOT/'demo.vault', ROOT/'recovery.key.enc'
    try:
        if args.action == 'setup':
            src.mkdir(exist_ok=False)
            for name, content in SAMPLES.items():
                path = src/name
                path.parent.mkdir(parents=True, exist_ok=True)
                write_new(path, content)
            print('Created two fictional files in demo_input')
        elif args.action == 'encrypt':
            if vault.exists() or backup.exists():
                raise ValueError('Output already exists')
            password, recovery = ask('Master passphrase: '), ask('Separate recovery passphrase: ')
            if password == recovery:
                raise ValueError('Use different passphrases')
            blob, wrapped = seal(archive(src), password, recovery)
            write_new(backup, wrapped)
            write_new(vault, blob)
            print('Encrypted archive: demo.vault\nProtected key backup: recovery.key.enc\nOriginal files preserved.')
        elif args.action in ('restore', 'recover'):
            recovering = args.action == 'recover'
            data = open_vault(vault.read_bytes(), ask('Recovery passphrase: ' if recovering else 'Master passphrase: '), backup.read_bytes() if recovering else None)
            restore(data, ROOT/('demo_recovered' if recovering else 'demo_restored'))
            print('Authentication verified; two files restored to a new directory.')
        else:
            for name in SAMPLES:
                original = hashlib.sha256((src/name).read_bytes()).hexdigest()
                for folder in ('demo_restored', 'demo_recovered'):
                    actual = hashlib.sha256((ROOT/folder/name).read_bytes()).hexdigest()
                    print(f'{folder}/{name}: {"MATCH" if original == actual else "MISMATCH"}')
                    if original != actual:
                        raise ValueError('Integrity mismatch')
            print(f'Integrity verification successful: {len(SAMPLES) * 2} file checks passed.')
    except (OSError, ValueError, InvalidTag, zipfile.BadZipFile) as exc:
        p.exit(1, f'FAILED: {str(exc) or "Authentication failed"}\n')


if __name__ == '__main__':
    main()
