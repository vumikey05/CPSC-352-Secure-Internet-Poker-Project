"""Create local demonstration key pairs. Never overwrite existing keys."""
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, dsa
from crypto_utils import KEYS
import os


def main():
    if KEYS.exists():
        raise SystemExit('keys/ already exists. Keep it, or remove it deliberately to regenerate all keys.')
    for role in ('house', 'player1', 'player2'):
        folder = KEYS / role
        folder.mkdir(parents=True, mode=0o700)
        names = ['rsa', 'dsa'] + (['transport'] if role == 'house' else [])
        for name in names:
            key = dsa.generate_private_key(key_size=2048) if name == 'dsa' else rsa.generate_private_key(public_exponent=65537, key_size=2048)
            path = folder / f'{name}_private.pem'
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as handle:
                handle.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
            (folder / f'{name}_public.pem').write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    print('Generated RSA/DSA signing keys and a separate house RSA transport key.')


if __name__ == '__main__':
    main()
