# Kieren Armas
#  Generates the local RSA/DSA signing keys and the house RSA transport key for the game.

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, rsa
from crypto_utils import KEYS

def main():
    if KEYS.exists():
        raise SystemExit('keys/ already exists, delete it first to make new ones')

    for role in ('house', 'player1', 'player2'):
        folder = KEYS / role
        folder.mkdir(parents=True, exist_ok=True)

        names = ['rsa', 'dsa']
        if role == 'house':
            names.append('transport')

        for name in names:
            if name == 'dsa':
                k = dsa.generate_private_key(key_size=2048)
            else:
                k = rsa.generate_private_key(public_exponent=65537, key_size=2048)

            priv = k.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption())
            pub = k.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo)

            with open(folder / f'{name}_private.pem', 'wb') as f:
                f.write(priv)
            with open(folder / f'{name}_public.pem', 'wb') as f:
                f.write(pub)

    print('Keys generated in keys/')

if __name__ == '__main__':
    main()