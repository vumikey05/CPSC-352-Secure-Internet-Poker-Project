# Kieren Armas
# Handles TCP message framing, RSA OAEP key exchange, RSA and DSA signatures, and AES GCM encryption.

import base64
import json
import secrets
import struct
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ALGORITHMS = ('RSA', 'DSA')
MAX_FRAME = 65536
KEYS = Path(__file__).resolve().parent / 'keys'

def encode(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':')).encode('utf-8')

def b64(data):
    return base64.b64encode(data).decode('ascii')

def unb64(data):
    return base64.b64decode(data, validate=True)

def private(role, name):
    with open(KEYS / role / f'{name}_private.pem', 'rb') as f:
        return serialization.load_pem_private_key(f.read(), password=None)

def public(role, name):
    with open(KEYS / role / f'{name}_public.pem', 'rb') as f:
        return serialization.load_pem_public_key(f.read())

def pss():
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)

def oaep():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)

def sign(key, algorithm, data):
    if algorithm == 'RSA' and isinstance(key, rsa.RSAPrivateKey):
        return key.sign(data, pss(), hashes.SHA256())
    if algorithm == 'DSA' and isinstance(key, dsa.DSAPrivateKey):
        return key.sign(data, hashes.SHA256())
    raise ValueError('bad signing key or algorithm')

def verify(key, algorithm, data, signature):
    if algorithm == 'RSA' and isinstance(key, rsa.RSAPublicKey):
        key.verify(signature, data, pss(), hashes.SHA256())
    elif algorithm == 'DSA' and isinstance(key, dsa.DSAPublicKey):
        key.verify(signature, data, hashes.SHA256())
    else:
        raise ValueError('bad verify key or algorithm')

def wrap(key, session_key):
    return key.encrypt(session_key, oaep())

def unwrap(key, wrapped):
    return key.decrypt(wrapped, oaep())

def read_exact(sock, size):
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise EOFError('peer disconnected')
        buf.extend(chunk)
    return bytes(buf)

def send_frame(sock, obj):
    raw = encode(obj)
    if len(raw) == 0 or len(raw) > MAX_FRAME:
        raise ValueError('bad frame size')
    sock.sendall(struct.pack('!I', len(raw)) + raw)

def recv_frame(sock):
    size = struct.unpack('!I', read_exact(sock, 4))[0]
    if size == 0 or size > MAX_FRAME:
        raise ValueError('bad frame size')
    obj = json.loads(read_exact(sock, size))
    if not isinstance(obj, dict):
        raise ValueError('not a json dict')
    return obj

class SecureChannel:
    def __init__(self, sock, key, session, role, algorithm, signing_key, peer_key):
        if len(key) != 32 or role not in ('house', 'player'):
            raise ValueError('bad channel setup')
        self.sock = sock
        self.cipher = AESGCM(key)
        self.session = session
        self.role = role
        self.peer_role = 'player' if role == 'house' else 'house'
        self.algorithm = algorithm
        self.signing_key = signing_key
        self.peer_key = peer_key
        self.tx = 0
        self.rx = 0

    def context(self, role, counter):
        return {
            'session': self.session,
            'sender': role,
            'sequence': counter,
            'algorithm': self.algorithm}

    def nonce(self, role, counter):
        prefix = b'HSE1' if role == 'house' else b'PLY1'
        return prefix + counter.to_bytes(8, 'big')

    def send(self, message):
        ctx = self.context(self.role, self.tx)
        body = {'context': ctx, 'message': message}
        sig = sign(self.signing_key, self.algorithm, encode(body))
        payload = encode({'body': body, 'signature': b64(sig)})
        ct = self.cipher.encrypt(self.nonce(self.role, self.tx), payload, encode(ctx))
        send_frame(self.sock, {'ciphertext': b64(ct)})
        self.tx += 1

    def receive(self):
        ctx = self.context(self.peer_role, self.rx)
        pkt = recv_frame(self.sock)
        raw = self.cipher.decrypt(self.nonce(self.peer_role, self.rx), unb64(pkt['ciphertext']), encode(ctx))
        data = json.loads(raw)
        body = data['body']
        verify(self.peer_key, self.algorithm, encode(body), unb64(data['signature']))
        if body['context'] != ctx or not isinstance(body['message'], dict):
            raise ValueError('context mismatch')
        self.rx += 1
        return body['message']

    def close(self):
        self.cipher = None
        self.sock.close()

def client_handshake(sock, player, algorithm):
    chal = recv_frame(sock)
    if chal.get('type') != 'challenge' or not isinstance(chal.get('nonce'), str):
        raise ValueError('bad challenge')

    k = secrets.token_bytes(32)
    skey = private(player, algorithm.lower())
    body = {
        'type': 'key_exchange',
        'player': player,
        'algorithm': algorithm,
        'challenge': chal['nonce'],
        'wrapped_key': b64(wrap(public('house', 'transport'), k))}
    sig = sign(skey, algorithm, encode(body))
    send_frame(sock, {'body': body, 'signature': b64(sig)})

    ch = SecureChannel(sock, k, chal['nonce'], 'player', algorithm, skey, public('house', algorithm.lower()))
    del k
    try:
        if ch.receive() != {'type': 'ready', 'player': player}:
            raise ValueError('house ready check failed')
        return ch
    except Exception:
        ch.close()
        raise

def server_handshake(sock, occupied):
    chal = secrets.token_hex(32)
    send_frame(sock, {'type': 'challenge', 'nonce': chal})

    pkt = recv_frame(sock)
    body = pkt['body']
    player = body['player']
    algorithm = body['algorithm']

    if body.get('type') != 'key_exchange' or body.get('challenge') != chal:
        raise ValueError('bad handshake')
    if player not in ('player1', 'player2') or player in occupied or algorithm not in ALGORITHMS:
        raise ValueError('invalid or duplicate player')

    pkey = public(player, algorithm.lower())
    verify(pkey, algorithm, encode(body), unb64(pkt['signature']))

    k = unwrap(private('house', 'transport'), unb64(body['wrapped_key']))
    ch = SecureChannel(sock, k, chal, 'house', algorithm, private('house', algorithm.lower()), pkey)
    del k
    try:
        ch.send({'type': 'ready', 'player': player})
        return player, ch
    except Exception:
        ch.close()
        raise