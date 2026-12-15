"""Framing, key transport, and signed/encrypted application messages."""
import base64
import json
import secrets
import struct
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, dsa, padding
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
    return serialization.load_pem_private_key((KEYS / role / f'{name}_private.pem').read_bytes(), password=None)


def public(role, name):
    return serialization.load_pem_public_key((KEYS / role / f'{name}_public.pem').read_bytes())


def pss():
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


def oaep():
    return padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def sign(key, algorithm, data):
    if algorithm == 'RSA' and isinstance(key, rsa.RSAPrivateKey):
        return key.sign(data, pss(), hashes.SHA256())
    if algorithm == 'DSA' and isinstance(key, dsa.DSAPrivateKey):
        return key.sign(data, hashes.SHA256())
    raise ValueError('Invalid signing algorithm/key')


def verify(key, algorithm, data, signature):
    if algorithm == 'RSA' and isinstance(key, rsa.RSAPublicKey):
        key.verify(signature, data, pss(), hashes.SHA256())
    elif algorithm == 'DSA' and isinstance(key, dsa.DSAPublicKey):
        key.verify(signature, data, hashes.SHA256())
    else:
        raise ValueError('Invalid verification algorithm/key')


def wrap(key, session_key):
    return key.encrypt(session_key, oaep())


def unwrap(key, wrapped):
    return key.decrypt(wrapped, oaep())


def read_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        part = sock.recv(size - len(data))
        if not part:
            raise EOFError('Peer disconnected')
        data.extend(part)
    return bytes(data)


def send_frame(sock, obj):
    raw = encode(obj)
    if not 0 < len(raw) <= MAX_FRAME:
        raise ValueError('Invalid frame size')
    sock.sendall(struct.pack('!I', len(raw)) + raw)


def recv_frame(sock):
    size = struct.unpack('!I', read_exact(sock, 4))[0]
    if not 0 < size <= MAX_FRAME:
        raise ValueError('Invalid frame size')
    obj = json.loads(read_exact(sock, size))
    if not isinstance(obj, dict):
        raise ValueError('Expected JSON object')
    return obj


class SecureChannel:
    """A distinct channel per player, with directional counters and pinned signing keys."""
    def __init__(self, sock, key, session, role, algorithm, signing_key, peer_key):
        if len(key) != 32 or role not in ('house', 'player'):
            raise ValueError('Invalid channel parameters')
        self.sock = sock
        self.cipher = AESGCM(key)
        self.session = session
        self.role = role
        self.peer_role = 'player' if role == 'house' else 'house'
        self.algorithm = algorithm
        self.signing_key = signing_key
        self.peer_key = peer_key
        self.tx = self.rx = 0

    def context(self, role, counter):
        return {'session': self.session, 'sender': role, 'sequence': counter,
                'algorithm': self.algorithm}

    @staticmethod
    def nonce(role, counter):
        # Disjoint nonce spaces in the two directions under the same key.
        return (b'HSE1' if role == 'house' else b'PLY1') + counter.to_bytes(8, 'big')

    def send(self, message):
        context = self.context(self.role, self.tx)
        body = {'context': context, 'message': message}
        signature = sign(self.signing_key, self.algorithm, encode(body))
        encrypted = self.cipher.encrypt(self.nonce(self.role, self.tx),
                                        encode({'body': body, 'signature': b64(signature)}),
                                        encode(context))
        send_frame(self.sock, {'ciphertext': b64(encrypted)})
        self.tx += 1

    def receive(self):
        context = self.context(self.peer_role, self.rx)
        packet = recv_frame(self.sock)
        raw = self.cipher.decrypt(self.nonce(self.peer_role, self.rx),
                                  unb64(packet['ciphertext']), encode(context))
        signed = json.loads(raw)
        body = signed['body']
        verify(self.peer_key, self.algorithm, encode(body), unb64(signed['signature']))
        if body['context'] != context or not isinstance(body['message'], dict):
            raise ValueError('Invalid message context')
        self.rx += 1
        return body['message']

    def close(self):
        # Release the AES object; Python cannot guarantee physical memory zeroization.
        self.cipher = None
        self.sock.close()


def client_handshake(sock, player, algorithm):
    challenge = recv_frame(sock)
    if challenge.get('type') != 'challenge' or not isinstance(challenge.get('nonce'), str):
        raise ValueError('Invalid challenge')
    key = secrets.token_bytes(32)
    signing_key = private(player, algorithm.lower())
    body = {'type': 'key_exchange', 'player': player, 'algorithm': algorithm,
            'challenge': challenge['nonce'], 'wrapped_key': b64(wrap(public('house', 'transport'), key))}
    send_frame(sock, {'body': body, 'signature': b64(sign(signing_key, algorithm, encode(body)))})
    channel = SecureChannel(sock, key, challenge['nonce'], 'player', algorithm,
                            signing_key, public('house', algorithm.lower()))
    del key
    try:
        if channel.receive() != {'type': 'ready', 'player': player}:
            raise ValueError('House key confirmation failed')
        return channel
    except Exception:
        channel.close()
        raise


def server_handshake(sock, occupied):
    challenge = secrets.token_hex(32)
    send_frame(sock, {'type': 'challenge', 'nonce': challenge})
    packet = recv_frame(sock)
    body = packet['body']
    player, algorithm = body['player'], body['algorithm']
    if (body.get('type') != 'key_exchange' or body.get('challenge') != challenge
            or player not in ('player1', 'player2') or player in occupied or algorithm not in ALGORITHMS):
        raise ValueError('Invalid or duplicate player handshake')
    peer_key = public(player, algorithm.lower())
    verify(peer_key, algorithm, encode(body), unb64(packet['signature']))
    key = unwrap(private('house', 'transport'), unb64(body['wrapped_key']))
    channel = SecureChannel(sock, key, challenge, 'house', algorithm,
                            private('house', algorithm.lower()), peer_key)
    del key
    try:
        channel.send({'type': 'ready', 'player': player})
        return player, channel
    except Exception:
        channel.close()
        raise
