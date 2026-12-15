"""Repeatable local integration and security tests. Run after generate_keys.py."""
import json
import socket
import subprocess
import sys
import unittest
from pathlib import Path
from cryptography.exceptions import InvalidSignature, InvalidTag
from crypto_utils import (SecureChannel, private, public, sign, verify, encode,
                          b64, recv_frame, send_frame, unb64, wrap, unwrap)
from server import deal, winner

ROOT = Path(__file__).resolve().parent


class ProjectTests(unittest.TestCase):
    def channels(self, algorithm):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        key = bytes(range(32))  # Test-only key, not used in the actual game.
        p = SecureChannel(a, key, 'test-session', 'player', algorithm,
                          private('player1', algorithm.lower()), public('house', algorithm.lower()))
        h = SecureChannel(b, key, 'test-session', 'house', algorithm,
                          private('house', algorithm.lower()), public('player1', algorithm.lower()))
        self.addCleanup(p.close)
        self.addCleanup(h.close)
        return p, h

    def test_signatures(self):
        for alg in ('RSA', 'DSA'):
            sk = private('player1', alg.lower())
            pk = public('player1', alg.lower())
            sig = sign(sk, alg, b'choice')
            verify(pk, alg, b'choice', sig)
            with self.assertRaises(InvalidSignature):
                verify(pk, alg, b'changed', sig)

    def test_key_transport(self):
        key = bytes(range(32))
        self.assertEqual(unwrap(private('house', 'transport'), wrap(public('house', 'transport'), key)), key)

    def test_channel_confidentiality_and_replay(self):
        for alg in ('RSA', 'DSA'):
            p, h = self.channels(alg)
            msg = {'type': 'choice', 'number': 15}
            p.send(msg)
            packet = recv_frame(h.sock)
            self.assertEqual(set(packet), {'ciphertext'})
            self.assertNotIn(b'choice', unb64(packet['ciphertext']))
            send_frame(p.sock, packet)
            self.assertEqual(h.receive(), msg)
            send_frame(p.sock, packet)
            with self.assertRaises(InvalidTag):
                h.receive()

    def test_ciphertext_tampering(self):
        p, h = self.channels('RSA')
        p.send({'type': 'choice', 'number': 5})
        packet = recv_frame(h.sock)
        data = bytearray(unb64(packet['ciphertext']))
        data[-1] ^= 1
        send_frame(p.sock, {'ciphertext': b64(data)})
        with self.assertRaises(InvalidTag):
            h.receive()

    def test_forged_signature_inside_valid_encryption(self):
        for alg in ('RSA', 'DSA'):
            p, h = self.channels(alg)
            context = p.context('player', 0)
            body = {'context': context, 'message': {'type': 'choice', 'number': 8}}
            sig = sign(private('player2', alg.lower()), alg, encode(body))
            cipher = p.cipher.encrypt(p.nonce('player', 0), encode({'body': body, 'signature': b64(sig)}), encode(context))
            send_frame(p.sock, {'ciphertext': b64(cipher)})
            with self.assertRaises(InvalidSignature):
                h.receive()

    def test_deal_and_winner(self):
        for _ in range(100):
            hand = deal()
            self.assertEqual(len(hand), 3)
            self.assertTrue(all(1 <= n <= 15 for n in hand))
        self.assertEqual(winner({'player1': 2, 'player2': 1}), 'player1')
        self.assertEqual(winner({'player1': 1, 'player2': 2}), 'player2')
        self.assertEqual(winner({'player1': 1, 'player2': 1}), 'draw')
        self.assertEqual(winner({'player1': 0, 'player2': 0}), 'draw')

    def game(self, a, b, leave=False):
        server = subprocess.Popen([sys.executable, '-u', 'server.py', '--port', '0'], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        processes = [server]
        try:
            first = server.stdout.readline()
            port = first.strip().split(':')[-1]
            clients = []
            for player, alg in [('player1', a), ('player2', b)]:
                proc = subprocess.Popen([sys.executable, '-u', 'client.py', player, '--algorithm', alg, '--port', port], cwd=ROOT, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
                processes.append(proc)
                clients.append(proc)
                proc.stdin.write('q\n' if leave and player == 'player1' else '1\n1\n1\n')
                proc.stdin.flush()
            logs = [p.communicate(timeout=15)[0] for p in clients]
            house = first + server.communicate(timeout=15)[0]
            for log in logs:
                self.assertIn('session established', log)
                self.assertIn('Session key released', log)
            self.assertEqual(house.count('session key released'), 2)
            if leave:
                self.assertNotEqual(server.returncode, 0)
                self.assertIn('left the session', house)
            else:
                self.assertEqual(server.returncode, 0)
                self.assertTrue(all(p.returncode == 0 for p in clients))
                result = next(line for line in house.splitlines() if line.startswith('Final score:'))
                self.assertTrue(all(result in log for log in logs))
                self.assertEqual(house.count('choice signature verified'), 6)
                self.assertEqual(sum(' vs ' in line for line in house.splitlines()), 3)
            return house, logs
        finally:
            for proc in processes:
                if proc.poll() is None:
                    proc.kill()
                proc.communicate()

    def test_rsa_game(self):
        self.game('RSA', 'RSA')

    def test_dsa_game(self):
        self.game('DSA', 'DSA')

    def test_mixed_game(self):
        self.game('RSA', 'DSA')

    def test_leave(self):
        self.game('RSA', 'DSA', leave=True)


if __name__ == '__main__':
    unittest.main(verbosity=2)
