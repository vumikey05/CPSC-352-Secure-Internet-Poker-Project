"""The house: accept exactly two players and run one three-round game."""
import argparse
import secrets
import select
import socket
from crypto_utils import server_handshake


def deal():
    return [secrets.randbelow(15) + 1 for _ in range(3)]


def winner(scores):
    return next((p for p, score in scores.items() if score >= 2), 'draw')


def play(channels):
    players = ('player1', 'player2')
    hands = {p: deal() for p in players}
    scores = dict.fromkeys(players, 0)
    for p in players:
        channels[p].send({'type': 'hand', 'numbers': hands[p]})
    for round_no in range(1, 4):
        for p in players:
            channels[p].send({'type': 'round', 'round': round_no})
        choices = {}
        sockets = {ch.sock: p for p, ch in channels.items()}
        while len(choices) < 2:
            readable, _, _ = select.select(list(sockets), [], [], 180)
            if not readable:
                raise TimeoutError('Timed out waiting for choices')
            for sock in readable:
                p = sockets[sock]
                msg = channels[p].receive()
                if msg.get('type') == 'leave':
                    raise EOFError(f'{p} left the session')
                if p in choices:
                    raise ValueError('Extra message after accepted choice')
                number = msg.get('number')
                if (msg.get('type') == 'choice' and msg.get('round') == round_no
                        and type(number) is int and number in hands[p]):
                    hands[p].remove(number)
                    choices[p] = number
                    print(f'Round {round_no}: {p} choice signature verified ({channels[p].algorithm})', flush=True)
                else:
                    channels[p].send({'type': 'invalid', 'round': round_no})
        a, b = (choices[p] for p in players)
        result = 'player1' if a > b else 'player2' if b > a else 'draw'
        if result != 'draw':
            scores[result] += 1
        print(f'Round {round_no}: {a} vs {b} -> {result}', flush=True)
        for ch in channels.values():
            ch.send({'type': 'round_result', 'round': round_no, 'choices': choices, 'winner': result})
    result = winner(scores)
    print(f'Final score: {scores}; winner: {result}', flush=True)
    for ch in channels.values():
        ch.send({'type': 'final', 'scores': scores, 'winner': result})


def serve(host, port):
    channels = {}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((host, port))
            listener.listen(2)
            print(f'House listening on {host}:{listener.getsockname()[1]}', flush=True)
            while len(channels) < 2:
                waiting = [ch.sock for ch in channels.values()]
                readable, _, _ = select.select([listener] + waiting, [], [], 180 if waiting else None)
                if not readable:
                    raise TimeoutError('Timed out waiting for second player')
                if any(sock in readable for sock in waiting):
                    raise EOFError('First player disconnected or sent unexpected data')
                sock, _ = listener.accept()
                sock.settimeout(180)
                try:
                    player, channel = server_handshake(sock, channels)
                    channels[player] = channel
                    print(f'{player}: {channel.algorithm} handshake signature verified; session established', flush=True)
                except Exception as exc:
                    sock.close()
                    print(f'Connection rejected: {type(exc).__name__}', flush=True)
            play(channels)
        return 0
    except (Exception, KeyboardInterrupt) as exc:
        print(f'Session ended: {type(exc).__name__}: {exc}', flush=True)
        for ch in channels.values():
            try:
                ch.send({'type': 'abort', 'reason': 'Game ended before completion'})
            except Exception:
                pass
        return 1
    finally:
        for player, ch in channels.items():
            ch.close()
            print(f'{player}: session key released; connection closed', flush=True)
        channels.clear()


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--host', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=5000)
    args = parser.parse_args()
    raise SystemExit(serve(args.host, args.port))
