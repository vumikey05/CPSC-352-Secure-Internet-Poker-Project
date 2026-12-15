#Ezra Gale
#Lets the player type choicesand prints game updates
"""Terminal player; shares the same protocol controller as gui.py."""
import argparse
from crypto_utils import ALGORITHMS
from client_session import ClientSession

#Tell the player to picka number or quit
def choose(hand, round_no):
    while True:
        print('Remaining: ' + '  '.join(f'[{i+1}] {n}' for i, n in enumerate(hand)), flush=True)
        value = input('Select index (or q to leave): ').strip().lower()
        if value == 'q':
            return None
        if value.isdigit() and 1 <= int(value) <= len(hand):
            return int(value) - 1
        print('Invalid selection.')

#Print session events, round outcomes, and errors to terminal
def display(kind, msg):
    if kind == 'connected':
        print(f'{msg["player"]}: {msg["algorithm"]} house signature verified; encrypted session established', flush=True)
    elif kind == 'hand':
        print(f'Your numbers: {msg["numbers"]}')
    elif kind in ('round', 'invalid'):
        if kind   ==  'invalid':
            print('House rejected choice. Try again.')
        print(f'Round {msg["round"]}')
    elif kind == 'round_result':
        print(f'Round {msg["round"]} result: {msg["choices"]}; winner: {msg["winner"]}', flush=True)
    elif kind == 'final':
        print(f'Final score: {msg["scores"]}; winner: {msg["winner"]}', flush=True)
    elif kind in ('abort', 'error'):
        print(msg['reason'], flush=True)
    elif kind == 'closed' and msg['established']:
        print('Session key released; connection closed', flush=True)

#start/run the clientsessionwith CLI callbacks
def run(player, algorithm, host, port):
    return ClientSession(player, algorithm, host, port).run(display, choose)

#build and return command-line argument parser
def parser():
    p = argparse.ArgumentParser()   
    p.add_argument('player', choices=['player1', 'player2'])
    p.add_argument('--algorithm', type=str.upper, choices=ALGORITHMS)
    p.add_argument('--host', default='127.0.0.1')  
    p.add_argument('--port', type=int, default=5000)
    return p

if __name__   ==  '__main__':
    args = parser().parse_args()
    algorithm = args.algorithm
    while algorithm not in ALGORITHMS:
        algorithm = input('Choose digital signature (RSA or DSA): ').strip().upper()
    raise SystemExit(run(args.player, algorithm, args.host, args.port))

