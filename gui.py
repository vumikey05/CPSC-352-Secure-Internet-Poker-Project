'''
Mikey Vu
Handles game's GUI, player inputm conection and game results
'''
from datetime import datetime
import queue
import threading
import tkinter as tk
from tkinter import ttk

from client import parser
from client_session import ClientSession, PEER_MESSAGE

BG = '#0b1412'
PANEL = '#13211d'
FELT = '#153d2e'
GOLD = '#e5c16c'
INK = '#f4f2ea'
MUTED = '#8ba99c'


class PokerGUI:
    def __init__(self, root, player, algorithm=None,
                 host='127.0.0.1', port=5000):
        self.root, self.player = root, player
        self.host, self.port = host, port
        self.opponent = 'player2' if player == 'player1' else 'player1'

        self.events = queue.Queue()
        self.choices = queue.Queue()
        self.session = self.worker = None

        self.hand = []
        self.scores = {player: 0, self.opponent: 0}
        self.selected = self.pending = None
        self.round_no = 0
        self.active = self.closing = False
        self.result = None

        root.title(f'Secure Internet Poker | {self.name(player)}')
        root.configure(bg=BG)
        root.geometry('720x690')
        root.minsize(620, 640)
        root.protocol('WM_DELETE_WINDOW', self.close)

        self.build(algorithm)
        self.poll_id = root.after(30, self.poll)

        for i in range(3):
            root.bind(str(i + 1), lambda event, i=i: self.select(i))

        root.bind('<Return>', lambda event: self.submit())

    @staticmethod

    def name(player):
        '''Returns player's display name'''
        return {
            'player1': 'Player 1',
            'player2': 'Player 2',
            'draw': 'Draw'
        }[player]

    def label(self, parent, text='', size=12,
              color=INK, bg=BG, **kw):
        '''Creates GUI text label'''
        return tk.Label(
            parent, text=text, bg=bg, fg=color,
            font=('Helvetica', size), **kw
        )

    def build(self, algorithm):
        '''Builds game interface'''
        outer = tk.Frame(self.root, bg=BG, padx=24, pady=18)
        outer.pack(fill='both', expand=True)

        self.label(outer, 'SECURE INTERNET POKER',
                   23, GOLD).pack(anchor='w')
        
        self.label(
            outer, f'{self.name(self.player)} / {self.host}:{self.port}',
            11, MUTED
        ).pack(anchor='w', pady=(2, 12))

        # Connection controls
        controls = tk.Frame(outer, bg=BG)
        controls.pack(fill='x')

        self.label(controls, 'Digital signature', 11).pack(side='left')
        self.algorithm = tk.StringVar(value=algorithm or 'RSA')

        self.selector = ttk.Combobox(
            controls, textvariable=self.algorithm,
            values=('RSA', 'DSA'), state='readonly', width=6
        )
        self.selector.pack(side='left', padx=8)

        self.connect_button = ttk.Button(
            controls, text='Connect', command=self.connect
        )
        self.connect_button.pack(side='left')

        self.leave_button = ttk.Button(
            controls, text='Disconnect',
            command=self.disconnect, state='disabled'
        )
        self.leave_button.pack(side='right')

        self.status = self.label(outer, 'Not connected', 11, MUTED)
        self.status.pack(anchor='w', pady=8)

        # Poker table
        table = tk.Frame(outer, bg=FELT, padx=16, pady=14)
        table.pack(fill='x')

        self.round_label = self.label(
            table, 'ROUND - / 3', 12, GOLD, FELT
        )
        self.round_label.pack()

        self.prompt = self.label(
            table, 'Connect to the house to begin', 16, INK, FELT
        )
        self.prompt.pack(pady=(4, 12))

        cards = tk.Frame(table, bg=FELT)
        cards.pack()
        self.cards = []

        for i in range(3):
            card = tk.Button(
                cards, text='—', font=('Helvetica', 28, 'bold'),
                width=4, height=2, bg='#f4f1e8', fg=BG,
                disabledforeground='#7a8b80', activebackground=GOLD,
                relief='flat', command=lambda i=i: self.select(i)
            )
            card.pack(side='left', padx=8)
            self.cards.append(card)

        self.label(
            table, 'Click a card or press 1–3, then Enter',
            10, MUTED, FELT
        ).pack(pady=(8, 0))

        self.submit_button = ttk.Button(
            table, text='Submit selection',
            command=self.submit, state='disabled'
        )
        self.submit_button.pack(pady=(12, 0))

        # Scoreboard
        scores = tk.Frame(outer, bg=PANEL, pady=8)
        scores.pack(fill='x', pady=10)

        self.score_label = self.label(scores, '', 16, GOLD, PANEL)
        self.score_label.pack()
        self.update_score()

        # Security activity log
        self.label(
            outer, 'ROUND RESULTS & SECURITY ACTIVITY',
            11, MUTED
        ).pack(anchor='w')

        log_frame = tk.Frame(outer, bg=PANEL)
        log_frame.pack(fill='both', expand=True, pady=(6, 0))

        self.log = tk.Text(
            log_frame, height=6, bg=PANEL, fg=INK,
            font=('Helvetica', 11), relief='flat',
            padx=10, pady=8, state='disabled', wrap='word'
        )

        scrollbar = ttk.Scrollbar(log_frame, command=self.log.yview)
        self.log.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side='right', fill='y')
        self.log.pack(side='left', fill='both', expand=True)

        self.refresh_cards()

    def add_log(self, text):
        '''Adds a timestamped message to the activity log'''
        self.log.configure(state='normal')
        self.log.insert('end', f'{datetime.now():%H:%M:%S}  {text}\n')
        self.log.see('end')
        self.log.configure(state='disabled')

    def update_score(self):
        '''Updates displayed scores'''
        mine = self.scores[self.player]
        opponent = self.scores[self.opponent]

        self.score_label.configure(
            text=f'YOU  {mine}     |     {opponent}  OPPONENT'
        )

    def connect(self):
        '''Starts client session on seperate thread'''
        if self.worker is not None:
            return

        self.session = ClientSession(
            self.player, self.algorithm.get(), self.host, self.port
        )

        self.connect_button.configure(state='disabled')
        self.selector.configure(state='disabled')
        self.leave_button.configure(state='normal')
        self.status.configure(text='Connecting and verifying house...')

        self.worker = threading.Thread(
            target=self.session.run,
            args=(self.emit, self.choose), daemon=False
        )
        self.worker.start()

    def emit(self, event, msg):
        '''Adds event to event queue'''
        self.events.put((event, msg))

    def choose(self, hand, round_no):
        '''Waits for player selection or other person's message'''
        self.emit('choose', {'hand': hand, 'round': round_no})

        while True:
            try:
                return self.choices.get(timeout=0.1)
            
            except queue.Empty:
                if self.session.peer_waiting():
                    return PEER_MESSAGE

    def select(self, index):
        '''Selects card from player's hand'''
        if self.active and 0 <= index < len(self.hand):
            self.selected = index
            self.refresh_cards()

    def submit(self):
        '''Submits selected card'''
        if not self.active or self.selected is None:
            return

        self.pending = self.selected
        self.active = False
        self.prompt.configure(text='Waiting for opponent...')
        self.choices.put(self.selected)
        self.refresh_cards()

    def refresh_cards(self):
        '''Updates card display along with buttons states'''
        for i, card in enumerate(self.cards):
            available = i < len(self.hand)
            card.configure(
                text=str(self.hand[i]) if available else '—',
                state='normal' if available and self.active else 'disabled',
                bg=GOLD if i == self.selected and available else '#f4f1e8'
            )

        self.submit_button.configure(
            state='normal'
            if self.active and self.selected is not None else 'disabled'
        )

    def disconnect(self):
        '''Ends current client session'''
        if self.session is None:
            return

        awaiting_choice = self.active
        self.active = False
        self.refresh_cards()
        self.leave_button.configure(state='disabled')
        self.status.configure(text='Disconnecting...')

        # Send a signed leave or interrupt blocked network I/O.
        if awaiting_choice:
            self.choices.put(None)
        else:
            self.session.cancel()
            self.choices.put(None)

    def close(self):
        '''Closes the session and GUI window'''
        self.closing = True

        if self.worker is not None and self.worker.is_alive():
            self.session.cancel()
            self.choices.put(None)
            self.status.configure(text='Closing session...')
        else:
            self.root.after_cancel(self.poll_id)
            self.root.destroy()

    def poll(self):
        '''Checks queue for new events'''
        try:
            while True:
                event, msg = self.events.get_nowait()
                self.handle(event, msg)
        except queue.Empty:
            pass

        if self.closing and (
            self.worker is None or not self.worker.is_alive()
        ):
            self.root.destroy()
            return

        self.poll_id = self.root.after(30, self.poll)

    def handle(self, event, msg):
        '''Processes session events and updates GUI'''
        if event == 'connected':
            alg = msg['algorithm']
            self.status.configure(text=f'Connected | {alg} | AES-256-GCM')
            self.add_log(
                f'{alg}: house signature verified; RSA-OAEP key exchange confirmed.'
            )

        elif event == 'hand':
            self.hand = list(msg['numbers'])
            self.add_log('Dealt numbers decrypted; house signature verified.')

        elif event == 'choose':
            self.hand = list(msg['hand'])
            self.round_no = msg['round']
            self.round_label.configure(text=f'ROUND {self.round_no} / 3')
            self.prompt.configure(text='Choose one of your numbers')
            self.selected = self.pending = None
            self.active = (
                not self.closing and self.leave_button.instate(['!disabled'])
            )

        elif event == 'invalid':
            self.add_log('House rejected selection. Choose again.')

        elif event == 'sent':
            self.add_log(
                f'Round {msg["round"]}: {msg["number"]} signed and encrypted; '
                'sent to house.'
            )

        elif event == 'round_result':
            if self.pending is not None and 0 <= self.pending < len(self.hand):
                self.hand.pop(self.pending)

            self.selected = self.pending = None

            if msg['winner'] != 'draw':
                self.scores[msg['winner']] += 1

            self.update_score()
            mine = msg['choices'][self.player]
            opponent = msg['choices'][self.opponent]

            self.add_log(
                f'Round {msg["round"]}: {mine} vs {opponent} — '
                f'{self.name(msg["winner"])}. Signature verified.'
            )

        elif event == 'final':
            self.result = msg
            self.active = False
            self.scores = msg['scores']
            self.update_score()

            if msg['winner'] == 'draw':
                result, color = 'Draw', GOLD
            
            elif msg['winner'] == self.player:
                result, color = 'You win!', '#34d399'
            
            else:
                result, color = 'Opponent wins', '#f87171'

            self.prompt.configure(text=result, fg=color)
            self.add_log(
                f'Final: {self.name(msg["winner"])}. House signature verified.'
            )

        elif event in ('error', 'abort'):
            self.active = False
            self.prompt.configure(text='Session ended')
            self.add_log(msg['reason'])

        elif event == 'closed':
            self.active = False
            self.hand.clear()
            self.selected = self.pending = None
            self.leave_button.configure(state='disabled')

            suffix = ' | key released' if msg['established'] else ''
            self.status.configure(text='Session closed' + suffix)

            if msg['established']:
                self.add_log('Session key released; connection closed.')

            if self.result is None:
                self.prompt.configure(
                    text='Session ended — restart to play again'
                )

        self.refresh_cards()

'''Starts poker application'''
if __name__ == '__main__':
    args = parser().parse_args()
    root = tk.Tk()
    PokerGUI(root, args.player, args.algorithm, args.host, args.port)
    root.mainloop()
