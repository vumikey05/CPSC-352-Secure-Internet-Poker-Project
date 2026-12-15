'''
Mikey Vu
Shared network and game controller for the terminal and graphic clients
'''
import socket
import select
import threading
from crypto_utils import client_handshake

PEER_MESSAGE = object()

class ClientSession:
    def __init__(self, player, algorithm, host, port):
        self.player = player
        self.algorithm = algorithm
        self.host = host
        self.port = port
        self._socket = None
        self._lock = threading.Lock()
        self._cancelled = threading.Event()

    def cancel(self):
        '''
        Interrupts a blocked netword read, the worker owns channel cleanup
        '''
        self._cancelled.set()
        with self._lock:
            if self._socket is not None:
                try:
                    self._socket.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def peer_waiting(self):
        '''
        Checks for abort or disconnect while the GUI is waiting for a local input
        '''
        with self._lock:
            sock = self._socket
        return sock is not None and bool(select.select([sock], [], [], 0) [0])

    def run(self, emit, choose):
        '''
        Returns an index of None
        '''
        channel = sock = None

        try:
            sock = socket.create_connection((self.host, self.port), timeout=5)
            sock.settimeout(180)
            
            with self._lock:
                self._socket = sock
            
                if self._cancelled.is_set():
                    return 1
            
            channel = client_handshake(sock, self.player, self.algorithm)
            emit('connected', {'player': self.player, 'algorithm': self.algorithm})
            hand, pending = [], None
            
            while not self._cancelled.is_set():
                msg = channel.receive()
                kind = msg['type']
            
                if kind == 'hand':
                    hand = list(msg['numbers'])
                    emit(kind, msg)
            
                elif kind in ('round', 'invalid'):
                    emit(kind, msg)
                    index = choose(tuple(hand), msg['round'])
            
                    if self._cancelled.is_set():
                        return 1
            
                    if index is PEER_MESSAGE:
                        continue
                    
                    if index is None:
                        channel.send({'type': 'leave'})
                        return 0
                    
                    if type(index) is not int or not 0 <= index < len(hand):
                        raise ValueError('Invalid local selection')
                    
                    pending = index
                    channel.send({'type': 'choice', 'round': msg['round'], 'number': hand[index]})
                    emit('sent', {'round': msg['round'], 'number': hand[index]})
                
                elif kind == 'round_result':
                    if pending is None:
                        raise ValueError('No pending choice')
                
                    hand.pop(pending)
                    pending = None
                    emit(kind, msg)
                
                elif kind in ('final', 'abort'):
                    emit(kind, msg)
                    return 0 if kind == 'final' else 1
                
                else:
                    raise ValueError('Unexpected message')
            
            return 1
        
        except (Exception, KeyboardInterrupt) as exc:
            emit('error', {'reason': 'Disconnected' if self._cancelled.is_set() else f'{type(exc).__name__}: {exc}'})
            return 1
       
        finally:
            with self._lock:
                self._socket = None
       
                if channel is not None:
                    channel.close()
       
                elif sock is not None:
                    sock.close()
       
            emit('closed', {'established': channel is not None})
