"""GUI integration tests; require a graphical desktop or xvfb-run on Linux."""
import argparse
import subprocess
import sys
import time
import tkinter as tk
import unittest
from pathlib import Path
from gui import PokerGUI

ROOT = Path(__file__).resolve().parent
CAPTURE = False


class GUITests(unittest.TestCase):
    def game(self, leave=False):
        house = subprocess.Popen([sys.executable, '-u', 'server.py', '--port', '0'], cwd=ROOT,
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        root = None
        players = []
        try:
            first = house.stdout.readline()
            port = int(first.strip().rsplit(':', 1)[1])
            root = tk.Tk()
            root.geometry('720x690+0+0')
            a = PokerGUI(root, 'player1', 'RSA', port=port)
            other = tk.Toplevel(root)
            other.geometry('720x690+730+0')
            b = PokerGUI(other, 'player2', 'DSA', port=port)
            players = [a, b]
            for ui in players:
                ui.connect_button.invoke()
            deadline = time.monotonic() + 15
            captured = False
            disconnected = False
            while time.monotonic() < deadline:
                root.update()
                if leave and not disconnected and all(p.active for p in players):
                    a.leave_button.invoke()
                    disconnected = True
                elif not leave and all(p.active for p in players):
                    if CAPTURE and not captured and all(p.active for p in players):
                        from PIL import ImageGrab
                        a.cards[0].invoke()
                        root.update()
                        ImageGrab.grab(bbox=(0, 0, 720, 690)).save(ROOT/'evidence'/'gui_play.png')
                        captured = True
                    for p in players:
                        if p.active:
                            p.cards[0].invoke()
                            self.assertEqual(p.selected, 0)
                            p.submit_button.invoke()
                if all(p.worker and not p.worker.is_alive() for p in players):
                    time.sleep(.06)
                    root.update()
                    break
                time.sleep(.02)
            self.assertTrue(all(not p.worker.is_alive() for p in players), 'GUI workers did not finish')
            log = first + house.communicate(timeout=5)[0]
            for p in players:
                self.assertIn('key released', p.status.cget('text'))
            self.assertEqual(log.count('session key released'), 2)
            if leave:
                self.assertTrue(disconnected)
                self.assertIn('left the session', log)
                self.assertIn('Game ended before completion', b.log.get('1.0', 'end'))
                self.assertNotEqual(house.returncode, 0)
            else:
                self.assertEqual(house.returncode, 0)
                self.assertEqual(a.result, b.result)
                self.assertEqual(a.round_no, 3)
                self.assertEqual(b.round_no, 3)
                self.assertEqual(a.hand, [])
                self.assertEqual(b.hand, [])
                self.assertEqual(log.count('choice signature verified'), 6)
                if CAPTURE:
                    from PIL import ImageGrab
                    root.update()
                    ImageGrab.grab(bbox=(0, 0, 720, 690)).save(ROOT/'evidence'/'gui_final.png')
                    (ROOT/'evidence'/'gui_house_output.txt').write_text(log)
        finally:
            for p in players:
                if p.worker and p.worker.is_alive():
                    p.session.cancel()
                    p.choices.put(None)
                    p.worker.join(timeout=6)
            if root:
                root.destroy()
            if house.poll() is None:
                house.kill()
            house.communicate()

    def test_mixed_gui_game(self):
        self.game()

    def test_gui_disconnect(self):
        self.game(leave=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--capture', action='store_true', help='Save actual GUI screenshots (requires Pillow and a 1500x800 display)')
    args, rest = parser.parse_known_args()
    CAPTURE = args.capture
    unittest.main(argv=[sys.argv[0]] + rest, verbosity=2)
