"""Run under a desktop display or xvfb-run; no gateway is contacted."""
from pathlib import Path
import sys
import tempfile
import tkinter as tk

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'apps/hermes-client'))
from main import Client

with tempfile.TemporaryDirectory() as temporary:
    root = tk.Tk()
    app = Client(root, Path(temporary))
    root.update()
    assert root.winfo_width() >= 640
    app.new_profile()
    assert len(app.profiles) == 2
    app.values['address'].set('https://gw.example')
    app.values['domain'].set('cas')
    app.persist(app.read_profile())
    app.runtime.messages.put(('ready', {'socks5': '127.0.0.1:42100', 'http': '127.0.0.1:42101'}))
    app.poll()
    assert '42100' in app.listeners.get()
    app.set_busy(True)
    assert str(app.profiles_box['state']) == 'disabled'
    app.set_busy(False)
    root.geometry('640x630')
    root.update()
    for button in app.action_buttons + [app.stop_button]:
        assert button.winfo_rootx() + button.winfo_width() <= root.winfo_rootx() + root.winfo_width()
    assert app.stop_button.winfo_rooty() + app.stop_button.winfo_height() < root.winfo_rooty() + root.winfo_height()
    app.close()
print('GUI startup, profile editing, status events and minimum layout: OK')
