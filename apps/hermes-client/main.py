#!/usr/bin/env python3
"""Hermes desktop client. Run with Python 3.10+ and Tk 8.6+."""
import argparse
from dataclasses import replace
import queue
import tkinter as tk
from tkinter import messagebox, ttk

from model import Profile, data_directory, load_profiles, save_profiles
from runtime import Runtime


class Client:
    def __init__(self, root, directory, bin_dir=None, driver='chromedriver'):
        self.root, self.directory = root, directory
        self.runtime = Runtime(directory, bin_dir, driver)
        self.profiles = load_profiles(directory)
        self.selected = 0
        self.closing = False
        self.methods = []
        root.title('Hermes · aTrust Client')
        root.geometry('860x710')
        root.minsize(640, 630)
        root.configure(background='#f3f5f9')
        style = ttk.Style(root)
        style.theme_use('clam')
        style.configure('.', font=('TkDefaultFont', 11))
        style.configure('TFrame', background='#f3f5f9')
        style.configure('TLabel', background='#f3f5f9', foreground='#202d42')
        style.configure('Title.TLabel', font=('TkDefaultFont', 25, 'bold'))
        style.configure('Note.TLabel', foreground='#5a687d')
        style.configure('TButton', padding=(14, 9))
        style.configure('Accent.TButton', background='#2356cf', foreground='white')
        style.map('Accent.TButton', background=[('active', '#1945ad'), ('disabled', '#8c9dbb')])
        style.configure('TEntry', padding=7)
        style.configure('TCombobox', padding=7)
        root.columnconfigure(0, weight=1)
        root.rowconfigure(0, weight=1)
        canvas = tk.Canvas(root, background='#f3f5f9', highlightthickness=0)
        canvas.grid(row=0, column=0, sticky='nsew')
        scrollbar = ttk.Scrollbar(root, orient='vertical', command=canvas.yview)
        scrollbar.grid(row=0, column=1, sticky='ns')
        canvas.configure(yscrollcommand=scrollbar.set)
        page = ttk.Frame(canvas, padding=28)
        content = canvas.create_window((0, 0), window=page, anchor='nw')
        page.bind('<Configure>', lambda event: canvas.configure(scrollregion=canvas.bbox('all')))
        canvas.bind('<Configure>', lambda event: canvas.itemconfigure(content, width=event.width))
        root.bind('<MouseWheel>', lambda event: canvas.yview_scroll(-1 if event.delta > 0 else 1, 'units'))
        root.bind('<Button-4>', lambda event: canvas.yview_scroll(-1, 'units'))
        root.bind('<Button-5>', lambda event: canvas.yview_scroll(1, 'units'))
        page.columnconfigure(0, weight=1)
        ttk.Label(page, text='Hermes', style='Title.TLabel').grid(sticky='w')
        ttk.Label(page, text='连接你的工作网络', style='Note.TLabel').grid(sticky='w', pady=(2, 18))
        profiles_row = ttk.Frame(page)
        profiles_row.grid(sticky='ew')
        profiles_row.columnconfigure(0, weight=1)
        self.profiles_box = ttk.Combobox(profiles_row, state='readonly')
        self.profiles_box.grid(row=0, column=0, sticky='ew', padx=(0, 8))
        self.profiles_box.bind('<<ComboboxSelected>>', self.switch_profile)
        self.new_button = ttk.Button(profiles_row, text='新建配置', command=self.new_profile)
        self.new_button.grid(row=0, column=1)
        self.form = ttk.Frame(page)
        self.form.grid(sticky='ew', pady=12)
        self.form.columnconfigure(1, weight=1)
        self.values = {key: tk.StringVar() for key in ('name', 'address', 'domain', 'socks_port', 'http_port')}
        self.insecure_tls = tk.BooleanVar()
        self.insecure_node_tls = tk.BooleanVar()
        self.inputs = []
        for row, (key, label) in enumerate((('name', '配置名称'), ('address', '网关地址'), ('domain', '登录域 ID'),
                                          ('socks_port', 'SOCKS5 端口'), ('http_port', 'HTTP 端口'))):
            ttk.Label(self.form, text=label).grid(row=row, column=0, sticky='w', padx=(0, 20), pady=7)
            if key == 'domain':
                entry = ttk.Combobox(self.form, textvariable=self.values[key])
                self.domain_box = entry
            else:
                entry = ttk.Entry(self.form, textvariable=self.values[key])
            entry.grid(row=row, column=1, sticky='ew', pady=5)
            self.inputs.append(entry)
        ttk.Label(page, text='网关示例：https://gateway.example:443；端口 0 自动分配。',
                  style='Note.TLabel').grid(sticky='w')
        for text, variable in (('允许网关自签证书', self.insecure_tls), ('允许数据节点自签证书', self.insecure_node_tls)):
            check = ttk.Checkbutton(page, text=text, variable=variable)
            check.grid(sticky='w', pady=(8, 0))
            self.inputs.append(check)
        buttons = ttk.Frame(page)
        buttons.grid(sticky='ew', pady=18)
        self.action_buttons = []
        for col, (text, action) in enumerate((('读取登录域', 'discover'), ('网页登录', 'login'), ('连接', 'connect'))):
            button = ttk.Button(buttons, text=text, command=lambda a=action: self.action(a),
                                style='Accent.TButton' if action == 'connect' else 'TButton')
            button.grid(row=0, column=col, padx=(0, 8))
            self.action_buttons.append(button)
        self.stop_button = ttk.Button(buttons, text='停止', command=self.runtime.stop, state='disabled')
        self.stop_button.grid(row=0, column=3)
        self.status = tk.StringVar(value='未连接 · 选择网关和登录域，完成网页登录后连接')
        ttk.Label(page, textvariable=self.status, wraplength=740).grid(sticky='ew', pady=(4, 10))
        self.listeners = tk.StringVar(value='SOCKS5 —    HTTP —')
        ttk.Label(page, textvariable=self.listeners, style='Note.TLabel').grid(sticky='w')
        ttk.Separator(page).grid(sticky='ew', pady=15)
        ttk.Label(page, text='网页登录需要 Chrome / Chromium 和匹配版本的 ChromeDriver。\n'
                  '请完成全部验证后关闭登录窗口；客户端会保存独立会话。\n'
                  '代理模式支持 Windows、Linux、macOS；连接后在应用中配置上述代理地址。',
                  style='Note.TLabel', wraplength=740).grid(sticky='w')
        self.show_profile()
        root.protocol('WM_DELETE_WINDOW', self.close)
        root.after(100, self.poll)

    def read_profile(self, require_domain=True):
        try:
            profile = Profile(**{key: self.values[key].get().strip() for key in ('name', 'address', 'domain')},
                              socks_port=int(self.values['socks_port'].get()),
                              http_port=int(self.values['http_port'].get()),
                              insecure_tls=self.insecure_tls.get(), insecure_node_tls=self.insecure_node_tls.get())
        except ValueError as error:
            raise ValueError('端口必须是整数') from error
        if require_domain:
            profile.validate()
        else:
            profile.gateway_args()
        return profile

    def persist(self, profile):
        self.profiles[self.selected] = profile
        save_profiles(self.directory, self.profiles)
        self.profiles_box.configure(values=[p.name or p.address or '新配置' for p in self.profiles])
        self.profiles_box.current(self.selected)

    def show_profile(self):
        profile = self.profiles[self.selected]
        for key, variable in self.values.items():
            variable.set(getattr(profile, key))
        self.insecure_tls.set(profile.insecure_tls)
        self.insecure_node_tls.set(profile.insecure_node_tls)
        self.profiles_box.configure(values=[p.name or p.address or '新配置' for p in self.profiles])
        self.profiles_box.current(self.selected)
        self.domain_box.configure(values=[])

    def switch_profile(self, _event=None):
        index = self.profiles_box.current()
        try:
            self.persist(self.read_profile(require_domain=False))
        except (ValueError, OSError):
            pass
        self.selected = index
        self.show_profile()

    def new_profile(self):
        try:
            self.persist(self.read_profile(require_domain=False))
        except (ValueError, OSError):
            pass
        self.profiles.append(Profile(name=f'网关 {len(self.profiles) + 1}'))
        self.selected = len(self.profiles) - 1
        self.show_profile()

    def action(self, action):
        try:
            profile = self.read_profile(require_domain=action != 'discover')
            self.persist(profile)
            self.runtime.start(action, replace(profile))
            self.set_busy(True)
            self.listeners.set('SOCKS5 —    HTTP —')
            self.status.set({'discover': '正在读取登录域…', 'login': '正在启动登录浏览器…',
                             'connect': '正在连接网关…'}[action])
        except (ValueError, OSError) as error:
            messagebox.showerror('无法开始操作', str(error), parent=self.root)

    def set_busy(self, busy):
        for widget in self.inputs + self.action_buttons + [self.new_button]:
            widget.configure(state='disabled' if busy else 'normal')
        self.profiles_box.configure(state='disabled' if busy else 'readonly')
        self.stop_button.configure(state='normal' if busy else 'disabled')

    def poll(self):
        try:
            while True:
                kind, data = self.runtime.messages.get_nowait()
                if kind in ('error', 'status'):
                    self.status.set(data)
                elif kind == 'methods':
                    self.methods = data
                    self.domain_box.configure(values=[m['login_domain'] for m in data])
                    if data and not self.values['domain'].get():
                        self.values['domain'].set(data[0]['login_domain'])
                    names = '；'.join(f"{m['auth_name']} ({m['login_domain']})" for m in data)
                    self.status.set('可用登录域：' + (names or '无；可手动填写域 ID'))
                elif kind == 'ready':
                    self.status.set('已连接 · 代理服务就绪')
                    self.listeners.set(f"SOCKS5  {data.get('socks5') or '—'}    HTTP  {data.get('http') or '—'}")
                elif kind == 'finished':
                    self.set_busy(False)
                    if data == 'connect':
                        self.listeners.set('SOCKS5 —    HTTP —')
        except queue.Empty:
            pass
        if self.closing and not self.runtime.busy:
            self.root.destroy()
            return
        self.root.after(100, self.poll)

    def close(self):
        if not self.runtime.busy:
            try:
                self.persist(self.read_profile(require_domain=False))
            except (ValueError, OSError):
                pass
            self.root.destroy()
        else:
            self.closing = True
            self.runtime.stop()
            self.set_busy(True)
            self.stop_button.configure(state='disabled')
            self.status.set('正在清理连接，完成后自动退出…')


def main():
    parser = argparse.ArgumentParser(description='Hermes 跨平台桌面客户端')
    parser.add_argument('--bin-dir', help='hermes-core 和 atrust-probe 所在目录')
    parser.add_argument('--driver', default='chromedriver', help='ChromeDriver 可执行文件路径')
    parser.add_argument('--config-dir', type=__import__('pathlib').Path, default=data_directory())
    args = parser.parse_args()
    root = tk.Tk()
    try:
        Client(root, args.config_dir, args.bin_dir, args.driver)
    except (ValueError, OSError, TypeError) as error:
        messagebox.showerror('配置加载失败', f'请检查 profiles.json：{error}', parent=root)
        root.destroy()
        return
    root.mainloop()


if __name__ == '__main__':
    main()
