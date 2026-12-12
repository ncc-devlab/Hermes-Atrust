#!/usr/bin/env python3
"""Native Wayland/WebKitGTK integration test. Uses a temporary HTTPS CAS/MFA fixture.

Build first: npm --prefix apps/hermes-desktop run build
cargo build -p hermes-desktop -p hermes-core --features hermes-desktop/custom-protocol
python3 scripts/test-desktop.py --binary target/debug/hermes-desktop

Requires an active Wayland session, WebKitWebDriver, Python 3 and openssl.
No ChromeDriver, real credentials, system proxy changes or TUN are used.
"""
import argparse
import base64
import hashlib
import http.server
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request


class Gateway(http.server.BaseHTTPRequestHandler):
    ready = False
    login_loaded = False
    isolated = False
    online_ready = False
    block_verification = False
    verification_started = threading.Event()
    verification_release = threading.Event()

    def do_POST(self):
        self.rfile.read(int(self.headers.get('Content-Length', 0)))
        self.do_GET()

    def do_GET(self):
        route = self.path.split('?', 1)[0]
        headers = {}
        content_type = 'application/json'
        if route.endswith('/authConfig'):
            body = {'code': 0, 'data': {'isLogin': 1 if Gateway.ready else 0, 'csrfToken': 'fixture',
                    'authServerInfoList': [{'loginDomain': 'fixture-cas', 'authType': 'auth/cas',
                    'authName': '本地 CAS 测试', 'loginUrl': '/login'}]}}
        elif route.endswith('/onlineInfo'):
            valid = Gateway.online_ready and 'sid=desktop-fixture' in self.headers.get('Cookie', '')
            if Gateway.block_verification:
                Gateway.verification_started.set()
                Gateway.verification_release.wait(10)
            body = {'code': 0, 'data': {'username': 'fixture-user'}} if valid else {'code': -1, 'data': {'username': ''}}
        elif route.endswith('/clientResource'):
            body = {'code': 0, 'data': {'appList': {'data': {'appInfo': [], 'config': {'nodeGroupConf': {'nodeGroupList': []}}}}, 'sdpPolicy': {'data': {}}}}
        elif route == '/login':
            Gateway.login_loaded = True
            content_type = 'text/html; charset=utf-8'
            # Initial SID is deliberately insufficient: onlineInfo must reject it until MFA completes.
            headers['Set-Cookie'] = 'sid=intermediate; Path=/; Secure; HttpOnly; SameSite=Lax'
            body = '''<!doctype html><meta charset="utf-8"><title>Hermes · 本地 MFA 验证</title>
                <style>body{font:18px system-ui;background:#edf5f1;padding:70px;color:#14594c}</style>
                <h1>本地 CAS / MFA 测试</h1><p>正在等待测试程序完成第二步验证…</p>
                <script>
                (async()=>{let denied=true;try{await window.__TAURI_INTERNALS__.invoke('status');denied=false}catch{}
                fetch('/isolation?denied='+denied)})();
                setInterval(async()=>{if((await(await fetch('/fixture-ready')).json()).ready) location='/portal/shortcut.html'},300);
                </script>'''
        elif route == '/fixture-ready':
            body = {'ready': Gateway.ready}
        elif route == '/isolation':
            Gateway.isolated = 'denied=true' in self.path
            body = {'ok': True}
        elif route == '/portal/shortcut.html':
            headers['Set-Cookie'] = 'sid=desktop-fixture; Path=/; Secure; HttpOnly; SameSite=Lax'
            content_type = 'text/html; charset=utf-8'
            body = '<!doctype html><meta charset="utf-8"><h1>全部验证已完成</h1><p>验证完成，将自动保存会话。</p>'
        else:
            self.send_error(404)
            return
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
        self.send_response(200)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(data)))
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            # Cancelling the isolated WebView may close an in-flight fixture poll.
            pass

    def log_message(self, *_):
        pass


class Driver:
    def __init__(self, port):
        self.base = f'http://127.0.0.1:{port}'
        self.session = None
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def request(self, route, data=None, method=None):
        request = urllib.request.Request(self.base + route, data=None if data is None else json.dumps(data).encode(),
                                         method=method, headers={'Content-Type': 'application/json'})
        try:
            with self.opener.open(request, timeout=45) as response:
                return json.load(response)['value']
        except urllib.error.HTTPError as error:
            raise AssertionError(error.read().decode()) from error

    def execute(self, script, *args):
        return self.request(f'/session/{self.session}/execute/sync', {'script': script, 'args': list(args)})

    def invoke(self, command, args=None):
        return self.request(f'/session/{self.session}/execute/async', {
            'script': '''const done=arguments[arguments.length-1];
              window.__TAURI_INTERNALS__.invoke(arguments[0],arguments[1]).then(value=>done({ok:true,value})).catch(error=>done({ok:false,error:String(error)}));''',
            'args': [command, args or {}]})

    def click(self, id):
        self.execute('document.getElementById(arguments[0]).click()', id)


def wait(check, message, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(.15)
    raise AssertionError(message)


def free_port():
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        return listener.getsockname()[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=Path('target/debug/hermes-desktop'))
    parser.add_argument('--artifacts', type=Path, default=Path('/tmp/hermes-desktop-validation'))
    args = parser.parse_args()
    assert os.environ.get('WAYLAND_DISPLAY'), 'An active Wayland session is required'
    binary = args.binary.resolve()
    args.artifacts.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='hermes-desktop-test-') as directory:
        directory = Path(directory)
        cert, key = directory / 'cert.pem', directory / 'key.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(key),
                        '-out', str(cert), '-days', '1', '-subj', '/CN=localhost'], check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Gateway)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        mock_sysproxy = directory / 'mock-sysproxy.json'
        mock_sysproxy.write_text(json.dumps({'enabled': False, 'pac_url': None}))
        env = dict(os.environ, GDK_BACKEND='wayland', TAURI_WEBVIEW_AUTOMATION='true',
                   HERMES_CONFIG_DIR=str(directory / 'config'),
                   HERMES_SYSPROXY_MOCK_FILE=str(mock_sysproxy))
        env.pop('DISPLAY', None)  # XWayland cannot mask an unsupported Wayland window.
        port = free_port()
        driver = Driver(port)
        with (args.artifacts / 'native.log').open('w') as log:
            process = subprocess.Popen(['WebKitWebDriver', f'--port={port}'], env=env, stdout=log, stderr=log)
            try:
                def driver_ready():
                    try:
                        return driver.request('/status')
                    except OSError:
                        return None
                wait(driver_ready, 'WebKitWebDriver did not start')
                session = driver.request('/session', {'capabilities': {'alwaysMatch': {
                    'webkitgtk:browserOptions': {'binary': str(binary), 'args': []}}}})
                driver.session = session['sessionId']
                wait(lambda: driver.execute('return document.getElementById("save")?.disabled===false'), 'The desktop UI did not initialize')
                assert driver.execute('return document.getElementById("socks_port").value==="21080" && document.getElementById("http_port").value==="21081"')
                assert driver.execute('return document.documentElement.dataset.mode==="local_proxy"')
                assert driver.execute('return ["mode-local_proxy","mode-system_proxy","mode-tun"].every(id=>Boolean(document.getElementById(id)))')
                assert driver.execute('return document.documentElement.scrollWidth <= innerWidth')
                assert driver.execute('return getComputedStyle(document.documentElement).backgroundColor==="rgb(255, 255, 255)"')
                assert driver.execute('return document.getElementById("connect").getBoundingClientRect().height>=48')
                for width, height in [(760, 640), (1060, 780), (1160, 900)]:
                    driver.request(f'/session/{driver.session}/window/rect', {'width': width, 'height': height})
                    assert driver.execute('return document.documentElement.scrollWidth<=innerWidth'), 'UI overflows the native window'
                screenshot = driver.request(f'/session/{driver.session}/screenshot')
                (args.artifacts / 'desktop-white.png').write_bytes(base64.b64decode(screenshot))
                print('PASS: native Wayland window and bundled TypeScript UI', flush=True)
                driver.execute('''const values=arguments[0];for(const [key,value] of Object.entries(values)){
                    const input=document.getElementById(key); if(input.type==='checkbox') input.checked=value;else input.value=value;
                    input.dispatchEvent(new Event('input',{bubbles:true}));}''', {
                        'name': '本地验证网关', 'address': f'https://127.0.0.1:{server.server_port}',
                        'socks_port': '0', 'http_port': '0', 'insecure_tls': True})
                driver.click('discover')
                wait(lambda: driver.execute('return document.getElementById("domain").value==="fixture-cas"'), 'CAS discovery did not populate the domain')
                print('PASS: HTTPS gateway discovery and profile persistence', flush=True)
                driver.click('login')
                wait(lambda: Gateway.login_loaded and Gateway.isolated, 'The isolated login WebView did not load')
                wait(lambda: driver.execute('return !document.getElementById("finish-login").disabled'), 'Login UI is busy')
                assert not driver.invoke('finish_login')['ok'], 'Intermediate MFA session was incorrectly accepted'
                assert not list((directory / 'config').glob('sessions/*.json'))
                print('PASS: isolated WebView and rejection before MFA completion', flush=True)
                Gateway.ready = True
                # authConfig and final SID are still insufficient without onlineInfo.
                time.sleep(3)
                assert not list((directory / 'config').glob('sessions/*.json'))
                Gateway.online_ready = True
                wait(lambda: list((directory / 'config').glob('sessions/*.json')),
                     'Completed MFA was not saved automatically')
                sessions = list((directory / 'config').glob('sessions/*.json'))
                assert len(sessions) == 1
                stored = json.loads(sessions[0].read_text())
                assert stored['sid'] == 'desktop-fixture' and stored['login_domain'] == 'fixture-cas'
                assert sessions[0].stat().st_mode & 0o777 == 0o600
                key_material = json.dumps(['127.0.0.1', server.server_port, 'fixture-cas'])
                assert sessions[0].stem == hashlib.sha256(key_material.encode()).hexdigest()
                public_status = driver.invoke('status')
                assert 'desktop-fixture' not in json.dumps(public_status)
                assert 'desktop-fixture' not in driver.execute('return document.cookie')
                print('PASS: automatic HttpOnly cookie adoption after authConfig + onlineInfo, private session storage', flush=True)
                wait(lambda: driver.execute('return document.documentElement.dataset.phase==="idle" && !document.getElementById("connect").disabled'), 'The main window did not return to idle')
                driver.click('connect')
                wait(lambda: driver.execute('return document.documentElement.dataset.phase==="connected"'), 'The real core did not become ready')
                status = driver.invoke('status')['value']
                assert status['listeners']['socks5'].startswith('127.0.0.1:')
                assert status['listeners']['http'].startswith('127.0.0.1:')
                assert not status['listeners']['socks5'].endswith(':0')
                assert driver.execute('const rect=document.getElementById("listeners").getBoundingClientRect();return rect.height>0 && rect.bottom<=innerHeight'), 'Connected proxy addresses should be visible without scrolling'
                screenshot = driver.request(f'/session/{driver.session}/screenshot')
                (args.artifacts / 'desktop-connected.png').write_bytes(base64.b64decode(screenshot))
                print('PASS: real core startup, dynamic ports and connected UI', flush=True)
                driver.click('connect')
                wait(lambda: driver.execute('return document.documentElement.dataset.phase==="idle"'), 'Core did not shut down')
                driver.click('mode-system_proxy')
                wait(lambda: driver.execute('return document.documentElement.dataset.mode==="system_proxy" && !document.getElementById("connect").disabled'), 'Mode switch did not switch to system_proxy')
                driver.click('connect')
                wait(lambda: driver.execute('return document.documentElement.dataset.phase==="connected"'), 'System proxy mode did not connect')
                sys_status = driver.invoke('status')['value']
                pac_url = sys_status['listeners']['pac_url']
                assert pac_url and pac_url.endswith('/proxy.pac')
                assert json.loads(mock_sysproxy.read_text()) == {'enabled': True, 'pac_url': pac_url}
                with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(pac_url, timeout=3) as resp:
                    assert b'FindProxyForURL' in resp.read()
                driver.click('connect')
                wait(lambda: driver.execute('return document.documentElement.dataset.phase==="idle"'), 'System proxy mode did not shut down')
                assert json.loads(mock_sysproxy.read_text()) == {'enabled': False, 'pac_url': None}
                assert not (directory / 'config' / 'sysproxy-backup.json').exists()
                driver.click('mode-local_proxy')
                wait(lambda: driver.execute('return document.documentElement.dataset.mode==="local_proxy" && !document.getElementById("connect").disabled'), 'Mode switch did not return to local_proxy')
                print('PASS: 5-digit default ports, 3-mode switch, live PAC server and system proxy restoration', flush=True)
                original_session = sessions[0].read_bytes()
                Gateway.block_verification = True
                driver.click('login')
                wait(lambda: Gateway.verification_started.is_set(), 'Background verification did not start')
                cancel_started = time.monotonic()
                assert driver.invoke('cancel_login')['ok']
                assert time.monotonic() - cancel_started < 2, 'Cancellation waited for the network request'
                Gateway.verification_release.set()
                Gateway.block_verification = False
                time.sleep(3)
                assert sessions[0].read_bytes() == original_session, 'Late verification overwrote the cancelled session'
                wait(lambda: driver.execute('return document.documentElement.dataset.phase==="idle"'), 'Login did not cancel')
                assert json.loads(sessions[0].read_text())['sid'] == 'desktop-fixture'
                print('PASS: responsive cancellation during network verification; late results preserve the previous session', flush=True)
                driver.click('connect')
                wait(lambda: driver.execute('return document.documentElement.dataset.phase==="connected"'), 'Core did not restart')
                listener = driver.invoke('status')['value']['listeners']['socks5']
                host, port_text = listener.rsplit(':', 1)
                driver.request(f'/session/{driver.session}/window', method='DELETE')
                def listener_closed():
                    with socket.socket() as client:
                        client.settimeout(.5)
                        return client.connect_ex((host, int(port_text))) != 0
                wait(listener_closed, 'Closing the client left the core listening')
                print('PASS: closing the main window also shuts down the active core', flush=True)
            except Exception:
                if driver.session:
                    try:
                        print('Failure state:', driver.invoke('status'), driver.execute('return document.getElementById("notice")?.textContent'), flush=True)
                        screenshot = driver.request(f'/session/{driver.session}/screenshot')
                        (args.artifacts / 'desktop-failure.png').write_bytes(base64.b64decode(screenshot))
                    except (OSError, AssertionError):
                        pass
                raise
            finally:
                if driver.session:
                    try:
                        driver.request(f'/session/{driver.session}', method='DELETE')
                    except (OSError, AssertionError):
                        pass
                process.terminate()
                process.wait(timeout=10)
                server.shutdown()
                server.server_close()
    print(f'Artifacts: {args.artifacts}')


if __name__ == '__main__':
    main()
