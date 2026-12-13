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
    portal_mode = 'webview_ticket'  # 'webview_ticket' or 'cookie_fallback'
    block_verification = False
    verification_started = threading.Event()
    verification_release = threading.Event()

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get('Content-Length', 0)))
        self.handle_route(raw)

    def do_GET(self):
        self.handle_route(b'')

    def handle_route(self, raw):
        route = self.path.split('?', 1)[0]
        cookie = self.headers.get('Cookie', '')
        headers = {}
        content_type = 'application/json'
        valid_sids = ('sid=exchanged-from-ticket', 'sid=desktop-fixture')

        if route.endswith('/authConfig'):
            has_valid_sid = any(token in cookie for token in valid_sids)
            is_login = 1 if (Gateway.ready and (has_valid_sid or Gateway.portal_mode == 'cookie_fallback')) else 0
            if 'sid=exchanged-from-ticket' in cookie:
                is_login = 1
            body = {
                'code': 0,
                'data': {
                    'isLogin': is_login,
                    'security': {'csrfToken': 'fixture'},
                    'pubKey': 'ABCD',
                    'pubKeyExp': '65537',
                    'antiReplayRand': 'fixture-rand',
                    'authServerInfoList': [
                        {
                            'loginDomain': 'fixture-cas',
                            'authType': 'auth/cas',
                            'authName': '本地 CAS 测试',
                            'loginUrl': '/login',
                        }
                    ],
                },
            }
        elif route.endswith('/ticketExchange'):
            if Gateway.portal_mode == 'webview_ticket' and Gateway.ready and Gateway.online_ready:
                body = {'code': 0, 'data': {'sidTicket': 'fixture-sid-ticket-73'}}
            else:
                self.send_error(404)
                return
        elif route.endswith('/sessionIdExchange'):
            payload = json.loads(raw.decode() or '{}')
            if (
                Gateway.portal_mode == 'webview_ticket'
                and Gateway.online_ready
                and payload.get('sidTicket') == 'fixture-sid-ticket-73'
            ):
                headers['Set-Cookie'] = 'sid=exchanged-from-ticket; Path=/; Secure; HttpOnly; SameSite=Lax'
                body = {'code': 0, 'data': {}}
            else:
                body = {'code': 75500002, 'message': 'ticket rejected'}
        elif route.endswith('/onlineInfo'):
            valid = Gateway.online_ready and any(token in cookie for token in valid_sids)
            if Gateway.block_verification:
                Gateway.verification_started.set()
                Gateway.verification_release.wait(10)
            body = (
                {'code': 0, 'data': {'username': 'fixture-user', 'isOnline': True}}
                if valid
                else {'code': 75500002, 'data': {'username': ''}}
            )
        elif route.endswith('/passportTokenExchange'):
            payload = json.loads(raw.decode() or '{}')
            assert payload.get('deviceId'), 'passportTokenExchange must send deviceId'
            body = {
                'code': 0,
                'data': {
                    'username': 'fixture-user',
                    'domain': 'fixture-cas',
                    'passportToken': 'fixture-passport-token-30d',
                },
            }
        elif route.endswith('/clientResource'):
            body = {
                'code': 0,
                'data': {
                    'appList': {
                        'data': {
                            'appInfo': [],
                            'config': {'nodeGroupConf': {'nodeGroupList': []}},
                        }
                    },
                    'sdpPolicy': {'data': {}},
                },
            }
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
            content_type = 'text/html; charset=utf-8'
            if Gateway.portal_mode == 'webview_ticket':
                # Primary path: no final sid cookie in WebView; credentials arrive via portal JS /v1/service/start -> sessionIdExchange.
                body = '''<!doctype html><meta charset="utf-8"><h1>门户激活测试</h1>
                    <script>
                    const timer = setInterval(async () => {
                      const d = await (await fetch('https://127.0.0.1:54630/v1/detect', {method:'POST'})).json();
                      if (d.code !== 0) return;
                      const init = await (await fetch('https://127.0.0.1:54630/v1/service/init', {method:'POST'})).json();
                      if (init.code !== 0) return;
                      const teResp = await fetch('/passport/v1/public/ticketExchange', {method:'POST'});
                      if (!teResp.ok) return;
                      const te = await teResp.json();
                      if (te.code === 0 && te.data && te.data.sidTicket) {
                        clearInterval(timer);
                        const xhr = new XMLHttpRequest();
                        xhr.open('POST', 'https://127.0.0.1:54630/v1/service/start', true);
                        xhr.setRequestHeader('Content-Type', 'application/json');
                        xhr.send(JSON.stringify({data: {sidTicket: te.data.sidTicket}}));
                      }
                    }, 250);
                    </script>'''
            else:
                # Fallback path: no portal JS, only native HttpOnly cookie harvesting.
                headers['Set-Cookie'] = 'sid=desktop-fixture; Path=/; Secure; HttpOnly; SameSite=Lax'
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
            pass

    def log_message(self, *_):
        pass


class Driver:
    def __init__(self, port):
        self.base = f'http://127.0.0.1:{port}'
        self.session = None
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def request(self, route, data=None, method=None):
        request = urllib.request.Request(
            self.base + route,
            data=None if data is None else json.dumps(data).encode(),
            method=method,
            headers={'Content-Type': 'application/json'},
        )
        try:
            with self.opener.open(request, timeout=45) as response:
                return json.load(response)['value']
        except urllib.error.HTTPError as error:
            raise AssertionError(error.read().decode()) from error

    def execute(self, script, *args):
        return self.request(f'/session/{self.session}/execute/sync', {'script': script, 'args': list(args)})

    def invoke(self, command, args=None):
        return self.request(
            f'/session/{self.session}/execute/async',
            {
                'script': '''const done=arguments[arguments.length-1];
                  window.__TAURI_INTERNALS__.invoke(arguments[0],arguments[1]).then(value=>done({ok:true,value})).catch(error=>done({ok:false,error:String(error)}));''',
                'args': [command, args or {}],
            },
        )

    def click(self, elem_id):
        self.execute('document.getElementById(arguments[0]).click()', elem_id)


def wait(check, message, seconds=15):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = check()
        if result:
            return result
        time.sleep(0.15)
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
        subprocess.run(
            [
                'openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                '-keyout', str(key), '-out', str(cert), '-days', '1', '-subj', '/CN=localhost',
            ],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Gateway)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        server.socket = tls.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        mock_sysproxy = directory / 'mock-sysproxy.json'
        mock_sysproxy.write_text(json.dumps({'enabled': False, 'pac_url': None}))
        env = dict(
            os.environ,
            GDK_BACKEND='wayland',
            TAURI_WEBVIEW_AUTOMATION='true',
            HERMES_CONFIG_DIR=str(directory / 'config'),
            HERMES_SYSPROXY_MOCK_FILE=str(mock_sysproxy),
        )
        env.pop('DISPLAY', None)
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
                session = driver.request(
                    '/session',
                    {'capabilities': {'alwaysMatch': {'webkitgtk:browserOptions': {'binary': str(binary), 'args': []}}}},
                )
                driver.session = session['sessionId']
                wait(lambda: driver.execute('return document.getElementById("save")?.disabled===false'), 'The desktop UI did not initialize')
                assert driver.execute('return document.getElementById("socks_port").value==="21080" && document.getElementById("http_port").value==="21081"')
                assert driver.execute('return document.getElementById("toggle-auto-proxy").getAttribute("aria-checked")==="true"')
                assert driver.execute('return document.getElementById("toggle-tun").getAttribute("aria-checked")==="false"')
                assert driver.invoke('app_info')['ok'], 'app_info ACL rejected'
                assert driver.invoke('get_logs', {'sinceId': None})['ok'], 'get_logs ACL rejected'
                for width, height in [(760, 640), (1060, 780), (1160, 900)]:
                    driver.request(f'/session/{driver.session}/window/rect', {'width': width, 'height': height})
                    assert driver.execute('return document.documentElement.scrollWidth<=innerWidth'), 'UI overflows the native window'
                screenshot = driver.request(f'/session/{driver.session}/screenshot')
                (args.artifacts / 'desktop-home.png').write_bytes(base64.b64decode(screenshot))
                print('PASS: native Wayland window, bundled UI and Tauri v2 command ACLs', flush=True)

                # Switch off auto_proxy first to test pure local proxy mode, then test PAC system proxy mode.
                driver.click('toggle-auto-proxy')
                wait(lambda: driver.execute('return document.getElementById("toggle-auto-proxy").getAttribute("aria-checked")==="false"'), 'Auto-proxy toggle failed')
                driver.execute(
                    '''const values=arguments[0];for(const [key,value] of Object.entries(values)){
                    const input=document.getElementById(key); if(input.type==='checkbox') input.checked=value;else input.value=value;
                    input.dispatchEvent(new Event('input',{bubbles:true}));}''',
                    {
                        'name': '本地验证网关',
                        'address': f'https://127.0.0.1:{server.server_port}',
                        'socks_port': '0',
                        'http_port': '0',
                        'insecure_tls': True,
                    },
                )
                driver.click('discover')
                wait(lambda: driver.execute('return document.getElementById("domain").value==="fixture-cas"'), 'CAS discovery did not populate the domain')
                print('PASS: HTTPS gateway discovery and profile persistence', flush=True)

                # 1) Primary path: WebView portal response reception (/v1/service/start sidTicket -> sessionIdExchange)
                Gateway.portal_mode = 'webview_ticket'
                driver.click('login')
                wait(lambda: Gateway.login_loaded and Gateway.isolated, 'The isolated login WebView did not load')
                wait(lambda: driver.execute('return !document.getElementById("finish-login").disabled'), 'Login UI is busy')
                assert not driver.invoke('finish_login')['ok'], 'Intermediate MFA session was incorrectly accepted'
                assert not list((directory / 'config').glob('sessions/*.json'))
                print('PASS: isolated WebView and rejection before MFA completion', flush=True)

                Gateway.ready = True
                time.sleep(2.5)
                assert not list((directory / 'config').glob('sessions/*.json'))
                Gateway.online_ready = True
                wait(lambda: list((directory / 'config').glob('sessions/*.json')), 'WebView response credential reception did not save session')
                sessions = list((directory / 'config').glob('sessions/*.json'))
                assert len(sessions) == 1
                stored1 = json.loads(sessions[0].read_text())
                assert stored1['sid'] == 'exchanged-from-ticket' and stored1['login_domain'] == 'fixture-cas'
                assert stored1['passport_token'] == 'fixture-passport-token-30d'
                assert sessions[0].stat().st_mode & 0o777 == 0o600
                first_device_id = stored1['device_id']
                key_material = json.dumps(['127.0.0.1', server.server_port, 'fixture-cas'])
                assert sessions[0].stem == hashlib.sha256(key_material.encode()).hexdigest()
                print('PASS: WebView portal response credential reception + 30-day passportToken storage', flush=True)

                # 2) Fallback path ("兜底"): native HttpOnly cookie jar harvesting when portal JS/ticketExchange is absent
                wait(lambda: driver.execute('return document.documentElement.dataset.phase==="idle" && !document.getElementById("login").disabled'), 'Main window did not return to idle')
                Gateway.portal_mode = 'cookie_fallback'
                driver.click('login')
                wait(
                    lambda: json.loads(sessions[0].read_text()).get('sid') == 'desktop-fixture',
                    'Cookie harvesting fallback did not adopt HttpOnly cookie',
                )
                stored2 = json.loads(sessions[0].read_text())
                assert stored2['device_id'] == first_device_id, 'device_id must remain stable across re-logins'
                assert stored2['passport_token'] == 'fixture-passport-token-30d'
                public_status = driver.invoke('status')
                assert 'desktop-fixture' not in json.dumps(public_status)
                assert 'fixture-passport-token-30d' not in json.dumps(public_status)
                assert 'desktop-fixture' not in driver.execute('return document.cookie')
                print('PASS: automatic HttpOnly cookie harvesting fallback and stable device identity', flush=True)

                wait(lambda: driver.execute('return document.documentElement.dataset.phase==="idle" && !document.getElementById("connect").disabled'), 'Main window did not return to idle')
                driver.click('connect')
                wait(lambda: driver.execute('return document.documentElement.dataset.phase==="connected"'), 'The real core did not become ready')
                status = driver.invoke('status')['value']
                assert status['listeners']['socks5'].startswith('127.0.0.1:')
                assert status['listeners']['http'].startswith('127.0.0.1:')
                assert not status['listeners']['socks5'].endswith(':0')

                # Verify UI "连接日志" tab displays desktop, auth, and core outputs without secrets
                driver.click('tab-logs')
                wait(
                    lambda: driver.execute('return !document.getElementById("log-list").hidden && document.querySelectorAll("#log-list .log-row").length >= 5'),
                    'Connection logs did not render in UI',
                )
                log_sources = driver.execute('return Array.from(document.querySelectorAll("#log-list .log-source")).map(e=>e.textContent)')
                log_text = driver.execute('return document.getElementById("log-list").innerText')
                assert '桌面' in log_sources and '认证' in log_sources and '核心' in log_sources
                for secret in ('fixture-sid-ticket-73', 'exchanged-from-ticket', 'desktop-fixture', 'fixture-passport-token-30d'):
                    assert secret not in log_text
                screenshot = driver.request(f'/session/{driver.session}/screenshot')
                (args.artifacts / 'desktop-connected-logs.png').write_bytes(base64.b64decode(screenshot))
                print('PASS: real core startup, dynamic ports and live UI logs (desktop + auth + core)', flush=True)

                driver.click('connect')
                wait(lambda: driver.execute('return document.documentElement.dataset.phase==="idle"'), 'Core did not shut down')

                # Enable PAC system auto-proxy and verify live PAC server & clean restoration
                driver.click('toggle-auto-proxy')
                wait(lambda: driver.execute('return document.getElementById("toggle-auto-proxy").getAttribute("aria-checked")==="true" && !document.getElementById("connect").disabled'), 'Auto-proxy switch failed')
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
                driver.click('toggle-auto-proxy')
                wait(lambda: driver.execute('return document.getElementById("toggle-auto-proxy").getAttribute("aria-checked")==="false" && !document.getElementById("connect").disabled'), 'Auto-proxy switch off failed')
                print('PASS: live PAC server and system proxy restoration', flush=True)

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
                        client.settimeout(0.5)
                        return client.connect_ex((host, int(port_text))) != 0

                wait(listener_closed, 'Closing the client left the core listening')
                print('PASS: closing the main window also shuts down the active core', flush=True)
            except Exception:
                if driver.session:
                    try:
                        print('Failure state:', driver.invoke('status'), driver.execute('return document.getElementById("telemetry-notice")?.textContent'), flush=True)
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
