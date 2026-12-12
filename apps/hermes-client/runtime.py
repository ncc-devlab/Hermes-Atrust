"""Background process ownership. Only public status messages cross into the UI."""
import json
import os
import queue
import socket
import subprocess
import threading
import tempfile
import time
import urllib.request

from model import decode_event, find_binary


def spawn(args, **kwargs):
    if os.name == 'nt':
        kwargs['creationflags'] = subprocess.CREATE_NO_WINDOW
    # No shell, no credential tracing, bounded messages rather than raw diagnostics.
    return subprocess.Popen(args, stderr=subprocess.DEVNULL, encoding='utf-8', **kwargs)


class Runtime:
    def __init__(self, directory, bin_dir=None, driver='chromedriver'):
        self.directory, self.bin_dir, self.driver = directory, bin_dir, driver
        self.messages = queue.Queue()
        self.cancel = threading.Event()
        self.thread = None
        self.core = None

    @property
    def busy(self):
        return self.thread is not None and self.thread.is_alive()

    def start(self, action, profile):
        if self.busy:
            raise ValueError('请先停止当前操作')
        self.cancel.clear()
        self.thread = threading.Thread(target=self._run, args=(action, profile), daemon=True)
        self.thread.start()

    def stop(self):
        self.cancel.set()

    def _run(self, action, profile):
        try:
            getattr(self, '_' + action)(profile)
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            # Error strings here are local validation/process errors, never raw gateway output.
            self.messages.put(('error', str(error)))
        except Exception:
            self.messages.put(('error', '操作失败，请检查网关、浏览器和网络后重试'))
        finally:
            self.messages.put(('finished', action))

    def _probe(self, profile, args, env=None):
        return spawn([find_binary('atrust-probe', self.bin_dir)] + profile.gateway_args()
                     + ['--http-timeout-seconds', '30'] + args, stdout=subprocess.PIPE, env=env)

    def _collect(self, process, limit=45):
        # communicate drains pipes while timeout lets cancellation remain responsive.
        deadline = time.monotonic() + limit
        try:
            while not self.cancel.is_set():
                try:
                    output, _ = process.communicate(timeout=.2)
                    if process.returncode:
                        raise ValueError('网关操作失败，请检查网络、证书、登录域和浏览器版本')
                    return output
                except subprocess.TimeoutExpired:
                    if time.monotonic() > deadline:
                        raise ValueError('操作超时，请重试')
            raise ValueError('操作已取消')
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.communicate()

    def _discover(self, profile):
        output = self._collect(self._probe(profile, ['auth-config', '--output-json']))
        value = json.loads(output)
        if value.get('version') != 1:
            raise ValueError('不支持的认证发现协议')
        self.messages.put(('methods', value['methods']))

    @staticmethod
    def _driver_request(endpoint, path, method='GET'):
        # Bypass system proxy: WebDriver is strictly a local control connection.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(urllib.request.Request(endpoint + path, method=method), timeout=2) as response:
            return json.load(response)

    def _login(self, profile):
        profile.validate()
        session = profile.session_path(self.directory)
        session.parent.mkdir(parents=True, exist_ok=True)
        candidate = session.with_suffix('.pending.json')
        candidate.unlink(missing_ok=True)
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            port = listener.getsockname()[1]
        endpoint = f'http://127.0.0.1:{port}'
        driver = spawn([self.driver, f'--port={port}', '--allowed-ips=127.0.0.1'], stdout=subprocess.DEVNULL)
        browser_profile = tempfile.TemporaryDirectory(prefix='hermes-login-')
        try:
            deadline = time.monotonic() + 15
            while True:
                if self.cancel.is_set():
                    return
                if driver.poll() is not None:
                    raise ValueError('ChromeDriver 启动失败；请确认其版本与 Chrome / Chromium 匹配')
                try:
                    self._driver_request(endpoint, '/status')
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        raise ValueError('ChromeDriver 启动超时')
                    time.sleep(.15)
            self.messages.put(('status', '请在浏览器完成登录和全部 MFA 步骤，然后关闭该登录窗口'))
            self._collect(self._probe(profile, [
                'cas-login', '--login-domain', profile.domain.strip(),
                '--webdriver-url', endpoint, '--session-file', str(candidate),
                '--timeout-seconds', '900',
            ], env=dict(os.environ, HERMES_CHROME_USER_DATA_DIR=browser_profile.name)), limit=950)
            profile.verify_session(self.directory, candidate)
            candidate.replace(session)
            self.messages.put(('status', '网页登录成功，可以连接'))
        finally:
            try:
                for session in self._driver_request(endpoint, '/sessions').get('value', []):
                    self._driver_request(endpoint, '/session/' + session['id'], 'DELETE')
            except (OSError, ValueError, KeyError):
                pass
            driver.terminate()
            try:
                driver.wait(timeout=5)
            except subprocess.TimeoutExpired:
                driver.kill()
                driver.wait()
            candidate.unlink(missing_ok=True)
            browser_profile.cleanup()

    def _connect(self, profile):
        profile.verify_session(self.directory)
        process = spawn([find_binary('hermes-core', self.bin_dir)] + profile.core_args(self.directory),
                        stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.core = process
        events = queue.Queue()

        def read_events():
            try:
                for line in process.stdout:
                    events.put(line)
            finally:
                events.put(None)

        reader = threading.Thread(target=read_events, daemon=True)
        reader.start()
        stopping = False
        try:
            while True:
                if self.cancel.is_set() and not stopping:
                    stopping = True
                    self.messages.put(('status', '正在关闭核心并清理连接…'))
                    try:
                        process.stdin.write('{"command":"shutdown"}\n')
                        process.stdin.flush()
                    except OSError:
                        pass
                    process.stdin.close()
                try:
                    line = events.get(timeout=.15)
                except queue.Empty:
                    continue
                if line is None:
                    break
                try:
                    event = decode_event(line)
                except ValueError:
                    self.cancel.set()
                    self.messages.put(('error', '核心输出协议无效，正在停止'))
                    continue
                name, data = event.get('event'), event.get('data', {})
                if name == 'ready' and not stopping:
                    self.messages.put(('ready', data.get('listeners', {})))
                elif name == 'authentication_required':
                    self.messages.put(('status', '会话已失效，请停止连接并重新网页登录'))
                elif name in ('error', 'restart_required', 'session_reload_rejected'):
                    self.messages.put(('status', '核心报告异常或需要重启，请重新登录后连接'))
            code = process.wait()
            self.messages.put(('status', '连接已停止' if code == 0 else '核心已退出，请检查会话、网络及代理端口'))
        finally:
            if not process.stdin.closed:
                process.stdin.close()  # EOF requests cleanup, including during startup.
            # Never force-kill the core: allow its network timeout and route cleanup.
            process.wait()
            process.stdout.close()
            reader.join()
            self.core = None
