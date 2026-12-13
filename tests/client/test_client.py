"""Desktop process and session-isolation tests; run without a display."""
import json
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'apps/hermes-client'))
from model import Profile, decode_event, gateway, load_profiles, save_profiles
from runtime import Runtime


class ClientTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.profile = Profile(address='https://gw.example:8443', domain='cas')

    def session(self, profile=None):
        profile = profile or self.profile
        path = profile.session_path(self.directory)
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps({'version': 1, 'gateway_host': 'gw.example', 'gateway_port': 8443,
                                    'login_domain': profile.domain, 'sid': 'secret'}))
        return path

    def test_gateway_normalization_and_rejection(self):
        self.assertEqual(gateway('GW.Example'), ('gw.example', 443))
        self.assertEqual(gateway('https://[::1]:8443/'), ('::1', 8443))
        for address in ('http://gw', 'https://user:pass@gw', 'https://gw/path',
                        'https://gw?token=a', 'https://gw:99999', 'https://gw:0', ''):
            with self.subTest(address=address), self.assertRaises(ValueError):
                gateway(address)

    def test_sessions_partition_gateway_port_and_domain(self):
        from dataclasses import replace
        paths = {p.session_path(self.directory) for p in (
            self.profile, replace(self.profile, address='gw.example'),
            replace(self.profile, domain='other'), replace(self.profile, address='other.example'))}
        self.assertEqual(len(paths), 4)
        self.assertEqual(self.profile.session_path(self.directory).name,
                         replace(self.profile, address='https://GW.EXAMPLE:8443/').session_path(self.directory).name)

    def test_reject_wrong_session_domain(self):
        path = self.session()
        self.profile.verify_session(self.directory)
        value = json.loads(path.read_text())
        value['login_domain'] = 'another-domain'
        path.write_text(json.dumps(value))
        with self.assertRaises(ValueError):
            self.profile.verify_session(self.directory)

    def test_profiles_round_trip_without_credentials(self):
        save_profiles(self.directory, [self.profile])
        self.assertEqual(load_profiles(self.directory), [self.profile])
        self.assertNotIn('sid', (self.directory / 'profiles.json').read_text())

    def test_process_arguments_remain_separate(self):
        self.profile.domain = 'domain with spaces'
        args = self.profile.core_args(self.directory)
        self.assertEqual(args[args.index('--host') + 1], 'gw.example')
        self.assertIn('--stdin-control', args)
        self.assertEqual(args[args.index('--socks-bind') + 1], '127.0.0.1:1080')
        self.profile.http_port = 1080
        with self.assertRaises(ValueError):
            self.profile.core_args(self.directory)

    def test_protocol_version(self):
        self.assertEqual(decode_event('{"version":1,"event":"future"}')['event'], 'future')
        for value in ('{}', 'null', '{"version":2}', 'broken'):
            with self.assertRaises(ValueError):
                decode_event(value)

    def run_core(self, before_ready=''):
        self.session()
        script = self.directory / 'fake_core.py'
        script.write_text('import json, sys, time\n' + before_ready + '\n'
                          'print(json.dumps({"version":1,"event":"ready","data":{"listeners":'
                          '{"socks5":"127.0.0.1:43210","http":"127.0.0.1:43211"}}}),flush=True)\n'
                          'command = json.loads(sys.stdin.readline())\n'
                          'assert command == {"command":"shutdown"}\n')
        def spawn_fake(args, **kwargs):
            return subprocess.Popen([sys.executable, '-u', str(script)], stderr=subprocess.DEVNULL,
                                    encoding='utf-8', **kwargs)
        runtime = Runtime(self.directory)
        with patch('runtime.find_binary', return_value='unused'), patch('runtime.spawn', side_effect=spawn_fake):
            runtime.start('connect', self.profile)
            deadline = time.monotonic() + 5
            messages = []
            if before_ready:
                runtime.stop()  # Stop during online startup, before ready.
            while time.monotonic() < deadline:
                try:
                    item = runtime.messages.get(timeout=.1)
                    messages.append(item)
                    if item[0] == 'ready':
                        runtime.stop()
                    if item[0] == 'finished':
                        break
                except queue.Empty:
                    pass
            runtime.thread.join(timeout=3)
            self.assertFalse(runtime.busy)
            self.assertFalse(any(kind == 'error' for kind, _ in messages), messages)
            return messages

    def test_core_ready_uses_actual_ports_and_shutdown(self):
        messages = self.run_core()
        listeners = next(data for kind, data in messages if kind == 'ready')
        self.assertEqual(listeners['socks5'], '127.0.0.1:43210')
        self.assertIn(('status', '连接已停止'), messages)

    def test_shutdown_during_startup(self):
        messages = self.run_core('time.sleep(.3)')
        self.assertFalse(any(kind == 'ready' for kind, _ in messages))

    def test_browser_login_replaces_only_verified_candidate(self):
        self.session()
        runtime = Runtime(self.directory)
        driver = MagicMock()
        driver.poll.return_value = None
        seen = {}

        def login_process(profile, args, env=None):
            candidate = Path(args[args.index('--session-file') + 1])
            self.assertNotEqual(candidate, profile.session_path(self.directory))
            seen['browser_profile'] = Path(env['HERMES_CHROME_USER_DATA_DIR'])
            self.assertTrue(seen['browser_profile'].is_dir())
            value = json.loads(profile.session_path(self.directory).read_text())
            value['sid'] = 'new-session'
            candidate.write_text(json.dumps(value))
            return subprocess.Popen([sys.executable, '-c', 'pass'], stdout=subprocess.PIPE, text=True)

        with patch('runtime.spawn', return_value=driver), patch.object(runtime, '_probe', side_effect=login_process), \
                patch.object(runtime, '_driver_request', return_value={'value': []}):
            runtime._login(self.profile)
        self.assertEqual(json.loads(self.profile.session_path(self.directory).read_text())['sid'], 'new-session')
        self.assertFalse(seen['browser_profile'].exists())
        driver.terminate.assert_called_once()

    def test_browser_login_cannot_report_success_from_old_session(self):
        path = self.session()
        original = path.read_bytes()
        runtime = Runtime(self.directory)
        driver = MagicMock()
        driver.poll.return_value = None
        process = subprocess.Popen([sys.executable, '-c', 'pass'], stdout=subprocess.PIPE, text=True)
        with patch('runtime.spawn', return_value=driver), patch.object(runtime, '_probe', return_value=process), \
                patch.object(runtime, '_driver_request', return_value={'value': []}):
            with self.assertRaises(ValueError):
                runtime._login(self.profile)
        self.assertEqual(path.read_bytes(), original)
        driver.terminate.assert_called_once()

    def test_discovery_returns_public_metadata(self):
        process = subprocess.Popen([sys.executable, '-c', 'print(\'{"version":1,"methods":'
                                    '[{"login_domain":"cas","auth_name":"SSO","auth_type":"cas"}]}\')'],
                                   stdout=subprocess.PIPE, text=True)
        runtime = Runtime(self.directory)
        with patch.object(runtime, '_probe', return_value=process):
            runtime.start('discover', self.profile)
            runtime.thread.join(timeout=5)
        kind, methods = runtime.messages.get_nowait()
        self.assertEqual(kind, 'methods')
        self.assertEqual(methods[0]['login_domain'], 'cas')


if __name__ == '__main__':
    unittest.main()
