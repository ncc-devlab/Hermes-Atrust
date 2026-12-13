#!/usr/bin/env python3
"""Offline hermes-core process contract tests. Needs Python 3 and openssl.

cargo build -p hermes-core --locked
python3 scripts/test-core.py --binary target/debug/hermes-core
Only temporary files and loopback listeners are used; no real login or routes.
"""
import argparse
import copy
import http.server
import json
import os
from pathlib import Path
import queue
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest


class Gateway(http.server.BaseHTTPRequestHandler):
    rsa_key_path = None
    rsa_modulus_hex = ""

    def do_GET(self):
        self.reply(b"")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.reply(raw)

    def reply(self, raw_body):
        cookie = self.headers.get("Cookie", "")
        set_cookie = None
        if "passportTokenOnline" in self.path:
            payload = json.loads(raw_body.decode() or "{}")
            cipher = bytes.fromhex(payload["passportToken"])
            plain = subprocess.run(
                ["openssl", "pkeyutl", "-decrypt", "-inkey", str(self.rsa_key_path),
                 "-pkeyopt", "rsa_padding_mode:pkcs1"],
                input=cipher, capture_output=True, check=True,
            ).stdout.decode()
            if plain == "valid-passport-token;anti-replay-fixture" and payload.get("deviceId") == "core-device":
                rotated = "rotated-passport-token" if payload.get("updateToken") else ""
                body = {"code": 0, "data": {"passportToken": rotated, "nextService": "",
                        "onlineInfo": {"username": "core-test"}}}
                set_cookie = "sid=recovered-sid-from-token; Path=/; Secure; HttpOnly"
            else:
                body = {"code": 75500200, "message": "invalid passport token"}
        elif "onlineInfo" in self.path and ("invalid" in cookie or "expired-sid" in cookie):
            body = {"code": 75500002, "message": "The session is invalid"}
        elif "authConfig" in self.path and "expired-sid" in cookie:
            body = {"code": 0, "data": {"isLogin": 0, "security": {"csrfToken": "test"},
                    "pubKey": self.rsa_modulus_hex, "pubKeyExp": "65537",
                    "antiReplayRand": "anti-replay-fixture", "authServerInfoList": []}}
        elif "authConfig" in self.path and "needTicket=1" in self.path and "sid=" not in cookie:
            body = {"code": 0, "data": {"isLogin": 0, "security": {"csrfToken": "fresh-csrf"},
                    "pubKey": self.rsa_modulus_hex, "pubKeyExp": "65537",
                    "antiReplayRand": "anti-replay-fixture",
                    "authServerInfoList": [{"loginDomain": "fixture-cas", "authType": "cas",
                                            "authName": "Fixture SSO", "loginUrl": "https://ids.example/?ticket=secret"}]}}
            set_cookie = "sid=prelogin-sid; Path=/; Secure; HttpOnly"
        elif "authConfig" in self.path:
            body = {"code": 0, "data": {"isLogin": 1, "csrfToken": "test",
                    "pubKey": self.rsa_modulus_hex, "pubKeyExp": "65537",
                    "antiReplayRand": "anti-replay-fixture",
                    "authServerInfoList": [{"loginDomain": "fixture-cas", "authType": "cas",
                                            "authName": "Fixture SSO", "loginUrl": "https://ids.example/?ticket=secret"}]}}
        elif "onlineInfo" in self.path:
            body = {"code": 0, "data": {"username": "core-test"}}
        elif "clientResource" in self.path:
            body = {"code": 0, "data": {"appList": {"data": {"appInfo": [], "config": {"nodeGroupConf": {"nodeGroupList": []}}}}, "sdpPolicy": {"data": {}}}}
        else:
            self.send_error(404)
            return
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        if set_cookie:
            self.send_header("Set-Cookie", set_cookie)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


class Core:
    def __init__(self, command, env=None):
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, text=True, env=env)
        self.events = queue.Queue()
        self.seen = []
        self.errors = []
        def output():
            for line in self.process.stdout:
                try:
                    self.events.put(json.loads(line))
                except ValueError:
                    self.events.put({"event": "invalid_json", "line": line})
            self.events.put({"event": "eof"})
        threading.Thread(target=output, daemon=True).start()
        threading.Thread(target=lambda: self.errors.extend(self.process.stderr), daemon=True).start()

    def event(self, name):
        while True:
            event = self.events.get(timeout=15)
            self.seen.append(event)
            if event["event"] == name:
                assert event["version"] == 1
                assert event["pid"] == self.process.pid
                return event["data"]
            if event["event"] in ("eof", "invalid_json", "error"):
                raise AssertionError(f"Expected {name}, got {event}: {''.join(self.errors)}")

    def close(self):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait(timeout=10)
        for stream in (self.process.stdin, self.process.stdout, self.process.stderr):
            stream.close()


class ContractTests(unittest.TestCase):
    def test_public_auth_method_discovery(self):
        if not PROBE_BINARY:
            self.skipTest("pass --probe-binary to test desktop login discovery")
        result = subprocess.run([PROBE_BINARY, "--host", "127.0.0.1", "--port",
                                 str(self.server.server_port), "--insecure-tls", "auth-config", "--output-json"],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"version": 1, "methods": [
            {"login_domain": "fixture-cas", "auth_type": "cas", "auth_name": "Fixture SSO"}]})
        self.assertNotIn("secret", result.stdout)
        self.assertNotIn("csrf", result.stdout)

    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="hermes-core-test-")
        cls.directory = Path(cls.temp.name)
        cert, key = cls.directory / "cert.pem", cls.directory / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", str(key), "-out", str(cert), "-days", "1", "-subj", "/CN=localhost"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        mod_out = subprocess.run(["openssl", "rsa", "-in", str(key), "-modulus", "-noout"],
                                 check=True, capture_output=True, text=True).stdout.strip()
        Gateway.rsa_key_path = key
        Gateway.rsa_modulus_hex = mod_out.split("=", 1)[1].strip()
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Gateway)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(cert, key)
        cls.server.socket = tls.wrap_socket(cls.server.socket, server_side=True)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.session = dict(version=1, saved_unix_ms=0, gateway_host="127.0.0.1",
                           gateway_port=cls.server.server_port, login_method="password", login_domain="test",
                           sid="core-test-only", sid_cookie_name="sid", sid_sig_present=True,
                           device_id="core-device", connection_id="core-connection", sign_key_hex="00" * 32,
                           sign_key_provisional=True, username="core-test",
                           cookies=[dict(name="sid", value="core-test-only", domain="127.0.0.1",
                                         path="/", secure=True, http_only=True)])

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.temp.cleanup()

    def setUp(self):
        self.path = self.directory / "session.json"
        self.write_session(self.session)

    def write_session(self, session):
        temporary = self.directory / "session.tmp"
        temporary.write_text(json.dumps(session))
        temporary.chmod(0o600)
        temporary.replace(self.path)

    def start(self, extra=(), env=None):
        command = [BINARY, "--host", "127.0.0.1", "--port", str(self.server.server_port),
                   "--session-file", str(self.path), "--insecure-tls", *extra]
        core = Core(command, env)
        self.addCleanup(core.close)
        return core

    def listeners(self, core):
        return core.event("ready")["listeners"]

    def test_ready_ports_protocols_and_stdin_shutdown(self):
        core = self.start(["--socks-bind", "127.0.0.1:0", "--http-bind", "127.0.0.1:0",
                           "--dns-bind", "127.0.0.1:0", "--stdin-control"])
        addresses = self.listeners(core)
        self.assertEqual(len(set(addresses.values())), 3)
        for kind in ("socks5", "http"):
            host, port = addresses[kind].split(":")
            with socket.create_connection((host, int(port)), timeout=3) as stream:
                if kind == "socks5":
                    stream.sendall(b"\x05\x01\x00")
                    self.assertEqual(stream.recv(2), b"\x05\x00")
                else:
                    stream.sendall(b"CONNECT unauthorized.invalid:443 HTTP/1.1\r\nHost: unauthorized.invalid\r\n\r\n")
                    self.assertIn(b"502", stream.recv(1024))
        host, port = addresses["dns"].split(":")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            udp.settimeout(3)
            # AAAA returns NODATA locally, without needing an upstream DNS node.
            query = bytes.fromhex("123401000001000000000000") + b"\x04test\x07invalid\x00\x00\x1c\x00\x01"
            udp.sendto(query, (host, int(port)))
            self.assertEqual(udp.recv(4096)[:2], b"\x12\x34")
        core.process.stdin.write('{"command":"unknown"}\n')
        core.process.stdin.flush()
        core.event("command_rejected")
        core.process.stdin.write('{"command":"shutdown"}\n')
        core.process.stdin.flush()
        self.assertEqual(core.event("stopped")["exit_code"], 0)
        self.assertEqual(core.process.wait(timeout=5), 0)
        for address in addresses.values():
            host, port = address.split(":")
            with self.assertRaises(OSError):
                socket.create_connection((host, int(port)), timeout=1)

    def test_session_replacement_and_rejection(self):
        core = self.start(["--socks-bind", "127.0.0.1:0", "--no-http", "--session-poll-seconds", "1", "--stdin-control"])
        self.assertIsNone(self.listeners(core)["http"])
        invalid = copy.deepcopy(self.session)
        invalid["sid"] = invalid["cookies"][0]["value"] = "invalid"
        self.write_session(invalid)
        core.event("session_reload_rejected")
        replacement = copy.deepcopy(self.session)
        replacement["sid"] = replacement["cookies"][0]["value"] = "replacement"
        self.write_session(replacement)
        core.event("session_reloaded")
        core.process.stdin.close()
        self.assertEqual(core.event("stopped")["exit_code"], 0)
        self.assertEqual(core.process.wait(timeout=5), 0)

    def test_auth_and_timer_with_open_stdin(self):
        env = dict(os.environ, HERMES_PROXY_USERNAME="test", HERMES_PROXY_PASSWORD="secret")
        core = self.start(["--socks-bind", "127.0.0.1:0", "--http-bind", "127.0.0.1:0",
                           "--proxy-auth", "--run-seconds", "1", "--stdin-control"], env)
        addresses = self.listeners(core)
        host, port = addresses["socks5"].split(":")
        with socket.create_connection((host, int(port)), timeout=3) as stream:
            stream.sendall(b"\x05\x01\x00")
            self.assertEqual(stream.recv(2), b"\x05\xff")
        host, port = addresses["http"].split(":")
        with socket.create_connection((host, int(port)), timeout=3) as stream:
            stream.sendall(b"CONNECT test.invalid:443 HTTP/1.1\r\nHost: test.invalid\r\n\r\n")
            self.assertIn(b"407", stream.recv(1024))
        core.event("stopped")
        self.assertEqual(core.process.wait(timeout=5), 0)

    @unittest.skipUnless(os.name == "posix", "SIGTERM is a Unix shutdown contract")
    def test_sigterm(self):
        core = self.start(["--socks-bind", "127.0.0.1:0", "--no-http", "--stdin-control"])
        self.listeners(core)
        core.process.send_signal(signal.SIGTERM)
        core.event("stopped")
        self.assertEqual(core.process.wait(timeout=5), 0)

    def test_port_conflict_never_reports_ready(self):
        with socket.socket() as occupied:
            occupied.bind(("127.0.0.1", 0))
            occupied.listen()
            core = self.start(["--socks-bind", "127.0.0.1:0", "--http-bind", f"127.0.0.1:{occupied.getsockname()[1]}"])
            failure = core.event("error")
            self.assertEqual(failure["code"], "runtime_failed")
            self.assertEqual(failure["reason"], "listener_address_in_use")
            self.assertEqual(core.process.wait(timeout=5), 1)
            self.assertNotIn("ready", [event["event"] for event in core.seen])

    def test_check_needs_no_online_session(self):
        stale = copy.deepcopy(self.session)
        stale["gateway_port"] = 1
        self.write_session(stale)
        result = subprocess.run([BINARY, "--host", "127.0.0.1", "--port", "1", "--session-file", str(self.path), "--check"], capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        events = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertEqual(events[0]["event"], "config_valid")
        self.assertFalse(events[0]["data"]["session_verified_online"])

    def test_pac_endpoint_and_unmatched_direct_fallback(self):
        echo = socket.socket()
        echo.bind(("127.0.0.1", 0))
        echo.listen()
        self.addCleanup(echo.close)
        target_port = echo.getsockname()[1]

        def serve_once():
            try:
                conn, _ = echo.accept()
                with conn:
                    data = conn.recv(64)
                    conn.sendall(b"echo:" + data)
            except OSError:
                pass

        threading.Thread(target=serve_once, daemon=True).start()

        core = self.start(["--socks-bind", "127.0.0.1:0", "--http-bind", "127.0.0.1:0",
                           "--pac-bind", "127.0.0.1:0", "--unmatched-direct", "--stdin-control"])
        ready = core.event("ready")
        pac_url = ready["pac_url"]
        self.assertTrue(pac_url.startswith("http://127.0.0.1:") and pac_url.endswith("/proxy.pac"))
        pac_addr = pac_url.split("://", 1)[1].split("/", 1)[0]
        pac_host, pac_port = pac_addr.split(":")
        with socket.create_connection((pac_host, int(pac_port)), timeout=3) as stream:
            stream.sendall(b"GET /proxy.pac HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            response = b""
            while chunk := stream.recv(4096):
                response += chunk
        self.assertIn(b"200 OK", response)
        self.assertIn(b"FindProxyForURL", response)
        self.assertIn(ready["listeners"]["http"].encode(), response)

        http_host, http_port = ready["listeners"]["http"].split(":")
        with socket.create_connection((http_host, int(http_port)), timeout=3) as stream:
            stream.sendall(f"CONNECT 127.0.0.1:{target_port} HTTP/1.1\r\nHost: 127.0.0.1:{target_port}\r\n\r\n".encode())
            self.assertIn(b"200", stream.recv(1024))
            stream.sendall(b"ping")
            self.assertEqual(stream.recv(64), b"echo:ping")

        core.process.stdin.write('{"command":"shutdown"}\n')
        core.process.stdin.flush()
        self.assertEqual(core.event("stopped")["exit_code"], 0)
        self.assertEqual(core.process.wait(timeout=5), 0)

    def test_expired_sid_silently_recovers_via_passport_token_and_emits_info_logs(self):
        expired = copy.deepcopy(self.session)
        expired["login_method"] = "cas"
        expired["sid"] = expired["cookies"][0]["value"] = "expired-sid"
        expired["passport_token"] = "valid-passport-token"
        expired["client_platform"] = "Linux"
        self.write_session(expired)

        clean_env = {k: v for k, v in os.environ.items() if k != "HERMES_LOG"}
        core = self.start(["--socks-bind", "127.0.0.1:0", "--no-http",
                           "--log-level", "info", "--stdin-control"], clean_env)
        self.listeners(core)
        core.process.stdin.write('{"command":"shutdown"}\n')
        core.process.stdin.flush()
        self.assertEqual(core.event("stopped")["exit_code"], 0)
        self.assertEqual(core.process.wait(timeout=5), 0)

        persisted = json.loads(self.path.read_text())
        self.assertEqual(persisted["sid"], "recovered-sid-from-token")
        self.assertEqual(persisted["passport_token"], "rotated-passport-token")
        self.assertEqual(persisted["device_id"], "core-device")

        stderr_text = "".join(core.errors)
        self.assertIn("30 天免密凭证", stderr_text)
        self.assertNotIn("valid-passport-token", stderr_text)
        self.assertNotIn("rotated-passport-token", stderr_text)
        self.assertNotIn("recovered-sid-from-token", stderr_text)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True)
    parser.add_argument("--probe-binary")
    args = parser.parse_args()
    BINARY = str(Path(args.binary).resolve())
    PROBE_BINARY = str(Path(args.probe_binary).resolve()) if args.probe_binary else None
    unittest.main(argv=[__file__], verbosity=2)
