#!/usr/bin/env python3
"""Opt-in native TUN test peer. Requires root and Linux network namespaces.

The listeners are bound BEFORE entering a private network namespace. Raw L3
packets then go through that namespace's real TCP/IP stack to HTTP/UDP/ICMP
services on TEST-NET-3. No host routes, DNS or firewall rules are changed.
This is a protocol fixture, not evidence of compatibility with a real gateway.

sudo python3 scripts/tun-test-peer.py --bind 192.168.122.1 --directory /tmp/hermes-tun-test
sudo python3 scripts/tun-test-peer.py --linux-client /absolute/path/to/atrust-probe --directory /tmp/hermes-tun-test
"""

import argparse
import asyncio
import fcntl
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import struct
import subprocess

TARGET = "203.0.113.77"
VIP = "10.8.0.7"
SID = "hermes-tun-test-only"
TOKEN = b"0123456789abcdef0123456789abcdef"
BODY = bytes(range(256)) * 128


def ip(*args):
    return subprocess.check_output(["ip", *args], text=True)


def namespace():
    os.unshare(os.CLONE_NEWNET)
    ip("link", "set", "lo", "up")


def fixtures(directory, bind, extra_routes=0):
    directory.mkdir(parents=True, exist_ok=True)
    session = dict(
        version=1, saved_unix_ms=0, gateway_host=bind, gateway_port=18443,
        login_method="password", login_domain="test", sid=SID,
        sid_cookie_name="sid", sid_sig_present=True, device_id="tun-test-device",
        connection_id="tun-test-connection", sign_key_hex="00" * 32,
        sign_key_provisional=True, username="tun-test",
        cookies=[dict(name="sid", value=SID, domain=bind, path="/", secure=True, http_only=True)],
    )
    (directory / "session.json").write_text(json.dumps(session))
    (directory / "session.json").chmod(0o600)
    resources = {"code": 0, "data": {
        "appList": {"data": {"appInfo": [{"apps": [{
            "id": "tun-test-app", "nodeGroupId": "tun-test-group", "enableTCPPrefL3": True,
            "addressList": [{"protocol": "all", "host": TARGET, "port": "1-65535"}],
        }]}]}},
        "nodeList": {"data": {"nodeGroupList": []}},
    }}
    # Resource parser's deployment-compatible Config.NodeGroupConf shape.
    resources["data"]["appList"]["data"]["config"] = {"nodeGroupConf": {
        "majorNodeGroup": {"id": "tun-test-group"},
        "nodeGroupList": [{"id": "tun-test-group", "addressInfo": [{"address": bind + ":18444", "type": "ip"}]}],
    }}
    resources["data"]["appList"]["data"]["appInfo"][0]["apps"][0]["addressList"].extend(
        {"protocol": "all", "host": "10.251.%d.%d" % (i // 128, (i % 128) * 2), "port": "1-65535"}
        for i in range(extra_routes)
    )
    (directory / "resource.json").write_text(json.dumps(resources))
    cert, key = directory / "cert.pem", directory / "key.pem"
    if not cert.exists():
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-keyout", str(key), "-out", str(cert), "-days", "2", "-subj", "/CN=hermes-tun-test"],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(cert, key)
    return resources, tls


def listener(bind, port):
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind, port))
    sock.listen(16)
    sock.setblocking(False)
    return sock


async def peer(control, data, tls, resources, seconds):
    namespace()
    ip("addr", "add", TARGET + "/32", "dev", "lo")
    fd = os.open("/dev/net/tun", os.O_RDWR | os.O_NONBLOCK)
    fcntl.ioctl(fd, 0x400454CA, struct.pack("16sH", b"test-peer", 0x1001))
    ip("addr", "add", "10.8.0.1/24", "dev", "test-peer")
    ip("link", "set", "test-peer", "mtu", "1400", "up")
    writer = None
    stats = {"up": 0, "down": 0, "largest_up": 0, "largest_down": 0}

    def receive():
        try:
            packet = os.read(fd, 65535)
        except BlockingIOError:
            return
        if writer is not None and not writer.is_closing():
            writer.write(b"\x05\x94" + struct.pack("!H", len(packet)) + packet)
            stats["down"] += 1
            stats["largest_down"] = max(stats["largest_down"], len(packet))

    asyncio.get_running_loop().add_reader(fd, receive)

    async def http(reader, output):
        try:
            await reader.readuntil(b"\r\n\r\n")
            output.write(b"HTTP/1.1 200 OK\r\nContent-Length: 32768\r\nConnection: close\r\n\r\n" + BODY)
            await output.drain()
        finally:
            output.close()

    class Echo(asyncio.DatagramProtocol):
        def connection_made(self, transport):
            self.transport = transport

        def datagram_received(self, packet, address):
            self.transport.sendto(packet, address)

    async def control_request(reader, output):
        try:
            request = await reader.readuntil(b"\r\n\r\n")
            path = request.split(b" ")[1]
            if b"authConfig" in path:
                response = {"code": 0, "data": {"isLogin": 1, "csrfToken": "tun-test"}}
            elif b"onlineInfo" in path:
                response = {"code": 0, "data": {"username": "tun-test"}}
            elif b"clientResource" in path:
                response = resources
            else:
                raise ValueError("unexpected control endpoint " + str(path))
            body = json.dumps(response).encode()
            output.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: "
                         + str(len(body)).encode() + b"\r\n\r\n" + body)
            await output.drain()
        finally:
            output.close()

    async def node(reader, output):
        nonlocal writer
        try:
            prefix = await reader.readexactly(7)
            assert prefix[:5] == b"\x05\x01\xd0\x53\x00"
            auth = json.loads(await reader.readexactly(int.from_bytes(prefix[5:], "big")))
            assert auth["sid"] == SID
            await reader.readexactly(10)
            output.write(b"\x05\xd0\x53\x00\x00\x02OK\x05\x00\x00\x01" + socket.inet_aton(VIP) + b"\x00\x00")
            await output.drain()
            writer = output
            while True:
                version, command = await reader.readexactly(2)
                assert version == 5
                if command == 0x13:
                    auth = json.loads(await reader.readexactly(int.from_bytes(await reader.readexactly(2), "big")))
                    assert auth["sid"] == SID
                    body = json.dumps({"code": 0, "data": {"conntrackHash": auth["conntrackHash"], "connectToken": TOKEN.decode()}}).encode()
                    output.write(b"\x05\x93\x00" + struct.pack("!H", len(body)) + body)
                elif command == 0x14:
                    token_len = (await reader.readexactly(1))[0]
                    assert await reader.readexactly(token_len) == TOKEN
                    reserved_count = await reader.readexactly(3)
                    for _ in range(reserved_count[2]):
                        packet = await reader.readexactly(int.from_bytes(await reader.readexactly(2), "big"))
                        assert packet[12:16] == socket.inet_aton(VIP)
                        assert packet[16:20] == socket.inet_aton(TARGET)
                        assert len(packet) <= 1400
                        os.write(fd, packet)
                        stats["up"] += 1
                        stats["largest_up"] = max(stats["largest_up"], len(packet))
                elif command == 0x15:
                    assert await reader.readexactly(2) == b"\x00\x00"
                    output.write(b"\x05\x95\x00\x00")
                else:
                    raise ValueError("unexpected L3 command " + str(command))
                await output.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            if writer is output:
                writer = None
            output.close()
            print("peer_stats=" + json.dumps(stats), flush=True)

    services = [await asyncio.start_server(http, TARGET, 18080),
                await asyncio.start_server(control_request, sock=control, ssl=tls),
                await asyncio.start_server(node, sock=data, ssl=tls)]
    echo, _ = await asyncio.get_running_loop().create_datagram_endpoint(Echo, local_addr=(TARGET, 18081))
    print("peer_ready", flush=True)
    try:
        await asyncio.sleep(seconds)
    finally:
        echo.close()
        for service in services:
            service.close()
        os.close(fd)


def linux_test(binary, directory, core_cli=False):
    # Already inside a fresh client namespace. Fake transparent-proxy /1 routes
    # are confined here and never touch the machine's real network.
    ip("link", "add", "v2ray-test", "type", "dummy")
    ip("addr", "add", "198.18.0.1/32", "dev", "v2ray-test")
    ip("link", "set", "v2ray-test", "up")
    ip("route", "add", "0.0.0.0/1", "dev", "v2ray-test")
    ip("route", "add", "128.0.0.0/1", "dev", "v2ray-test")
    before = ip("-j", "-4", "route")
    base = [binary, "--host", "127.0.0.1", "--port", "18443", "--insecure-tls", "tun",
            "--session-file", str(directory / "session.json"), "--insecure-node-tls", "--apply"]
    if core_cli:
        base = [binary, "--host", "127.0.0.1", "--port", "18443", "--insecure-tls", "--tun",
                "--session-file", str(directory / "session.json"), "--insecure-node-tls",
                "--socks-bind", "127.0.0.1:0", "--http-bind", "127.0.0.1:0"]
    for forced in (False, True):
        with (directory / ("linux-kill.log" if forced else "linux-normal.log")).open("w") as log:
            process = subprocess.Popen(base + ["--run-seconds", "10"], stdout=log, stderr=log)
            try:
                import time
                for _ in range(100):
                    ready = None
                    if core_cli:
                        for line in Path(log.name).read_text().splitlines():
                            if line.startswith('{'):
                                event = json.loads(line)
                                if event.get("event") == "ready":
                                    ready = event["data"]
                    if (not core_cli or ready) and "hermes-" in ip("-j", "link") and '"203.0.113.77"' in ip("-j", "route"):
                        break
                    if process.poll() is not None:
                        raise RuntimeError("TUN exited early; inspect " + log.name)
                    time.sleep(0.1)
                else:
                    raise RuntimeError("TUN did not become ready")
                if core_cli:
                    assert ready["mode"] == "tun" and ready["tun"]["vip"] == VIP
                    for protocol, address in ready["listeners"].items():
                        if address is None:
                            continue
                        host, port = address.rsplit(":", 1)
                        with socket.create_connection((host, int(port)), timeout=3) as proxy:
                            if protocol == "socks5":
                                proxy.sendall(b"\x05\x01\x00")
                                assert proxy.recv(2) == b"\x05\x00"
                            elif protocol == "http":
                                proxy.sendall(b"CONNECT unauthorized.invalid:443 HTTP/1.1\r\nHost: unauthorized.invalid\r\n\r\n")
                                assert b"502" in proxy.recv(1024)
                with socket.create_connection((TARGET, 18080), timeout=5) as tcp:
                    tcp.sendall(b"GET / HTTP/1.1\r\nHost: test\r\n\r\n")
                    response = b""
                    while packet := tcp.recv(65535):
                        response += packet
                    assert response.split(b"\r\n\r\n", 1)[1] == BODY
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                    udp.settimeout(5)
                    for size in (1, 512, 1372):
                        packet = bytes(i % 256 for i in range(size))
                        udp.sendto(packet, (TARGET, 18081))
                        assert udp.recv(65535) == packet
                subprocess.run(["ping", "-c", "1", "-W", "3", TARGET], check=True, stdout=subprocess.DEVNULL)
                if forced:
                    process.kill()
                process.wait(timeout=20)
                if not forced:
                    assert process.returncode == 0
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
            for _ in range(100):
                if "hermes-" not in ip("-j", "link"):
                    break
                time.sleep(0.1)
            assert json.loads(ip("-j", "-4", "route")) == json.loads(before)
            print("linux_native_pass=" + ("forced_exit" if forced else "normal_exit"), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bind", default="127.0.0.1")
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--linux-client")
    parser.add_argument("--core-cli", action="store_true", help="--linux-client points to hermes-core instead of atrust-probe")
    parser.add_argument("--seconds", type=int, default=600)
    parser.add_argument("--extra-routes", type=int, default=0, choices=range(0,4096), metavar="0..4095")
    args = parser.parse_args()
    if args.linux_client:
        namespace()
    resources, tls = fixtures(args.directory, args.bind, args.extra_routes)
    control, data = listener(args.bind, 18443), listener(args.bind, 18444)
    if args.linux_client:
        pid = os.fork()
        if pid:
            control.close()
            data.close()
            try:
                linux_test(args.linux_client, args.directory, args.core_cli)
            finally:
                os.kill(pid, signal.SIGTERM)
                os.waitpid(pid, 0)
            return
    asyncio.run(peer(control, data, tls, resources, args.seconds))


if __name__ == "__main__":
    main()
