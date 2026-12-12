"""Portable configuration and the core's v1 process contract (no GUI dependency)."""
from dataclasses import asdict, dataclass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import shutil
from urllib.parse import urlsplit


def data_directory():
    if platform.system() == 'Windows':
        return Path(os.environ.get('LOCALAPPDATA', Path.home() / 'AppData/Local')) / 'Hermes'
    if platform.system() == 'Darwin':
        return Path.home() / 'Library/Application Support/Hermes'
    return Path(os.environ.get('XDG_CONFIG_HOME', Path.home() / '.config')) / 'hermes'


def gateway(value):
    value = value.strip()
    parsed = urlsplit(value if '://' in value else 'https://' + value)
    if (parsed.scheme != 'https' or not parsed.hostname or parsed.username is not None
            or parsed.password is not None or parsed.path not in ('', '/')
            or parsed.query or parsed.fragment):
        raise ValueError('请输入 HTTPS 网关地址，例如 https://gateway.example:443')
    try:
        port = parsed.port if parsed.port is not None else 443
        if not 1 <= port <= 65535:
            raise ValueError()
        host = parsed.hostname.encode('idna').decode('ascii').lower()
        if ':' in host:
            ipaddress.IPv6Address(host)
        elif any(c.isspace() for c in host) or any(c in host for c in '/\\%'):
            raise ValueError()
    except (ValueError, UnicodeError) as error:
        raise ValueError('网关主机名或端口无效') from error
    return host, port


@dataclass
class Profile:
    name: str = '默认网关'
    address: str = ''
    domain: str = ''
    socks_port: int = 1080
    http_port: int = 1081
    insecure_tls: bool = False
    insecure_node_tls: bool = False

    def validate(self):
        gateway(self.address)
        if not self.domain.strip():
            raise ValueError('请先选择或填写登录域 ID')
        for port in (self.socks_port, self.http_port):
            if not 0 <= port <= 65535:
                raise ValueError('代理端口范围为 0–65535；0 表示自动分配')
        if self.socks_port == self.http_port != 0:
            raise ValueError('SOCKS5 与 HTTP 端口不能相同')

    def session_path(self, directory):
        host, port = gateway(self.address)
        key = json.dumps([host, port, self.domain.strip()], ensure_ascii=True)
        digest = hashlib.sha256(key.encode()).hexdigest()
        return directory / 'sessions' / (digest + '.json')

    def gateway_args(self):
        host, port = gateway(self.address)
        return ['--host', host, '--port', str(port)] + (['--insecure-tls'] if self.insecure_tls else [])

    def core_args(self, directory):
        self.validate()
        return self.gateway_args() + [
            '--session-file', str(self.session_path(directory)), '--stdin-control',
            '--socks-bind', f'127.0.0.1:{self.socks_port}',
            '--http-bind', f'127.0.0.1:{self.http_port}',
        ] + (['--insecure-node-tls'] if self.insecure_node_tls else [])

    def verify_session(self, directory, path=None):
        # Do not put credential fields or parser errors into the user interface.
        try:
            value = json.loads((path or self.session_path(directory)).read_text(encoding='utf-8'))
            host, port = gateway(self.address)
            valid = (value['version'] == 1 and value['gateway_host'].lower() == host
                     and value['gateway_port'] == port
                     and value.get('login_domain') == self.domain.strip()
                     and bool(value['sid']))
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            valid = False
        if not valid:
            raise ValueError('该网关和登录域没有可用会话，请先完成网页登录')


def load_profiles(directory):
    try:
        values = json.loads((directory / 'profiles.json').read_text(encoding='utf-8'))
        if not isinstance(values, list) or not values:
            raise ValueError('配置内容无效')
        return [Profile(**value) for value in values]
    except FileNotFoundError:
        return [Profile()]


def save_profiles(directory, profiles):
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / 'profiles.json'
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps([asdict(p) for p in profiles], ensure_ascii=False, indent=2), encoding='utf-8')
    temporary.replace(path)


def find_binary(name, directory=None):
    executable = name + ('.exe' if os.name == 'nt' else '')
    root = Path(__file__).resolve().parents[2]
    candidates = ([Path(directory) / executable] if directory else [])
    candidates += [Path(__file__).resolve().parent / executable,
                   root / 'target/release' / executable, root / 'target/debug' / executable]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate.resolve())
    found = shutil.which(executable)
    if found:
        return found
    raise ValueError(f'找不到 {executable}，请先构建核心或使用 --bin-dir 指定目录')


def decode_event(line):
    event = json.loads(line)
    if not isinstance(event, dict) or event.get('version') != 1:
        raise ValueError('不支持的核心协议版本')
    return event
