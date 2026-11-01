"""测试夹具。

关键约束：`utils/network.py` 在 import 期执行 `monkey.patch_socket()`，
pytest 收集到任何 import utils.network 的测试模块，整个测试进程的 socket
都会被换成 gevent 版。gevent socket 不能跨线程使用，线程版 mock 服务会静默失效。

因此 mock 服务一律跑在**独立子进程**（tests/mock_servers.py），
测试进程只做客户端。这也是本项目历史上 redis mock 踩过的同一个坑。
"""

import pathlib
import socket
import subprocess
import sys
import time

import pytest

PROJECT = pathlib.Path(__file__).resolve().parent.parent
if str(PROJECT) not in sys.path:
    sys.path.insert(0, str(PROJECT))

MOCK = str(PROJECT / 'tests' / 'mock_servers.py')


def free_port() -> int:
    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    port = s.getsockname()[1]
    s.close()
    return port


class _Proc:
    def __init__(self, args):
        self.port = int(args[1])
        self.proc = subprocess.Popen([sys.executable, MOCK] + [str(a) for a in args],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert self.proc.stdout is not None
        line = self.proc.stdout.readline()
        if 'READY' not in line:
            self.proc.kill()
            raise RuntimeError('mock server failed to start: {}'.format(line))

    def stop(self):
        try:
            self.proc.kill()
            self.proc.wait(timeout=5)
        except Exception:
            pass


class _HttpMock:
    def __init__(self, header, body, extra=''):
        self.header = header
        self.body = body
        self.extra = extra
        self.port = 0
        self._proc = None
        self.start()

    def start(self):
        self.port = free_port()
        args = ['http', self.port, self.header, self.body, '200 OK']
        if self.extra:
            args.append(self.extra)
        self._proc = _Proc(args)

    def stop(self):
        if self._proc:
            self._proc.stop()


@pytest.fixture
def http_server(request):
    """HTTP mock 工厂：http_server(header=..., body=...) -> handle(.port)。

    每个实例独立子进程，用完自动清理；测试里改响应内容请新建实例（重启进程），
    不要改运行中的进程（响应已由 argv 固定）。
    """
    made = []

    def factory(header='nginx/1.24.0', body='hello', extra=''):
        m = _HttpMock(header, body, extra)
        made.append(m)
        return m

    yield factory
    for m in made:
        m.stop()


@pytest.fixture
def silent_server():
    """接受连接但永不回包。"""
    port = free_port()
    proc = _Proc(['silent', port])
    yield _Endpoint(proc, port)
    proc.stop()


class _Endpoint:
    """简单句柄：带 .port 与 .stop()。"""

    def __init__(self, proc, port):
        self._proc = proc
        self.port = port

    def stop(self):
        self._proc.stop()


@pytest.fixture
def closed_port():
    return free_port()


@pytest.fixture
def tcp_mock(request):
    """通用 TCP mock 工厂：tcp_mock(greeting=b'...', reply=b'...') -> handle(.port)。

    接受连接后（可选）先发 greeting，读一次最多 3s，（可选）回 reply。
    覆盖绝大多数「发 X 期待 Y」的协议探测器（redis/t3/mysql/pg/ldap/smb/imap/...）。
    """
    made = []

    def factory(greeting=b'', reply=b''):
        proc = _Proc(['tcpmock', free_port(), greeting.hex() or '-', reply.hex() or '-'])
        ep = _Endpoint(proc, proc.port)
        made.append(proc)
        return ep

    yield factory
    for p in made:
        p.stop()


@pytest.fixture
def udp_mock(request):
    """通用 UDP mock 工厂：udp_mock(reply=b'...' | echo=True) -> handle(.port)。"""
    made = []

    def factory(reply=b'', echo=False):
        arg = 'echo' if echo else (reply.hex() or '-')
        proc = _Proc(['udpmock', free_port(), arg])
        ep = _Endpoint(proc, proc.port)
        made.append(proc)
        return ep

    yield factory
    for p in made:
        p.stop()


@pytest.fixture
def tls_http_server(tmp_path):
    """TLS 上立即回 HTTP（与 http_server 区分：验证 https 判定）。"""
    cert, key = _make_cert(tmp_path)
    port = free_port()
    proc = _Proc(['tlshttp', port, cert, key, 'nginx/1.24.0', 'ok'])
    yield _Endpoint(proc, port)
    proc.stop()


def _make_cert(tmp_path):
    cert = tmp_path / 'cert.pem'
    key = tmp_path / 'key.pem'
    if cert.exists():
        return cert, key
    try:
        subprocess.run(
            ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
             '-keyout', str(key), '-out', str(cert), '-days', '1', '-subj', '/CN=localhost'],
            check=True, capture_output=True, timeout=60)
    except Exception as exc:
        pytest.skip('cannot build TLS cert: {}'.format(exc))
    return cert, key


@pytest.fixture
def slow_tls_server(tmp_path):
    """TLS 握手成功但 HTTP 响应延迟 4s（> 探测器超时）。"""
    cert, key = _make_cert(tmp_path)
    port = free_port()
    proc = _Proc(['slowtls', port, cert, key, 4])
    yield _Endpoint(proc, port)
    proc.stop()


def make_plugin(runner, catalog='TEST-001', requires=None, params=None,
                protocol='http', port=80):
    """构造最小插件。runner(url) -> (bool, str)。"""
    from utils import plugin as plugin_mod

    class _Plugin(plugin_mod.PluginBase):
        def set_info(self):
            return dict(name='test plugin', catalog=catalog, protocol=protocol,
                        port=port, requires=requires, params=params)

        def run(self, url, *args, **kwargs):
            return runner(url)

    return _Plugin()
