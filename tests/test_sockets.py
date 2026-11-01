"""覆盖 utils/sockets.py 的 Server / ClientTcp / ClientManager / 工具函数。

关键约束（见 tests/conftest.py）：本模块与其他测试文件可能在同一个 pytest 进程里，
一旦 import utils.network 就会触发 gevent monkey.patch_socket()，使 socket 变为
gevent 版，且 gevent socket 的阻塞 recv 不能跨线程切换。

因此：
- mock 服务一律用 conftest 提供的子进程夹具（tcp_mock/http_server/silent_server），
  测试进程只做客户端。
- Server.wait_request 内部用工作线程做阻塞 recv，只有「数据已缓冲、recv 无需等待」
  的场景才能在 gevent 环境跑通；「需真正等待数据」的场景会因 gevent 跨线程切换失败。
  本文件用「客户端先发送、连接保持」的方式保证数据缓冲后再 accept，规避该限制，
  并把真实受限场景写入报告。
"""

import subprocess
import sys
import time

import pytest

from utils import sockets


# --------------------------------------------------------------------------
# 工具函数
# --------------------------------------------------------------------------

class TestHelpers:
    def test_str2byt(self):
        assert sockets.str2byt('abc') == b'abc'

    def test_hex2byt(self):
        assert sockets.hex2byt('6869') == b'hi'

    def test_new(self):
        s = sockets.new('127.0.0.1', 12345)
        assert isinstance(s, sockets.Server)
        assert s.host == '127.0.0.1'
        assert s.port == 12345


# --------------------------------------------------------------------------
# Server
# --------------------------------------------------------------------------

class TestServer:
    def test_init_defaults(self):
        s = sockets.Server()
        assert s.host == '127.0.0.1'
        assert s.port == 3380
        assert s.end_message == b''

    def test_init_custom(self):
        s = sockets.Server(host='0.0.0.0', port=9999, is_block=True)
        assert s.host == '0.0.0.0'
        assert s.port == 9999

    def test_set_end_message_str(self):
        s = sockets.Server('127.0.0.1', 1)
        s.set_end_message('done')
        assert s.end_message == b'done'

    def test_set_end_message_bytes(self):
        s = sockets.Server('127.0.0.1', 1)
        s.set_end_message(b'raw')
        assert s.end_message == b'raw'

    def test_run_listens(self):
        import socket
        s = sockets.Server('127.0.0.1', 0)
        s.run()
        # 确认监听端口可用（bind 到同端口应失败）
        assert s.raw.fileno() != -1

    def test_wait_request_with_data(self, tcp_mock):
        """客户端先发数据、保持连接，使 recv 无需阻塞等待（gevent 兼容）。"""
        # 直接用 tcp_mock 不行：wait_request 需要服务端 Server，这里手写子进程客户端。
        # 用一个 Server 实例，客户端用子进程发送数据并保持连接。
        import socket
        srv = sockets.Server('127.0.0.1', 0)
        srv.run()
        port = srv.raw.getsockname()[1]

        code = (
            "import socket,time;c=socket.socket();c.connect(('127.0.0.1',%d));"
            "time.sleep(0.3);c.sendall(b'hello world');time.sleep(2);c.close()" % port
        )
        p = subprocess.Popen([sys.executable, '-c', code])
        time.sleep(0.6)  # 等客户端连接并缓冲数据
        try:
            host, cport, data = srv.wait_request(bufsize=4096, timeout_nondate=1.5, timeout=60)
            assert host == '127.0.0.1'
            assert data == b'hello world'
        finally:
            p.kill()

    def test_wait_request_multi_continue(self, tcp_mock):
        """bufsize=5，发 6 字节：recv1=5(继续)，recv2=1(break)。"""
        import socket
        srv = sockets.Server('127.0.0.1', 0)
        srv.run()
        port = srv.raw.getsockname()[1]

        code = (
            "import socket,time;c=socket.socket();c.connect(('127.0.0.1',%d));"
            "time.sleep(0.3);c.sendall(b'hello!');time.sleep(2);c.close()" % port
        )
        p = subprocess.Popen([sys.executable, '-c', code])
        time.sleep(0.6)
        try:
            _, _, data = srv.wait_request(bufsize=5, timeout_nondate=1.5, timeout=60)
            assert data == b'hello!'
        finally:
            p.kill()

    def test_wait_request_end_message(self, tcp_mock):
        """end_message 设置后，等待结束向客户端发送该消息。"""
        import socket
        srv = sockets.Server('127.0.0.1', 0)
        srv.run()
        srv.set_end_message('DONE')
        port = srv.raw.getsockname()[1]

        code = (
            "import socket,time;c=socket.socket();c.connect(('127.0.0.1',%d));"
            "time.sleep(0.3);c.sendall(b'ping');time.sleep(0.3);"
            "c.settimeout(2);got=c.recv(4096);print(got.decode());time.sleep(1);c.close()" % port
        )
        p = subprocess.Popen([sys.executable, '-c', code], stdout=subprocess.PIPE, text=True)
        time.sleep(0.6)
        try:
            _, _, data = srv.wait_request(bufsize=4096, timeout_nondate=1.5, timeout=60)
            assert data == b'ping'
            got = p.stdout.readline()
            assert got.strip() == 'DONE'
        finally:
            p.kill()


# --------------------------------------------------------------------------
# ClientTcp
# --------------------------------------------------------------------------

class TestClientTcp:
    def test_init_sets_host_port(self):
        c = sockets.ClientTcp('127.0.0.1', 80)
        assert c.host == '127.0.0.1'
        assert c.port == 80

    def test_connect_explicit_address(self, tcp_mock):
        srv = tcp_mock(reply=b'hi')
        c = sockets.ClientTcp('127.0.0.1', srv.port)
        c.connect(('127.0.0.1', srv.port))
        assert c.is_connect() is True
        c.close()

    def test_connect_implicit_address(self, tcp_mock):
        srv = tcp_mock(reply=b'hi')
        c = sockets.ClientTcp('127.0.0.1', srv.port)
        c.connect()  # 用 self.host/self.port
        assert c.is_connect() is True
        c.close()

    def test_is_connect_before(self):
        c = sockets.ClientTcp('127.0.0.1', 1)
        assert c.is_connect() is False

    def test_rq_disconnected(self):
        c = sockets.ClientTcp('127.0.0.1', 1)
        err, data = c.rq(b'x', retry=1)
        assert isinstance(err, ConnectionError)
        assert data is None

    def test_rq_str_data(self, tcp_mock):
        srv = tcp_mock(reply=b'hi')
        c = sockets.ClientTcp('127.0.0.1', srv.port)
        c.connect()
        err, data = c.rq('ping', bufsize=4096, timeout=2, delay=0.1, retry=1)
        assert err is None
        assert data == b'hi'
        c.close()

    def test_rq_bytes_data(self, tcp_mock):
        srv = tcp_mock(reply=b'world')
        c = sockets.ClientTcp('127.0.0.1', srv.port)
        c.connect()
        err, data = c.rq(b'ping', bufsize=4096, timeout=2, delay=0.1, retry=1)
        assert err is None
        assert data == b'world'
        c.close()

    def test_rq_timeout_zero_skips_recv(self, tcp_mock):
        srv = tcp_mock(reply=b'hi')
        c = sockets.ClientTcp('127.0.0.1', srv.port)
        c.connect()
        err, data = c.rq(b'x', timeout=0, delay=0.1, retry=1)
        assert err is None
        assert data is None
        c.close()

    def test_rq_retry_exhausted(self, tcp_mock):
        """retry 耗尽且每次发送都抛异常时，必须返回 (error, None)。

        原来是「起子进程 accept 后立刻 close」的写法，依赖 RST 到达时机：
        服务端先 close 时 sendall 有时成功、recv 返回 b''，于是返回 (None, b'')
        ——单独跑通过、与其他文件同跑就翻车（2026-10-31 实测）。
        改成注入异常，语义确定。
        """
        srv = tcp_mock(reply=b'')
        c = sockets.ClientTcp('127.0.0.1', srv.port)
        c.connect()
        calls = {'n': 0}

        def boom(_data):
            calls['n'] += 1
            raise ConnectionResetError('injected reset')

        c.sendall = boom
        try:
            err, data = c.rq(b'x', timeout=1, delay=0.01, retry=3)
            assert isinstance(err, ConnectionResetError)
            assert data is None
            assert calls['n'] == 3, 'retry 次数必须用满'
        finally:
            c.close()

    def test_rq_returns_empty_bytes_when_peer_closes_without_data(self, tcp_mock):
        """对端正常关闭且无数据：返回 (None, b'')。

        记录真实语义：这不是异常，但 data 为空 —— 调用方若把「非 None」当成功，
        空字节会让它误以为拿到了响应。扫描器侧必须按「空 = 无证据」处理。
        """
        srv = tcp_mock(reply=b'')
        c = sockets.ClientTcp('127.0.0.1', srv.port)
        c.connect()
        try:
            err, data = c.rq(b'x', timeout=1, delay=0.01, retry=1)
            assert err is None
            assert data == b''
        finally:
            c.close()

    def test_rcv(self, tcp_mock):
        srv = tcp_mock(reply=b'hi')
        c = sockets.ClientTcp('127.0.0.1', srv.port)
        c.connect()
        c.sendall(b'x')
        ret = c.rcv(4096)
        assert ret == b'hi'
        c.close()

    def test_rcv_server_close_returns_all(self, tcp_mock):
        """服务端发送后立即 close -> recv 返回数据后遇 b'' 退出。"""
        import socket, subprocess, sys as _sys, time as _time

        def free_port():
            s = socket.socket(); s.bind(('127.0.0.1', 0))
            p = s.getsockname()[1]; s.close(); return p
        port = free_port()
        code = ("import socket;s=socket.socket();s.bind(('127.0.0.1',%d));s.listen(5);"
                "c,_=s.accept();c.sendall(b'abc');c.close()" % port)
        p = subprocess.Popen([_sys.executable, '-c', code])
        _time.sleep(0.3)
        c = sockets.ClientTcp('127.0.0.1', port)
        c.connect()
        try:
            ret = c.rcv(4096)
            assert ret == b'abc'
        finally:
            p.kill()
            c.close()

    def test_rcv_silent_timeout(self, silent_server):
        """服务端永不回包 -> recv 的 settimeout(0.01) 触发 TimeoutError -> 返回 b''。"""
        c = sockets.ClientTcp('127.0.0.1', silent_server.port)
        c.connect()
        t0 = time.time()
        ret = c.rcv(4096)
        elapsed = time.time() - t0
        assert ret == b''
        assert elapsed < 1.0  # 0.01s 超时立即返回
        c.close()

    def test_close_shutdown_then_close(self, tcp_mock):
        srv = tcp_mock(reply=b'hi')
        c = sockets.ClientTcp('127.0.0.1', srv.port)
        c.connect()
        c.close()
        assert c.is_connect() is False

    def test_close_when_not_connected(self):
        c = sockets.ClientTcp('127.0.0.1', 1)
        c.close()  # is_connect False -> 直接 super().close()
        assert c.fileno() == -1


# --------------------------------------------------------------------------
# ClientManager
# --------------------------------------------------------------------------

class TestClientManager:
    def test_new_tcp_defaults(self):
        cm = sockets.ClientManager()
        assert cm.is_block is True
        assert cm.family == -1
        assert cm._type == -1
        assert cm.proto == -1
        assert cm.timeout == 8

    def test_new_tcp_creates_client(self, tcp_mock):
        srv = tcp_mock(reply=b'hi')
        cm = sockets.ClientManager(is_block=True, timeout=3)
        c = cm.new_tcp('127.0.0.1', srv.port)
        assert isinstance(c, sockets.ClientTcp)
        assert c.host == '127.0.0.1'
        assert c.port == srv.port
        assert c.getblocking() is True
        assert c.gettimeout() == 3

    def test_new_tcp_connects(self, tcp_mock):
        srv = tcp_mock(reply=b'hi')
        cm = sockets.ClientManager(is_block=True, timeout=3)
        c = cm.new_tcp('127.0.0.1', srv.port)
        c.connect()
        assert c.is_connect() is True
        c.close()

    def test_new_tcp_with_params(self, tcp_mock):
        srv = tcp_mock(reply=b'hi')
        cm = sockets.ClientManager(is_block=True, family=-1, _type=-1, proto=-1, timeout=5)
        c = cm.new_tcp('127.0.0.1', srv.port)
        assert c.gettimeout() == 5
        c.close()
