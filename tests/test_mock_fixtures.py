"""测试基建自检：mock 服务夹具本身是否可用。

这层不测业务逻辑，测的是「测试能不能测」：
- READY 竞态（曾经的 bug：READY 在 bind 之前打印，夹具返回时端口还没监听）
- 子进程隔离（线程版 mock 会被 gevent monkey patch 打坏）
- 各 mock 模式确实能驱动对应探测器
"""

import socket

from utils.fingerprint import detect


def test_tcp_mock_banner_drives_detector(tcp_mock):
    srv = tcp_mock(greeting=b'SSH-2.0-OpenSSH_8.9\r\n')
    info = detect('127.0.0.1', srv.port)
    assert info.protocol == 'ssh'
    assert info.confidence == 'high'


def test_tcp_mock_reply_drives_detector(tcp_mock):
    """redis：客户端发 PING 后才回（验证 reply 路径，不是 greeting 路径）。"""
    srv = tcp_mock(reply=b'+PONG\r\n')
    info = detect('127.0.0.1', srv.port)
    assert info.protocol == 'redis'


def test_tls_http_mock_detected_as_https(tls_http_server):
    info = detect('127.0.0.1', tls_http_server.port)
    assert info.protocol == 'https'
    assert 'nginx' in info.products


def test_udp_mock_is_listening(udp_mock):
    srv = udp_mock(echo=True)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(2)
    s.sendto(b'ping', ('127.0.0.1', srv.port))
    data, _ = s.recvfrom(64)
    s.close()
    assert data == b'ping'


def test_port_is_actually_bound_before_fixture_returns(tcp_mock):
    """回归：READY 曾在 bind 之前打印，导致刚拿到端口时连接被拒。"""
    srv = tcp_mock(greeting=b'x')
    s = socket.create_connection(('127.0.0.1', srv.port), timeout=2)
    assert s.recv(8) == b'x'
    s.close()
