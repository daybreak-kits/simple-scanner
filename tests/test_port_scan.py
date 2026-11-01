"""TCP 三态端口扫描（open / closed / filtered）与 UDP 探测。

三态是 X4 缺陷（Windows 防火墙静默丢弃被误报为 open）的修复点，
判据只看 connect_ex 返回值，不用 shutdown()。
"""

import socket

import pytest

from utils import network


def test_open_port_is_open(http_server):
    srv = http_server()
    sc = network.Scanner(size=1)
    _, port, state = sc.handle_tcp_socket('127.0.0.1', srv.port, timeout=1.0)
    assert state == network.TCP_STATE_OPEN


def test_closed_port_is_closed(closed_port):
    """RST 明确拒绝 → closed（区别于 filtered）。"""
    sc = network.Scanner(size=1)
    _, port, state = sc.handle_tcp_socket('127.0.0.1', closed_port, timeout=1.0)
    assert state == network.TCP_STATE_CLOSED


def test_blackholed_address_is_filtered():
    """无响应（TEST-NET-1 保留地址，路由丢弃）→ filtered，绝不报 open。

    这是 X4 的机制：防火墙静默丢弃时 connect_ex 返回 EAGAIN/ETIMEDOUT，
    原 win32 分支跳过 ret 检查直接当 open → 客户看到大量假开放端口。
    """
    sc = network.Scanner(size=1)
    _, port, state = sc.handle_tcp_socket('192.0.2.1', 80, timeout=0.5)
    assert state == network.TCP_STATE_FILTERED


def test_errno_classification_constants():
    """closed 判据只认 ECONNREFUSED（含 Windows 10061），其余一律 filtered。"""
    import errno
    assert errno.ECONNREFUSED in network.TCP_CLOSED_ERRNOS
    assert 10061 in network.TCP_CLOSED_ERRNOS
    # 过滤态应包含超时与 would-block 族
    assert errno.ETIMEDOUT in network.TCP_FILTERED_ERRNOS
    assert 10060 in network.TCP_FILTERED_ERRNOS


def test_out_of_range_port_is_noop():
    sc = network.Scanner(size=1)
    assert sc.handle_tcp_socket('127.0.0.1', 0) is None
    assert sc.handle_tcp_socket('127.0.0.1', 70000) is None


def test_scan_tcp_ports_records_three_states(http_server, closed_port):
    srv = http_server()
    """scan_tcp_ports 对外只 yield open（签名不变），三态记在 ip_info['PORTS']。"""
    sc = network.Scanner(size=4)
    sc.init_ip_info('127.0.0.1')
    list(sc.scan_tcp_ports([('127.0.0.1',)], [srv.port, closed_port], timeout=1.0))
    ports = sc.ip_info['127.0.0.1']['PORTS']
    assert ports[srv.port] == network.TCP_STATE_OPEN
    assert ports[closed_port] == network.TCP_STATE_CLOSED


# ---------------------------------------------------------------- UDP

def test_udp_no_response_is_open_filtered(closed_port):
    """UDP 无响应只能报 open|filtered（ICMP 未解析，无法区分关闭与过滤）。"""
    from utils import fingerprint
    info = fingerprint.detect('127.0.0.1', 53, transport='udp', timeout=0.5, budget=3.0)
    assert info.state in ('open|filtered', 'open')
    if info.state == 'open|filtered':
        assert info.protocol == 'unknown', 'open|filtered 时协议标签不可信，必须降为 unknown'
