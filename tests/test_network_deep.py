"""深度覆盖 utils/network.py 的解析/报文/Scanner 逻辑（不重复 test_port_scan.py）。

关键约束（见 tests/conftest.py）：import utils.network 即触发 gevent monkey.patch_socket()，
因此本模块内的所有 socket 操作都运行在 gevent-patched 环境下；
mock 服务一律用 conftest 提供的子进程夹具（tcp_mock/http_server/silent_server/closed_port）。

真实 ICMP 原始套接字需要 CAP_NET_RAW，本环境 uid=1000 无特权，
因此 ICMPSocket.__init__ 无法真实创建；协议逻辑（send_one/recv_one/send_and_get_detail/
send_and_close）用 __new__ 构造实例 + 打桩底层 sendto/recvfrom/settimeout/close 来驱动，
纯函数 ICMPPacket 的构造/校验和/pack/unpack 直接测。
"""

import contextlib
import io
import struct
import sys

import netaddr
import pytest

from utils import network


# --------------------------------------------------------------------------
# 常量
# --------------------------------------------------------------------------

def test_state_constants():
    assert network.TCP_STATE_OPEN == 'open'
    assert network.TCP_STATE_CLOSED == 'closed'
    assert network.TCP_STATE_FILTERED == 'filtered'


# --------------------------------------------------------------------------
# IP / 端口解析
# --------------------------------------------------------------------------

class TestHandleIP:
    def test_handle_ip_address(self):
        n = network.handle_ip_address('192.168.1.5')
        assert n.network == netaddr.IPAddress('192.168.1.5')
        assert n.prefixlen == 32

    def test_handle_ip_range(self):
        cidrs = network.handle_ip_range('192.168.1.1-192.168.1.10')
        assert [str(c) for c in cidrs] == [
            '192.168.1.1/32', '192.168.1.2/31', '192.168.1.4/30',
            '192.168.1.8/31', '192.168.1.10/32',
        ]

    def test_handle_ip_range_underscore(self):
        cidrs = network.handle_ip_range('192.168.1.1_192.168.1.3')
        assert [str(c) for c in cidrs] == ['192.168.1.1/32', '192.168.1.2/31']

    def test_handle_ip_glob(self):
        assert [str(c) for c in network.handle_ip_glob('192.168.1.*')] == ['192.168.1.0/24']

    def test_handle_ip_glob_tuple(self):
        assert [str(c) for c in network.handle_ip_glob(('192.168.2.*',))] == ['192.168.2.0/24']


class TestIPv4RangeParse:
    def test_single_ip(self):
        s = network.ipv4_range_parse('192.168.1.1')
        assert sorted(str(x) for x in s) == ['192.168.1.1']

    def test_cidr_notation(self):
        s = network.ipv4_range_parse('192.168.1.0/24')
        assert len(s) == 256
        assert '192.168.1.128' in s

    def test_range_notation(self):
        s = network.ipv4_range_parse('192.168.1.1-192.168.1.10')
        assert len(s) == 10
        assert '192.168.1.1' in s and '192.168.1.10' in s

    def test_underscore_range(self):
        s = network.ipv4_range_parse('192.168.1.1_192.168.1.3')
        assert len(s) == 3

    def test_glob(self):
        s = network.ipv4_range_parse('192.168.*.*')
        assert len(s) == 65536

    def test_host_last_octet_range(self):
        # 192.168.1.1-23 -> glob 语义（netaddr 的 1-23 被当成主机范围）
        s = network.ipv4_range_parse('192.168.1.1-23')
        assert len(s) >= 2

    def test_exclusion(self):
        s = network.ipv4_range_parse('192.168.1.0/24, !192.168.1.128/25')
        assert len(s) == 128
        assert '192.168.1.1' in s
        assert '192.168.1.128' not in s

    def test_multiple_entries(self):
        s = network.ipv4_range_parse('10.0.0.1, 10.0.0.2, 10.0.0.3')
        assert len(s) == 3


class TestPortsToRange:
    def test_single(self):
        assert network.ports_to_range([5]) == '5'

    def test_consecutive_range(self):
        assert network.ports_to_range([1, 2, 3]) == '1-3'

    def test_gap(self):
        assert network.ports_to_range([1, 3]) == '1,3'

    def test_two_consecutive(self):
        assert network.ports_to_range([1, 2]) == '1,2'

    def test_three_consecutive_is_range(self):
        assert network.ports_to_range([1, 2, 3, 4, 5]) == '1-5'

    def test_mixed(self):
        assert network.ports_to_range([1, 2, 4, 5, 6, 8]) == '1-2,4-8'

    def test_invalid_skipped(self):
        assert network.ports_to_range([0, 80, 70000]) == '80'

    def test_unsorted_dupes(self):
        assert network.ports_to_range([3, 1, 2, 2, 1]) == '1-3'

    def test_trailing_run_at_end(self):
        # 末尾连续段：else 分支 index==len-1 -> 追加 -port
        assert network.ports_to_range([1, 2, 3, 5, 6]) == '1-3,5,6'
        assert network.ports_to_range([65534, 65535]) == '65534,65535'


class TestRangeToPorts:
    def test_single(self):
        assert network.range_to_ports('80') == {80}

    def test_range(self):
        assert network.range_to_ports('80-82') == {80, 81, 82}

    def test_multiple(self):
        assert network.range_to_ports('80-82,443') == {80, 81, 82, 443}

    def test_mixed_separators(self):
        assert network.range_to_ports('21-23 ;22\n 21') == {21, 22, 23}

    def test_bad_range_format(self):
        with pytest.raises(ValueError):
            network.range_to_ports('80-')

    def test_negative(self):
        with pytest.raises(ValueError):
            network.range_to_ports('-5')

    def test_out_of_upper(self):
        with pytest.raises(ValueError):
            network.range_to_ports('70000')

    def test_out_of_lower(self):
        with pytest.raises(ValueError):
            network.range_to_ports('0-65536')


# --------------------------------------------------------------------------
# 报文类
# --------------------------------------------------------------------------

class TestBytesPacketBase:
    def test_to_hex(self):
        p = network.BytesPacketBase()
        p._rawdata = b'\x01\x02\xab'
        assert p.to_hex() == '0102ab'

    def test_show_single_row(self):
        p = network.BytesPacketBase()
        p._rawdata = b'\x01\x02'
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            p.show()
        # 默认 sep=' '：首字节无前缀，后续字节用 sep 连接
        assert buf.getvalue() == '01 02\n'

    def test_show_multi_row(self):
        p = network.BytesPacketBase()
        p._rawdata = bytes(range(17))  # 17 bytes -> two rows
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            p.show()
        out = buf.getvalue()
        assert '\n' in out
        assert out.startswith('00 01')

    def test_str(self):
        p = network.BytesPacketBase()
        assert str(p).startswith('<utils.network.BytesPacketBase')

    def test_str_with_callable_attr(self):
        # __str__ 中 isinstance(value, Callable) -> continue 分支
        p = network.BytesPacketBase()
        p.callable_attr = lambda: None
        p.simple = 1
        s = str(p)
        assert 'callable_attr' not in s
        assert 'simple=1' in s

    def test_str_with_attrs(self):
        p = network.ICMPPacket(type_=8, code=0, identifier=100, sequence=2, payload=b'ab')
        s = str(p)
        assert 'type_=8' in s and 'identifier=100' in s and 'payload=b\'ab\'' in s


class TestIPPacket:
    def test_include_exclude_noop(self):
        p = network.IPPacket()
        assert p.include() is None
        assert p.exclude() is None


class TestICMPPacket:
    def test_default_identifier_is_pid_masked_to_16bit(self):
        """identifier 是 16 位字段：缺省取 pid，但必须 & 0xFFFF。

        原实现直接用 os.getpid()，pid > 65535 时 pack() 抛 struct.error
        （2026-10-31 审计复现，本机 pid 约 20 万）。
        """
        import os
        p = network.ICMPPacket()
        assert p.identifier == os.getpid() & 0xFFFF
        assert 0 <= p.identifier <= 0xFFFF
        p.pack()          # 必须能打包，不再崩

    def test_incr_sequence(self):
        p = network.ICMPPacket(sequence=5)
        p.incr_sequence()
        assert p.sequence == 6

    def test_checksum_roundtrip(self):
        p = network.ICMPPacket(type_=8, code=0, identifier=1234, sequence=1, payload=b'hello')
        packed = p.pack()
        # 用端到端进位法验证校验和
        assert _verify_checksum(packed)

    def test_checksum_odd_length_padding(self):
        csum = network.ICMPPacket.get_checksum(b'\x08\x00\x00')  # 3 bytes -> pad to 4
        assert 0 <= csum <= 0xFFFF

    def test_pack_unpack_roundtrip(self):
        p = network.ICMPPacket(type_=8, code=0, identifier=1234, sequence=1, payload=b'hello')
        packed = p.pack()
        u = network.ICMPPacket.unpack(packed)
        assert u.type_ == 8
        assert u.code == 0
        assert u.identifier == 1234
        assert u.sequence == 1
        assert u.payload == b'hello'

    def test_pack_sets_rawdata(self):
        p = network.ICMPPacket(type_=8, code=0, identifier=7, sequence=0)
        p.pack()
        assert p._rawdata.startswith(b'\x08\x00')

    def test_unpack_payload_after_8bytes(self):
        u = network.ICMPPacket.unpack(b'\x08\x00\x00\x00\x00\x01\x00\x01hello')
        assert u.payload == b'hello'

    def test_default_identifier_pack_never_overflows(self):
        """回归：pid > 65535 时也必须能 pack（曾抛 struct.error）。"""
        import os
        p = network.ICMPPacket(payload=b'ab')
        assert len(p.pack()) == 8 + 2

    def test_explicit_identifier_preserved(self):
        """显式给 identifier 时不能被 mask 掉（值本身就在范围内）。"""
        p = network.ICMPPacket(identifier=1234, payload=b'x')
        assert p.identifier == 1234


def _verify_checksum(raw: bytes) -> bool:
    if len(raw) % 2:
        raw += b'\x00'
    total = 0
    for i in range(0, len(raw), 2):
        total += struct.unpack('!H', raw[i:i + 2])[0]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total == 0xFFFF


# --------------------------------------------------------------------------
# ICMPSocket 协议逻辑（打桩底层 socket，真实 raw socket 无特权）
# --------------------------------------------------------------------------

@pytest.fixture
def stub_icmp_socket(monkeypatch):
    """把 ICMPSocket 的底层方法换成桩，返回一个构造器。

    send_to 记录发送的 payload；recv 行为由注入的 recv_behavior 决定。
    """
    sent = []
    stubbed = {}

    def make(recv_behavior):
        # 打桩类方法（类属性），实例由 __new__ 构造跳过需要特权的 __init__
        monkeypatch.setattr(
            network.ICMPSocket, 'sendto',
            lambda self, data, flags, addr: (sent.append(data), len(data))[1], raising=False)
        monkeypatch.setattr(
            network.ICMPSocket, 'settimeout',
            lambda self, t: stubbed.setdefault('_timeout', set()).add(t) if True else None,
            raising=False)
        monkeypatch.setattr(
            network.ICMPSocket, 'close',
            lambda self: stubbed.setdefault('_closed', []).append(True), raising=False)
        monkeypatch.setattr(
            network.ICMPSocket, 'recvfrom', recv_behavior, raising=False)
        inst = object.__new__(network.ICMPSocket)
        return inst, sent, stubbed

    return make


def _echo_reply(type_=0, code=0, identifier=999, seq=0, payload=b''):
    """构造 20 字节 IP 头 + ICMP 应答报文。"""
    icmp = network.ICMPPacket(type_=type_, code=code, identifier=identifier,
                              sequence=seq, payload=payload).pack()
    return b'\x45\x00\x00\x1c' + b'\x00' * 16 + icmp


class TestICMPSocket:
    def test_init_sets_timeout(self, monkeypatch):
        monkeypatch.setattr(network.socket.socket, '__init__', lambda self, *a, **k: None, raising=False)
        s = network.ICMPSocket(timeout=0.5)
        assert s.gettimeout() == 0.5

    def test_send_one(self, stub_icmp_socket):
        make = stub_icmp_socket
        inst, sent, _ = make(lambda self, bufsize: None)
        packet = inst.send_one('10.0.0.1', identifier=999, payload=b'ab')
        assert len(sent) == 1
        # 校验和已验证的报文
        assert _verify_checksum(sent[0])
        assert packet.sequence == 1  # incr_sequence 被调用

    def test_recv_one_match(self, stub_icmp_socket):
        make = stub_icmp_socket
        inst, _, _ = make(lambda self, bufsize: (_echo_reply(identifier=999), ('10.0.0.1', 0)))
        src, p = inst.recv_one(identifier=999)
        assert src == '10.0.0.1'
        assert p.type_ == 0 and p.code == 0 and p.identifier == 999

    def test_recv_one_mismatch(self, stub_icmp_socket):
        make = stub_icmp_socket
        inst, _, _ = make(lambda self, bufsize: (_echo_reply(identifier=999), ('10.0.0.1', 0)))
        assert inst.recv_one(identifier=111) is None

    def test_send_and_get_detail_success(self, stub_icmp_socket, monkeypatch):
        # send_and_get_detail 调 send_one 不传 identifier -> 缺省 os.getpid()；
        # 打桩 getpid 为小值以规避真实缺陷（pid>65535 时 pack 溢出）。
        monkeypatch.setattr(network.os, 'getpid', lambda: 12345)
        make = stub_icmp_socket
        inst, _, _ = make(lambda self, bufsize: (_echo_reply(identifier=12345), ('10.0.0.1', 0)))
        detail = inst.send_and_get_detail('10.0.0.1', timeout=1.0, payload=b'ab')
        assert detail is not None
        dst, replay_ip, packet = detail
        assert dst == '10.0.0.1'
        assert replay_ip == '10.0.0.1'
        assert isinstance(packet, network.ICMPPacket)
        assert packet.identifier == 12345
        assert packet.type_ == 0 and packet.code == 0

    def test_send_and_get_detail_wrong_type(self, stub_icmp_socket, monkeypatch):
        monkeypatch.setattr(network.os, 'getpid', lambda: 12345)
        make = stub_icmp_socket
        # type_=8 表示 echo request，非应答 -> 判定为不可达
        inst, _, _ = make(lambda self, bufsize: (_echo_reply(type_=8, identifier=12345), ('10.0.0.1', 0)))
        assert inst.send_and_get_detail('10.0.0.1', timeout=1.0, payload=b'ab') is None

    def test_send_and_get_detail_timeout(self, stub_icmp_socket, monkeypatch):
        monkeypatch.setattr(network.os, 'getpid', lambda: 12345)
        make = stub_icmp_socket

        def timeout_recv(self, bufsize):
            raise TimeoutError('timed out')

        inst, _, _ = make(timeout_recv)
        assert inst.send_and_get_detail('10.0.0.1', timeout=1.0, payload=b'ab') is None

    def test_send_and_close_success(self, stub_icmp_socket, monkeypatch):
        monkeypatch.setattr(network.os, 'getpid', lambda: 12345)
        make = stub_icmp_socket
        inst, _, stubbed = make(lambda self, bufsize: (_echo_reply(identifier=12345), ('10.0.0.1', 0)))
        r = inst.send_and_close('10.0.0.1', timeout=1.0, payload=b'ab', retry=1)
        assert r == '10.0.0.1'
        assert stubbed.get('_closed') == [True]

    def test_send_and_close_fail_all_retries(self, stub_icmp_socket, monkeypatch):
        monkeypatch.setattr(network.os, 'getpid', lambda: 12345)
        make = stub_icmp_socket

        def timeout_recv(self, bufsize):
            raise TimeoutError('timed out')

        inst, _, stubbed = make(timeout_recv)
        r = inst.send_and_close('10.0.0.1', timeout=1.0, payload=b'ab', retry=2)
        assert r is None
        assert stubbed.get('_closed') == [True]


# --------------------------------------------------------------------------
# Scanner：解析 / 记账 / 展示 / 生成
# --------------------------------------------------------------------------

class TestScannerParseAddress:
    def test_str_ips(self):
        sc = network.Scanner(size=4)
        ips = sc.parse_address('192.168.1.1, 192.168.1.2')
        assert sorted(str(x) for x in ips) == ['192.168.1.1', '192.168.1.2']
        assert set(sc.ip_info) >= {'192.168.1.1', '192.168.1.2', 'no-dns-resolution'}

    def test_str_domain(self):
        sc = network.Scanner(size=4)
        ips = sc.parse_address('localhost')
        assert '127.0.0.1' in [str(x) for x in ips]
        assert sc.host_ip_map.get('localhost') == '127.0.0.1'

    def test_str_unresolvable_domain_skipped(self):
        sc = network.Scanner(size=4)
        ips = sc.parse_address('no-such-host.invalid, 10.0.0.5')
        assert [str(x) for x in ips] == ['10.0.0.5']
        assert 'no-dns-resolution' in sc.ip_info

    def test_iterable_domain_mapping_branch(self, monkeypatch):
        # parse_address 域名路径中 has_ip_info 为 False 的分支（465 行）
        sc = network.Scanner(size=4)
        # 用已解析的 IP 模拟 gethostbyname 结果：先解析得到 IP，再走 domain 分支
        monkeypatch.setattr(network.socket, 'gethostbyname', lambda h: '10.0.0.9')
        sc.init_ip_info('10.0.0.9')  # 预置 ip_info，使 has_ip_info 为 True（走 else 分支外的记录路径）
        ips = sc.parse_address('somehost.example')
        assert '10.0.0.9' in [str(x) for x in ips]
        # 反向：不预置，走 init_ip_info(ip, {'RECORDS': set(...)}) 分支
        sc2 = network.Scanner(size=4)
        ips2 = sc2.parse_address('otherhost.example')
        assert '10.0.0.9' in [str(x) for x in ips2]
        assert sc2.ip_info['10.0.0.9']['RECORDS'] == {'otherhost.example'}
        sc = network.Scanner(size=4)
        ips = sc.parse_address([netaddr.IPAddress('10.0.0.1'), netaddr.IPAddress('10.0.0.2')])
        assert sorted(str(x) for x in ips) == ['10.0.0.1', '10.0.0.2']
        assert set(sc.ip_info) == {'10.0.0.1', '10.0.0.2'}

    def test_iterable_IPSet(self):
        sc = network.Scanner(size=4)
        s = netaddr.IPSet([netaddr.IPAddress('10.0.0.1'), netaddr.IPAddress('10.0.0.2')])
        ips = sc.parse_address(s)
        assert sorted(str(x) for x in ips) == ['10.0.0.1', '10.0.0.2']


class TestScannerIpInfo:
    def test_init_has_defaults(self):
        sc = network.Scanner(size=4)
        info = sc.init_ip_info('10.0.0.1')
        assert info['IP'] == '10.0.0.1'
        assert info['RECORDS'] == set()
        assert info['ALIVE'] is False
        assert info['PORTS'] == {}

    def test_init_with_value(self):
        sc = network.Scanner(size=4)
        info = sc.init_ip_info('10.0.0.1', {'RECORDS': set(['h1'])})
        assert info['RECORDS'] == {'h1'}

    def test_has_ip_info(self):
        sc = network.Scanner(size=4)
        assert sc.has_ip_info('10.0.0.1') is None
        sc.init_ip_info('10.0.0.1')
        assert sc.has_ip_info('10.0.0.1')['IP'] == '10.0.0.1'

    def test_log_alive(self):
        sc = network.Scanner(size=4)
        sc.init_ip_info('10.0.0.1')
        info = sc.log_ip_info_alive('10.0.0.1', True)
        assert info['ALIVE'] is True

    def test_log_port(self):
        sc = network.Scanner(size=4)
        sc.init_ip_info('10.0.0.1')
        info = sc.log_ip_info_port('10.0.0.1', 80, network.TCP_STATE_OPEN)
        assert info['PORTS'] == {80: 'open'}

    def test_log_records(self):
        sc = network.Scanner(size=4)
        sc.init_ip_info('10.0.0.1')
        sc.log_ip_info_records('10.0.0.1', 'rec1')
        sc.log_ip_info_records('10.0.0.1', 'rec2')
        assert sc.ip_info['10.0.0.1']['RECORDS'] == {'rec1', 'rec2'}


class TestScannerShow:
    def test_show_empty(self):
        sc = network.Scanner(size=4)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            sc.show()
        assert buf.getvalue() == 'no host found.\n'

    def test_show_alive_only(self):
        sc = network.Scanner(size=4)
        sc.init_ip_info('10.0.0.1')
        sc.log_ip_info_alive('10.0.0.1', True)
        sc.log_ip_info_port('10.0.0.1', 80, 'open')
        sc.log_ip_info_records('10.0.0.1', 'rec1')
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            sc.show()
        out = buf.getvalue()
        assert '10.0.0.1' in out
        assert '80:open' in out

    def test_show_skips_dead_when_alive_only(self):
        sc = network.Scanner(size=4)
        sc.init_ip_info('10.0.0.9')
        sc.log_ip_info_port('10.0.0.9', 53, 'closed')
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            sc.show()  # 默认 is_only_alive=True -> 跳过
        assert '10.0.0.9' not in buf.getvalue()

    def test_show_is_only_alive_false(self):
        sc = network.Scanner(size=4)
        sc.init_ip_info('10.0.0.9')
        sc.log_ip_info_port('10.0.0.9', 53, 'closed')
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            sc.show(is_only_alive=False)
        assert '10.0.0.9' in buf.getvalue()
        assert '53:closed' in buf.getvalue()


class TestScannerGenExpandIpinfo:
    def test_no_records(self):
        sc = network.Scanner(size=4)
        sc.init_ip_info('10.0.0.1')
        sc.log_ip_info_port('10.0.0.1', 80, 'open')
        out = sc.gen_expand_ipinfo()
        assert out == [{'IP': '10.0.0.1', 'ALIVE': False, 'RECORDS': None,
                        'PORT': 80, 'PORTS_STATE': 'open'}]

    def test_with_records(self):
        sc = network.Scanner(size=4)
        sc.init_ip_info('10.0.0.1', {'RECORDS': set(['host1', 'host2'])})
        sc.log_ip_info_port('10.0.0.1', 80, 'open')
        sc.log_ip_info_port('10.0.0.1', 443, 'filtered')
        out = sc.gen_expand_ipinfo()
        assert len(out) == 4
        # 每个 (port, record) 组合一条
        combos = {(r['PORT'], r['RECORDS'], r['PORTS_STATE']) for r in out}
        assert combos == {(80, 'host1', 'open'), (80, 'host2', 'open'),
                          (443, 'host1', 'filtered'), (443, 'host2', 'filtered')}

    def test_expand_does_not_mutate_records(self):
        """回归：gen_expand_ipinfo 曾把 RECORDS 原地换成 list，
        导致之后 log_ip_info_records 的 .add() 抛 AttributeError
        （2026-10-31 审计复现）。它只能读，不能改内部状态。"""
        sc = network.Scanner(size=4)
        sc.init_ip_info('10.0.0.1', {'RECORDS': set(['h1'])})
        sc.log_ip_info_port('10.0.0.1', 80, 'open')
        sc.gen_expand_ipinfo()
        assert isinstance(sc.ip_info['10.0.0.1']['RECORDS'], set)
        sc.log_ip_info_records('10.0.0.1', 'h2')     # 不得抛异常
        assert sc.ip_info['10.0.0.1']['RECORDS'] == {'h1', 'h2'}


# --------------------------------------------------------------------------
# Scanner：TCP 三态（补齐 test_port_scan 未覆盖的路径）
# --------------------------------------------------------------------------

class TestScannerTcp:
    def test_scan_run_is_yield_false(self):
        """scan_run(is_yield=False) 不返回生成器，且不扫描（is_check_alive=False 跳过 ICMP）。"""
        sc = network.Scanner(size=4)
        r = sc.scan_run('127.0.0.1', '80', timeout=1.0, is_check_alive=False, is_yield=False)
        assert r is None
        assert sc.ip_info['127.0.0.1']['PORTS'] == {}

    def test_scan_run_with_icmp_alive(self, monkeypatch):
        # is_check_alive=True -> scan_icmp 路径（585 行），打桩 ICMPSocket 使其存活
        class FakeICMPSocket:
            def __init__(self, timeout=None):
                self.timeout = timeout

            def send_and_close(self, ip, timeout, retry=3):
                return ip

        monkeypatch.setattr(network, 'ICMPSocket', FakeICMPSocket)
        sc = network.Scanner(size=4)
        res = list(sc.scan_run('127.0.0.1', '80', timeout=1.0, is_check_alive=True, is_yield=True))
        # ICMP 判定存活，但 TCP 扫描 80 到真实端口大概率 closed，仅记录
        assert isinstance(res, list)
        assert sc.ip_info['127.0.0.1']['ALIVE'] is True

    def test_get_yield_tcp_skips_malformed_result(self, monkeypatch):
        # get_yield_tcp 遇到非三元组结果 -> continue（597 行）
        sc = network.Scanner(size=4)
        sc.init_ip_info('10.0.0.1')
        # 注入一个非三元组结果到 pool
        monkeypatch.setattr(sc.pool_tcp, 'get_yeild', lambda *a, **k: iter(['not-a-tuple']))
        assert list(sc.get_yield_tcp()) == []

    def test_scan_run_yields_open_with_subprocess_mock(self, tcp_mock):
        srv = tcp_mock(reply=b'hello')
        sc = network.Scanner(size=4)
        res = list(sc.scan_run('127.0.0.1', str(srv.port), timeout=1.0,
                               is_check_alive=False, is_yield=True))
        assert res == [('127.0.0.1', srv.port)]
        assert sc.ip_info['127.0.0.1']['PORTS'][srv.port] == 'open'

    def test_scan_run_records_closed(self, closed_port):
        sc = network.Scanner(size=4)
        res = list(sc.scan_run('127.0.0.1', str(closed_port), timeout=1.0,
                               is_check_alive=False, is_yield=True))
        assert res == []  # closed 不对外产出
        assert sc.ip_info['127.0.0.1']['PORTS'][closed_port] == 'closed'

    def test_scan_run_string_ports_converted(self, tcp_mock):
        srv = tcp_mock(reply=b'hi')
        sc = network.Scanner(size=4)
        res = list(sc.scan_run('127.0.0.1', '%d-%d' % (srv.port, srv.port), timeout=1.0,
                               is_check_alive=False, is_yield=True))
        assert res == [('127.0.0.1', srv.port)]

    def test_scan_tcp_ports_not_yield(self, tcp_mock):
        srv = tcp_mock(reply=b'hi')
        sc = network.Scanner(size=4)
        # is_yield=False：spawn 后立即 return，不消费结果（结果需另行 get_yield_tcp）。
        r = sc.scan_tcp_ports([('127.0.0.1',)], [srv.port], timeout=1.0, is_yield=False)
        assert r is None

    def test_scan_tcp_ports_ipaddress_obj(self, tcp_mock):
        srv = tcp_mock(reply=b'hi')
        sc = network.Scanner(size=4)
        sc.init_ip_info('127.0.0.1')  # get_yield_tcp 记账需要 ip_info 已存在
        res = list(sc.scan_tcp_ports([netaddr.IPAddress('127.0.0.1')], [srv.port], timeout=1.0))
        assert res == [('127.0.0.1', srv.port)]


# --------------------------------------------------------------------------
# Scanner：ICMP（打桩 ICMPSocket，真实 raw socket 无特权）
# --------------------------------------------------------------------------

class TestScannerIcmp:
    def test_scan_icmp_alive(self, monkeypatch):
        class FakeICMPSocket:
            def __init__(self, timeout=None):
                self.timeout = timeout

            def send_and_close(self, ip, timeout, retry=3):
                return ip

        monkeypatch.setattr(network, 'ICMPSocket', FakeICMPSocket)
        sc = network.Scanner(size=4)
        sc.init_ip_info('10.0.0.1')
        out = list(sc.scan_icmp([netaddr.IPAddress('10.0.0.1')], timeout=0.2))
        assert out == [('10.0.0.1', 0)]
        assert sc.ip_info['10.0.0.1']['ALIVE'] is True

    def test_scan_icmp_tuple_ip(self, monkeypatch):
        # ip 不是 IPAddress -> ip = ip[0] 分支（546 行）
        class FakeICMPSocket:
            def __init__(self, timeout=None):
                self.timeout = timeout

            def send_and_close(self, ip, timeout, retry=3):
                return ip

        monkeypatch.setattr(network, 'ICMPSocket', FakeICMPSocket)
        sc = network.Scanner(size=4)
        sc.init_ip_info('10.0.0.2')
        out = list(sc.scan_icmp([('10.0.0.2',)], timeout=0.2))
        assert out == [('10.0.0.2', 0)]

    def test_scan_icmp_dead(self, monkeypatch):
        class FakeICMPSocket:
            def __init__(self, timeout=None):
                self.timeout = timeout

            def send_and_close(self, ip, timeout, retry=3):
                return None

        monkeypatch.setattr(network, 'ICMPSocket', FakeICMPSocket)
        sc = network.Scanner(size=4)
        sc.init_ip_info('10.0.0.1')
        out = list(sc.scan_icmp([netaddr.IPAddress('10.0.0.1')], timeout=0.2))
        assert out == []
        assert sc.ip_info['10.0.0.1']['ALIVE'] is False

    def test_real_icmp_socket_requires_privilege(self):
        """环境事实：uid=1000 无 CAP_NET_RAW，ICMPSocket() 必然 PermissionError。
        真实 ICMP 收发无法在此环境测试（记录为未覆盖）。"""
        with pytest.raises(PermissionError):
            network.ICMPSocket(timeout=0.2)
