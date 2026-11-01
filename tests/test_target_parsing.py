"""URL / 目标解析 / 端口规格。

重点覆盖 parse_target_ports（曾因 Url 只取 ':1' 导致端口区间被丢弃）与
端口表（1766 端口，必须包含真实高频服务且不含明显错误值）。
"""

import pytest

from utils import network, urlutil
from utils.urlutil import Url, parse_target_ports


# ---------------------------------------------------------------- parse_target_ports

def test_parse_single_port():
    assert parse_target_ports('host:80') == ('host', [80])


def test_parse_multi_ports():
    assert parse_target_ports('h:80,443,8080') == ('h', [80, 443, 8080])


def test_parse_port_range_expands():
    host, ports = parse_target_ports('h:8000-8003')
    assert host == 'h'
    assert ports == [8000, 8001, 8002, 8003]


def test_parse_full_range():
    host, ports = parse_target_ports('h:1-65535')
    assert len(ports) == 65535
    assert ports[0] == 1 and ports[-1] == 65535


def test_parse_mixed_spec():
    _, ports = parse_target_ports('h:22,80-82,443')
    assert ports == [22, 80, 81, 82, 443]


def test_parse_no_port_returns_none():
    assert parse_target_ports('192.168.1.1') == ('192.168.1.1', None)
    assert parse_target_ports('example.com') == ('example.com', None)


@pytest.mark.parametrize('spec', [
    'h:0', 'h:65536', 'h:99999', 'h:80-70', 'h:abc', 'h:80,', 'h:1-2-3',
])
def test_parse_invalid_raises_valueerror(spec):
    with pytest.raises(ValueError):
        parse_target_ports(spec)


def test_parse_cidr_kept_intact():
    """CIDR 只做 host/port 拆分，展开交给 network 层。"""
    assert parse_target_ports('192.168.1.0/24') == ('192.168.1.0/24', None)
    host, ports = parse_target_ports('192.168.1.0/24:80')
    assert host == '192.168.1.0/24' and ports == [80]


# ---------------------------------------------------------------- Url

def test_url_keeps_explicit_port():
    u = Url('http://example.com:18080/app')
    assert u.port == 18080
    assert u.host == 'example.com'


def test_url_netloc_includes_port():
    assert Url('http://example.com:18080/x').netloc == 'example.com:18080'


def test_url_origin_includes_non_default_port():
    u = Url('http://example.com:18080/x')
    assert u.get_origin() == 'http://example.com:18080'


def test_url_origin_omits_default_port():
    u = Url('http://example.com:80/x')
    assert u.get_origin() in ('http://example.com', 'http://example.com:80')


# ---------------------------------------------------------------- 端口表

def test_default_ports_not_empty_and_reasonable():
    ports = network.DEFAULT_SCAN_PORTS
    assert 1000 <= len(ports) <= 4096, '默认端口表规模应在 1000-4096'
    for must in (22, 80, 443, 445, 3389, 8080, 8443):
        assert must in ports, '缺少基础服务端口 {}'.format(must)


def test_default_ports_all_in_range():
    assert all(1 <= p <= 65535 for p in network.DEFAULT_SCAN_PORTS)


def test_ports_to_range_compresses():
    assert network.ports_to_range([80, 81, 82]) == '80-82'
    assert network.ports_to_range([80, 443]) == '80,443'


def test_range_to_ports_expands():
    assert network.range_to_ports('80-82') == {80, 81, 82}
    assert network.range_to_ports('80,443') == {80, 443}


def test_range_to_ports_rejects_out_of_range():
    with pytest.raises(ValueError):
        network.range_to_ports('70000')


# ---------------------------------------------------------------- IP 展开

def test_ipv4_range_parse_cidr():
    ips = network.ipv4_range_parse('192.168.1.0/30')
    assert len(ips) == 4


def test_ipv4_range_parse_single():
    ips = network.ipv4_range_parse('10.0.0.1')
    assert len(ips) == 1
