"""URL 解析：Url 类的解析、序列化、比较、端口规格拆分。

这是引擎里最"纯"的一块——输入字符串，输出结构化字段，零网络。
现有 tests/test_target_parsing.py 覆盖了 parse_target_ports 与基础 host:port，
本文件补 Url 类本身的全部行为。
"""

import pytest

from utils import urlutil
from utils.urlutil import DictStr, Url, new, parse_target_ports


# ---------------------------------------------------------------- 基础解析

def test_empty_url_has_safe_defaults():
    u = Url()
    assert u.protocol == ''
    assert u.host == ''
    assert u.port == 0
    assert u.path == '/'
    assert u.params == {}
    assert u.query == {}
    assert u.fragment == ''
    assert u.is_able() is False


def test_full_url_parses_every_component():
    u = Url('http://usr:pwd@eg.cc:8080/id.txt;p1=6;p2=3?q1=&q2=3&q3=6#h1')
    assert u.protocol == 'http'
    assert u.username == 'usr'
    assert u.password == 'pwd'
    assert u.host == 'eg.cc'
    assert u.port == 8080
    assert u.path == '/id.txt'
    assert u.params == {'p1': '6', 'p2': '3'}
    assert u.query == {'q1': '', 'q2': '3', 'q3': '6'}
    assert u.fragment == 'h1'


def test_default_port_from_protocol():
    assert Url('https://eg.cc/').port == 443
    assert Url('http://eg.cc/').port == 80
    assert Url('redis://eg.cc/').port == 6379


def test_explicit_port_overrides_default():
    assert Url('http://eg.cc:8081/').port == 8081
    assert Url('https://eg.cc:8443/').port == 8443


def test_ipv4_host_parsed():
    """纯数字 host 没有点分域名特征——这条守住 IP 目标不被解析成空 host。"""
    u = Url('http://127.0.0.1:8081/path')
    assert u.host == '127.0.0.1'
    assert u.port == 8081


def test_username_without_password():
    u = Url('http://onlyuser@eg.cc/')
    assert u.username == 'onlyuser'
    assert u.password == ''


def test_url_without_protocol_keeps_host_but_is_unusable():
    """无协议串仍会解析出 host，但 is_able()=False —— 引擎靠这个筛掉裸主机名。"""
    u = Url('eg.cc/path')
    assert u.host == 'eg.cc'
    assert u.protocol == ''
    assert u.is_able() is False


def test_url_without_host_is_unusable():
    u = Url('http://')
    assert u.protocol == 'http'
    assert u.host == ''
    assert u.is_able() is False


def test_from_string_rejects_garbage_without_protocol_or_host():
    """urlutil.py:163 的 is_verify 分支：既无协议也无合法 host 必须 ValueError。"""
    with pytest.raises(ValueError):
        Url('!!!not a url!!!')


def test_unverified_parse_allows_incomplete():
    u = Url('http://', is_verify=False)
    assert u.protocol == 'http'
    assert u.host == ''


# ---------------------------------------------------------------- netloc / s_port

def test_netloc_omits_default_port():
    """80 端口的 http 不该显示 :80——否则去重、比较、日志都会出现两个同源 URL。"""
    assert Url('http://eg.cc/').netloc == 'eg.cc'
    assert Url('https://eg.cc/').netloc == 'eg.cc'


def test_netloc_keeps_non_default_port():
    assert Url('http://eg.cc:8080/').netloc == 'eg.cc:8080'
    assert Url('https://eg.cc:8443/').netloc == 'eg.cc:8443'


def test_s_port_is_string():
    assert Url('http://eg.cc:8080/').s_port == '8080'
    assert isinstance(Url('http://eg.cc/').s_port, str)


def test_netloc_setter_splits_host_and_port():
    u = Url()
    u.protocol = 'http'
    u.netloc = 'eg.cc:9000'
    assert (u.host, u.port) == ('eg.cc', 9000)


def test_netloc_setter_uses_protocol_default():
    u = Url()
    u.protocol = 'https'
    u.netloc = 'eg.cc'
    assert (u.host, u.port) == ('eg.cc', 443)


def test_netloc_setter_explicit_port_argument():
    """setter 签名 netloc(host, port=None)：显式传 port 覆盖协议默认值（urlutil.py:102-103）。

    注意：这是 property setter，常规属性赋值只传一个值（port 恒为 None），
    第二参数只能通过 Url.netloc.fset(obj, host, port) 显式调用到达。
    """
    u = Url()
    u.protocol = 'http'
    Url.netloc.fset(u, 'eg.cc', 9000)
    assert (u.host, u.port) == ('eg.cc', 9000)


def test_netloc_setter_keeps_own_port_when_no_protocol():
    """无 protocol 时显式 port 也应生效（elif self.protocol 分支不遮挡）。"""
    u = Url()
    Url.netloc.fset(u, 'eg.cc', 8000)
    assert (u.host, u.port) == ('eg.cc', 8000)


# ---------------------------------------------------------------- 组合输出

def test_get_origin_without_credentials():
    assert Url('http://eg.cc:8080/a').get_origin() == 'http://eg.cc:8080'


def test_get_origin_with_username_only():
    assert Url('http://u@eg.cc/').get_origin() == 'http://u@eg.cc'


def test_get_origin_with_username_and_password():
    assert Url('http://u:p@eg.cc/').get_origin() == 'http://u:p@eg.cc'


def test_get_resource_roundtrip():
    u = Url('http://eg.cc/a;p=1?q=2#f')
    assert u.get_resource(is_encode=False) == '/a;p=1?q=2#f'


def test_get_resource_url_encodes_values():
    u = Url()
    u.path = '/a'
    u.params = DictStr([('p', 'a b')])
    u.query = DictStr([('q', 'x y')])
    out = u.get_resource(is_encode=True)
    assert 'a%20b' in out
    assert 'x%20y' in out


def test_get_full_is_origin_plus_resource():
    u = Url('http://eg.cc:8080/a?q=1')
    assert u.get_full() == u.get_origin() + u.get_resource()


def test_repr_is_full_url():
    u = Url('http://eg.cc/a')
    assert repr(u) == 'http://eg.cc/a'


def test_query2str_empty_when_no_query():
    assert Url('http://eg.cc/').query2str() == ''


def test_query2str_joins_with_ampersand():
    u = Url()
    u.query = DictStr([('a', '1'), ('b', '2')])
    assert u.query2str(is_encode=False) == 'a=1&b=2'


def test_details_lists_fields():
    text = Url('http://eg.cc/').details()
    assert 'host=eg.cc' in text
    assert 'protocol=http' in text


def test_details_skips_private_and_callable_attrs():
    """urlutil.py:261 —— 下划线属性和可调用属性不进 details（否则泄露内部状态）。"""
    u = Url('http://eg.cc/')
    u._secret = 'x'
    u.fn = lambda: None
    text = u.details()
    assert '_secret' not in text
    assert 'fn=' not in text


# ---------------------------------------------------------------- 比较 / 哈希

def test_urls_hash_equal_for_same_string():
    assert hash(Url('http://eg.cc/a')) == hash(Url('http://eg.cc/a'))


def test_urls_hash_differ_for_different_port():
    assert hash(Url('http://eg.cc:80/a')) != hash(Url('http://eg.cc:8080/a'))


def test_equal_urls_are_equal_and_dedup_in_set():
    """回归（2026-10-31 发现）：Url 定义了 __hash__ 但没定义 __eq__。

    后果：hash 相等但 == 为 False，set() 去重完全失效。ss.py 用
    `infos_for_plugin.setdefault(...).add(url)` 收集目标，同一目标重复出现时会
    被当成不同 URL → 插件被扫两遍 → CSV 重复行。
    """
    assert Url('http://eg.cc/a') == Url('http://eg.cc/a')
    assert len({Url('http://eg.cc/a'), Url('http://eg.cc/a')}) == 1


def test_eq_returns_not_implemented_for_non_url():
    """urlutil.py:277 —— __eq__ 对非 Url 返回 NotImplemented，== 落回身份比较为 False。"""
    u = Url('http://eg.cc/a')
    assert (u == 'x') is False
    assert (u != 'x') is True


@pytest.mark.parametrize('a,b,expect', [
    ('http://eg.cc/a', 'http://eg.cc/b', True),
    ('http://eg.cc/b', 'http://eg.cc/a', False),
])
def test_url_ordering_lt(a, b, expect):
    assert (Url(a) < Url(b)) is expect


def test_url_ordering_le_ge_gt():
    a, b = Url('http://eg.cc/a'), Url('http://eg.cc/b')
    assert (a <= a) and (a <= b)
    assert (b >= a) and (b > a)
    assert not (a > b)


# ---------------------------------------------------------------- join / from_dict

def test_join_relative_path():
    u = Url('http://eg.cc/base/')
    joined = u.join('sub/page')
    assert joined.path == '/base/sub/page'


def test_join_absolute_url_replaces_entirely():
    u = Url('http://eg.cc/base/')
    joined = u.join('http://other.cc/x')
    assert joined.host == 'other.cc'
    assert joined.path == '/x'


def test_new_from_string_matches_constructor():
    assert new('http://eg.cc/a').get_full() == Url('http://eg.cc/a').get_full()


def test_new_from_dict_sets_fields():
    u = Url.new_from_dict({'protocol': 'https', 'host': 'eg.cc', 'port': 8443})
    assert u.get_full().startswith('https://eg.cc:8443')


def test_from_dict_ignores_unknown_keys():
    """字典里带多余字段（如扫描记录里的 _NAME）不该炸。"""
    u = Url.new_from_dict({'protocol': 'http', 'host': 'eg.cc', '_NAME': 'x'})
    assert u.host == 'eg.cc'


def test_from_dict_rejects_missing_host():
    with pytest.raises(ValueError):
        Url.new_from_dict({'protocol': 'http'})


def test_is_able_checks_protocol_port_host():
    u = Url('http://eg.cc/')
    assert u.is_able() is True
    assert u.is_able(is_check_protocol=False) is True
    u2 = Url()
    assert u2.is_able(is_check_protocol=False, is_check_port=False) is False


# ---------------------------------------------------------------- get_default_port

@pytest.mark.parametrize('proto,port', [
    ('http', 80), ('https', 443), ('ssh', 22), ('redis', 6379),
    ('mysql', 3306), ('t3', 7001), ('mongodb', 27017),
])
def test_get_default_port(proto, port):
    assert Url.get_default_port(proto) == port


# ---------------------------------------------------------------- DictStr

def test_dictstr_coerces_keys_and_values_to_str():
    d = DictStr()
    d[1] = 2
    assert d == {'1': '2'}


def test_dictstr_from_pairs_does_not_coerce():
    """注意：dict 构造器走 C 层 fast path，不会调用 __setitem__ —— 从 pairs 建实例时类型不变。

    当前调用方（Url.from_string 的 re.findall 结果）本来就是 str 对，所以无害；
    记在这里是防止以后有人以为 pairs 形式也会转字符串。
    """
    d = DictStr([(1, 2)])
    assert d == {1: 2}


# ---------------------------------------------------------------- parse_target_ports

def test_parse_target_ports_without_port():
    assert parse_target_ports('1.2.3.4') == ('1.2.3.4', None)


@pytest.mark.parametrize('spec,ports', [
    ('h:80', [80]),
    ('h:80,443', [80, 443]),
    ('h:8000-8003', [8000, 8001, 8002, 8003]),
    ('h:80,8000-8001,443', [80, 8000, 8001, 443]),
])
def test_parse_target_ports_variants(spec, ports):
    host, got = parse_target_ports(spec)
    assert host == 'h'
    assert got == ports


def test_parse_target_ports_keeps_cidr_host():
    host, ports = parse_target_ports('192.168.1.0/24:80')
    assert host == '192.168.1.0/24'
    assert ports == [80]


@pytest.mark.parametrize('spec', ['h:0', 'h:65536', 'h:abc', 'h:90-80', 'h:1-2-3'])
def test_parse_target_ports_rejects_invalid(spec):
    with pytest.raises(ValueError):
        parse_target_ports(spec)
