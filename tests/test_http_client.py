"""HttpClient：请求封装、错误吞并契约、cookie / proxy / UA 处理。

注意契约：rq() 把 requests 异常**转成返回值**（`(err, None)`），不抛。
这是 FIX-SWALLOW 之后引擎侧依赖的行为——插件里 `raise err` 才把失败变成 WARN。
"""

import http.cookiejar

import pytest
import requests

from utils import http_client
from utils.http_client import (
    DEFAULT_USER_AGENT,
    HttpClient,
    cookie_str2dict,
    cookie_str2list,
)


# ---------------------------------------------------------------- cookie 字符串解析

def test_cookie_str2list_basic():
    assert cookie_str2list('a=1; b=2') == [('a', '1'), ('b', '2')]


def test_cookie_str2list_ignores_malformed_pairs():
    assert cookie_str2list('a=1; broken; b=2') == [('a', '1'), ('b', '2')]


def test_cookie_str2dict():
    assert cookie_str2dict('a=1; b=2') == {'a': '1', 'b': '2'}


def test_cookie_str2dict_empty():
    assert cookie_str2dict('') == {}


# ---------------------------------------------------------------- 构造

def test_client_has_default_headers():
    c = HttpClient()
    assert 'User-Agent' in c.headers
    assert c.headers['User-Agent'] in DEFAULT_USER_AGENT


def test_client_accepts_custom_headers():
    c = HttpClient(headers={'X-Test': 'v'})
    assert c.headers['X-Test'] == 'v'


def test_client_mounts_retry_adapters_for_both_schemes():
    c = HttpClient(tries=1)
    assert 'http://' in c.adapters
    assert 'https://' in c.adapters


def test_default_timeout_is_used_when_not_specified():
    assert HttpClient(timeout=7).timeout == 7


# ---------------------------------------------------------------- rq 契约

def test_rq_returns_response_on_success(http_server):
    srv = http_server()
    c = HttpClient()
    err, resp = c.rq('http://127.0.0.1:{}/'.format(srv.port))
    assert err is None
    assert resp.status_code == 200


def test_rq_converts_connection_error_to_return_value(closed_port):
    """rq 不抛异常，把异常作为第一个返回值交回 —— 插件靠这个决定 WARN 还是 SAFE。"""
    c = HttpClient()
    err, resp = c.rq('http://127.0.0.1:{}/'.format(closed_port))
    assert resp is None
    assert isinstance(err, requests.exceptions.RequestException)


def test_rq_passes_method_and_body(http_server):
    srv = http_server()
    c = HttpClient()
    err, resp = c.rq('http://127.0.0.1:{}/'.format(srv.port), method='POST', data={'a': '1'})
    assert err is None
    assert resp.status_code == 200


def test_rq_passes_query_params(http_server):
    srv = http_server()
    c = HttpClient()
    err, resp = c.rq('http://127.0.0.1:{}/'.format(srv.port), params={'q': '1'})
    assert err is None
    assert 'q=1' in resp.request.url


def test_rq_honours_allow_redirects(http_server):
    srv = http_server()
    c = HttpClient()
    err, resp = c.rq('http://127.0.0.1:{}/'.format(srv.port), allow_redirects=False)
    assert err is None
    assert resp.status_code == 200


def test_rq_timeout_override_is_used(http_server):
    srv = http_server()
    c = HttpClient(timeout=1)
    err, resp = c.rq('http://127.0.0.1:{}/'.format(srv.port), timeout=5)
    assert err is None


# ---------------------------------------------------------------- retry

def test_retry_rebuilds_request_from_response(http_server):
    srv = http_server()
    """回归：retry() 曾把 URL/DATA 写成大写键传给 rq()，而 rq 的参数是小写 url/data。"""
    c = HttpClient()
    err, resp = c.rq('http://127.0.0.1:{}/'.format(srv.port))
    assert err is None
    err2, resp2 = c.retry(resp)
    assert err2 is None
    assert resp2.status_code == 200


def test_retry_accepts_prepared_request(http_server):
    srv = http_server()
    c = HttpClient()
    req = requests.Request('GET', 'http://127.0.0.1:{}/'.format(srv.port))
    err, resp = c.retry(req)
    assert err is None
    assert resp.status_code == 200


# ---------------------------------------------------------------- cookies

def test_set_cookies_from_string():
    c = HttpClient()
    c.set_cookies('a=1; b=2')
    got = {ck.name: ck.value for ck in c.cookies}
    assert got == {'a': '1', 'b': '2'}


def test_set_cookies_from_dict():
    c = HttpClient()
    c.set_cookies({'a': '1'})
    assert {ck.name: ck.value for ck in c.cookies} == {'a': '1'}


def test_set_cookies_from_list_of_pairs():
    c = HttpClient()
    c.set_cookies([('a', '1'), ('b', '2')])
    assert {ck.name: ck.value for ck in c.cookies} == {'a': '1', 'b': '2'}


def test_set_cookies_from_cookiejar():
    jar = http.cookiejar.CookieJar()
    c = HttpClient()
    c.set_cookies(jar)
    assert isinstance(c.cookies, http.cookiejar.CookieJar)


def test_cookies2dict_groups_by_name():
    c = HttpClient()
    c.set_cookies('a=1')
    out = c.cookies2dict()
    assert out['a'] == ['1']


def test_cookies2dict_drop_mode_returns_scalar():
    c = HttpClient()
    c.set_cookies('a=1')
    assert c.cookies2dict(is_drop=True)['a'] == '1'


def test_cookies_sent_on_request(http_server):
    srv = http_server()
    c = HttpClient()
    c.set_cookies('session=abc')
    err, resp = c.rq('http://127.0.0.1:{}/'.format(srv.port))
    assert err is None
    assert 'session=abc' in resp.request.headers.get('Cookie', '')


# ---------------------------------------------------------------- proxies

def test_set_proxies_updates_session():
    c = HttpClient()
    c.set_proxies({'http': 'http://127.0.0.1:3128'})
    assert c.proxies['http'] == 'http://127.0.0.1:3128'


# ---------------------------------------------------------------- is_https

def test_is_https_returns_cert_for_tls_server(tls_http_server):
    c = HttpClient()
    cert = c.is_https('127.0.0.1', tls_http_server.port)
    assert isinstance(cert, str)
    assert 'BEGIN CERTIFICATE' in cert


def test_is_https_returns_false_for_plain_http(http_server):
    srv = http_server()
    c = HttpClient()
    assert c.is_https('127.0.0.1', srv.port) is False


def test_is_https_returns_false_for_closed_port(closed_port):
    c = HttpClient()
    assert c.is_https('127.0.0.1', closed_port) is False


# ---------------------------------------------------------------- UA

def test_get_user_agent_random_returns_known_ua():
    c = HttpClient()
    assert c.get_user_agent_random() in DEFAULT_USER_AGENT


def test_get_user_agent_random_honours_custom_list():
    c = HttpClient()
    assert c.get_user_agent_random(['only']) == 'only'


def test_cookies2dict_groups_duplicate_names_from_different_domains():
    """同名 cookie 不同 domain → 聚合成列表（cookies2dict 非 drop 分支的 append 路径）。"""
    c = HttpClient()
    c.set_cookies({'a': '1'}, domain='x.com')
    c.set_cookies({'a': '2'}, domain='y.com')
    assert c.cookies2dict()['a'] == ['1', '2']


def test_cookies2dict_scalar_when_no_duplicates():
    """无重复 key 时仍以列表封装（契约：非 drop 模式一律列表）。"""
    c = HttpClient()
    c.set_cookies({'only': 'v'})
    assert c.cookies2dict()['only'] == ['v']


def test_set_proxies_socks5h_updates_session():
    """SOCKS5H 代理也走 update（set_proxies 只转发给 Session.proxies）。"""
    c = HttpClient()
    c.set_proxies({'https': 'socks5h://127.0.0.1:8080'})
    assert c.proxies['https'] == 'socks5h://127.0.0.1:8080'
