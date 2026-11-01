"""补齐各模块的剩余分支：netloc setter、dumps 多格式、details 过滤、__eq__ 非 Url。

这些分支都只在边角输入下走到，但每一个都是"会不会静默出错"的判定点。
"""

import pathlib

import pytest

from utils import language as language_mod
from utils import logger as logger_mod
from utils import progress_bar
from utils.http_client import HttpClient
from utils.urlutil import DictStr, Url


# ---------------------------------------------------------------- netloc setter

def test_netloc_setter_with_explicit_port_argument():
    u = Url()
    u.protocol = 'http'
    u.netloc = 'eg.cc'          # setter 的 host 参数
    assert u.port == 80


def test_netloc_setter_port_wins_over_protocol_default():
    """setter 第二参数显式给端口时，不能被协议默认端口覆盖。"""
    u = Url()
    u.protocol = 'http'
    Url.netloc.fset(u, 'eg.cc', 9999)
    assert u.port == 9999


def test_netloc_getter_returns_bare_host_when_no_port():
    u = Url()
    u.host = 'eg.cc'
    u.port = 0
    assert u.netloc == 'eg.cc'


# ---------------------------------------------------------------- 校验分支

def test_from_string_raises_when_neither_protocol_nor_host():
    with pytest.raises(ValueError, match='incorrect url'):
        Url('!!!not a url!!!')


def test_details_skips_callable_and_private_attrs():
    u = Url('http://eg.cc/')
    u._private = 'hidden'
    u.some_callable = lambda: None
    text = u.details()
    assert '_private' not in text
    assert 'some_callable' not in text
    assert 'host=eg.cc' in text


def test_eq_against_non_url_returns_not_implemented():
    """与非 Url 比较必须返回 NotImplemented（让 Python 回退），不能直接 False。"""
    assert Url('http://eg.cc/').__eq__('http://eg.cc/') is NotImplemented
    # 由 Python 兜底后，== 结果为 False 而不是抛异常
    assert (Url('http://eg.cc/') == 'http://eg.cc/') is False


def test_unequal_urls_compare_false():
    assert (Url('http://eg.cc/a') == Url('http://eg.cc/b')) is False


# ---------------------------------------------------------------- language dumps

@pytest.mark.parametrize('fmt', ['json', 'toml'])
def test_language_dumps_non_yaml_formats(tmp_path, fmt):
    p = tmp_path / 'language.yml'
    p.write_text('k:\n  en: v\n', encoding='utf-8')
    lang = language_mod.Language(str(p), 'en')
    text = lang.dumps(fmt)
    assert 'v' in text


def test_language_dump_writes_file(tmp_path):
    p = tmp_path / 'language.yml'
    p.write_text('k:\n  en: v\n', encoding='utf-8')
    lang = language_mod.Language(str(p), 'en')
    lang.raw['new'] = {'en': 'added'}
    lang.dump()
    assert 'added' in p.read_text(encoding='utf-8')


# ---------------------------------------------------------------- progress_bar iter 的消息输出

def test_progress_bar_iter_prints_queued_messages(capsys):
    """iter 每产出一个元素就把 msg_list 里的消息用 redirect_stdout 打出去。"""
    bar = progress_bar.ProgressBar(mininterval=0)
    out = []
    for item in bar.iter(range(3)):
        bar.print('message-{}'.format(item))
        out.append(item)
    captured = capsys.readouterr()
    assert out == [0, 1, 2]
    assert 'message-0' in captured.err or 'message-0' in captured.out


# ---------------------------------------------------------------- http_client 剩余

def test_set_cookies_from_cookiejar_merges_entries():
    import http.cookiejar

    jar = http.cookiejar.CookieJar()
    # 直接构造一个 cookie 放进 jar，再喂给 client
    from http.cookiejar import Cookie
    ck = Cookie(0, 'n', 'v', None, False, 'eg.cc', False, False, '/', True,
                False, None, True, None, None, {})
    jar.set_cookie(ck)
    c = HttpClient()
    c.set_cookies(jar)
    assert {x.name: x.value for x in c.cookies} == {'n': 'v'}


# ---------------------------------------------------------------- logger 剩余

def test_set_handle_file_timed_rotating_accepts_path(tmp_path):
    """回归：timed_rotating 也曾在 str 分支才 mkdir，传 Path 时父目录不存在就崩。"""
    lg = logger_mod.Logger('rot-path', 1)
    target = tmp_path / 'deep' / 'nested' / 'rot.log'
    lg.set_handle_file_timed_rotating(target)
    lg.inf('ok')
    for h in lg.handlers:
        h.flush()
    assert target.exists()
    lg.handlers.clear()


def test_set_handle_file_timed_rotating_default_name(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    lg = logger_mod.Logger('rot-default', 1)
    lg.set_handle_file_timed_rotating()
    assert (tmp_path / 'rot-default.log').exists()
    lg.handlers.clear()
