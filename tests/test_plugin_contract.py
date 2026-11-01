"""插件四态契约（VULN / SAFE / WARN / SKIP）与结果收集器。

契约要点：
- 异常 → WARN（不折叠成 SAFE，异常是漏报主源）
- 缺必需参数 → WARN
- 地址非法 → SKIP
- run() 首元素非 bool → WARN
- 门控不匹配 → SKIP，且带原因
- WARN/SKIP 分流到独立列表，四态计数守恒
"""

import pytest

from tests.conftest import make_plugin
from utils import urlutil
from utils.plugin import Outcome, ResultCollector

PROJECT = str(__import__('pathlib').Path(__file__).resolve().parent.parent)
Url = urlutil.Url


def test_vuln_when_run_returns_true():
    p = make_plugin(lambda url: (True, 'matched'))
    rec = p.do_testing('http://127.0.0.1:80/')
    assert rec['OUTCOME'] == Outcome.VULN
    assert rec['DATA'] == 'matched'


def test_safe_when_run_returns_false():
    p = make_plugin(lambda url: (False, 'no match'))
    rec = p.do_testing('http://127.0.0.1:80/')
    assert rec['OUTCOME'] == Outcome.SAFE


def test_exception_becomes_warn_not_safe():
    """O1 红线：插件抛异常必须 WARN，绝不能折叠成 SAFE（假阴性主源）。"""
    def boom(url):
        raise ConnectionError('refused')
    p = make_plugin(boom)
    rec = p.do_testing('http://127.0.0.1:80/')
    assert rec['OUTCOME'] == Outcome.WARN
    assert 'ConnectionError' in rec['DATA']


def test_traceback_is_trimmed_and_path_free():
    """审计 #17：traceback 不得带本地绝对路径，且要截断。"""
    def boom(url):
        raise ValueError('x' * 5000)
    p = make_plugin(boom)
    rec = p.do_testing('http://127.0.0.1:80/')
    assert rec['OUTCOME'] == Outcome.WARN
    assert len(rec['DATA']) <= 1200
    assert '/opt/workspace' not in rec['DATA']


def test_missing_param_is_warn():
    p = make_plugin(lambda url: (True, 'ok'), params=['oob_domain'])
    rec = p.do_testing('http://127.0.0.1:80/')
    assert rec['OUTCOME'] == Outcome.WARN
    assert 'oob_domain' in rec['DATA']


def test_param_supplied_runs():
    p = make_plugin(lambda url: (True, 'ok'), params=['oob_domain'])
    rec = p.do_testing('http://127.0.0.1:80/', data={'oob_domain': 'x.example'})
    assert rec['OUTCOME'] == Outcome.VULN


def test_non_bool_first_element_is_warn():
    p = make_plugin(lambda url: ('yes', 'payload'))
    rec = p.do_testing('http://127.0.0.1:80/')
    assert rec['OUTCOME'] == Outcome.WARN
    assert 'illegal return structure' in rec['DATA']


def test_invalid_address_is_skip():
    p = make_plugin(lambda url: (True, 'ok'))
    rec = p.do_testing('http:///path-only')
    assert rec['OUTCOME'] == Outcome.SKIP


def test_gate_mismatch_is_skip_with_reason():
    from utils.fingerprint import ServiceInfo
    p = make_plugin(lambda url: (True, 'ok'), requires=['http', 'https'])
    p.svc = ServiceInfo('127.0.0.1', 22, 'tcp', protocol='ssh', confidence='high')
    rec = p.do_testing('http://127.0.0.1:22/')
    assert rec['OUTCOME'] == Outcome.SKIP
    assert 'ssh' in rec['DATA']


def test_gate_fail_open_without_svc():
    """引擎未注入 svc → 不门控，插件照跑。"""
    p = make_plugin(lambda url: (True, 'ok'), requires=['http'])
    assert p.svc is None
    rec = p.do_testing('http://127.0.0.1:80/')
    assert rec['OUTCOME'] == Outcome.VULN


def test_record_uses_url_port_when_explicit():
    p = make_plugin(lambda url: (False, ''), port=80)
    rec = p.do_testing('http://127.0.0.1:18080/')
    assert rec['PORT'] == 18080


def test_record_port_is_scheme_default_when_omitted():
    """URL 无端口时，Url 解析器会补 scheme 默认端口（http=80），不是插件声明端口。"""
    p = make_plugin(lambda url: (False, ''), port=8443)
    rec = p.do_testing('http://127.0.0.1/')
    assert rec['PORT'] == 80


# ---------------------------------------------------------------- collector

def test_collector_splits_warn_and_skip():
    c = ResultCollector()
    c.add({'OUTCOME': Outcome.VULN})
    c.add({'OUTCOME': Outcome.SAFE})
    c.add({'OUTCOME': Outcome.WARN})
    c.add({'OUTCOME': Outcome.SKIP})
    assert len(c.rows) == 4
    assert len(c.warn_rows) == 1
    assert len(c.skip_rows) == 1


def test_collector_summary_conserves_total():
    c = ResultCollector()
    for o in (Outcome.VULN, Outcome.SAFE, Outcome.WARN, Outcome.SKIP):
        c.add({'OUTCOME': o})
    s = c.summary()
    assert 'VULN=1' in s and 'SAFE=1' in s and 'WARN=1' in s and 'SKIP=1' in s and 'total=4' in s


# ---------------------------------------------------------------- Info 契约


def test_pluginbase_rejects_missing_protocol():
    from utils import plugin as plugin_mod

    class _Bad(plugin_mod.PluginBase):
        def set_info(self):
            return dict(name='n', catalog='c', protocol='', port=80)

        def run(self, url, *a, **kw):
            return False, ''

    with pytest.raises(ValueError):
        _Bad()


def test_pluginbase_rejects_missing_port():
    from utils import plugin as plugin_mod

    class _Bad(plugin_mod.PluginBase):
        def set_info(self):
            return dict(name='n', catalog='c', protocol='http', port=0)

        def run(self, url, *a, **kw):
            return False, ''

    with pytest.raises(ValueError):
        _Bad()


def test_pluginbase_rejects_empty_name_and_catalog():
    from utils import plugin as plugin_mod

    class _Bad(plugin_mod.PluginBase):
        def set_info(self):
            return dict(name='', catalog='', protocol='http', port=80)

        def run(self, url, *a, **kw):
            return False, ''

    with pytest.raises(ValueError):
        _Bad()


def test_info_requires_defaults_none_meaning_universal():
    """Info.requires 默认 None（而非 []），语义都是「通用插件」。

    两处判定都用真值判断（`if self.info.requires`），None 与 [] 等价。
    """
    from utils.plugin import Info
    i = Info(name='n', catalog='c', protocol='http', port=80)
    assert not i.requires
    assert i.params == []


# ---------------------------------------------------------------- PluginBase 杂项


def test_set_info_returning_info_object_is_used_directly():
    """set_info() 返回 Info 实例时直接使用，不再 dict 展开（PluginBase.__init__ 的 isinstance 分支）。"""
    from utils.plugin import Info, PluginBase

    class _InfoPlugin(PluginBase):
        def set_info(self):  # type: ignore[override]
            return Info(name='n', catalog='c', protocol='http', port=80)

        def run(self, url, *a, **kw):
            return False, ''

    p = _InfoPlugin()
    assert p.info.name == 'n'
    assert p.info.port == 80


def test_repr_contains_info_fields():
    """__repr__ 应包含插件关键字段，且跳过下划线/可调用属性。"""
    p = make_plugin(lambda url: (False, ''), catalog='REPR-1')
    r = repr(p)
    assert r.startswith('<utils.plugin.Info object at 0x')
    assert 'catalog=REPR-1' in r
    assert 'protocol=http' in r


def test_repr_skips_callable_attributes():
    """__repr__ 里 isinstance(attr, Callable) 分支：可调用属性不进字符串。"""
    p = make_plugin(lambda url: (False, ''))
    p.info.run_hook = lambda: None  # 可调用属性
    r = repr(p)
    assert 'run_hook=' not in r


def test_make_async_pool_returns_pool():
    """工厂方法：make_async_pool 返回可用的 AsyncPool 实例。"""
    p = make_plugin(lambda url: (False, ''))
    pool = p.make_async_pool()
    from utils import pro_async
    assert isinstance(pool, pro_async.AsyncPool)


def test_make_http_client_returns_http_client():
    """工厂方法：make_http_client 把 tries/timeout 传给 HttpClient。"""
    p = make_plugin(lambda url: (False, ''))
    from utils import http_client
    h = p.make_http_client(headers={'X-F': 'v'}, tries=2, timeout=1)
    assert isinstance(h, http_client.HttpClient)
    assert h.timeout == 1
    assert h.headers['X-F'] == 'v'


def test_make_tcp_client_returns_client():
    """工厂方法：make_tcp_client 返回 ClientTcp，且复用 cli_mng 连接管理器。"""
    p = make_plugin(lambda url: (False, ''))
    from utils import sockets
    c = p.make_tcp_client('127.0.0.1', 1)
    assert isinstance(c, sockets.ClientTcp)
    assert (c.host, c.port) == ('127.0.0.1', 1)


def test_run_not_implemented_by_default():
    """未覆写 run() 时必须抛 NotImplementedError，而不是静默返回。"""
    from utils.plugin import PluginBase

    class _NoRun(PluginBase):
        def set_info(self):
            return dict(name='n', catalog='c', protocol='http', port=80)

    p = _NoRun()
    with pytest.raises(NotImplementedError):
        p.run(None)


def test_set_info_not_implemented_by_default():
    """基类 set_info() 未覆写时抛 NotImplementedError。"""
    from utils.plugin import PluginBase

    class _NoInfo(PluginBase):
        pass

    with pytest.raises(NotImplementedError):
        _NoInfo()


# ---------------------------------------------------------------- https_or_http


def test_https_or_http_prefers_https_when_tls_responds(tls_http_server):
    """TLS 端口可达 → 返回 ('https', port)。"""
    p = make_plugin(lambda url: (False, ''))
    u = Url('https://127.0.0.1:{}/'.format(tls_http_server.port))
    proto, port = p.https_or_http(u)
    assert proto == 'https'
    assert port == tls_http_server.port


def test_https_or_http_falls_back_to_http(http_server):
    """TLS 不通但 HTTP 通 → 返回 ('http', port)。"""
    srv = http_server()
    p = make_plugin(lambda url: (False, ''))
    u = Url('http://127.0.0.1:{}/'.format(srv.port))
    proto, port = p.https_or_http(u)
    assert proto == 'http'
    assert port == srv.port


def test_https_or_http_returns_none_when_both_fail(closed_port):
    """两种协议都不可达 → 返回 (None, port)，调用方按「无可用协议」处理。"""
    p = make_plugin(lambda url: (False, ''))
    u = Url('http://127.0.0.1:{}/'.format(closed_port))
    proto, port = p.https_or_http(u)
    assert proto is None
    assert port == closed_port


# ---------------------------------------------------------------- 慢任务日志分支


def test_do_testing_logs_slow_run(monkeypatch):
    """运行超过 8s 时走慢任务日志分支（running_times > 8）。

    用计数器伪时间：第一次 time.time()=0（start_time），此后 =9（running_times=9>8）。
    断言不抛异常且结果仍为 SAFE——慢路径只是日志，不改变结果契约。
    """
    from utils import plugin as plugin_mod

    t = {'n': 0}

    def fake_time():
        t['n'] += 1
        return 9.0 if t['n'] > 1 else 0.0

    monkeypatch.setattr(plugin_mod.time, 'time', fake_time)
    p = make_plugin(lambda url: (False, 'slow'))
    rec = p.do_testing('http://127.0.0.1:80/')
    assert rec['OUTCOME'] == Outcome.SAFE
    assert rec['DATA'] == 'slow'


# ---------------------------------------------------------------- import 回退分支


def test_import_fallback_when_utils_unavailable():
    """plugin.py 顶层 `from utils import ...` 失败时回退到路径追加导入（except 分支）。

    用子进程模拟：项目根不在 sys.path 上时 utils 包不可导入，必须走 except 分支。
    """
    import subprocess
    import sys

    code = (
        "import importlib.util, sys;"
        "sys.path = [p for p in sys.path if not p.endswith('simple-scanner') and p not in ('', '.')];"
        "spec = importlib.util.spec_from_file_location('plugin_fb', 'utils/plugin.py');"
        "mod = importlib.util.module_from_spec(spec);"
        "spec.loader.exec_module(mod);"
        "print(mod.Outcome.VULN)"
    )
    r = subprocess.run([sys.executable, '-c', code], capture_output=True, text=True, cwd=PROJECT)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == 'vuln'
