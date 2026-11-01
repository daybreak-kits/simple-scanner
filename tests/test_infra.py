"""基础设施小模块：state / language / progress_bar / pro_async / process。

这些模块没有网络副作用，纯逻辑或纯本地资源，测试应当稳定、快速。
"""

import pathlib
import sys

import pytest

from utils import language as language_mod
from utils import pro_async, process, progress_bar
from utils import state as state_mod


# ---------------------------------------------------------------- state

class _Demo(state_mod.StateBase):
    B = 20
    A = 10
    C = 30
    not_upper = 99   # 非大写，不应进入枚举
    lower_mix = 5


class _Empty(state_mod.StateBase):
    pass


def test_state_keys_sorted_by_value():
    """cls_init 按值排序，keys 的顺序 = values 的顺序。"""
    assert _Demo.values() == [10, 20, 30]
    assert _Demo.keys() == ['A', 'B', 'C']


def test_state_items_and_to_dict():
    assert _Demo.items() == [('A', 10), ('B', 20), ('C', 30)]
    assert _Demo.to_dict() == {'A': 10, 'B': 20, 'C': 30}


def test_state_v2k_maps_value_to_name():
    assert _Demo.v2k(10) == 'A'
    assert _Demo.v2k(30) == 'C'
    with pytest.raises(KeyError):
        _Demo.v2k(999)


def test_state_ignores_non_upper_and_non_int():
    """只有「大写名 + int 值」才进枚举，否则会把辅助字段当成状态。"""
    assert 'not_upper' not in _Demo.keys()
    assert 'lower_mix' not in _Demo.keys()


def test_state_items_are_cached():
    """items() 首次计算后缓存，重复调用返回同一对象。"""
    assert _Demo.items() is _Demo.items()


def test_empty_state_is_empty_not_crash():
    assert _Empty.keys() == []
    assert _Empty.values() == []
    assert _Empty.items() == []
    assert _Empty.to_dict() == {}


# ---------------------------------------------------------------- language

def _lang_file(tmp_path, content=None):
    p = tmp_path / 'language.yml'
    if content is not None:
        p.write_text(content, encoding='utf-8')
    return p


def test_language_translates_known_key(tmp_path):
    p = _lang_file(tmp_path, 'hello:\n  en: Hello\n  zh_CN: 你好\n')
    lang = language_mod.Language(str(p), 'en')
    assert lang.t('hello') == 'Hello'
    assert lang.t('hello', lang='zh_CN') == '你好'


def test_language_falls_back_to_key_when_missing_translation(tmp_path):
    """查不到译文就原样返回 key —— 不能返回 None 或空串。"""
    p = _lang_file(tmp_path, 'hello:\n  en: Hello\n')
    lang = language_mod.Language(str(p), 'fr')
    assert lang.t('hello') == 'hello'


def test_language_registers_unknown_key_and_persists(tmp_path):
    """未登记的 key 会写回文件（下次有译文可填）。"""
    p = _lang_file(tmp_path, 'hello:\n  en: Hello\n')
    lang = language_mod.Language(str(p), 'en')
    lang.t('brand new key')
    assert 'brand new key' in p.read_text(encoding='utf-8')


def test_language_formats_args(tmp_path):
    p = _lang_file(tmp_path, 'greet:\n  en: "hi {}, {}"\n')
    lang = language_mod.Language(str(p), 'en')
    assert lang.t('greet', 'a', 'b') == 'hi a, b'


def test_language_missing_file_yields_empty(tmp_path):
    lang = language_mod.Language(str(tmp_path / 'nope.yml'), 'en')
    assert lang.raw == {}
    assert lang.t('anything') == 'anything'


@pytest.mark.parametrize('fmt,content', [
    ('yaml', 'k:\n  en: v\n'),
    ('json', '{"k": {"en": "v"}}'),
    ('toml', 'k = { en = "v" }\n'),
])
def test_language_loads_all_formats(tmp_path, fmt, content):
    """构造函数只认 yaml；json/toml 走 loads(content, fmt) 这条显式通道。"""
    lang = language_mod.Language(str(tmp_path / 'language.yml'), 'en')
    lang.loads(content, fmt)
    assert lang.t('k') == 'v'


def test_language_empty_content_yields_empty_dict(tmp_path):
    p = _lang_file(tmp_path, '')
    lang = language_mod.Language(str(p), 'en')
    assert lang.raw == {}


def test_language_dumps_roundtrip(tmp_path):
    p = _lang_file(tmp_path, 'k:\n  en: v\n')
    lang = language_mod.Language(str(p), 'en')
    text = lang.dumps()
    reloaded = language_mod.Language(str(tmp_path / 'other.yml'), 'en')
    reloaded.loads(text)
    assert reloaded.t('k') == 'v'


def test_language_print_goes_to_stdout(tmp_path, capsys):
    p = _lang_file(tmp_path, 'k:\n  en: v\n')
    lang = language_mod.Language(str(p), 'en')
    lang.print('k')
    assert capsys.readouterr().out.strip() == 'v'


# ---------------------------------------------------------------- progress_bar

def test_dummy_file_drops_blank_lines(monkeypatch):
    """DummyFile 必须吃掉纯空白写入，否则 tqdm 进度条会被 print 的换行打乱。"""
    calls = []
    monkeypatch.setattr(progress_bar.tqdm.tqdm, 'write', lambda text, file=None: calls.append(text))
    f = progress_bar.DummyFile(None)
    f.write('\n')
    f.write('   ')
    f.write('real message\n')
    assert calls == ['real message\n']


def test_dummy_file_defaults_to_stderr():
    f = progress_bar.DummyFile(None)
    assert f.file is sys.stderr


def test_redirect_stdout_restores_on_exit(capsys):
    original = sys.stdout
    with progress_bar.redirect_stdout(None):
        assert sys.stdout is not original
    assert sys.stdout is original


def test_redirect_stdout_restores_even_on_exception():
    """上下文管理器不是 try/finally 写法时要小心——这条守住 sys.stdout 不泄漏。"""
    original = sys.stdout
    with pytest.raises(RuntimeError):
        with progress_bar.redirect_stdout(None):
            raise RuntimeError('boom')
    assert sys.stdout is original


def test_progress_bar_iter_yields_all_items():
    bar = progress_bar.ProgressBar(mininterval=0)
    assert list(bar.iter(range(5), total=5)) == [0, 1, 2, 3, 4]


def test_progress_bar_collects_printed_messages():
    bar = progress_bar.ProgressBar(mininterval=0)
    bar.print('a')
    bar.print('b')
    assert bar.msg_list == ['a', 'b']


def test_progress_bar_new_returns_instance():
    assert isinstance(progress_bar.new(), progress_bar.ProgressBar)


# ---------------------------------------------------------------- pro_async

def test_async_pool_sp_and_collect():
    pool = pro_async.AsyncPool(4)
    for i in range(5):
        pool.sp(lambda x: x * 2, i)
    got = sorted(v for v in pool.get_yeild() if isinstance(v, int))
    assert got == [0, 2, 4, 6, 8]


def test_async_pool_by_key_returns_matching_result():
    pool = pro_async.AsyncPool(4)
    for i in range(3):
        pool.sp_by_key('k{}'.format(i), lambda x: x + 100, i)
    assert pool.get_by_key('k0') == 100
    assert pool.get_by_key('k2') == 102


def test_async_pool_yields_exception_not_raises():
    """get_yeild 把异常作为值 yield 出来，调用方决定怎么处理（引擎靠这个记 WARN）。"""
    def boom():
        raise ValueError('boom')

    pool = pro_async.AsyncPool(2)
    pool.sp(boom)
    out = list(pool.get_yeild())
    assert any(isinstance(v, ValueError) for v in out)


def test_async_pool_drains_after_collect():
    pool = pro_async.AsyncPool(2)
    pool.sp(lambda: 1)
    list(pool.get_yeild())
    assert list(pool.get_yeild()) == []


# ---------------------------------------------------------------- process

def _identity(x):
    return x


def _raise_it():
    raise ValueError('child failure')


def test_process_pool_runs_and_collects():
    pool = process.new(max_workers=2)
    try:
        for i in range(3):
            pool.sm(_identity, i)
        assert sorted(pool.yield_result(timeout=30)) == [0, 1, 2]
    finally:
        pool.shutdown(wait=True)


def test_process_pool_does_not_lose_results_on_child_exception():
    """子进程异常不能拖垮整轮收集（2026-10-31 审计 F2）。

    原契约是「异常在 .result() 处抛回」——但那会终止生成器，
    已收到的结果全丢、结果文件一个都不写。改为：单个任务失败只丢这一条（并告警）。
    """
    pool = process.new(max_workers=1)
    try:
        pool.sm(_identity, 'kept')
        pool.sm(_raise_it)
        got = list(pool.yield_result(timeout=30))
    finally:
        pool.shutdown(wait=True)
    assert got == ['kept']


def test_process_pool_jobs_cleared_after_collect():
    pool = process.new(max_workers=1)
    try:
        pool.sm(_identity, 1)
        list(pool.yield_result(timeout=30))
        assert pool.jobs == []
    finally:
        pool.shutdown(wait=True)


def test_print_run_times_decorator_preserves_result_and_name(capsys):
    @process.print_run_times('label')
    def add(a, b):
        return a + b

    assert add(1, 2) == 3
    assert add.__name__ == 'add'
    assert 'label' in capsys.readouterr().out
