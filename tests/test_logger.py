"""Logger：分级、handler 装配、文件/轮转输出。

Logger 继承 logging.Logger，多了 nte/dbg/inf/wrn/err/crt 六个便捷方法和
三个 handler 装配方法。它是进程级单例（utils/__init__.py 里 new 出来的），
所以测试里必须用独立的 Logger 实例，不能碰全局 log。
"""

import logging
import pathlib

import pytest

from utils import logger as logger_mod
from utils.logger import Logger


@pytest.fixture
def fresh_logger():
    # 级别必须低于 NTE(5)，否则 nte() 会被自身阈值过滤，测不到。
    lg = Logger('test-logger', 1)
    lg.handlers.clear()
    yield lg
    lg.handlers.clear()


# ---------------------------------------------------------------- 构造

def test_logger_default_level_and_format():
    lg = Logger('x')
    assert lg.name == 'x'
    assert lg.level == logger_mod.DEFAULT_LOG_LEVEL
    assert lg.formatter is not None


def test_logger_custom_format_string():
    lg = Logger('x', format_string='%(message)s')
    assert lg.formatter._fmt == '%(message)s'


def test_logger_falls_back_to_dev_format_when_empty():
    lg = Logger('x', format_string='')
    assert lg.formatter._fmt == logger_mod.FORMAT_DEV


# ---------------------------------------------------------------- 六级便捷方法

@pytest.mark.parametrize('method,level', [
    ('nte', logger_mod.NTE),
    ('dbg', logger_mod.DBG),
    ('inf', logger_mod.INF),
    ('wrn', logger_mod.WRN),
    ('err', logger_mod.ERR),
    ('crt', logger_mod.CRT),
])
def test_level_helpers_emit_at_expected_level(fresh_logger, method, level):
    """便捷方法必须打到对应级别——级别错位会让 WARN 被当 INFO 过滤掉。"""
    records = []

    class _Cap(logging.Handler):
        def emit(self, record):
            records.append(record)

    fresh_logger.addHandler(_Cap())
    getattr(fresh_logger, method)('msg')
    assert records[0].levelno == level
    assert records[0].getMessage() == 'msg'


def test_level_helpers_support_format_args(fresh_logger):
    """日志格式串用 %s 占位（logging 原生风格），不是 {}。"""
    records = []

    class _Cap(logging.Handler):
        def emit(self, record):
            records.append(record)

    fresh_logger.addHandler(_Cap())
    fresh_logger.inf('value=%s', 42)
    assert records[0].getMessage() == 'value=42'


# ---------------------------------------------------------------- 级别常量单调

def test_level_constants_are_ordered():
    """nte < dbg < inf < wrn < err < crt —— 顺序错了会让 set_lvl 失效。"""
    assert (logger_mod.NTE < logger_mod.DBG < logger_mod.INF
            < logger_mod.WRN < logger_mod.ERR < logger_mod.CRT)


def test_set_lvl_changes_threshold(fresh_logger):
    fresh_logger.set_lvl(logger_mod.ERR)
    assert fresh_logger.level == logger_mod.ERR


# ---------------------------------------------------------------- 文件 handler

def test_set_handle_file_writes_to_disk(tmp_path, fresh_logger):
    target = tmp_path / 'sub' / 'out.log'
    fresh_logger.set_handle_file(target)
    fresh_logger.inf('hello file')
    for h in fresh_logger.handlers:
        h.flush()
    assert 'hello file' in target.read_text(encoding='utf-8')


def test_set_handle_file_creates_parent_dirs(tmp_path, fresh_logger):
    target = tmp_path / 'a' / 'b' / 'c.log'
    fresh_logger.set_handle_file(str(target))
    assert target.parent.is_dir()


def test_set_handle_file_defaults_to_name_dot_log(tmp_path, fresh_logger, monkeypatch):
    monkeypatch.chdir(tmp_path)
    fresh_logger.set_handle_file()
    assert (tmp_path / 'test-logger.log').exists()


def test_set_handle_file_appends_by_default(tmp_path, fresh_logger):
    target = tmp_path / 'out.log'
    target.write_text('existing\n', encoding='utf-8')
    fresh_logger.set_handle_file(target)
    fresh_logger.inf('appended')
    for h in fresh_logger.handlers:
        h.flush()
    content = target.read_text(encoding='utf-8')
    assert 'existing' in content and 'appended' in content


def test_set_handle_file_timed_rotating(tmp_path, fresh_logger):
    target = tmp_path / 'rot.log'
    fresh_logger.set_handle_file_timed_rotating(target)
    fresh_logger.inf('rotating works')
    for h in fresh_logger.handlers:
        h.flush()
    assert 'rotating works' in target.read_text(encoding='utf-8')


def test_timed_rotating_defaults_to_daily(tmp_path, fresh_logger):
    """日志必须按天滚动（when='midnight', interval=1），不是 7 天一次。

    原默认是 when='D', interval=7 —— 客户现场捞日志时一个文件横跨一周，
    按天排查根本切不开。守护点：默认参数与 handler 实际配置都要对上。
    """
    import logging.handlers

    target = tmp_path / 'daily.log'
    fresh_logger.set_handle_file_timed_rotating(target)
    handler = [h for h in fresh_logger.handlers
               if isinstance(h, logging.handlers.TimedRotatingFileHandler)][0]
    assert handler.when.upper().startswith('MIDNIGHT')
    # TimedRotatingFileHandler 把 interval 归一化成秒：1 天 = 86400
    assert handler.interval == 86400


def test_log_line_format_is_brief(tmp_path, fresh_logger):
    """行格式 `[I 2026-10-25 20:50:48]: msg`——级别首字母 + 秒级时间戳。

    守护点：级别要能一眼分辨（I/W/E），且不带毫秒与逗号后缀（原格式
    `2026-10-25 20:58:48,166 [INF]:` 既长又难按秒对齐）。
    引擎用的是 FORMAT_PRD（ss.py / plugin.py 都是），不是 DEV 调试格式。
    """
    import re

    lg = Logger('brief', 1, logger_mod.FORMAT_PRD)
    target = tmp_path / 'fmt.log'
    lg.set_handle_file(target)
    lg.inf('hello')
    lg.wrn('careful')
    for h in lg.handlers:
        h.flush()
    lines = target.read_text(encoding='utf-8').strip().splitlines()
    assert re.fullmatch(r'\[I \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\]: hello', lines[0]), lines[0]
    assert re.fullmatch(r'\[W \d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}\]: careful', lines[1]), lines[1]
    lg.handlers.clear()


def test_set_handle_io_writes_to_stream(fresh_logger):
    import io

    buf = io.StringIO()
    fresh_logger.set_handle_io(buf)
    fresh_logger.inf('to stream')
    assert 'to stream' in buf.getvalue()


def test_set_handle_console(fresh_logger, capsys):
    fresh_logger.set_handle_console()
    fresh_logger.inf('to console')
    assert 'to console' in capsys.readouterr().out


def test_multiple_handlers_all_receive(fresh_logger, tmp_path, capsys):
    """同时挂文件 + 控制台时两边都要有 —— 引擎靠这个同时留证据和给人看。"""
    target = tmp_path / 'both.log'
    fresh_logger.set_handle_file(target)
    fresh_logger.set_handle_console()
    fresh_logger.inf('both')
    for h in fresh_logger.handlers:
        h.flush()
    assert 'both' in target.read_text(encoding='utf-8')
    assert 'both' in capsys.readouterr().out
