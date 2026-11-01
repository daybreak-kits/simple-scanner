"""Logger 单例工厂（new）与 ProcessPool 的剩余分支。

`new()` 是全局单例入口：同名必须返回同一实例，否则多模块会各写各的日志文件。
"""

import logging
import time

import pytest

from utils import logger as logger_mod
from utils import process
from utils.logger import Logger, new


# ---------------------------------------------------------------- 单例工厂

def test_new_returns_same_instance_for_same_name():
    getattr(logger_mod, '__G_LOG').clear()
    a = new('singleton-test')
    b = new('singleton-test')
    assert a is b


def test_new_returns_different_instances_for_different_names():
    getattr(logger_mod, '__G_LOG').clear()
    assert new('name-a') is not new('name-b')


def test_new_updates_level_on_existing_instance():
    getattr(logger_mod, '__G_LOG').clear()
    lg = new('lvl-test')
    again = new('lvl-test', level=logger_mod.ERR)
    assert again is lg
    assert lg.level == logger_mod.ERR


def test_new_updates_format_on_existing_instance():
    getattr(logger_mod, '__G_LOG').clear()
    lg = new('fmt-test')
    again = new('fmt-test', format_string='%(message)s')
    assert again is lg
    assert lg.formatter._fmt == '%(message)s'


def test_new_defaults():
    getattr(logger_mod, '__G_LOG').clear()
    lg = new()
    assert isinstance(lg, Logger)
    assert lg.name == logger_mod.DEFAULT_NAME


# ---------------------------------------------------------------- 默认参数陷阱

def test_set_handle_io_default_arg_is_shared():
    """set_handle_io 的默认参数是可变对象 io.StringIO()，在函数定义时求值一次。

    这意味着不传参的多次调用会共享同一个 buffer。当前生产代码总是显式传参，
    所以无实际影响；记录在此以防以后有人依赖默认值。
    """
    lg1 = Logger('io-shared', 1)
    lg2 = Logger('io-shared2', 1)
    lg1.set_handle_io()
    lg2.set_handle_io()
    buf1 = lg1.handlers[0].stream
    buf2 = lg2.handlers[0].stream
    assert buf1 is buf2


# ---------------------------------------------------------------- ProcessPool 剩余分支

def _identity(x):
    return x


def _to_dict(x):
    return {'value': x}


def test_yield_result_accepts_dict_return():
    """插件返回的是 dict（扫描记录），不是标量——这条守住 dict 不被拆包。"""
    pool = process.new(max_workers=1)
    try:
        pool.sm(_to_dict, 1)
        out = list(pool.yield_result(timeout=30))
        assert out == [{'value': 1}]
    finally:
        pool.shutdown(wait=True)


def test_yield_result_multiple_jobs_in_submit_order():
    """yield_result 反转列表后 pop，最终顺序应与提交顺序一致。"""
    pool = process.new(max_workers=2)
    try:
        for i in range(4):
            pool.sm(_identity, i)
        assert list(pool.yield_result(timeout=30)) == [0, 1, 2, 3]
    finally:
        pool.shutdown(wait=True)


def _sleep_late():
    """模块级函数：交给进程池的东西必须可 pickle（本地闭包会让测试测不到目标分支）。"""
    time.sleep(5)
    return 'late'

def test_yield_result_timeout_is_reported_not_raised(capfd):
    """超时也是「这一个任务没拿到结果」，不应炸掉整轮收集。"""
    pool = process.new(max_workers=1)
    try:
        pool.sm(_sleep_late)
        got = list(pool.yield_result(timeout=0.2))
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    assert got == []
    assert 'task result lost' in capfd.readouterr().err


def test_print_run_times_without_label(capsys):
    @process.print_run_times()
    def noop():
        return 1

    assert noop() == 1
    assert 'total times' in capsys.readouterr().out


def test_sm_returns_future_and_registers_job():
    pool = process.new(max_workers=1)
    try:
        fut = pool.sm(_identity, 7)
        assert fut in pool.jobs
        assert fut.result(timeout=30) == 7
    finally:
        pool.shutdown(wait=True)
