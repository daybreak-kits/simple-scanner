"""引擎侧的「不丢结果」韧性（2026-10-31 审计 CORE-1 F2）。

缺陷形态：一个子进程任务抛异常（或返回不可 pickle 的对象）时，
`Future.result()` 在收集循环里重新抛出 → 生成器终止 → **已收到的结果全丢、
一个结果文件都不写**。一个插件的问题足以让整轮扫描交白卷。

两道防线：
1. ss.py 的 `_task_wrapper` 把 BaseException 兜成 WARN 记录 —— 该插件降级为
   「人工核验」，行仍然落到 CSV 里（可见、可审计）。
2. utils/process.py 的 `yield_result` 作为兜底，单个任务失败只丢这一条并告警。
"""

import importlib
import sys

import pytest

from utils import process

class Fatal(BaseException):
    """gevent.Timeout / SystemExit 之外的非 Exception 异常（模拟）。

    BaseException 子类不会被动 `except Exception` 拦住 —— 这正是原实现的漏洞。
    实际用到它的是子进程里的 probe，这里保留定义只为说明类型。
    """

def _raise_value_error():
    raise ValueError('child blew up')

def _identity(x):
    return x

def test_pool_survives_child_exception():
    """一个任务抛异常，其余任务的结果必须照样交付。"""
    pool = process.new(max_workers=1)
    try:
        pool.sm(_identity, 'good-1')
        pool.sm(_raise_value_error)
        pool.sm(_identity, 'good-2')
        got = list(pool.yield_result(timeout=60))
    finally:
        pool.shutdown(wait=True)
    assert got == ['good-1', 'good-2'], '单个任务异常吃掉了其它任务的结果'

def test_pool_warns_on_lost_result(capfd):
    pool = process.new(max_workers=1)
    try:
        pool.sm(_raise_value_error)
        list(pool.yield_result(timeout=60))
    finally:
        pool.shutdown(wait=True)
    err = capfd.readouterr().err
    assert 'task result lost' in err and 'ValueError' in err, '丢结果时没有告警'

# ---------------------------------------------------------------- _task_wrapper

_WRAPPER_PROBE = r'''
import json, sys
sys.path.insert(0, '.')
import ss
from utils import plugin as plugin_mod

class Fatal(BaseException):
    pass

class Boom(plugin_mod.PluginBase):
    def set_info(self):
        return dict(name='boom plugin', catalog='BOOM-1', protocol='http', port=80)
    def run(self, url, *a, **k):
        raise Fatal('engine level')

class Good(plugin_mod.PluginBase):
    def set_info(self):
        return dict(name='good plugin', catalog='GOOD-1', protocol='http', port=80)
    def run(self, url, *a, **k):
        return True, 'matched'

class Stop(plugin_mod.PluginBase):
    def set_info(self):
        return dict(name='stop plugin', catalog='STOP-1', protocol='http', port=80)
    def run(self, url, *a, **k):
        raise SystemExit(3)

which = sys.argv[1]
p = {'boom': Boom, 'good': Good, 'stop': Stop}[which]()
try:
    rec = ss._task_wrapper(ss.urlutil.Url('http://127.0.0.1:80/'), p)
    print(json.dumps({'ok': True, 'record': rec}, ensure_ascii=False))
except SystemExit as e:
    print(json.dumps({'ok': False, 'exit': e.code}))
'''

def run_wrapper(which):
    """ss.py 在 import 期 monkey.patch_all 并挂日志处理器 —— 只能在子进程里 import。"""
    import json
    import pathlib
    import subprocess

    project = pathlib.Path(__file__).resolve().parent.parent
    proc = subprocess.run([str(project / '.venv/bin/python'), '-c', _WRAPPER_PROBE, which],
                          cwd=str(project), capture_output=True, text=True, timeout=180)
    line = [l for l in proc.stdout.splitlines() if l.startswith('{')]
    assert line, 'probe 无输出：{}\n{}'.format(proc.stdout[-500:], proc.stderr[-800:])
    return json.loads(line[-1])

def test_task_wrapper_converts_baseexception_to_warn():
    """非 Exception 异常（BaseException）也要变成 WARN 行，而不是炸掉整轮。"""
    out = run_wrapper('boom')
    assert out['ok'] is True, 'BaseException 穿过了 _task_wrapper'
    rec = out['record']
    assert rec['OUTCOME'] == 'warn'
    assert 'Fatal' in rec['DATA']
    # 引擎侧字段仍要带全，否则结果收集阶段会 KeyError
    assert rec['_NAME'] == 'boom plugin' and '_URL' in rec and '_PTYPE' in rec

def test_task_wrapper_keeps_normal_record():
    rec = run_wrapper('good')['record']
    assert rec['OUTCOME'] == 'vuln'
    assert rec['_NAME'] == 'good plugin'

def test_task_wrapper_lets_systemexit_through():
    """SystemExit / Ctrl-C 不能被兜成 WARN —— 那是用户要停，不是插件出错。"""
    out = run_wrapper('stop')
    assert out['ok'] is False and out['exit'] == 3
