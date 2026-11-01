"""让 coverage 能跟踪子进程（ss.py 端到端测试跑在 subprocess 里）。

pytest 进程通过 COVERAGE_PROCESS_START 环境变量触发；子进程启动时
Python 自动 import 本模块（PYTHONPATH 指向 tests/），调用 coverage.process_startup()
把子进程的执行也写进 .coverage.* 数据文件，最后由 `coverage combine` 合并。

只在设置了 COVERAGE_PROCESS_START 时生效，正常运行时零开销。

────────────────────────────────────────────────────────────────────────
子进程覆盖率的两个坑（2026-10-31 修，此前导致 ss.py 长期只报 12%）：

项目的 .coveragerc 写的是 `source = .`，这是**相对进程 CWD** 解析的。
端到端测试为了隔离，把 ss.py 跑在 pytest 的 tmp 工作目录里，于是：
  ① `source = .` 在 tmp 目录下匹配不到项目根的 ss.py —— 子进程等于没被测量；
  ② 数据文件写到 tmp 的 CWD 里，pytest 清理 tmp 后一并删除，combine 找不到。

修法：在这里把 COVERAGE_PROCESS_START 指向一份**绝对路径**的临时配置，
并把 COVERAGE_FILE 固定到项目根，使子进程无论 CWD 在哪都能正确测量和落盘。
只改环境变量，不改仓库里的 .coveragerc（它还要给 `coverage run` 直接用）。
"""

import os
import pathlib
import tempfile

_PROJECT = pathlib.Path(__file__).resolve().parent.parent


def _abs_config(original: str) -> str:
    """把相对 source 的配置改写成绝对路径版本，返回新配置文件路径。

    解析失败时原样返回原始配置——覆盖率是测量工具，不能因为它出错就让测试挂掉。
    """
    try:
        import configparser

        cp = configparser.ConfigParser()
        cp.read(original)
        if not cp.has_section('run'):
            return original
        source = cp.get('run', 'source', fallback='')
        # 已经是绝对路径就不用动
        if not source or os.path.isabs(source.split(',')[0].strip()):
            return original
        cp.set('run', 'source', str(_PROJECT))
        # omit 里的相对路径同样要绝对化，否则在 tmp CWD 下匹配不到
        if cp.has_option('run', 'omit'):
            parts = [ln.strip() for ln in cp.get('run', 'omit').splitlines() if ln.strip()]
            cp.set('run', 'omit', '\n' + '\n'.join(
                p if os.path.isabs(p) else str(_PROJECT / p) for p in parts))
        fd, path = tempfile.mkstemp(prefix='.coveragerc.abs.', suffix='.ini', dir=str(_PROJECT))
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            cp.write(f)
        return path
    except Exception:
        return original


if os.environ.get('COVERAGE_PROCESS_START'):
    try:
        import coverage

        os.environ['COVERAGE_PROCESS_START'] = _abs_config(
            os.environ['COVERAGE_PROCESS_START'])
        os.environ.setdefault('COVERAGE_FILE', str(_PROJECT / '.coverage'))
        coverage.process_startup()
    except Exception:
        pass
