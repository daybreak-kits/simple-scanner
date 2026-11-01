"""引擎端到端（子进程跑 ss.py）：上线前审计抓到的 S1/S2 都在这里守。

跑子进程而非 import，因为 ss.py 在 import 期就 monkey.patch_all 并挂日志处理器，
import 会污染 pytest 进程测试。

所有扫描都在 tmp 工作目录里跑（引擎路径全是 CWD 相对），测试产物不落仓库。
"""

import pathlib
import subprocess
import time

import pytest

PROJECT = pathlib.Path(__file__).resolve().parent.parent
PY = str(PROJECT / '.venv/bin/python')
SS = str(PROJECT / 'ss.py')

pytestmark = pytest.mark.slow


def run_scan(workdir, target, *extra, timeout=300):
    cmd = [PY, SS, '-t', target, '-p', '4', *extra]
    proc = subprocess.run(cmd, cwd=str(workdir), capture_output=True,
                          text=True, timeout=timeout)
    return proc


@pytest.fixture
def workdir(tmp_path):
    """隔离的工作目录：引擎所有路径都是 CWD 相对，挂软链接把资源接进来。"""
    for name in ('plugins', 'plugins_corpus', 'fingerprints', 'language.yml'):
        (tmp_path / name).symlink_to(PROJECT / name)
    return tmp_path


def summary_counts(proc):
    for line in proc.stdout.splitlines():
        if 'plugin outcome summary' in line:
            out = {}
            for part in line.split('summary:')[1].split():
                k, _, v = part.partition('=')
                out[k] = int(v)
            return out
    return None


# ---------------------------------------------------------------- S1 #1

def test_fresh_clone_runs_without_cache_dir(tmp_path):
    """审计 S1 #1：.cache 被 gitignore，全新 clone 里连 -h 都 FileNotFoundError。"""
    clone = tmp_path / 'clone'
    clone.mkdir()
    for name in ('ss.py', 'utils', 'plugins', 'language.yml'):
        src = PROJECT / name
        if src.is_dir():
            import shutil
            shutil.copytree(src, clone / name,
                            ignore=shutil.ignore_patterns('__pycache__'))
        else:
            import shutil
            shutil.copy2(src, clone / name)
    assert not (clone / '.cache').exists()

    proc = subprocess.run([PY, 'ss.py', '-h'], cwd=str(clone),
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, 'help 失败: {}'.format(proc.stderr[-500:])
    assert (clone / '.cache').is_dir(), '启动后应自动创建 .cache'


# ---------------------------------------------------------------- 四态守恒

def test_scan_local_http_emits_conserved_states(workdir, http_server):
    srv = http_server()
    proc = run_scan(workdir, '127.0.0.1:{}'.format(srv.port))
    assert proc.returncode == 0, proc.stderr[-800:]
    counts = summary_counts(proc)
    assert counts is not None, '无四态摘要输出'
    total = counts['VULN'] + counts['SAFE'] + counts['WARN'] + counts['SKIP']
    assert total == counts['total'], '四态不守恒: {}'.format(counts)
    assert counts['total'] > 1000, '插件加载数异常: {}'.format(counts)


def test_scan_writes_result_csv(workdir, http_server):
    srv = http_server()
    proc = run_scan(workdir, '127.0.0.1:{}'.format(srv.port))
    assert proc.returncode == 0
    assert list(workdir.glob('hosts-plugin-result-*.csv')), '未生成结果文件'
    assert list(workdir.glob('hosts-info-*.csv')), '未生成端口信息文件'


def test_gating_fail_open_on_silent_service(workdir, silent_server):
    """协议门控 fail-open：端口开着但判不出协议 → 插件必须跑，不得 SKIP。

    用 -m 限定一个插件：静默服务下每个插件都要等超时，全量会拖几十分钟，
    机制验证只需要一个样本（SKIP==0 且真跑了）。
    """
    proc = run_scan(workdir, '127.0.0.1:{}'.format(silent_server.port),
                    '-m', 'php-zerodium-backdoor-rce', timeout=300)
    counts = summary_counts(proc)
    assert counts is not None, proc.stderr[-800:]
    assert counts['total'] >= 1, '插件未被选中'
    assert counts['SKIP'] == 0, '判不出协议时不得 SKIP（漏报红线）: {}'.format(counts)


# ---------------------------------------------------------------- 文件名

def test_result_filenames_are_unique_per_run(workdir, http_server):
    """审计 S2 #3：同秒并发曾互相覆盖证据文件（分钟精度→秒+随机后缀）。"""
    srv = http_server()
    target = '127.0.0.1:{}'.format(srv.port)
    procs = [subprocess.Popen([PY, SS, '-t', target, '-p', '4'], cwd=str(workdir),
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
             for _ in range(2)]
    for p in procs:
        p.communicate(timeout=300)
    files = list(workdir.glob('hosts-plugin-result-*[0-9a-f].csv'))
    assert len(files) >= 2, '两次并发扫描只留下 {} 个结果文件（被覆盖）'.format(len(files))


# ---------------------------------------------------------------- CLI 契约

def test_help_does_not_require_network():
    proc = subprocess.run([PY, SS, '-h'], cwd=str(PROJECT),
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0
    assert '--include-risky' in proc.stdout


def test_empty_plugin_selection_is_explicit_error(workdir):
    """审计 #9：空插件选择曾 exit 0，掩盖「什么都没扫」。"""
    proc = run_scan(workdir, '127.0.0.1:1', '-m', 'NO-SUCH-PLUGIN-XYZ', timeout=120)
    assert proc.returncode != 0, '空插件集应报错退出，而不是静默 exit 0'
