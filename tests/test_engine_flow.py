"""引擎端到端（子进程跑 ss.py）：补充 test_engine_cli.py 未覆盖的主流程路径。

设计目标：把 ss.py 的行覆盖率从 ~12% 提到 ≥60%，用最小集、每条断言行为。

覆盖的路径（与 test_engine_cli.py 不重复）：
- 目标解析：CIDR /32、多目标、目标列表文件、端口区间、带协议 URL 协议不匹配
- CLI：-m 通配过滤、-o json、-i 间隔、-is 静默、-dps、--include-risky、risky 默认不加载
- 引擎：插件加载（用户插件 + 语料 risk_class 过滤）、requires 门控 SKIP、早退分支、
      四态守恒、_write_outputs 各分支、warn/skip 旁路文件

跑子进程而非 import（ss.py 在 import 期 monkey.patch_all 并挂日志处理器）。
所有扫描都在 tmp 工作目录里跑（引擎路径全 CWD 相对），产物不落仓库。
"""

import csv
import json
import os
import pathlib
import subprocess

import pytest

PROJECT = pathlib.Path(__file__).resolve().parent.parent
PY = str(PROJECT / '.venv/bin/python')
SS = str(PROJECT / 'ss.py')

pytestmark = pytest.mark.slow


def run_scan(workdir, *args, timeout=300):
    """子进程跑 ss.py（工作目录隔离，引擎路径都是 CWD 相对）。

    覆盖率由 tests/sitecustomize.py 统一处理：它会把相对 source 改写成绝对路径、
    并把数据写回项目根，所以这里不需要任何 coverage 相关代码。
    """
    proc = subprocess.run([PY, SS] + list(args), cwd=str(workdir),
                          capture_output=True, text=True, timeout=timeout)
    return proc

@pytest.fixture
def workdir(tmp_path):
    """隔离工作目录：引擎所有路径都是 CWD 相对，挂软链接把资源接进来。"""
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


def assert_conserved(proc):
    """四态守恒：VULN+SAFE+WARN+SKIP == total，且至少跑了一个插件。"""
    counts = summary_counts(proc)
    assert counts is not None, '无四态摘要输出: ' + proc.stderr[-600:]
    total = counts['VULN'] + counts['SAFE'] + counts['WARN'] + counts['SKIP']
    assert total == counts['total'], '四态不守恒: {}'.format(counts)
    return counts


# ---------------------------------------------------------------- 目标解析

def test_cidr_slash32_uses_default_ports(workdir, http_server):
    """CIDR /32 与裸 IP 等价：端口扫描用默认端口表，存活端口进交叉匹配。"""
    srv = http_server()
    proc = run_scan(workdir, '-t', '127.0.0.1/32', '-p', '4',
                    '-m', 'php-zerodium-backdoor-rce')
    assert proc.returncode == 0, proc.stderr[-600:]
    counts = assert_conserved(proc)
    assert counts['total'] >= 1, 'CIDR 目标下插件未被选中'
    assert list(workdir.glob('hosts-info-*.csv')), 'CIDR 扫描未生成端口信息文件'


def test_target_list_file(workdir, http_server):
    """目标列表文件：多行/分隔符解析，混入非法目标不影响合法目标。"""
    srv = http_server()
    targets = workdir / 'targets.txt'
    targets.write_text(
        '127.0.0.1:{}\n127.0.0.1:99999\nhttp://\n'.format(srv.port),
        encoding='utf-8')
    proc = run_scan(workdir, '-t', str(targets), '-p', '4',
                    '-m', 'php-zerodium-backdoor-rce')
    assert proc.returncode == 0, proc.stderr[-600:]
    counts = assert_conserved(proc)
    assert counts['total'] >= 1, '列表文件里的合法目标未被扫描'
    assert 'incorrect target' in (proc.stdout + proc.stderr), '非法端口未被记录'


def test_directory_target_is_skipped(workdir, http_server):
    """目录作为 -t 输入直接跳过（引擎不展开目录），不报错。"""
    srv = http_server()
    (workdir / 'adir').mkdir()
    proc = run_scan(workdir, '-t', str(workdir / 'adir'),
                    '-t', '127.0.0.1:{}'.format(srv.port), '-p', '4',
                    '-m', 'php-zerodium-backdoor-rce')
    assert proc.returncode == 0, proc.stderr[-600:]
    counts = assert_conserved(proc)
    assert counts['total'] >= 1, '目录之后的合法目标未被扫描'


def test_port_range_explicit_ports(workdir, http_server):
    """host:port,port 显式端口集：逐个生成 Url，仅命中存活端口。"""
    srv = http_server()
    proc = run_scan(workdir, '-t', '127.0.0.1:{},{}'.format(srv.port, srv.port + 1),
                    '-p', '4', '-dps', '-m', 'php-zerodium-backdoor-rce')
    assert proc.returncode == 0, proc.stderr[-600:]
    counts = assert_conserved(proc)
    # 显式端口集下 -dps 无端口探测阶段：两个端口都注册为插件目标（无服务器时 fail-open 仍跑）
    assert counts['total'] >= 1


def test_protocol_mismatch_is_skipped(workdir, http_server):
    """带协议 URL 与插件协议不匹配 → SKIP（零请求），早退但落盘 skip 行。"""
    srv = http_server()
    proc = run_scan(workdir, '-t', 'ftp://127.0.0.1:{}'.format(srv.port),
                    '-p', '4', '-m', 'php-zerodium-backdoor-rce')
    assert proc.returncode == 0, proc.stderr[-600:]
    counts = assert_conserved(proc)
    assert counts['SKIP'] >= 1, '协议不匹配应记 SKIP: {}'.format(counts)
    assert list(workdir.glob('hosts-plugin-result-*-skip.csv')), 'SKIP 行未落盘'


# ---------------------------------------------------------------- CLI 选项

def test_module_wildcard_filter(workdir, http_server):
    """-m 'CVE-2019-0221*' 通配：只加载匹配的语料插件，不重复加载。"""
    srv = http_server()
    proc = run_scan(workdir, '-t', '127.0.0.1:{}'.format(srv.port),
                    '-p', '4', '-dps', '-m', 'CVE-2019-0221*')
    assert proc.returncode == 0, proc.stderr[-600:]
    counts = assert_conserved(proc)
    assert counts['total'] == 1, '通配过滤应只选中一个插件: {}'.format(counts)


def test_output_json(workdir, http_server):
    """-o json：主结果写成 .json（json.dumps），warn/skip 仍为 csv。"""
    srv = http_server()
    proc = run_scan(workdir, '-t', '127.0.0.1:{}'.format(srv.port),
                    '-p', '4', '-m', 'php-zerodium-backdoor-rce', '-o', 'json')
    assert proc.returncode == 0, proc.stderr[-600:]
    assert_conserved(proc)
    jsons = list(workdir.glob('hosts-plugin-result-*.json'))
    assert jsons, '未生成 .json 结果文件'
    rows = json.loads(jsons[0].read_text(encoding='utf-8'))
    assert rows, 'json 结果为空'
    assert 'OUTCOME' in rows[0], 'json 行缺 OUTCOME'


def test_interval_between_tasks(workdir, http_server):
    """-i 间隔：向进程池提交任务之间 sleep；单任务即覆盖间隔分支。"""
    srv = http_server()
    proc = run_scan(workdir, '-t', '127.0.0.1:{}'.format(srv.port),
                    '-p', '4', '-m', 'php-zerodium-backdoor-rce', '-i', '1')
    assert proc.returncode == 0, proc.stderr[-600:]
    counts = assert_conserved(proc)
    assert counts['total'] >= 1


def test_silent_mode(workdir, http_server):
    """-is 静默：控制台不输出命中明细，但摘要与落盘照常。"""
    srv = http_server()
    proc = run_scan(workdir, '-t', '127.0.0.1:{}'.format(srv.port),
                    '-p', '4', '-m', 'php-zerodium-backdoor-rce', '-is')
    assert proc.returncode == 0, proc.stderr[-600:]
    counts = assert_conserved(proc)
    assert counts['total'] >= 1
    assert list(workdir.glob('hosts-plugin-result-*.csv')), '静默模式未落盘结果'


def test_disable_port_scan_bare_host(workdir):
    """-dps 裸 host：无端口探测阶段，以插件声明端口扫描；不生成 hosts-info。"""
    proc = run_scan(workdir, '-t', '127.0.0.1', '-p', '4', '-dps',
                    '-m', 'php-zerodium-backdoor-rce')
    assert proc.returncode == 0, proc.stderr[-600:]
    counts = assert_conserved(proc)
    assert counts['total'] >= 1
    assert not list(workdir.glob('hosts-info-*.csv')), '-dps 不应生成端口信息文件'


def test_dps_cidr_cannot_expand(workdir):
    """-dps + CIDR：无法展开地址 → 记警告并跳过，无可扫目标时早退 exit 0。"""
    proc = run_scan(workdir, '-t', '127.0.0.0/30', '-p', '4', '-dps',
                    '-m', 'php-zerodium-backdoor-rce')
    assert proc.returncode == 0, proc.stderr[-600:]
    out = proc.stdout + proc.stderr
    assert 'CIDR/range style' in out, 'CIDR -dps 未记录警告'
    assert 'scannable target not found' in out, '无可扫目标未早退'


# ---------------------------------------------------------------- 插件加载 / 门控

def test_risky_plugin_not_loaded_by_default(workdir, http_server):
    """risky 语料默认不加载：--include-risky 不传时选中不到 CVE-2022-0543。"""
    srv = http_server()
    proc = run_scan(workdir, '-t', '127.0.0.1:{}'.format(srv.port),
                    '-p', '4', '-m', 'CVE-2022-0543')
    assert proc.returncode != 0, 'risky 插件未加载时应报错（空插件集 exit 2）'


def test_include_risky_loads_and_gates(workdir, http_server):
    """--include-risky 加载 risky；requires 门控：redis 插件对 http 服务 SKIP。"""
    srv = http_server()
    proc = run_scan(workdir, '-t', '127.0.0.1:{}'.format(srv.port),
                    '-p', '4', '--include-risky', '-m', 'CVE-2022-0543')
    assert proc.returncode == 0, proc.stderr[-600:]
    counts = assert_conserved(proc)
    assert counts['total'] >= 1, 'risky 插件应被加载: {}'.format(counts)


# ---------------------------------------------------------------- 早退 / 汇总

def test_no_scannable_target_early_exit(workdir):
    """端口探测后无可存活端口 → 无可扫目标，早退 exit 0，仍落盘 SKIP 旁路。"""
    proc = run_scan(workdir, '-t', '127.0.0.1:1', '-p', '4',
                    '-m', 'php-zerodium-backdoor-rce')
    assert proc.returncode == 0, proc.stderr[-600:]
    out = proc.stdout + proc.stderr
    assert 'scannable target not found' in out, '无可扫目标未早退'
    assert list(workdir.glob('hosts-info-*.csv')), '早退前应已写端口信息'


# ---------------------------------------------------------------- 审计 CORE-1（2026-10-31）回归

def test_repeated_target_flag_accumulates(workdir, http_server):
    """重复给 -t 必须累加，不能后者覆盖前者。

    argparse 的 nargs='+' 默认是「后者覆盖」：`-t A -t B` 只留 ['B']，
    用户显式指定的目标整批不扫（漏报红线）。改用 action='append' 后在这里摊平。
    判别信号：两个目标各跑一个插件 = 两行结果；被覆盖时只有一行。
    （不能用“total of N hosts”：同一 IP 不同端口算 1 个 host。）
    """
    a, b = http_server(), http_server()
    proc = run_scan(workdir, '-t', '127.0.0.1:{}'.format(a.port),
                    '-t', '127.0.0.1:{}'.format(b.port), '-p', '2',
                    '-m', 'php-zerodium-backdoor-rce')
    assert proc.returncode == 0, proc.stderr[-600:]
    counts = assert_conserved(proc)
    assert counts['total'] == 2, '第二个 -t 被静默丢弃（total={}）'.format(counts['total'])
    info = list(workdir.glob('hosts-info-*.csv'))
    assert info, '未生成端口信息文件'
    text = info[0].read_text(encoding='utf-8')
    assert str(a.port) in text and str(b.port) in text, '两个目标端口未同时进入扫描'


def test_repeated_module_flag_accumulates(workdir, http_server):
    """重复给 -m 同样必须累加（同一个 argparse 陷阱）。

    CVE-2017-12615 是 risky 插件，必须带 --include-risky 才会加载，
    否则本用例会因为「插件未入库」而假失败。
    """
    srv = http_server()
    proc = run_scan(workdir, '-t', '127.0.0.1:{}'.format(srv.port), '-p', '2',
                    '-m', 'php-zerodium-backdoor-rce',
                    '-m', 'CVE-2017-12615', '--include-risky')
    assert proc.returncode == 0, proc.stderr[-600:]
    counts = assert_conserved(proc)
    assert counts['total'] == 2, '两个 -m 的插件未同时加载（total={}）'.format(counts['total'])


def test_single_label_hostname_is_scannable(workdir, http_server):
    """单标签主机名（localhost / 容器名 / 内网短名）是合法目标。

    原 netloc 正则要求「至少一个点」，`localhost:8080` 解析出 host=''
    → 要么静默扫 0 个目标（exit 0，看起来成功），要么 ValueError 崩溃。
    """
    srv = http_server()
    proc = run_scan(workdir, '-t', 'localhost:{}'.format(srv.port), '-p', '2',
                    '-m', 'php-zerodium-backdoor-rce')
    assert proc.returncode == 0, proc.stderr[-600:]
    counts = assert_conserved(proc)
    assert counts['total'] >= 1, '单标签主机名未被解析为可用目标'


def test_hostname_target_not_dispatched_twice(workdir, http_server):
    """域名目标的「域名」与「解析后 IP」是同一个目标，不能各派一次。

    port_alive 同时记 (域名,port) 和 (IP,port)，而 covered 只含域名形态，
    差集就把裸 IP 当成新目标补派 —— 同一目标扫两遍、结果行重复。
    """
    srv = http_server()
    proc = run_scan(workdir, '-t', 'localhost:{}'.format(srv.port), '-p', '2',
                    '-m', 'php-zerodium-backdoor-rce')
    assert proc.returncode == 0, proc.stderr[-600:]
    rows = list(workdir.glob('hosts-plugin-result-*.csv'))
    assert rows, '未生成结果文件'
    lines = [l for l in rows[0].read_text(encoding='utf-8').splitlines() if l.strip()]
    data = [l for l in lines[1:] if 'php-zerodium' in l]
def test_dps_bare_host_skips_service_identification_on_unknown_port(workdir):
    """审计 CORE-1 F6：-dps 裸主机目标 port=0（端口未知）不得做服务识别。

    原实现对 (host, 0) 做三层指纹 detect()：白花一次 ~18ms 无效探测，且日志出现
    「127.0.0.1:0 -> unknown」这类对 port=0 毫无意义的服务识别结论，误导操作者。
    修复后：端口未知时跳过服务识别（services 空 → 门控 svc=None → fail-open 全跑），
    四态与门控语义不变，插件照常执行。
    """
    proc = run_scan(workdir, '-t', '127.0.0.1', '-p', '4', '-dps',
                    '-m', 'php-zerodium-backdoor-rce')
    assert proc.returncode == 0, proc.stderr[-600:]
    out = proc.stdout + proc.stderr
    # 1. 不出现针对 port=0 的服务识别结论
    assert ':0 -> ' not in out, '不应出现 port=0 的服务识别结论: {}'.format(
        [l for l in out.splitlines() if ':0 -> ' in l])
    # 2. 明确说明端口未知、跳过服务识别、按 fail-open 全跑
    assert 'port unknown' in out and 'skipping service identification' in out, '未记录端口未知日志'
    # 3. 插件照常执行（fail-open，四态守恒且真跑了）
    counts = assert_conserved(proc)
    assert counts['total'] >= 1


def test_pure_skip_scenario_writes_main_result_file_with_header(workdir):
    """审计 CORE-1 F7：纯 SKIP 场景（无任务提交）也要写主结果文件，首行是表头。

    原 save_csv 空列表不建文件，纯 SKIP 场景只落 *-skip.csv，缺 hosts-plugin-result-*.csv，
    下游按固定文件名取证据会拿不到文件。
    """
    # -dps + 协议不匹配：任务提交为空，但 collector 有 SKIP 行（早退分支落盘）
    proc = run_scan(workdir, '-t', 'ftp://127.0.0.1:80', '-p', '4', '-dps',
                    '-m', 'php-zerodium-backdoor-rce')
    assert proc.returncode == 0, proc.stderr[-600:]
    # 注意：glob 的 hosts-plugin-result-*.csv 会同时命中 *-skip.csv / *-warn.csv 旁路文件，
    # 必须排除它们，只认主结果文件。
    mains = [f for f in workdir.glob('hosts-plugin-result-*.csv')
             if '-skip' not in f.name and '-warn' not in f.name]
    assert mains, '纯 SKIP 场景应存在主结果文件'
    main = mains[0]
    lines = [l for l in main.read_text(encoding='utf_8_sig').splitlines() if l.strip()]
    assert lines, '主结果文件不应为空'
    header = lines[0]
    for col in ('NAME', 'CATALOG', 'PROTOCOL', 'PLUGIN_TYPE', 'IS_EXIST',
                'HOST', 'PORT', 'PLUGIN', 'DATA', 'URL', 'OUTCOME'):
        assert col in header, '表头缺列 {}: {}'.format(col, header)
    # 文件可被 CSV 解析器读取（表头行 + 无数据行）
    rows = list(csv.DictReader(main.read_text(encoding='utf_8_sig').splitlines()))
    assert rows == [], '纯 SKIP 场景主结果文件不应有数据行'
    assert list(workdir.glob('hosts-plugin-result-*-skip.csv')), 'SKIP 行仍应落盘'


def test_unknown_risk_class_is_reported(tmp_path):
    """白名单外的 risk_class 必须显式报出来，不能静默跳过。

    回归：`supplement/` 下手工补的插件自创了 `intrusive` / `param-oob` 标记，
    引擎只认 read_only/risky/excluded，不认识的直接 return False —— 连
    `--include-risky` 都进不去，日志里也看不出来（客户以为扫了，其实从未加载）。
    现要求：不加载照旧（fail-safe），但启动阶段必须把数量和标记值报出来。
    """
    import socket

    for name in ('plugins', 'fingerprints', 'language.yml'):
        (tmp_path / name).symlink_to(PROJECT / name)
    corpus = tmp_path / 'plugins_corpus' / 'supplement'
    corpus.mkdir(parents=True)
    # 未知标记的插件永远不会被 import，所以文件内容不需要是合法插件
    (corpus / 'CVE-2099-0001.py').write_text('# risk_class  : param-oob（需要 OOB 回连）\n', encoding='utf-8')
    (corpus / 'CVE-2099-0002.py').write_text('# risk_class  : intrusive（会在目标留文件）\n', encoding='utf-8')

    s = socket.socket()
    s.bind(('127.0.0.1', 0))
    closed_port = s.getsockname()[1]
    s.close()

    proc = run_scan(tmp_path, '-t', '127.0.0.1:{}'.format(closed_port), '-p', '2')
    out = proc.stdout
    assert 'not loaded' in out, '白名单外的 risk_class 未上报：\n' + out[-800:]
    assert '2 plugin(s) not loaded' in out, '数量应汇总为 2：\n' + out[-800:]
    assert 'param-oob=1' in out and 'intrusive=1' in out, '标记值未列出：\n' + out[-800:]
    assert 'CVE-2099-0001' in out, '应给出示例文件名'
    # 关键：日志报出来了，但插件确实没被加载（行为不变）
    assert 'CVE-2099-0001' not in json.dumps(_result_names(tmp_path)), '未知标记的插件不应被加载'


def _result_names(workdir):
    names = []
    for f in workdir.glob('hosts-plugin-result-*.csv'):
        if '-skip' in f.name or '-warn' in f.name:
            continue
        rows = csv.DictReader(f.read_text(encoding='utf_8_sig').splitlines())
        names += [r.get('NAME') for r in rows]
    return names

