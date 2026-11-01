"""指纹探测器：真实本地服务 + 真实探测器，验证识别结果。

不用桩：起真 socket，跑真 probe，断言 ServiceInfo。这样探测量级的问题
（超时顺序、TLS 先于明文、正文不参与产品判定）才能被测出来。
"""

import socket

import pytest

from utils import fingerprint


def detect(port, **kw):
    kw.setdefault('timeout', 1.5)
    return fingerprint.detect('127.0.0.1', port, 'tcp', **kw)


# ---------------------------------------------------------------- HTTP

def test_http_detected_with_server_header(http_server):
    srv = http_server()
    info = detect(srv.port)
    assert info.protocol == 'http'
    assert info.confidence == 'high'
    assert 'nginx' in info.products


def test_http_body_does_not_leak_into_products(http_server):
    """S1 红线回归：正文出现产品名不得产生产品标签。

    审计 A/B 实验：正文写 "We migrated off Apache Tomcat last week" 曾让产品集变成
    {apache-httpd, tomcat}，从而取消 fail-open，整批 wordpress 插件被 SKIP。
    """
    srv = http_server(header='nginx/1.24.0',
                      body='We migrated off Apache Tomcat last week.')
    info = detect(srv.port)
    assert 'tomcat' not in info.products, '正文污染产品集'
    assert 'apache-httpd' not in info.products, '正文污染产品集'
    assert info.products == {'nginx'}


def test_http_products_from_server_header_only(http_server):
    srv = http_server(header='Apache-Coyote/1.1')
    info = detect(srv.port)
    assert 'tomcat' in info.products


# ---------------------------------------------------------------- fail-open

def test_silent_service_is_unknown_and_runs_plugins(silent_server):
    """静默服务：判不出协议 → unknown → 所有插件必须放行。"""
    info = detect(silent_server.port)
    assert info.protocol == 'unknown'
    assert fingerprint.is_applicable(['http', 'https'], info) is True


def test_closed_port_is_unknown(closed_port):
    info = detect(closed_port, timeout=0.5, budget=2.0)
    assert info.protocol == 'unknown'
    assert fingerprint.is_applicable(['http'], info) is True


def test_slow_tls_is_unknown_not_tls(slow_tls_server):
    """S1 红线：TLS 握手成功但无 HTTP 响应 → 协议未确认。

    若返回 protocol='tls'/high，所有 http 插件会被 SKIP = 真实漏报。
    """
    info = detect(slow_tls_server.port, timeout=1.0, budget=6.0)
    assert info.protocol == 'unknown', '慢速 TLS 不得被定案为任何应用层协议'
    assert fingerprint.is_applicable(['http', 'https'], info) is True


def test_detect_never_raises_on_garbage_port():
    """探测目标不可达时不得抛异常（fail-open 的运行时保证）。"""
    info = fingerprint.detect('127.0.0.1', 1, 'tcp', timeout=0.2, budget=1.0)
    assert info.protocol == 'unknown'


# ---------------------------------------------------------------- 预算

def test_budget_limits_silent_port(silent_server):
    """审计 C4：预算必须在「无响应」时也生效，否则静默端口 26s/端口。"""
    import time
    t0 = time.time()
    detect(silent_server.port, timeout=1.0, budget=3.0)
    elapsed = time.time() - t0
    assert elapsed < 6.0, '静默端口耗时 {:.1f}s，预算未生效'.format(elapsed)


# ---------------------------------------------------------------- 注册表

def test_probes_loaded_and_ordered():
    probes = fingerprint.reload_probes()
    assert probes, 'fingerprints/ 下未加载到任何探测器'
    orders = [getattr(m, 'ORDER', 50) for m in probes]
    assert orders == sorted(orders), '探测器未按 ORDER 排序'
    names = {m.__name__ for m in probes}
    assert any('http' in n for n in names)


def test_broken_probe_does_not_kill_loading(tmp_path, monkeypatch):
    """审计 S2：单个探测器 import 期抛异常不得杀死整个扫描。"""
    import shutil
    import sys

    # 复制 fingerprints 到临时目录，塞一个会炸的探测器
    src = fingerprint.PROBE_DIR
    dst = tmp_path / 'fingerprints'
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns('__pycache__'))
    (dst / '99_broken.py').write_text('raise RuntimeError("boom")\n', encoding='utf-8')

    for mod in [m for m in list(sys.modules) if m.startswith('fingerprints')]:
        del sys.modules[mod]
    monkeypatch.setattr(fingerprint, 'PROBE_DIR', dst)
    monkeypatch.setattr(fingerprint, '_PROBES', None)
    try:
        probes = fingerprint.reload_probes()
        assert probes, '一个坏探测器让所有探测器都没加载'
    finally:
        monkeypatch.undo()
        for mod in [m for m in list(sys.modules) if m.startswith('fingerprints')]:
            del sys.modules[mod]
        fingerprint.reload_probes()


# ---------------------------------------------------------------- UDP 语义

def test_udp_verdict_no_response_is_open_filtered():
    from fingerprints import udp_verdict
    assert udp_verdict.verdict(b'', None) == 'open|filtered'
    assert udp_verdict.verdict(b'data', ('127.0.0.1', 53)) == 'open'


def test_udp_state_tag_roundtrip():
    from fingerprints import udp_verdict
    for state in ('open', 'open|filtered'):
        tag = udp_verdict.state_tag(state)
        assert udp_verdict.parse_state(tag + 'extra') == state


def test_udp_never_reports_closed():
    """UDP 无 ICMP 解析，永不报 closed（不漏报优先）。"""
    from fingerprints import udp_verdict
    assert udp_verdict.VERDICT_OPEN_FILTERED != 'closed'
    assert not hasattr(udp_verdict, 'VERDICT_CLOSED')
