"""指纹门控语义（本项目最高优先级红线：不漏报）。

is_applicable 的契约：
- 维度间且：协议维度 AND 产品维度
- 维度内或：['http','https'] 任一命中即可
- fail-open 四条：svc 缺失 / 协议 unknown / 置信度非 high / UDP 非 open / 产品未识别 → 一律放行
- v1 只允许「高置信度协议不匹配」触发 SKIP；产品维度不参与判定
"""

import pytest

from utils.fingerprint import (CONF_HIGH, CONF_LOW, CONF_MEDIUM, CONF_UNKNOWN,
                              ServiceInfo, is_applicable)


def svc(protocol=CONF_UNKNOWN, confidence=CONF_UNKNOWN, products=None,
        transport='tcp', state='open'):
    return ServiceInfo('127.0.0.1', 80, transport, protocol=protocol,
                       confidence=confidence, products=products, state=state)


# ---------------------------------------------------------------- fail-open

@pytest.mark.parametrize('case,s,requires', [
    ('svc 缺失（引擎未注入）', None, ['http', 'https']),
    ('协议 unknown', svc(), ['http', 'https']),
    ('协议空串', svc(protocol='', confidence=CONF_HIGH), ['http']),
    ('置信度 medium', svc(protocol='ssh', confidence=CONF_MEDIUM), ['http', 'https']),
    ('置信度 low', svc(protocol='ssh', confidence=CONF_LOW), ['http', 'https']),
    ('UDP open|filtered', svc(protocol='dns', confidence=CONF_HIGH, state='open|filtered'), ['http']),
    ('UDP closed', svc(protocol='dns', confidence=CONF_HIGH, state='closed'), ['http']),
    ('产品未识别但插件要产品', svc(protocol='http', confidence=CONF_HIGH), ['http', 'product:gitlab']),
    ('空 requires（通用插件）', svc(protocol='ssh', confidence=CONF_HIGH), []),
    ('requires 为 None', svc(protocol='ssh', confidence=CONF_HIGH), None),
])
def test_fail_open_allows(case, s, requires):
    """任何证据不足的形态都必须放行 —— 漏报红线。"""
    assert is_applicable(requires, s) is True, case


# ---------------------------------------------------------------- SKIP（唯一）

def test_protocol_mismatch_high_confidence_skips():
    """高置信度确认是 SSH，http 插件必须 SKIP（这是唯一允许的 SKIP 形态）。"""
    assert is_applicable(['http', 'https'], svc(protocol='ssh', confidence=CONF_HIGH)) is False


def test_protocol_match_runs():
    assert is_applicable(['http', 'https'], svc(protocol='http', confidence=CONF_HIGH)) is True


def test_within_dimension_or():
    """协议维度内是「或」：声明 http+https，识别成 https 也要跑。"""
    assert is_applicable(['http', 'https'], svc(protocol='https', confidence=CONF_HIGH)) is True


def test_product_dimension_never_skips():
    """v1 裁决：产品维度只声明不判定。

    真实漏报机制（2026-10-30 上线前审计 S1）：
    WordPress 前挂 nginx 时只能判出 nginx，若按产品判定 340 个 wordpress 插件全部 SKIP。
    """
    s = svc(protocol='http', confidence=CONF_HIGH, products={'nginx'})
    assert is_applicable(['http', 'product:wordpress'], s) is True
    assert is_applicable(['product:wordpress'], s) is True


def test_product_dimension_cannot_rescue_protocol_mismatch():
    """产品命中不能救协议不匹配：协议是维度间的「且」。"""
    s = svc(protocol='ssh', confidence=CONF_HIGH, products={'gitlab'})
    assert is_applicable(['http', 'product:gitlab'], s) is False


# ---------------------------------------------------------------- tags / repr

def test_tags_contains_transport_protocol_products():
    s = svc(protocol='http', confidence=CONF_HIGH, products={'tomcat'})
    assert s.tags == {'tcp', 'http', 'product:tomcat'}


def test_repr_does_not_crash():
    """审计发现 __repr__ 曾因 format 占位符数量不符抛 IndexError（任何打印都炸）。"""
    s = svc(protocol='http', confidence=CONF_HIGH, products={'tomcat'})
    assert 'http' in repr(s) and 'http' in str(s)


def test_unknown_state_defaults_open():
    s = ServiceInfo('h', 1, 'tcp')
    assert s.state == 'open'


# ---------------------------------------------------------------- 预算精度

def test_budget_precision_on_silent_port(silent_server):
    """预算精度（2026-10-31 修复 C4 溢出）：静默端口总耗时 ≤ 预算 + 0.1s。

    旧实现在预算=6.0s 时实测 6.52s（溢出 0.52s = 一个探测器超时）：预算只在探测器
    **之间**检查，最后一个启动的探测器花满固定超时。本用例在旧实现上必须失败。
    """
    import time
    from utils import fingerprint

    for budget in (3.0, 6.0):
        t0 = time.time()
        info = fingerprint.detect('127.0.0.1', silent_server.port, 'tcp', timeout=1.5, budget=budget)
        elapsed = time.time() - t0
        assert elapsed <= budget + 0.1, (
            '预算 {} 下耗时 {:.3f}s，超过 {}s（预算+0.1s）'.format(budget, elapsed, budget + 0.1))
        # fail-open 红线：预算耗尽仍是 unknown，插件照跑
        assert info.protocol == 'unknown'
        assert is_applicable(['http', 'https'], info) is True
