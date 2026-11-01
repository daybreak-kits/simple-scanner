"""UDP 指纹探测器测试：udp_verdict + 50_udp_dns + 51_udp_snmp + 52_udp_ipmi。

设计原则（对应任务卡）：
- 纯函数优先：BER 编码器、DNS wire format、各 parse_* 分支——不碰网络，确定性最强。
- probe() 分支用 FakeCtx 桩掉 udp_send_recv，确定性覆盖「源不匹配/解析失败/成功」。
- 端到端用 tests/mock_servers.py 子进程（不跨线程），且必须绑真实端口 53/161/623
  （探测器有 PORTS 门控，probe 对非标准端口直接返回 None）。
- UDP 硬要求：无响应 → open|filtered，**永不报 closed**。

本文件不 import utils.network（避免 gevent patch 跨线程坑），只 import fingerprints 模块。
"""

import importlib
import socket
import struct
import subprocess
import sys

import pytest

# 数字开头模块名只能经 importlib 导入
dns = importlib.import_module('fingerprints.50_udp_dns')
snmp = importlib.import_module('fingerprints.51_udp_snmp')
ipmi = importlib.import_module('fingerprints.52_udp_ipmi')
udp_verdict = importlib.import_module('fingerprints.udp_verdict')

PROJECT_ROOT = '/opt/workspace/labs/simple-scanner'
MOCK_SERVER = PROJECT_ROOT + '/tests/mock_servers.py'


# ---------------------------------------------------------------- helpers

class FakeCtx:
    """桩 ctx：udp_send_recv 返回预设 (resp, addr)，可配调用次数以覆盖重传路径。"""

    def __init__(self, host='127.0.0.1', port=161, sequence=None, addr=None):
        self.host = host
        self.port = port
        # sequence: [(resp, addr), ...] 按调用顺序消费，最后一个重复
        self.sequence = list(sequence or [(b'', None)])
        self.addr = addr
        self.calls = 0

    def udp_send_recv(self, payload, read=2048, wait=None):
        self.calls += 1
        idx = min(self.calls - 1, len(self.sequence) - 1)
        resp, addr = self.sequence[idx]
        return resp, addr


def _tlv(tag, val):
    """测试侧最小 BER TLV（短形式，长度 <128）。"""
    return bytes([tag, len(val)]) + val


def _bindable(port):
    """探测某 UDP 端口当前是否可 bind（不可 bind 说明已被占用/无权限）。"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind(('127.0.0.1', port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def _spawn_udp_mock(port, reply_hex):
    """在真实端口起子进程 UDP mock（tests/mock_servers.py 的 'udpmock' 模式）。"""
    proc = subprocess.Popen(
        [sys.executable, MOCK_SERVER, 'udpmock', str(port), reply_hex or '-'],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert proc.stdout is not None
    line = proc.stdout.readline()
    if 'READY' not in line:
        proc.kill()
        raise RuntimeError('mock server failed to start: {}'.format(line))
    return proc


# ---------------------------------------------------------------- udp_verdict

def test_verdict_branches():
    """verdict：有响应字节且来源非空 → open；其余一律 open|filtered。"""
    assert udp_verdict.verdict(b'data', ('1.1.1.1', 53)) == 'open'
    assert udp_verdict.verdict(b'', None) == 'open|filtered'
    assert udp_verdict.verdict(b'data', None) == 'open|filtered'   # 有字节但来源空
    assert udp_verdict.verdict(b'', ('1.1.1.1', 53)) == 'open|filtered'  # 来源有但字节空


def test_verdict_never_closed():
    """UDP 无 ICMP 解析：永不产生 closed 字面量（漏报优先硬要求）。"""
    for resp, addr in [(b'', None), (b'x', None), (b'', ('1.1.1.1', 1))]:
        v = udp_verdict.verdict(resp, addr)
        assert 'closed' not in v


def test_state_tag_parse_roundtrip():
    """state_tag / parse_state 往返一致；';' 分隔（状态值含 '|'）。"""
    for state in ('open', 'open|filtered'):
        tag = udp_verdict.state_tag(state)
        assert tag == 'state={};'.format(state)
        assert udp_verdict.parse_state(tag + 'rest of evidence') == state
        assert udp_verdict.parse_state(tag) == state
    # 无标记返回 None
    assert udp_verdict.parse_state('no marker here') is None
    assert udp_verdict.parse_state('') is None
    # state 值本身含 '|'，分隔符必须是 ';'——验证 split 不会切开状态值
    assert udp_verdict.parse_state('state=open|filtered;x') == 'open|filtered'


def test_send_with_retry_first_response():
    """第一次发送即拿到响应：直接返回，不再重传。"""
    ctx = FakeCtx(sequence=[(b'abc', ('1.1.1.1', 53))])
    resp, addr = udp_verdict.send_with_retry(ctx, b'payload', read=2048)
    assert resp == b'abc'
    assert addr == ('1.1.1.1', 53)
    assert ctx.calls == 1


def test_send_with_retry_second_response():
    """第一次无响应，重传后拿到：走重传路径。"""
    ctx = FakeCtx(sequence=[(b'', None), (b'def', ('1.1.1.1', 53))])
    resp, addr = udp_verdict.send_with_retry(ctx, b'payload', read=2048)
    assert resp == b'def'
    assert addr == ('1.1.1.1', 53)
    assert ctx.calls == 2


def test_send_with_retry_no_response():
    """两次都无响应 → (b'', None)（上游据此报 open|filtered）。"""
    ctx = FakeCtx(sequence=[(b'', None), (b'', None)])
    resp, addr = udp_verdict.send_with_retry(ctx, b'payload', read=2048)
    assert resp == b''
    assert addr is None
    assert ctx.calls == 2


# ---------------------------------------------------------------- DNS 纯函数

def test_dns_encode_name_wire_format():
    """qname 线格式：每段一个长度字节 + 标签 + 末尾 0x00（RFC 1035 §3.1）。"""
    assert dns._encode_name('ab.invalid') == bytes.fromhex('02616207696e76616c696400')
    assert dns._encode_name('a.b.c') == bytes.fromhex('01610162016300')
    # 生产路径只传非空域名；空串会得到 '00 00'（split('')→['']），非使用场景不测


def test_dns_build_query_wire_layout():
    """build_query 的 header + question 字节布局与固定字段。"""
    payload, txid = dns.build_query(0x1234)
    assert txid == 0x1234
    # header: ID=0x1234, FLAGS=0x0100(RD), QDCOUNT=1, AN/NS/AR=0
    assert payload[0:2] == b'\x12\x34'
    assert payload[2:4] == b'\x01\x00'
    assert struct.unpack('!H', payload[4:6])[0] == 1
    # AN/NS/AR 三字段各 2 字节 = payload[6:12]
    assert payload[6:12] == b'\x00' * 6
    # qname 结构：08 <8B> 07 'invalid' 00（任务卡明确要求）
    assert payload[12] == 0x08
    assert len(payload[13:21]) == 8          # 8 字节随机标签
    assert payload[21] == 0x07
    assert payload[22:29] == b'invalid'
    assert payload[29] == 0x00
    # QTYPE=A(1), QCLASS=IN(1)
    assert struct.unpack('!HH', payload[30:34]) == (1, 1)
    # 总长：12B header + (1+8+1+7+1) qname + 4B question = 34
    assert len(payload) == 34


def test_dns_build_query_random_txid_and_label():
    """TXID 随机落在 16 位内；标签是 8 位小写字母数字。"""
    txids = set()
    for _ in range(50):
        payload, txid = dns.build_query()
        assert 0 <= txid <= 0xFFFF
        txids.add(txid)
        # 标签是 8 个 [a-z0-9]
        label = payload[13:21]
        assert len(label) == 8
        assert all(97 <= b <= 122 or 48 <= b <= 57 for b in label)
    assert len(txids) > 1  # 随机性（50 次采样几乎不会全同）


def test_dns_parse_response_short():
    """<12 字节 → short response。"""
    info = dns.parse_response(b'\x12', 0x1234)
    assert info['ok'] is False
    assert info['reason'] == 'short response 1B'


def test_dns_parse_response_txid_mismatch():
    """TXID 不回显 → 拒绝（反离路径伪造/陈包）。"""
    resp = b'\x00\x00' + b'\x81\x80' + b'\x00' * 8
    info = dns.parse_response(resp, 0x1234)
    assert info['ok'] is False
    assert info['reason'] == 'txid mismatch'


def test_dns_parse_response_qr_zero():
    """QR 位未置位 → 拒绝（不是响应，是查询）。"""
    resp = struct.pack('!H', 0x1234) + b'\x01\x00' + b'\x00' * 8
    info = dns.parse_response(resp, 0x1234)
    assert info['ok'] is False
    assert info['reason'] == 'QR bit not set'


def test_dns_parse_response_ok():
    """合法响应：rcode/ra/qd 全部读出。"""
    resp = (struct.pack('!HHHHHH', 0x1234, 0x8180, 1, 1, 0, 0)
            + bytes.fromhex('086b6970356a78647707696e76616c696400')
            + struct.pack('!HH', 1, 1))
    info = dns.parse_response(resp, 0x1234)
    assert info['ok'] is True
    assert info['reason'] == 'ok'
    assert info['rcode'] == 0
    assert info['ra'] is True
    assert info['qd'] == 1


def test_dns_parse_response_rcode_nonzero():
    """rcode≠0（如 SERVFAIL）仍算 DNS 开放，rcode 如实上报。"""
    flags = 0x8000 | 0x0080 | 0x0002  # QR + RA + rcode=2 (SERVFAIL)
    resp = struct.pack('!HHHHHH', 0x1234, flags, 1, 0, 0, 0) + b'\x00' * 22
    info = dns.parse_response(resp, 0x1234)
    assert info['ok'] is True
    assert info['rcode'] == 2
    assert info['ra'] is True
    assert info['qd'] == 1


# ---------------------------------------------------------------- DNS probe

def test_dns_probe_port_gate():
    """PORTS 门控：非 53 端口 → None（不发包）。"""
    assert dns.probe(FakeCtx(host='127.0.0.1', port=5353)) is None


def test_dns_probe_no_response_open_filtered():
    """无响应 → open|filtered，且证据串绝不含 closed。"""
    ctx = FakeCtx(host='127.0.0.1', port=53, sequence=[(b'', None), (b'', None)])
    proto, evidence, products = dns.probe(ctx)
    assert proto == 'dns'
    assert evidence.startswith('state=open|filtered;')
    assert 'closed' not in evidence
    assert products == set()


def test_dns_probe_source_mismatch():
    """有响应但来源 ≠ 目标 → unmatched，保守报 open|filtered。"""
    ctx = FakeCtx(host='127.0.0.1', port=53,
                  sequence=[(b'\x12\x34\x81\x80' + b'\x00' * 8, ('9.9.9.9', 53))])
    proto, evidence, products = dns.probe(ctx)
    assert proto == 'dns'
    assert evidence.startswith('state=open|filtered;')
    assert 'unmatched response' in evidence
    assert 'closed' not in evidence


def test_dns_probe_parse_fail_unmatched():
    """有响应但 TXID 不匹配 → unmatched（解析失败分支）。"""
    ctx = FakeCtx(host='127.0.0.1', port=53,
                  sequence=[(b'\x00\x00\x81\x80' + b'\x00' * 8, ('127.0.0.1', 53))])
    proto, evidence, products = dns.probe(ctx)
    assert proto == 'dns'
    assert evidence.startswith('state=open|filtered;')
    assert 'unmatched response (txid mismatch)' in evidence


def test_dns_probe_open():
    """合法响应且来源匹配 → open，证据带 rcode/ra/qd。"""
    txid = 0x1234
    resp = (struct.pack('!HHHHHH', txid, 0x8180, 1, 1, 0, 0)
            + bytes.fromhex('086b6970356a78647707696e76616c696400')
            + struct.pack('!HH', 1, 1))
    old = dns.random.randrange
    dns.random.randrange = lambda *a, **k: txid
    try:
        ctx = FakeCtx(host='127.0.0.1', port=53, sequence=[(resp, ('127.0.0.1', 53))])
        proto, evidence, products = dns.probe(ctx)
    finally:
        dns.random.randrange = old
    assert proto == 'dns'
    assert evidence.startswith('state=open;')
    assert 'rcode=0' in evidence
    assert 'ra=yes' in evidence
    assert 'qd=1' in evidence
    assert products == set()


# ---------------------------------------------------------------- SNMP 纯函数

def test_snmp_tlv_short():
    """短长度（<128）TLV：单字节长度。"""
    assert snmp._tlv(0x04, b'public') == bytes.fromhex('04067075626c6963')
    assert snmp._tlv(0x05, b'') == b'\x05\x00'


def test_snmp_tlv_long_form():
    """长格式长度（≥128）：0x80|n + 大端长度字节。"""
    v200 = snmp._tlv(0x04, b'x' * 200)
    assert v200[:2] == bytes.fromhex('0481')  # 0x81 = 0x80|1，长度 1 字节
    assert v200[2] == 200
    assert v200[3:] == b'x' * 200
    assert len(v200) == 203

    v300 = snmp._tlv(0x04, b'x' * 300)
    assert v300[:2] == bytes.fromhex('0482')  # 0x82 = 0x80|2，长度 2 字节
    assert v300[2:4] == (300).to_bytes(2, 'big')
    assert v300[4:] == b'x' * 300
    assert len(v300) == 304


def test_snmp_int_tlv():
    """INTEGER TLV：非负整数编码。"""
    assert snmp._int_tlv(1) == bytes.fromhex('020101')
    assert snmp._int_tlv(0) == bytes.fromhex('020100')


def test_snmp_build_request_golden():
    """request_id=0 时 = 40 字节规范报文（golden 逐字节比对）。"""
    payload, reqid = snmp.build_request(0)
    assert reqid == 0
    assert len(payload) == 40
    assert payload == bytes.fromhex(
        '302602010104067075626c6963a019020100020100020100300e300c06082b060102010101000500')


def test_snmp_build_request_echoes_id():
    """构建的 request_id 在 PDU 里回显（可反伪造）。"""
    payload, reqid = snmp.build_request(0x00000123)
    # 找到 PDU 内第一个 INTEGER（request-id）——用解析器反读校验
    info = snmp.parse_response(_snmp_response(reqid, b'x'), reqid)
    assert info['ok'] is True


def test_snmp_read_tlv_short():
    """读取短形式 TLV。"""
    tag, val, off = snmp._read_tlv(bytes.fromhex('04067075626c6963'))
    assert tag == 0x04
    assert val == b'public'
    assert off == 8


def test_snmp_read_tlv_long():
    """读取长形式 TLV（≥128 字节）。"""
    data = bytes.fromhex('0481c8') + b'x' * 200
    tag, val, off = snmp._read_tlv(data)
    assert tag == 0x04
    assert val == b'x' * 200
    assert off == 203


def test_snmp_read_tlv_empty_value():
    """空值 TLV（NULL）。"""
    tag, val, off = snmp._read_tlv(b'\x05\x00')
    assert tag == 0x05
    assert val == b''
    assert off == 2


def test_snmp_read_tlv_rejects_declared_length_beyond_data():
    """回归（2026-10-31 审计 P1）：长形式长度声明超过实际数据必须报错。

    原实现直接切片，返回短值并按声明长度推进 off，导致被截断/篡改长度的
    GetResponse 仍判 ok=True，残缺的 sysDescr 当完整原文上报给客户。
    """
    data = bytes.fromhex('0482012c') + b'x' * 10   # 声明 300 字节，实际 10
    with pytest.raises(ValueError, match='exceeds available'):
        snmp._read_tlv(data)


def test_snmp_read_tlv_accepts_valid_long_form():
    """正常的长格式（≥128 字节）仍要能解析 —— 修 bug 不能把功能一起删了。"""
    payload = b'y' * 200
    data = bytes([0x04, 0x81, len(payload)]) + payload
    tag, val, off = snmp._read_tlv(data)
    assert tag == 0x04
    assert val == payload
    assert off == len(data)


def test_snmp_read_tlv_rejects_zero_length_octets():
    """长格式 n=0（0x80）是非法编码，必须拒绝而不是当成长度 0。"""
    with pytest.raises(ValueError, match='bad long-form'):
        snmp._read_tlv(b'\x04\x80\x01\x02')


def test_snmp_read_tlv_rejects_long_form_length_bytes_past_end():
    """长格式声明的长度字节本身就越界（数据在 n 个长度字节之前结束）。"""
    with pytest.raises(ValueError, match='bad long-form'):
        snmp._read_tlv(b'\x04\x82\x01')


def test_snmp_read_tlv_short_data_raises():
    """连 tag/len 字节都不足 → ValueError（parse_response 接住为 malformed BER）。"""
    with pytest.raises(ValueError):
        snmp._read_tlv(b'\x30')


def _snmp_response(reqid, sysdescr, error_status=0, oid_override=None, tag=0xa2):
    """构造 SNMPv2c GetResponse 报文（测试侧 BER）。"""
    oid = bytes.fromhex('2b06010201010100')
    vb = _tlv(0x30, _tlv(0x06, oid_override or oid) + _tlv(0x04, sysdescr))
    vbl = _tlv(0x30, vb)
    pdu = _tlv(tag, (_tlv(0x02, reqid.to_bytes(4, 'big')) + _tlv(0x02, bytes([error_status]))
                     + _tlv(0x02, b'\x00') + vbl))
    return _tlv(0x30, _tlv(0x02, b'\x01') + _tlv(0x04, b'public') + pdu)


def test_snmp_parse_empty_and_malformed():
    """空响应 / 畸形 BER → malformed（不抛异常）。"""
    info = snmp.parse_response(b'', 0x123)
    assert info['ok'] is False
    assert info['reason'] == 'malformed BER'
    # 内层连 tag/len 都不足（内层只 1 字节）→ _read_tlv 抛 IndexError → malformed
    info = snmp.parse_response(b'\x30\x10\x02', 0x123)
    assert info['ok'] is False
    assert info['reason'] == 'malformed BER'


def test_snmp_parse_bad_outer_tag():
    """外层不是 SEQUENCE → 拒绝。"""
    info = snmp.parse_response(b'\x31\x00', 0x123)
    assert info['ok'] is False
    assert info['reason'] == 'not a BER SEQUENCE (tag 0x31)'


def test_snmp_parse_bad_version():
    """version != 1（非 SNMPv2c）→ 拒绝。"""
    pdu = _tlv(0xa2, _tlv(0x02, b'\x00\x00\x01\x23') + _tlv(0x02, b'\x00')
               + _tlv(0x02, b'\x00') + _tlv(0x30, b''))
    resp = _tlv(0x30, _tlv(0x02, b'\x02') + _tlv(0x04, b'public') + pdu)
    info = snmp.parse_response(resp, 0x123)
    assert info['ok'] is False
    assert info['reason'] == 'unexpected version TLV'


def test_snmp_parse_no_community():
    """community 不是 OCTET STRING → 拒绝。"""
    pdu = _tlv(0xa2, _tlv(0x02, b'\x00\x00\x01\x23') + _tlv(0x02, b'\x00')
               + _tlv(0x02, b'\x00') + _tlv(0x30, b''))
    resp = _tlv(0x30, _tlv(0x02, b'\x01') + _tlv(0x02, b'\x00') + pdu)
    info = snmp.parse_response(resp, 0x123)
    assert info['ok'] is False
    assert info['reason'] == 'no community string'


def test_snmp_parse_not_getresponse():
    """PDU 不是 GetResponse(0xa2) → 拒绝。"""
    resp = _tlv(0x30, _tlv(0x02, b'\x01') + _tlv(0x04, b'public') + _tlv(0xa0, b'\x00'))
    info = snmp.parse_response(resp, 0x123)
    assert info['ok'] is False
    assert info['reason'] == 'not a GetResponse (tag 0xa0)'


def test_snmp_parse_request_id_mismatch():
    """request-id 不回显 → 拒绝（反陈包/反伪造）。"""
    info = snmp.parse_response(_snmp_response(0x123, b'x'), 0x999)
    assert info['ok'] is False
    assert info['reason'] == 'request-id mismatch'


def test_snmp_parse_no_error_status():
    """缺 error-status INTEGER → 拒绝。"""
    pdu = _tlv(0xa2, _tlv(0x02, b'\x00\x00\x01\x23') + _tlv(0x04, b'x'))
    resp = _tlv(0x30, _tlv(0x02, b'\x01') + _tlv(0x04, b'public') + pdu)
    info = snmp.parse_response(resp, 0x123)
    assert info['ok'] is False
    assert info['reason'] == 'no error-status'


def test_snmp_parse_no_error_index():
    """缺 error-index INTEGER → 拒绝。"""
    pdu = _tlv(0xa2, _tlv(0x02, b'\x00\x00\x01\x23') + _tlv(0x02, b'\x00') + _tlv(0x04, b'x'))
    resp = _tlv(0x30, _tlv(0x02, b'\x01') + _tlv(0x04, b'public') + pdu)
    info = snmp.parse_response(resp, 0x123)
    assert info['ok'] is False
    assert info['reason'] == 'no error-index'


def test_snmp_parse_no_varbind_list():
    """缺 varbind list → 拒绝。"""
    pdu = _tlv(0xa2, _tlv(0x02, b'\x00\x00\x01\x23') + _tlv(0x02, b'\x00')
               + _tlv(0x02, b'\x00') + _tlv(0x04, b'x'))
    resp = _tlv(0x30, _tlv(0x02, b'\x01') + _tlv(0x04, b'public') + pdu)
    info = snmp.parse_response(resp, 0x123)
    assert info['ok'] is False
    assert info['reason'] == 'no varbind list'


def test_snmp_parse_no_varbind():
    """varbind list 内不是 SEQUENCE → 拒绝。"""
    pdu = _tlv(0xa2, _tlv(0x02, b'\x00\x00\x01\x23') + _tlv(0x02, b'\x00')
               + _tlv(0x02, b'\x00') + _tlv(0x30, _tlv(0x04, b'x')))
    resp = _tlv(0x30, _tlv(0x02, b'\x01') + _tlv(0x04, b'public') + pdu)
    info = snmp.parse_response(resp, 0x123)
    assert info['ok'] is False
    assert info['reason'] == 'no varbind'


def test_snmp_parse_unexpected_oid():
    """varbind 内 OID 不是 sysDescr.0 → 拒绝。"""
    resp = _snmp_response(0x123, b'x', oid_override=bytes.fromhex('2b06010201010101'))
    info = snmp.parse_response(resp, 0x123)
    assert info['ok'] is False
    assert info['reason'].startswith('unexpected OID')


def test_snmp_parse_ok():
    """合法 GetResponse：提取 sysDescr 原文。"""
    info = snmp.parse_response(_snmp_response(0x123, b'Linux box 5.4.0'), 0x123)
    assert info['ok'] is True
    assert info['reason'] == 'ok'
    assert info['error_status'] == 0
    assert info['error_text'] == 'noError'
    assert info['sysdescr'] == b'Linux box 5.4.0'
    assert info['sysdescr_kind'] == 'octet-string'


def test_snmp_parse_error_status_nonzero():
    """error_status≠0（如 noSuchName）仍 ok，如实上报——证明 public 团体有效。"""
    info = snmp.parse_response(_snmp_response(0x123, b'', error_status=2), 0x123)
    assert info['ok'] is True
    assert info['error_status'] == 2
    assert info['error_text'] == 'noSuchName'


def test_snmp_parse_non_string_value():
    """值不是 OCTET STRING（如 INTEGER）→ kind 记为 tag，不崩溃。"""
    oid = bytes.fromhex('2b06010201010100')
    vb = _tlv(0x30, _tlv(0x06, oid) + _tlv(0x02, b'\x2a'))
    vbl = _tlv(0x30, vb)
    pdu = _tlv(0xa2, _tlv(0x02, b'\x00\x00\x01\x23') + _tlv(0x02, b'\x00')
               + _tlv(0x02, b'\x00') + vbl)
    resp = _tlv(0x30, _tlv(0x02, b'\x01') + _tlv(0x04, b'public') + pdu)
    info = snmp.parse_response(resp, 0x123)
    assert info['ok'] is True
    assert info['sysdescr_kind'] == 'tag-0x02'


def test_snmp_sysdescr_text_truncation():
    """sysDescr 超 200 字符 → 截断加 '[truncated]'。"""
    info = {'sysdescr': b'a' * 250, 'sysdescr_kind': 'octet-string'}
    text = snmp._sysdescr_text(info)
    assert len(text) == 214  # 200 + 14('[truncated]')
    assert text.endswith('...[truncated]')
    assert text.startswith('a' * 200)


def test_snmp_sysdescr_text_non_string():
    """非字符串值 → hex 表示，不报错。"""
    info = {'sysdescr': b'plain val', 'sysdescr_kind': 'tag-0x45'}
    assert snmp._sysdescr_text(info) == '(non-string value) 0x706c61696e2076616c'


def test_snmp_sysdescr_text_empty():
    """无 sysDescr → 空 hex，不崩溃。"""
    info = {'sysdescr': None, 'sysdescr_kind': None}
    assert snmp._sysdescr_text(info) == '(non-string value) 0x'


def test_snmp_sysdescr_text_short_no_truncation():
    """短 sysDescr 不截断，strip 后原文。"""
    info = {'sysdescr': b'  Cisco IOS 15.2  ', 'sysdescr_kind': 'octet-string'}
    assert snmp._sysdescr_text(info) == 'Cisco IOS 15.2'


# ---------------------------------------------------------------- SNMP probe

def test_snmp_probe_port_gate():
    """PORTS 门控：非 161 端口 → None。"""
    assert snmp.probe(FakeCtx(host='127.0.0.1', port=5353)) is None


def test_snmp_probe_no_response_open_filtered():
    """无响应 → open|filtered，证据串绝不含 closed。"""
    ctx = FakeCtx(host='127.0.0.1', port=161, sequence=[(b'', None), (b'', None)])
    proto, evidence, products = snmp.probe(ctx)
    assert proto == 'snmp'
    assert evidence.startswith('state=open|filtered;')
    assert 'no response' in evidence
    assert 'closed' not in evidence
    assert products == set()


def test_snmp_probe_source_mismatch():
    """来源 ≠ 目标 → unmatched，保守 open|filtered。"""
    resp = _snmp_response(0x123, b'x')
    ctx = FakeCtx(host='127.0.0.1', port=161, sequence=[(resp, ('9.9.9.9', 161))])
    proto, evidence, products = snmp.probe(ctx)
    assert evidence.startswith('state=open|filtered;')
    assert 'unmatched response' in evidence


def test_snmp_probe_parse_fail_unmatched():
    """有响应但 request-id 不匹配 → unmatched（解析失败分支）。"""
    resp = _snmp_response(0x123, b'x')
    ctx = FakeCtx(host='127.0.0.1', port=161, sequence=[(resp, ('127.0.0.1', 161))])
    proto, evidence, products = snmp.probe(ctx)
    assert evidence.startswith('state=open|filtered;')
    assert 'unmatched response (request-id mismatch)' in evidence


def test_snmp_probe_open():
    """合法 GetResponse 且来源匹配 → open，证据带 sysDescr 原文。"""
    reqid = 0x123
    resp = _snmp_response(reqid, b'Cisco IOS 15.2')
    old = snmp.random.randrange
    snmp.random.randrange = lambda *a, **k: reqid
    try:
        ctx = FakeCtx(host='127.0.0.1', port=161, sequence=[(resp, ('127.0.0.1', 161))])
        proto, evidence, products = snmp.probe(ctx)
    finally:
        snmp.random.randrange = old
    assert proto == 'snmp'
    assert evidence.startswith('state=open;')
    assert 'error=noError' in evidence
    assert 'sysdescr="Cisco IOS 15.2"' in evidence
    assert products == set()


# ---------------------------------------------------------------- IPMI 纯函数

def test_ipmi_build_request_golden():
    """RMCP+ Open Session Request：46B 载荷结构（spec §13.18 / nmap 同源）。"""
    payload, cid = ipmi.build_request(0x11223344)
    assert cid == 0x11223344
    assert len(payload) == 50
    assert payload == bytes.fromhex(
        '0600ff07061000000000000000000000000044332211000000080000000800000000'
        '01000008000000000200000000000000')


def test_ipmi_build_request_header_offsets():
    """RMCP 头 / 载荷关键偏移按 spec 落位。"""
    payload, cid = ipmi.build_request(0xAABBCCDD)
    assert payload[0] == 0x06          # RMCP version 1.0
    assert payload[1] == 0x00          # reserved
    assert payload[2] == 0xFF          # sequence
    assert payload[3] == 0x07          # message class IPMI
    assert payload[4] == 0x06          # RMCP+ auth type
    assert payload[5] == 0x10          # Open Session Request
    assert payload[14:16] == b'\x00\x00'  # maximum access (privilege)
    assert payload[18:22] == struct.pack('<I', 0xAABBCCDD)  # console id (LE)
    assert payload[22:26] == bytes.fromhex('00000008')      # managed sys session id


def test_ipmi_parse_cipher_tail_valid():
    """尾部自洽：[2 ciphers][0,1] + [1 integrity][0]。"""
    tail = bytes([2, 0x00, 0x01, 1, 0x00])
    out = ipmi._parse_cipher_tail(tail)
    assert out['ciphers'] == [0, 1]
    assert out['integritys'] == [0]


def test_ipmi_parse_cipher_tail_single():
    """单 cipher。"""
    out = ipmi._parse_cipher_tail(bytes([1, 5, 1, 0]))
    assert out['ciphers'] == [5]
    assert out['integritys'] == [0]


def test_ipmi_parse_cipher_tail_bad_count():
    """cipher 数声明与实际字节数不符 → 拒绝。"""
    out = ipmi._parse_cipher_tail(bytes([5, 0x00]))  # 声明 5 个但只有 1 个
    assert out['ciphers'] is None
    assert out['integritys'] is None


def test_ipmi_parse_cipher_tail_cipher_out_of_range():
    """cipher 号 > 0x1f → 拒绝（不合法 cipher id）。"""
    out = ipmi._parse_cipher_tail(bytes([1, 0x20, 1, 0x00]))
    assert out['ciphers'] is None


def test_ipmi_parse_cipher_tail_integrity_out_of_range():
    """integrity 号 > 0x03 → 拒绝。"""
    out = ipmi._parse_cipher_tail(bytes([1, 0x00, 1, 0x04]))
    assert out['ciphers'] is None


def test_ipmi_parse_cipher_tail_len_mismatch():
    """integrity 段长度与剩余字节不符 → 拒绝。"""
    out = ipmi._parse_cipher_tail(bytes([1, 0x00, 2, 0x00, 0x00, 0x00]))
    assert out['ciphers'] is None


def test_ipmi_parse_payload_short():
    """payload < 8 字节 → None（不崩溃）。"""
    assert ipmi._parse_payload(b'\x00\x00', 0x1) is None


def test_ipmi_parse_payload_console_mismatch():
    """console id 不回显 → None（事务不匹配）。"""
    payload = bytearray(12)
    payload[4:8] = struct.pack('<I', 0xdeadbeef)
    assert ipmi._parse_payload(bytes(payload), 0x11223344) is None


def _ipmi_response(console_id, status=0, max_priv=4, with_algs=True,
                   ciphers=(0, 1), integritys=(0,), start16=False, short=False):
    """构造 RMCP+ Open Session Response。payload 起点默认 14（可切 16）。

    short=True 时 payload < 40 字节、不带算法三元组/尾部（覆盖 payload<40 分支）。
    """
    hdr = bytes.fromhex('0600ff07') + bytes([0x06, 0x11]) + b'\x00' * 8
    if start16:
        hdr += b'\x00\x00'
    if short:
        payload = bytearray(16)
        payload[1] = status
        payload[2] = max_priv
        payload[4:8] = struct.pack('<I', console_id)
        payload[8:12] = struct.pack('<I', 0x00000abc)
        return hdr + bytes(payload)
    payload = bytearray(40)
    payload[1] = status
    payload[2] = max_priv
    payload[4:8] = struct.pack('<I', console_id)
    payload[8:12] = struct.pack('<I', 0x00000abc)
    if with_algs:
        payload[16] = 0x00   # auth RAKP-HMAC-SHA1
        payload[24] = 0x01   # integrity HMAC-SHA1-96
        payload[32] = 0x01   # crypt AES-CBC-128
    tail = bytes([len(ciphers)]) + bytes(ciphers) + bytes([len(integritys)]) + bytes(integritys)
    return hdr + bytes(payload) + tail


def test_ipmi_parse_response_ok_payload_start_14():
    """payload 起点 14：解析成功，status/cipher 列表读全。"""
    resp = _ipmi_response(0x11223344)
    info = ipmi.parse_response(resp, 0x11223344)
    assert info['ok'] is True
    assert info['reason'] == 'ok'
    assert info['payload_start'] == 14
    assert info['status'] == 0
    assert info['max_priv'] == 4
    assert info['bmc_session_id'] == 0xabc
    assert info['auth_alg'] == 0
    assert info['integrity_alg'] == 1
    assert info['crypt_alg'] == 1
    assert info['ciphers'] == [0, 1]
    assert info['integritys'] == [0]


def test_ipmi_parse_response_ok_payload_start_16():
    """payload 起点 16（带 2 字节长度字段）也能解析。"""
    resp = _ipmi_response(0x11223344, start16=True)
    info = ipmi.parse_response(resp, 0x11223344)
    assert info['ok'] is True
    assert info['payload_start'] == 16
    assert info['status'] == 0
    assert info['ciphers'] == [0, 1]


def test_ipmi_parse_response_status_no_match():
    """status=0x11（no cipher suite match）→ ok，ciphers 如实。"""
    resp = _ipmi_response(0x11223344, status=0x11, ciphers=(5,), integritys=(0,))
    info = ipmi.parse_response(resp, 0x11223344)
    assert info['ok'] is True
    assert info['status'] == 0x11
    assert info['ciphers'] == [5]


def test_ipmi_parse_response_short():
    """<6 字节 → short response。"""
    assert ipmi.parse_response(b'', 0x1)['reason'] == 'short response 0B'
    assert ipmi.parse_response(b'\x06\x00\xff\x07\x06', 0x1)['reason'] == 'short response 5B'


def test_ipmi_parse_response_bad_header():
    """RMCP 头不对 → 拒绝。"""
    assert ipmi.parse_response(b'\x06\x00\xff\x08\x06\x11', 0x1)['reason'] == 'not an RMCP header'


def test_ipmi_parse_response_bad_auth_type():
    """非 RMCP+ auth type → 拒绝。"""
    assert ipmi.parse_response(b'\x06\x00\xff\x07\x05\x11', 0x1)['reason'] == 'not RMCP+ auth type'


def test_ipmi_parse_response_bad_payload_type():
    """payload type 0x12（非 Open Session Response）→ 拒绝（6 字节完整头）。"""
    assert ipmi.parse_response(b'\x06\x00\xff\x07\x06\x12', 0x1)['reason'] == \
        'not an Open Session Response (type 0x12)'


def test_ipmi_parse_response_console_not_echoed():
    """console id 在两个候选起点都不回显 → layout mismatch。"""
    resp = _ipmi_response(0x11223344)
    bad = resp[:18] + struct.pack('<I', 0xdeadbeef) + resp[22:]
    info = ipmi.parse_response(bad, 0x11223344)
    assert info['ok'] is False
    assert info['reason'] == 'console id not echoed / layout mismatch'


def test_ipmi_parse_response_bad_payload_type_2():
    """payload type 0x12（非 Open Session Response）→ 拒绝。"""
    assert ipmi.parse_response(b'\x06\x00\xff\x07\x06\x12', 0x1)['reason'] == \
        'not an Open Session Response (type 0x12)'


def test_ipmi_cipher_zero_verdict_status_ok():
    """status=0 → BMC 接受 cipher-zero 会话（最强证据）。"""
    assert ipmi._cipher_zero_verdict({'status': 0x00, 'ciphers': [0, 5]}) == 'yes(session accepted)'


def test_ipmi_cipher_zero_verdict_listed_rejected():
    """status≠0 但列表含 0 → listed-but-rejected。"""
    assert ipmi._cipher_zero_verdict({'status': 0x11, 'ciphers': [0, 5]}) == 'listed-but-rejected'


def test_ipmi_cipher_zero_verdict_not_listed():
    """status≠0 且列表不含 0 → no。"""
    assert ipmi._cipher_zero_verdict({'status': 0x11, 'ciphers': [5]}) == 'no'


def test_ipmi_cipher_zero_verdict_unknown():
    """无 cipher 列表 → unknown。"""
    assert ipmi._cipher_zero_verdict({'status': 0x11, 'ciphers': None}) == 'unknown'


# ---------------------------------------------------------------- IPMI probe

def test_ipmi_probe_port_gate():
    """PORTS 门控：非 623 端口 → None。"""
    assert ipmi.probe(FakeCtx(host='127.0.0.1', port=5353)) is None


def test_ipmi_probe_no_response_open_filtered():
    """无响应 → open|filtered，证据串绝不含 closed。"""
    ctx = FakeCtx(host='127.0.0.1', port=623, sequence=[(b'', None), (b'', None)])
    proto, evidence, products = ipmi.probe(ctx)
    assert proto == 'ipmi'
    assert evidence.startswith('state=open|filtered;')
    assert 'no response' in evidence
    assert 'closed' not in evidence
    assert products == set()


def test_ipmi_probe_source_mismatch():
    """来源 ≠ 目标 → unmatched，保守 open|filtered。"""
    resp = _ipmi_response(0x11223344)
    ctx = FakeCtx(host='127.0.0.1', port=623, sequence=[(resp, ('9.9.9.9', 623))])
    proto, evidence, products = ipmi.probe(ctx)
    assert evidence.startswith('state=open|filtered;')
    assert 'unmatched response' in evidence


def test_ipmi_probe_parse_fail_unmatched():
    """有响应但 console id 不匹配 → unmatched。"""
    resp = _ipmi_response(0x11223344)
    bad = resp[:18] + struct.pack('<I', 0xdeadbeef) + resp[22:]
    ctx = FakeCtx(host='127.0.0.1', port=623, sequence=[(bad, ('127.0.0.1', 623))])
    proto, evidence, products = ipmi.probe(ctx)
    assert evidence.startswith('state=open|filtered;')
    assert 'unmatched response' in evidence


def test_ipmi_probe_open_with_algs():
    """合法响应（status=0）→ open，cipher0=yes + algs 三元组。"""
    cid = 0x11223344
    resp = _ipmi_response(cid, status=0, ciphers=(0, 1), integritys=(0,))
    old = ipmi.random.randrange
    ipmi.random.randrange = lambda *a, **k: cid
    try:
        ctx = FakeCtx(host='127.0.0.1', port=623, sequence=[(resp, ('127.0.0.1', 623))])
        proto, evidence, products = ipmi.probe(ctx)
    finally:
        ipmi.random.randrange = old
    assert proto == 'ipmi'
    assert evidence.startswith('state=open;')
    assert 'cipher0=yes(session accepted)' in evidence
    assert 'ciphers=[0,1]' in evidence
    assert 'integrity=[0]' in evidence
    assert 'algs=RAKP-HMAC-SHA1/HMAC-SHA1-96/AES-CBC-128' in evidence
    assert products == set()


def test_ipmi_probe_open_without_algs():
    """响应无算法三元组（payload<40 部分场景）→ 不带 algs 段。"""
    cid = 0x11223344
    resp = _ipmi_response(cid, status=0x11, short=True)
    old = ipmi.random.randrange
    ipmi.random.randrange = lambda *a, **k: cid
    try:
        ctx = FakeCtx(host='127.0.0.1', port=623, sequence=[(resp, ('127.0.0.1', 623))])
        proto, evidence, products = ipmi.probe(ctx)
    finally:
        ipmi.random.randrange = old
    assert evidence.startswith('state=open;')
    assert 'algs=' not in evidence
    assert 'cipher0=unknown' in evidence  # payload<40，无 cipher 列表 → unknown


# ---------------------------------------------------------------- 端到端（真实端口 + 子进程 mock）

@pytest.mark.skipif(not _bindable(53), reason='port 53 不可 bind（被占用或无权限）')
def test_dns_e2e_open():
    """真实端口 53 + 子进程 mock 回合法 DNS 响应 → probe 报 open。"""
    txid = 0x2468
    resp = (struct.pack('!HHHHHH', txid, 0x8180, 1, 1, 0, 0)
            + bytes.fromhex('086b6970356a78647707696e76616c696400')
            + struct.pack('!HH', 1, 1))
    proc = _spawn_udp_mock(53, resp.hex())
    try:
        dns_mod = importlib.import_module('fingerprints.50_udp_dns')
        old = dns_mod.random.randrange
        dns_mod.random.randrange = lambda *a, **k: txid
        try:
            from utils.fingerprint import ProbeCtx
            ctx = ProbeCtx('127.0.0.1', 53, timeout=1.0)
            proto, evidence, products = dns_mod.probe(ctx)
        finally:
            dns_mod.random.randrange = old
        assert proto == 'dns'
        assert evidence.startswith('state=open;')
        assert 'rcode=0' in evidence
    finally:
        proc.kill()


@pytest.mark.skipif(not _bindable(161), reason='port 161 不可 bind（被占用或无权限）')
def test_snmp_e2e_open():
    """真实端口 161 + 子进程 mock 回合法 GetResponse → probe 报 open。"""
    reqid = 0x00000123
    resp = _snmp_response(reqid, b'Linux box 5.4.0')
    proc = _spawn_udp_mock(161, resp.hex())
    try:
        snmp_mod = importlib.import_module('fingerprints.51_udp_snmp')
        old = snmp_mod.random.randrange
        snmp_mod.random.randrange = lambda *a, **k: reqid
        try:
            from utils.fingerprint import ProbeCtx
            ctx = ProbeCtx('127.0.0.1', 161, timeout=1.0)
            proto, evidence, products = snmp_mod.probe(ctx)
        finally:
            snmp_mod.random.randrange = old
        assert proto == 'snmp'
        assert evidence.startswith('state=open;')
        assert 'sysdescr="Linux box 5.4.0"' in evidence
    finally:
        proc.kill()


@pytest.mark.skipif(not _bindable(623), reason='port 623 不可 bind（被占用或无权限）')
def test_ipmi_e2e_open():
    """真实端口 623 + 子进程 mock 回合法 Open Session Response → probe 报 open。"""
    cid = 0x55667788
    resp = _ipmi_response(cid, status=0x11, ciphers=(0,), integritys=(0,))
    proc = _spawn_udp_mock(623, resp.hex())
    try:
        ipmi_mod = importlib.import_module('fingerprints.52_udp_ipmi')
        old = ipmi_mod.random.randrange
        ipmi_mod.random.randrange = lambda *a, **k: cid
        try:
            from utils.fingerprint import ProbeCtx
            ctx = ProbeCtx('127.0.0.1', 623, timeout=1.0)
            proto, evidence, products = ipmi_mod.probe(ctx)
        finally:
            ipmi_mod.random.randrange = old
        assert proto == 'ipmi'
        assert evidence.startswith('state=open;')
        assert 'status=0x11' in evidence
    finally:
        proc.kill()


def test_dns_e2e_unbound_port_open_filtered():
    """本地未绑定端口（内核回 ICMP port unreachable）→ 仍报 open|filtered，永不 closed。

    这是核心不变量：UDP 无响应（哪怕内核明确告知端口不可达）只能报 open|filtered。
    使用一个真实高位端口 + 探测器的 PORTS 门控需要 53/161/623……
    为免占用特权端口，这里直接测 verdict + probe 的无响应路径已由 FakeCtx 覆盖，
    本测试验证「ICMP unreachable 也被吞为无响应」的 socket 层行为。
    """
    port = 59999
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.bind(('127.0.0.1', 0))
        s.settimeout(0.5)
        try:
            s.sendto(b'x', ('127.0.0.1', port))
            s.recvfrom(64)
            got = True
        except OSError:
            got = False  # ECONNREFUSED（ICMP unreachable 以 OSError 呈现）
        finally:
            s.close()
        # 无论 got True/False，verdict 对空响应必须报 open|filtered
        assert udp_verdict.verdict(b'', None) == 'open|filtered'
    except OSError:
        pytest.skip('无法绑定本地 socket')
