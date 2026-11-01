"""L2 协议探测器：逐个覆盖正/负分支。

策略：先用假的 ProbeCtx 喂**构造好的响应字节**，把每个探测器的判据分支全覆盖
（负分支用真服务器很难稳定造出来）；末尾几条用真实 socket 跑一遍正例，
确保「构造字节」与「真实服务」不会脱节。

判据铁律：探测器返回 None = 判不出（引擎会 fail-open 全跑）；
返回命中 = 必须带证据。所以每个负例都要断言"确实返回 None"，
每个正例都要断言证据串里含可核验的原文。
"""

import importlib

import pytest

from utils import fingerprint


def mod(name):
    return importlib.import_module('fingerprints.' + name)


class FakeCtx:
    """假 ProbeCtx：send_recv / recv_passive 返回预置字节，并记录调用。"""

    host = '127.0.0.1'
    port = 9999
    timeout = 1.0

    def __init__(self, send=b'', passive=b'', tls=(False, b'')):
        self._send = send
        self._passive = passive
        self._tls = tls
        self.sent = []
        self.passive_calls = 0

    def send_recv(self, payload, read=4096):
        self.sent.append(payload)
        return self._send

    def recv_passive(self, wait=None):
        self.passive_calls += 1
        return self._passive

    def tls_recv(self, payload=b'', read=4096, sni=None):
        return self._tls


# ---------------------------------------------------------------- banner (被动)

BANNER = mod('00_banner')


@pytest.mark.parametrize('raw,protocol', [
    (b'SSH-2.0-OpenSSH_8.9p1\r\n', 'ssh'),
    (b'220 (vsFTPd 3.0.3)\r\n', 'ftp'),
    (b'220 mail.example.com ESMTP Postfix\r\n', 'smtp'),
    (b'RFB 003.008\n', 'vnc'),
    (b'-ERR unknown command\r\n', 'redis'),
    (b'$31\r\n', 'redis'),
    (b'+PONG\r\n', 'redis'),
    (b'+OK POP3 ready\r\n', 'pop3'),
    (b'* OK IMAP4rev1 ready\r\n', 'imap'),
    (b'HTTP/1.1 200 OK\r\n', 'http'),
])
def test_banner_recognises_protocol(raw, protocol):
    assert BANNER.probe(FakeCtx(passive=raw))[0] == protocol


def test_banner_does_not_claim_mysql():
    """banner 不得认领 MySQL。

    MySQL 握手首包的前 3 字节是长度、第 4 字节是序号，版本串从偏移 5 才开始；
    原 banner 签名要求版本在偏移 0，对真实握手**永远不成立**（死代码），
    而任何以 “1.2.3\\0” 开头的服务都会被误判成 mysql（2026-10-31 审计 M2）。
    签名已删，MySQL 由 40_mysql.py 按正确偏移负责。
    """
    real = b'\x4a\x00\x00\x00\x0a8.0.36\x00\x00\x00'
    assert BANNER.probe(FakeCtx(passive=real)) is None
    assert BANNER.probe(FakeCtx(passive=b'1.2.3\x00xx')) is None

def test_mysql_detector_reads_real_handshake():
    """真握手（长度前缀 + 0x0a + 版本）必须能被 40_mysql 认出来。"""
    real = b'\x4a\x00\x00\x00\x0a8.0.36\x00\x00\x00'
    assert 'MySQL handshake v8.0.36' in mod('40_mysql').probe(FakeCtx(passive=real))[0]

def test_banner_pop3_not_confused_with_imap():
    """+OK 是 POP3 greeting，*OK 是 IMAP —— 两个都别认错。"""
    assert BANNER.probe(FakeCtx(passive=b'+OK ready\r\n'))[0] == 'pop3'
    assert BANNER.probe(FakeCtx(passive=b'* OK [CAPABILITY IMAP4rev1] ready\r\n'))[0] == 'imap'


def test_banner_returns_none_on_silence():
    assert BANNER.probe(FakeCtx(passive=b'')) is None


def test_banner_returns_none_on_unknown_greeting():
    assert BANNER.probe(FakeCtx(passive=b'hello there\r\n')) is None


def test_banner_evidence_carries_original_text():
    out = BANNER.probe(FakeCtx(passive=b'SSH-2.0-OpenSSH_9.6\r\n'))
    assert 'SSH-2.0-OpenSSH_9.6' in out[1]


def test_banner_identify_helper():
    assert BANNER.identify(b'SSH-2.0-x\r\n')[0] == 'ssh'
    assert BANNER.identify(b'nothing') == (None, None)


# ---------------------------------------------------------------- redis

REDIS = mod('20_redis')


def test_redis_pong():
    assert REDIS.probe(FakeCtx(send=b'+PONG\r\n'))[0] == 'PING -> +PONG'


def test_redis_noauth_is_still_redis():
    """要密码的 Redis 也是 Redis —— 不能因为没认证就判不出。"""
    out = REDIS.probe(FakeCtx(send=b'-NOAUTH Authentication required.\r\n'))
    assert 'NOAUTH' in out[0]


def test_redis_rejects_other_response():
    assert REDIS.probe(FakeCtx(send=b'+OK\r\n')) is None
    assert REDIS.probe(FakeCtx(send=b'')) is None


# ---------------------------------------------------------------- t3

T3 = mod('30_t3')


@pytest.mark.parametrize('resp', [b'HELO:12.2.1.0\n', b'LGIN:', b'xxHELO:'])
def test_t3_handshake_recognised(resp):
    assert T3.probe(FakeCtx(send=resp)) is not None


def test_t3_rejects_other():
    assert T3.probe(FakeCtx(send=b'HTTP/1.1 200 OK\r\n')) is None
    assert T3.probe(FakeCtx(send=b'')) is None


# ---------------------------------------------------------------- mysql / postgres / mongodb

MYSQL = mod('40_mysql')
PG = mod('41_postgres')
MONGO = mod('42_mongodb')


def test_mysql_handshake_parsed():
    payload = b'\x4a\x00\x00\x00' + b'\x0a' + b'8.0.36\x00' + b'\x00' * 20
    out = MYSQL.probe(FakeCtx(passive=payload))
    assert '8.0.36' in out[0]


def test_mysql_rejects_non_handshake():
    assert MYSQL.probe(FakeCtx(passive=b'\x4a\x00\x00\x00\xff')) is None
    assert MYSQL.probe(FakeCtx(passive=b'')) is None


@pytest.mark.parametrize('byte', [b'S', b'N'])
def test_postgres_ssl_request_both_answers(byte):
    """S=支持SSL、N=不支持，两者都证明是 PG。"""
    assert 'SSLRequest' in PG.probe(FakeCtx(send=byte))[0]


def test_postgres_rejects_other():
    assert PG.probe(FakeCtx(send=b'X')) is None
    assert PG.probe(FakeCtx(send=b'')) is None

def test_postgres_rejects_multibyte_s_or_n():
    """PG 的 SSLRequest 应答是**恰好一个字节**。

    原判据只看首字节，SSH banner（'SSH-2.0-...'）和 SMTP 的 'STARTTLS'
    都会被当成 PG；而这是强特征探测器，误命中会把 protocol 定成
    postgresql/high 并让所有 http 插件 SKIP（2026-10-31 审计 B2）。
    """
    assert PG.probe(FakeCtx(send=b'SSH-2.0-OpenSSH_9.6\r\n')) is None
    assert PG.probe(FakeCtx(send=b'STARTTLS')) is None
    assert PG.probe(FakeCtx(send=b'SMTP ready')) is None


def test_mongodb_op_reply():
    import struct
    resp = struct.pack('<i', 36) + b'\x00' * 8 + struct.pack('<i', 1) + b'\x00' * 20
    assert 'OP_REPLY' in MONGO.probe(FakeCtx(send=resp))[0]


def test_mongodb_rejects_wrong_opcode():
    import struct
    resp = struct.pack('<i', 36) + b'\x00' * 8 + struct.pack('<i', 2013) + b'\x00' * 20
    assert MONGO.probe(FakeCtx(send=resp)) is None


def test_mongodb_rejects_short_response():
    assert MONGO.probe(FakeCtx(send=b'\x00' * 10)) is None


# ---------------------------------------------------------------- ldap / smb / imap / pop3

LDAP = mod('50_ldap')
SMB = mod('51_smb')
IMAP = mod('52_imap')
POP3 = mod('53_pop3')


@pytest.mark.parametrize('code', [0x00, 0x31, 0x32])
def test_ldap_bind_response_codes(code):
    resp = b'\x30\x0c\x02\x01\x01\x61\x07\x0a\x01' + bytes([code]) + b'\x04\x00'
    out = LDAP.probe(FakeCtx(send=resp))
    assert 'resultCode={}'.format(code) in out[0]


def test_ldap_rejects_non_sequence():
    assert LDAP.probe(FakeCtx(send=b'\x31\x00\x00\x00\x00\x00\x00\x00')) is None


def test_ldap_rejects_missing_bind_tag():
    assert LDAP.probe(FakeCtx(send=b'\x30\x0c\x02\x01\x01' + b'\x00' * 20)) is None


def test_ldap_rejects_missing_result_code():
    resp = b'\x30\x0c\x02\x01\x01\x61\x07' + b'\x00' * 10
    assert LDAP.probe(FakeCtx(send=resp)) is None


def test_ldap_rejects_short():
    assert LDAP.probe(FakeCtx(send=b'\x30\x00')) is None


@pytest.mark.parametrize('magic', [b'\xfeSMB', b'\xffSMB'])
def test_smb_both_dialects(magic):
    assert 'SMB' in SMB.probe(FakeCtx(send=magic + b'\x00' * 60))[0]


def test_smb_rejects_other():
    assert SMB.probe(FakeCtx(send=b'HTTP/1.1 200 OK\r\n')) is None


@pytest.mark.parametrize('resp', [
    b'* CAPABILITY IMAP4rev1 STARTTLS\r\n',
    b'* OK [CAPABILITY IMAP4] Dovecot ready\r\n',
])
def test_imap_capability(resp):
    assert 'IMAP CAPABILITY' in IMAP.probe(FakeCtx(send=resp))[0]


def test_imap_rejects_plain_ok_without_imap_word():
    assert IMAP.probe(FakeCtx(send=b'* OK ready\r\n')) is None


def test_imap_rejects_empty():
    assert IMAP.probe(FakeCtx(send=b'')) is None


def test_pop3_ok():
    assert 'POP3 NOOP' in POP3.probe(FakeCtx(send=b'+OK ready\r\n'))[0]


def test_pop3_rejects_imap_style():
    assert POP3.probe(FakeCtx(send=b'* OK ready\r\n')) is None


# ---------------------------------------------------------------- telnet / rdp

TELNET = mod('54_telnet')
RDP = mod('56_rdp')

def test_telnet_iac_negotiation():
    """真 telnet 服务端会就多个选项分别应答（命令字节与我们发的不一样，不是原样回显）。"""
    reply = b'\xff\xfb\x18' + b'\xff\xfb\x1f' + b'\xff\xfd\x01' + b'\xff\xfd\x03'
    assert 'IAC negotiation x4' in TELNET.probe(FakeCtx(send=reply))[0]

def test_telnet_rejects_verbatim_echo():
    """回显类服务（把我们发的字节原样送回）不是 telnet。

    原判据只看「有没有一个 IAC 字节」，echo 服务/纯二进制响应全部误命中；
    而这是 ORDER<50 的强特征探测器，误命中会把 protocol 定成 telnet/high
    并让所有 http 插件 SKIP（2026-10-31 审计 B1）。
    """
    assert TELNET.probe(FakeCtx(send=TELNET._IAC)) is None

def test_telnet_rejects_single_iac_group():
    """单个 IAC 组只是偶然字节对齐，不足以定案。"""
    assert TELNET.probe(FakeCtx(send=b'\x00\xff\xfb\x01rest')) is None

def test_telnet_rejects_binary_noise():
    assert TELNET.probe(FakeCtx(send=bytes(range(256)) * 2)) is None

def test_telnet_rejects_plain_text():
    assert TELNET.probe(FakeCtx(send=b'login: ')) is None

def test_telnet_rejects_empty():
    assert TELNET.probe(FakeCtx(send=b'')) is None

def test_rdp_x224_cc():
    resp = bytes.fromhex('030000130ed00000123400')
    assert 'X.224 CC' in RDP.probe(FakeCtx(send=resp))[0]


def test_rdp_rejects_non_tpkt():
    assert RDP.probe(FakeCtx(send=b'\x02\x00\x00\x13\x0e\xd0')) is None


def test_rdp_rejects_short():
    assert RDP.probe(FakeCtx(send=b'\x03\x00')) is None


# ---------------------------------------------------------------- mssql / memcached / openwire

MSSQL = mod('57_mssql')
MEMCACHED = mod('58_memcached')
OPENWIRE = mod('59_openwire')


def test_mssql_prelogin_response():
    # 真实 PreLogin 响应：头部 + option 列表（token/offset/len）+ 0xff 终止符
    resp = (b'\x04\x01\x00\x2b\x00\x00\x01\x00'
            b'\x00\x00\x1a\x00\x06' + b'\x01\x00\x20\x00\x01'
            + b'\x02\x00\x21\x00\x00' + b'\xff' + b'\x00' * 26)
    assert 'TDS PreLogin' in MSSQL.probe(FakeCtx(send=resp))[0]

def test_mssql_rejects_filler_without_option_table():
    """纯填充包（无 0xff 终止符、option 结构不自洽）不得命中。

    原判据只看 resp[8] 是否落在 0x00/0x01/0x02/0xff 之一——等于「第 9 个字节
    恰好是这四个值」，约 1.5% 的任意二进制都会蒙中；而这是强特征探测器，
    蒙中就 SKIP 掉所有 http 插件（2026-10-31 审计 B3）。
    """
    assert MSSQL.probe(FakeCtx(send=b'\x04\x01\x00\x31\x00\x00\x01\x00' + b'\x00' * 20)) is None
    assert MSSQL.probe(FakeCtx(send=b'\x04\x01\x00\x31\x00\x00\x01\x00' + b'\x01' * 20)) is None


def test_mssql_rejects_wrong_type():
    assert MSSQL.probe(FakeCtx(send=b'\x12\x01' + b'\x00' * 20)) is None


def test_mssql_rejects_short():
    assert MSSQL.probe(FakeCtx(send=b'\x04\x01')) is None


def test_memcached_version():
    assert 'memcached version' in MEMCACHED.probe(FakeCtx(send=b'VERSION 1.6.21\r\n'))[0]


def test_memcached_rejects_other():
    assert MEMCACHED.probe(FakeCtx(send=b'ERROR\r\n')) is None


def test_openwire_magic():
    resp = b'\x00\x00\x01\x52\x01\x01ActiveMQ' + b'\x00' * 20
    out = OPENWIRE.probe(FakeCtx(passive=resp))
    assert out[1] == {'activemq'}


def test_openwire_rejects_without_magic():
    assert OPENWIRE.probe(FakeCtx(passive=b'\x00\x00\x01\x52\x01\x01Other')) is None


def test_openwire_rejects_silence():
    assert OPENWIRE.probe(FakeCtx(passive=b'')) is None


# ---------------------------------------------------------------- 真实 socket 抽查

def test_banner_detects_real_ssh_like_greeting(tcp_mock):
    """构造字节与真实服务不脱节：真的从 socket 读一次 banner。"""
    srv = tcp_mock(greeting=b'SSH-2.0-OpenSSH_9.6\r\n')
    ctx = fingerprint.ProbeCtx('127.0.0.1', srv.port, timeout=1.5)
    assert BANNER.probe(ctx)[0] == 'ssh'


def test_redis_detects_real_pong(tcp_mock):
    srv = tcp_mock(reply=b'+PONG\r\n')
    ctx = fingerprint.ProbeCtx('127.0.0.1', srv.port, timeout=1.5)
    assert redis_is_ok(REDIS.probe(ctx))


def redis_is_ok(out):
    return out is not None and '+PONG' in out[0]


def test_detectors_return_none_on_closed_port(closed_port):
    """端口关闭时每个探测器都必须安静返回 None，不能抛异常。"""
    ctx = fingerprint.ProbeCtx('127.0.0.1', closed_port, timeout=0.3)
    for m in (REDIS, LDAP, IMAP, POP3, TELNET, MEMCACHED, RDP, MSSQL, T3, PG, MONGO, BANNER):
        assert m.probe(ctx) is None, m.PROTOCOL
