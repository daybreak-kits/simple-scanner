"""MSSQL(TDS) 探测：PreLogin 报文（MS-TDS §2.2.6.6）。

响应特征：TDS 报文头 type=0x04、status 置 EOM(0x01)，随后是 option 列表
（每项 token(1) + offset(2, BE) + length(2, BE)），以 0xff 终止。

判据为什么不能只看「resp[8] 落在 0x00/0x01/0x02/0xff 之一」：
    那等于「第 9 个字节恰好是这四个值之一」，任何二进制响应都有约 1.5% 概率蒙中，
    而这条探测器是 ORDER<50（强特征）——蒙中就把 protocol 定成 mssql/high，
    让所有 http 插件被 SKIP。2026-10-31 审计实测：`b'\\x04\\x01' + 6 字节 + 20 个 0x00`
    这种完全不含 option 结构的伪造包也命中了。

    收紧为三条结构证据同时成立：
      ① 报文头：resp[0]==0x04 且 resp[1]&0x01（EOM）；
      ② option 列表：首项 token 合法，且 offset+length 落在报文内；
      ③ 终止符 0xff 存在 —— 这是 MS-TDS 强制的，纯填充包不会有。

依据：MS-TDS PreLogin 报文结构（请求/响应 option 格式一致）。
"""

TRANSPORT = 'tcp'
PROTOCOL = 'mssql'
ORDER = 37  # 强特征：TDS PreLogin option 结构是硬证据

# TDS 7.4 PreLogin 请求（type=0x12 PRELOGIN, status=0x01 EOM,
# 之后 1 字节 protocol version（这里 0x00 表示 7.0/7.1 兼容，会被 SQL Server 接受）
_PRELOGIN = (
    b'\x12\x01'          # type=0x12 PRELOGIN, status=0x01 (EOM)
    b'\x00\x31'          # length=0x31 (49)
    b'\x00\x00'          # SPID
    b'\x01\x00'          # PacketID=1, Window=0
    # option 列表：token(1) + offset(2, LE) + length(2, LE)
    b'\x00\x00\x00\x04'  # 0=VERSION, offset=0, len=4
    b'\x01\x00\x08\x01'  # 1=ENCRYPTION, offset=8, len=1
    b'\x02\x00\x0d\x00'  # 2=INSTOPT, offset=13, len=0
    b'\xff'              # 0xff TERMINATOR
    b'\x0e\x00\x00\x00'  # VERSION data: 0x0e (MSSQL2016/2008R2-), 0x00 ...
    b'\x00'              # ENCRYPTION data: 0=ENCRYPT_OFF
)

_VALID_TOKENS = (0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0xff)

def probe(ctx):
    resp = ctx.send_recv(_PRELOGIN, read=512)
    if len(resp) < 16 or resp[0] != 0x04 or not (resp[1] & 0x01):
        return None
    # ③ 终止符：MS-TDS 强制，纯填充包不会有
    if b'\xff' not in resp[8:64]:
        return None
    # ② 首项结构自洽：token + offset(BE) + length(BE)，数据必须落在报文内
    token = resp[8]
    if token not in _VALID_TOKENS:
        return None
    if token != 0xff:
        off = (resp[9] << 8) | resp[10]
        ln = (resp[11] << 8) | resp[12]
        if off + ln > len(resp):
            return None
    return 'TDS PreLogin response -> {}'.format(resp[:24].hex()), set()
