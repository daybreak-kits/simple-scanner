"""PostgreSQL 探测：SSLRequest（8 字节魔数 80877103）。

PG 服务端不主动问候。发 SSLRequest 后服务端回**恰好 1 个字节**：
'S'（支持 SSL）或 'N'（不支持）——两者都证明对端是 PG。

判据为什么必须是「整个响应就是 1 个字节」：
    只判首字节 `resp[:1] in (b'S', b'N')` 会把一切以 S/N 开头的响应都当成 PG。
    2026-10-31 审计实测：SSH banner（'SSH-2.0-...'）和 SMTP 的 'STARTTLS'
    都命中了 postgresql。这条探测器是 ORDER<50（强特征），误命中会把 protocol
    定成 postgresql/high，使所有 http 插件被 SKIP —— 踩漏报红线。
    PG 协议本身规定了 SSLRequest 的应答是单字节，收紧到 len==1 零成本、零误伤。
"""

import struct

TRANSPORT = 'tcp'
PROTOCOL = 'postgresql'
ORDER = 20

SSL_REQUEST = struct.pack('!ii', 8, 80877103)  # len=8, magic

def probe(ctx):
    resp = ctx.send_recv(SSL_REQUEST, read=16)
    # 协议规定应答就是单字节 'S'/'N'；多字节说明对端不是 PG
    if resp in (b'S', b'N'):
        return 'SSLRequest -> {}'.format(resp.decode()), set()
    return None
