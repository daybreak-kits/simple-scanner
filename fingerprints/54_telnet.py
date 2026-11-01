r"""Telnet 探测：IAC 协商（RFC 854 §5）。

响应特征：服务器会对客户端的 IAC DO/WILL 协商回 IAC WILL(0xfb)/WONT(0xfc)/DO(0xfd)/DONT(0xfe)。

判据为什么不能是「出现一个 IAC 字节」：
    任何**回显服务**（echo、某些代理/调试端口）都会把我们发出去的 IAC 原样送回，
    一个 2 字节特征就让它们全部命中 telnet。而这条探测器是 ORDER<50（强特征），
    误命中会把 protocol 定成 telnet/high，导致所有 http 插件被 SKIP —— 直接踩漏报红线。
    2026-10-31 审计实测：`b'\x00\xff\xfb\x01rest'`（回显）、`bytes(range(256))*2`
    （纯二进制）都命中了。

    因此判据是两条结构证据同时成立：
      ① 不是回显 —— 对端没有把我们发的字节原样送回；
      ② 至少 2 组 IAC 协商 —— 真 telnet 服务端会就多个选项分别应答，
         单组 IAC 只是偶然字节对齐，不足以定案。
    判不出来就返回 None（fail-open，全插件照跑），这是唯一安全的失败方向。

依据：RFC 854 选项协商机制。
"""

TRANSPORT = 'tcp'
PROTOCOL = 'telnet'
ORDER = 34  # 强特征：IAC 协商字节序列

# IAC DO TERMINAL-TYPE(24) ; IAC DO NAWS(31) ; IAC WILL ECHO(1) ; IAC WILL SGA(3)
_IAC = b'\xff\xfd\x18' + b'\xff\xfd\x1f' + b'\xff\xfb\x01' + b'\xff\xfb\x03'

_NEGOTIATION = (0xfb, 0xfc, 0xfd, 0xfe)

def _count_iac(resp):
    """统计 IAC + WILL/WONT/DO/DONT 的组数。"""
    return sum(1 for i in range(len(resp) - 1)
               if resp[i] == 0xff and resp[i + 1] in _NEGOTIATION)

def probe(ctx):
    resp = ctx.send_recv(_IAC, read=512)
    if not resp:
        return None
    # ① 回显检测：把发出去的字节原样送回，是 echo 类服务，不是 telnet
    if resp[:len(_IAC)] == _IAC:
        return None
    # ② 结构证据：多选项协商才会产生 ≥2 组 IAC
    n = _count_iac(resp)
    if n < 2:
        return None
    return 'Telnet IAC negotiation x{} -> {}'.format(
        n, resp[:60].decode('latin-1', 'replace').strip()), set()
