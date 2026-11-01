"""测试用 mock 服务（独立进程）。

为什么必须是独立进程：`utils/network.py` 在模块 import 时执行 `monkey.patch_socket()`，
pytest 收集测试模块就会触发，把整个测试进程的 socket 换成 gevent 版。
gevent 的 socket 不能跨线程使用（"Cannot switch to a different thread"），
线程版 mock 服务会静默失效 —— 测试假绿/假红都出现过。

用法：python tests/mock_servers.py <mode> <port>
      stdout 打印 "READY <port>" 后进入服务循环，直到被 kill。
"""

import socket
import ssl
import sys
import time


def ready():
    """绑定并 listen 之后才通知父进程，避免「READY 已到、端口未监听」的竞态。"""
    print('READY', flush=True)


def serve_http(port, server_header, body, status, extra=''):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.1', port))
    srv.listen(64)
    ready()
    while True:
        conn, _ = srv.accept()
        try:
            conn.settimeout(5)
            conn.recv(65535)
            head = 'HTTP/1.1 {}\r\nServer: {}\r\nContent-Length: {}\r\n'.format(
                status, server_header, len(body))
            # extra：额外响应头，用字面 \n 分隔（如 "X-elastic-product: Elasticsearch"）。
            # 用于让探测器能靠头字段识别产品（ES 的防误报头、X-Jenkins 等）。
            if extra:
                head += extra.replace('\\n', '\r\n') + '\r\n'
            conn.sendall((head + '\r\n').encode() + body)
        except Exception:
            pass
        finally:
            conn.close()


def serve_silent(port):
    """接受连接但永不回包（fail-open 场景）。"""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.1', port))
    srv.listen(64)
    ready()
    held = []
    while True:
        conn, _ = srv.accept()
        held.append(conn)  # 持有不关，也不回包


def serve_slow_tls(port, certfile, keyfile, delay):
    """TLS 握手成功但响应延迟（> 探测器超时）—— S1 红线场景。"""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile, keyfile)
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.1', port))
    srv.listen(32)
    ready()
    while True:
        conn, _ = srv.accept()
        try:
            tls = ctx.wrap_socket(conn, server_side=True)
            tls.recv(65535)
            time.sleep(delay)
            tls.sendall(b'HTTP/1.1 200 OK\r\nServer: slow\r\nContent-Length: 2\r\n\r\nok')
            tls.close()
        except Exception:
            pass


def serve_tls_http(port, certfile, keyfile, server_header, body):
    """TLS 上立即回 HTTP（fast TLS 场景）。"""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile, keyfile)
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.1', port))
    srv.listen(32)
    ready()
    while True:
        conn, _ = srv.accept()
        try:
            tls = ctx.wrap_socket(conn, server_side=True)
            tls.recv(65535)
            payload = 'HTTP/1.1 200 OK\r\nServer: {}\r\nContent-Length: {}\r\n\r\n'.format(
                server_header, len(body)).encode() + body
            tls.sendall(payload)
            tls.close()
        except Exception:
            pass


def serve_tcpmock(port, greeting, reply):
    """通用 TCP mock：accept 后可选先发 greeting，读一次（最多 0.5s），可选回 reply。

    greeting/reply 用十六进制串传入（b'' 表示不发）。覆盖绝大多数"发 X 期待 Y"的探测器。
    """
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.1', port))
    srv.listen(64)
    ready()
    while True:
        conn, _ = srv.accept()
        try:
            conn.settimeout(3)
            if greeting:
                conn.sendall(greeting)
            try:
                conn.recv(65535)
            except socket.timeout:
                pass
            if reply:
                conn.sendall(reply)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass


def serve_udpmock(port, reply, echo):
    """通用 UDP mock：收到报文回固定 reply（或原样 echo）。"""
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(('127.0.0.1', port))
    ready()
    while True:
        data, addr = srv.recvfrom(65535)
        try:
            srv.sendto(data if echo else reply, addr)
        except Exception:
            pass


def main():
    mode = sys.argv[1]
    port = int(sys.argv[2])
    if mode == 'http':
        serve_http(port, sys.argv[3], sys.argv[4].encode(), sys.argv[5],
                   sys.argv[6] if len(sys.argv) > 6 else '')
    elif mode == 'silent':
        serve_silent(port)
    elif mode == 'slowtls':
        serve_slow_tls(port, sys.argv[3], sys.argv[4], float(sys.argv[5]))
    elif mode == 'tlshttp':
        serve_tls_http(port, sys.argv[3], sys.argv[4], sys.argv[5], sys.argv[6].encode())
    elif mode == 'tcpmock':
        greeting = bytes.fromhex(sys.argv[3]) if sys.argv[3] not in ('-', '') else b''
        reply = bytes.fromhex(sys.argv[4]) if sys.argv[4] not in ('-', '') else b''
        serve_tcpmock(port, greeting, reply)
    elif mode == 'udpmock':
        echo = sys.argv[3] == 'echo'
        reply = b'' if echo else (bytes.fromhex(sys.argv[3]) if sys.argv[3] not in ('-', '') else b'')
        serve_udpmock(port, reply, echo)
    else:
        raise SystemExit('unknown mode: {}'.format(mode))


if __name__ == '__main__':
    main()
