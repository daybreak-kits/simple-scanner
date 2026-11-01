"""L3 产品指纹探测器（60 中国 OA / 61 通用 Web 产品）：判据与分层归属。

为什么单独一组：
    L2 是「这个端口在说什么协议」，L3 是「这个协议上跑的是哪个产品」。
    两者混在同一个 ORDER 序列里会互相遮挡 —— 曾经把 Elasticsearch 当协议探测器放在
    L2（ORDER=35），而 10_http 是 ORDER=20 且命中即 break，于是 ES 探测器**永远跑不到**，
    是死代码（2026-10-31 审计 M1）。ES 本质是 HTTP 产品，归 L3 才自洽。

判据铁律（与 L2 相同）：
    · 返回 None / 空集 = 认不出，引擎照跑（fail-open）
    · 产品维度**只做参考、永不参与 SKIP**（is_applicable 的裁决），
      所以本文件只保证「标签对不对」，不保证「标签决定跑不跑」
    · 任何一条规则写错不能拖垮整轮识别（_evaluate 内 try/except）
"""

import importlib

import pytest

OA = importlib.import_module('fingerprints.60_product_cn_oa')
WEB = importlib.import_module('fingerprints.61_product_webapps')

def resp(status=200, headers=None, body=b'', path='/'):
    return OA._Resp(status, headers or {}, body, path)

def evaluate(module, pages):
    return module._evaluate(pages)[0]

# ---------------------------------------------------------------- 分层归属（M1 回归）

def test_l3_modules_are_l3_and_run_after_l2():
    """L3 探测器必须声明 LAYER='L3'，且 ORDER 不与 L2 的「命中即 break」冲突。"""
    for module in (OA, WEB):
        assert getattr(module, 'LAYER', 'L2') == 'L3'
        assert module.TRANSPORT == 'tcp'
        assert module.ORDER >= 50

def test_elasticsearch_is_not_a_protocol_detector():
    """ES 曾被写成 L2 协议探测器，而 10_http(ORDER=20) 命中即 break，它永远跑不到。

    现在 ES 只作为 L3 产品标签存在：协议仍是 http（ES 本来就是 HTTP 服务）。
    """
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module('fingerprints.55_elasticsearch')

def test_elasticsearch_product_by_header():
    pages = {'/': resp(200, {'x-elastic-product': 'Elasticsearch'},
                       b'{"name":"n","cluster_name":"c","tagline":"You Know, for Search"}')}
    assert 'elasticsearch' in evaluate(WEB, pages)

def test_elasticsearch_product_by_legacy_cluster_json():
    """7.14 之前没有 X-elastic-product 头，只能靠根路径 Info API 的字段组合。"""
    pages = {'/': resp(200, {'content-type': 'application/json'},
                       b'{"name":"n","cluster_name":"c","cluster_uuid":"u",'
                       b'"version":{"number":"6.8.23"},"tagline":"You Know, for Search"}')}
    assert 'elasticsearch' in evaluate(WEB, pages)

def test_elasticsearch_needs_both_json_keys():
    """只有 cluster_name 不足以定案（别的集群软件也有这个字段）。"""
    assert 'elasticsearch' not in evaluate(WEB, {'/': resp(200, {}, b'{"cluster_name":"c"}')})

# ---------------------------------------------------------------- 泛微误判回归（M3）

def test_generic_login_jsp_redirect_is_not_weaver():
    """`/login/login.jsp` 是 Java 应用的通用登录路径，不能当泛微证据。

    原规则把 `Location: /login/login.jsp` 也算 strong，任意应用根路径 302 到它
    都会被判成泛微 e-cology（2026-10-31 审计 M3）。带 af=1 的变体才是泛微专属。
    """
    pages = {'/': resp(302, {'location': '/login/login.jsp'}, b'')}
    assert 'weaver-e-cology' not in evaluate(OA, pages)

def test_weaver_wui_redirect_is_recognised():
    pages = {'/': resp(302, {'location': '/wui/index.html'}, b'')}
    assert 'weaver-e-cology' in evaluate(OA, pages)

def test_weaver_brand_body_is_recognised():
    pages = {'/': resp(200, {}, b'<title>e-cology</title>')}
    assert 'weaver-e-cology' in evaluate(OA, pages)

# ---------------------------------------------------------------- 其它产品正例

def test_seeyon_by_server_header():
    pages = {'/': resp(200, {'server': 'SEEYON-OA'}, b'')}
    assert 'seeyon' in evaluate(OA, pages)

def test_landray_by_login_page():
    pages = {'/sys/login/login.do': resp(200, {}, '蓝凌 EKP 登录'.encode('utf-8'),
                                         '/sys/login/login.do')}
    assert 'landray-ekp' in evaluate(OA, pages)

def test_tomcat_by_manager_path():
    pages = {'/manager/html': resp(401, {}, b'<title>Tomcat Manager</title>', '/manager/html')}
    assert 'tomcat' in evaluate(WEB, pages)

def test_gitlab_by_sign_in_page():
    pages = {'/users/sign_in': resp(200, {}, b'<meta content="x" name="gitlab-version">',
                                    '/users/sign_in')}
    assert 'gitlab' in evaluate(WEB, pages)

# ---------------------------------------------------------------- 404 路径回显不得当证据

def test_404_path_echo_is_not_product_evidence():
    """Tomcat/nginx 的 404 页会回显请求 URI。

    一个**不存在**的 /seeyon/login.jsp 会让「正文含 seeyon」成立，
    把普通 Tomcat 误判成致远 OA（本仓库实测复现过）。_residual 剔除本请求路径后，
    纯回显的 404 什么都不剩。
    """
    pages = {'/seeyon/login.jsp': resp(
        404, {}, b'The requested resource [/seeyon/login.jsp] is not available',
        '/seeyon/login.jsp')}
    assert 'seeyon' not in evaluate(OA, pages)

def test_real_login_page_still_recognised_after_residual():
    """真登录页里产品名在 title/品牌文案里出现，剔除路径后仍然命中。

    注意：只靠请求路径里的 `/seeyon/` 不算——那正是 404 回显会造成的假阳性，
    _residual 剔除后应当什么都不剩。真页面靠 title/logo/版权行里的品牌名定案。
    """
    body = ('<html><head><title>致远协同管理软件 A8</title></head>'
            '<body><a href="/seeyon/login.jsp">登录</a>'
            '<p>Seeyon A8 © 致远互联</p></body></html>').encode('utf-8')
    pages = {'/seeyon/login.jsp': resp(200, {}, body, '/seeyon/login.jsp')}
    assert 'seeyon' in evaluate(OA, pages)

# ---------------------------------------------------------------- 无信号

def test_no_product_on_plain_page():
    pages = {'/': resp(200, {'server': 'nginx'}, b'<h1>welcome</h1>')}
    assert evaluate(OA, pages) == set()
    assert evaluate(WEB, pages) == set()

def test_rule_exception_does_not_break_round():
    """单条规则抛异常不能拖垮整轮识别（_evaluate 内 try/except）。"""
    class Boom:
        status = 200
        path = '/'

        @property
        def headers(self):
            raise RuntimeError('boom')

        @property
        def body(self):
            raise RuntimeError('boom')

    assert evaluate(OA, {'/': Boom()}) == set()
