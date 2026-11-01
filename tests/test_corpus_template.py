"""语料插件模板的请求渲染与匹配语义。

覆盖三处曾出真缺陷的地方：
- {{RootURL}} 丢端口（2051 个插件受影响，非默认端口上永远打 :80）
- regex matcher 的 condition=and 必须全部命中（曾被实现成 or → T2 实测误报）
- 注解行（@timeout 等）混入请求定义
"""

import importlib
import pathlib

import pytest

from utils.urlutil import Url

CORPUS = pathlib.Path(__file__).resolve().parent.parent / 'plugins_corpus'


def load(name, year):
    mod = importlib.import_module('.{}'.format(name), 'plugins_corpus.{}'.format(year))
    return mod, mod.Plugin()


def find_plugin_with(predicate, limit=400):
    """在语料里找一个满足 predicate(mod) 的插件模块。

    样本写死会在语料重生后失效（于是 skip → 静默不测），改为按特征搜索。
    """
    checked = 0
    for f in sorted(CORPUS.rglob('*.py')):
        if '__pycache__' in f.parts or f.name.startswith('__'):
            continue
        checked += 1
        if checked > limit:
            break
        pkg = '.'.join(f.parent.relative_to(CORPUS.parent).parts)
        try:
            mod = importlib.import_module('.{}'.format(f.stem), pkg)
        except Exception:
            continue
        if not hasattr(mod, 'MATCHERS'):
            continue
        if predicate(mod):
            return mod
    return None


class FakeResp:
    """最小响应替身：_match_one 读 status_code / text / headers。"""

    def __init__(self, status=200, body='', headers=None):
        self.status_code = status
        self.text = body
        self._body = body
        self.headers = headers or {}

    def __repr__(self):
        return '<FakeResp {}>'.format(self.status_code)


# ---------------------------------------------------------------- 变量替换

def test_rooturl_keeps_non_default_port():
    """审计「其他事项」#1：RootURL 曾用 host 拼接丢掉端口。"""
    _, p = load('CVE-2021-45232', 2021)
    u = Url('http://example.com:18080/app', is_verify=False)
    out = p._sub('{{RootURL}}/apisix/admin', u)
    assert out == 'http://example.com:18080/apisix/admin'


def test_baseurl_is_origin_without_path():
    """BaseURL = scheme://host:port（不含 path），与 nuclei 语义一致。"""
    _, p = load('CVE-2021-45232', 2021)
    u = Url('http://example.com:18080/app', is_verify=False)
    out = p._sub('{{BaseURL}}/x', u)
    assert out == 'http://example.com:18080/x'


def test_host_placeholder_keeps_port():
    _, p = load('CVE-2021-45232', 2021)
    u = Url('http://example.com:18080/app', is_verify=False)
    out = p._sub('{{Host}}', u)
    assert '18080' in out


def test_rooturl_on_default_port_has_no_port():
    _, p = load('CVE-2021-45232', 2021)
    u = Url('http://example.com/x', is_verify=False)
    assert p._sub('{{RootURL}}/y', u).startswith('http://example.com')


# ---------------------------------------------------------------- matcher 语义

def test_regex_and_requires_all_patterns():
    """condition=and 时，只命中一个正则不得算匹配。

    这是 T2 实测误报（Tomcat 上误报 CVE-2021-45092）的机制根因。
    """
    mod, p = load('CVE-2021-45092', 2021)
    m = [x for x in mod.MATCHERS if x['type'] == 'regex' and x.get('condition') == 'and']
    assert m, '该插件不再是 regex-and 形态，测试需重选样本'
    m = m[0]
    assert p._match_one(FakeResp(body='vpath only, nothing else'), m) is False


def test_regex_and_matches_when_all_hit():
    mod, p = load('CVE-2021-45092', 2021)
    m = [x for x in mod.MATCHERS if x['type'] == 'regex' and x.get('condition') == 'and'][0]
    body = ' '.join(m['regex'])
    assert p._match_one(FakeResp(body=body), m) is True


def test_regex_or_matches_on_any():
    """condition=or 时任一命中即可（对照，确保修复没把 or 也收紧）。"""
    mod = find_plugin_with(lambda m: any(
        x['type'] == 'regex' and x.get('condition', 'or') == 'or' and len(x.get('regex', [])) > 1
        for x in m.MATCHERS))
    assert mod is not None, '语料中找不到 regex-or 多模式样本'
    p = mod.Plugin()
    m = [x for x in mod.MATCHERS
         if x['type'] == 'regex' and x.get('condition', 'or') == 'or' and len(x.get('regex', [])) > 1][0]
    assert p._match_one(FakeResp(body=m['regex'][0]), m) is True


def test_word_and_requires_all_words():
    mod = find_plugin_with(lambda m: any(
        x['type'] == 'word' and x.get('condition') == 'and' and len(x.get('words', [])) > 1
        for x in m.MATCHERS))
    assert mod is not None, '语料中找不到 word-and 多词样本'
    p = mod.Plugin()
    m = [x for x in mod.MATCHERS
         if x['type'] == 'word' and x.get('condition') == 'and' and len(x.get('words', [])) > 1][0]
    assert p._match_one(FakeResp(body=m['words'][0]), m) is False
    assert p._match_one(FakeResp(body=' '.join(m['words'])), m) is True


def test_status_matcher():
    mod = find_plugin_with(lambda m: any(x['type'] == 'status' for x in m.MATCHERS))
    assert mod is not None, '语料中找不到 status matcher 样本'
    p = mod.Plugin()
    m = [x for x in mod.MATCHERS if x['type'] == 'status'][0]
    assert p._match_one(FakeResp(status=m['status'][0]), m) is True
    assert p._match_one(FakeResp(status=999), m) is False


# ---------------------------------------------------------------- 注解污染

def test_no_annotation_lines_in_request_definitions():
    """@timeout / @tls-sni 等注解行曾被当成请求行（method='@TIMEOUT'）。"""
    bad = []
    for f in CORPUS.rglob('*.py'):
        if '__pycache__' in f.parts:
            continue
        text = f.read_text(encoding='utf-8', errors='ignore')
        if "'method': '@" in text:
            bad.append(f.name)
    assert not bad, '注解行混入请求定义: {}'.format(bad[:5])


def test_no_legacy_ports_field_in_corpus():
    """契约迁移后不应再有 Info(ports=[...])；只允许 requires。"""
    import re
    bad = []
    pat = re.compile(r'\bports\s*=\s*\[')
    for f in CORPUS.rglob('*.py'):
        if '__pycache__' in f.parts:
            continue
        if pat.search(f.read_text(encoding='utf-8', errors='ignore')):
            bad.append(f.name)
    assert not bad, '残留 ports= 契约: {}'.format(bad[:5])


def test_all_corpus_plugins_instantiate():
    """全语料实例化（含 risky/excluded，构造本身不应失败）。"""
    total = fail = 0
    errors = []
    for f in sorted(CORPUS.rglob('*.py')):
        if '__pycache__' in f.parts or f.name.startswith('__'):
            continue
        pkg = '.'.join(f.parent.relative_to(CORPUS.parent).parts)
        try:
            importlib.import_module('.{}'.format(f.stem), pkg).Plugin()
            total += 1
        except Exception as exc:
            fail += 1
            errors.append('{}: {}'.format(f.name, exc))
    assert total > 2000, '语料规模异常: {}'.format(total)
    assert fail == 0, '实例化失败 {} 个: {}'.format(fail, errors[:3])


def test_all_corpus_plugins_declare_requires():
    """每个插件都必须声明 requires（漏声明 = 退化成通用插件，每个端口都打）。"""
    import re
    missing = []
    pat = re.compile(r'requires\s*=\s*\[')
    for f in CORPUS.rglob('*.py'):
        if '__pycache__' in f.parts or f.name.startswith('__'):
            continue
        if not pat.search(f.read_text(encoding='utf-8', errors='ignore')):
            missing.append(f.name)
    assert not missing, '未声明 requires: {}'.format(missing[:5])
