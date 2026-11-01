"""对 2026-10-31 审计修复的探测器判据做变异测试：证明新用例真能抓住回归。

每条变异：备份 → 注入（把判据退回修复前的宽松形态）→ 跑对应用例 → 期望 FAIL → 还原 → sha256 校验。
全部通过才算「用例有牙齿」。
"""
import hashlib
import pathlib
import shutil
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PY = str(ROOT / '.venv/bin/python')

MUTATIONS = [
    # (名字, 文件, 旧串(修复后), 新串(退回缺陷), 应该变红的用例)
    ('telnet 单组 IAC 即命中', 'fingerprints/54_telnet.py',
     'if n < 2:', 'if n < 1:',
     'tests/test_protocol_detectors.py::test_telnet_rejects_single_iac_group'),
    ('telnet 不排除原样回显', 'fingerprints/54_telnet.py',
     'if resp[:len(_IAC)] == _IAC:', 'if False:',
     'tests/test_protocol_detectors.py::test_telnet_rejects_verbatim_echo'),
    ('postgres 只看首字节', 'fingerprints/41_postgres.py',
     "if resp in (b'S', b'N'):", "if resp[:1] in (b'S', b'N'):",
     'tests/test_protocol_detectors.py::test_postgres_rejects_multibyte_s_or_n'),
    ('mssql 去掉终止符校验', 'fingerprints/57_mssql.py',
     "if b'\\xff' not in resp[8:64]:", "if False:",
     'tests/test_protocol_detectors.py::test_mssql_rejects_filler_without_option_table'),
    ('banner 恢复 mysql 死签名', 'fingerprints/00_banner.py',
     'SIGNATURES = [\n',
     "SIGNATURES = [\n    (re.compile(rb'^\\d{1,2}\\.\\d{1,2}\\.\\d{1,2}[\\w.-]*\\x00'), 'mysql', None),\n",
     'tests/test_protocol_detectors.py::test_banner_does_not_claim_mysql'),
    ('泛微认领通用 login.jsp', 'fingerprints/60_product_cn_oa.py',
     "lambda p: _loc_has(p, '/wui/index.html')),",
     "lambda p: _loc_has(p, '/wui/index.html') or _loc_has(p, '/login/login.jsp')),",
     'tests/test_product_detectors.py::test_generic_login_jsp_redirect_is_not_weaver'),
    ('404 路径回显不剔除', 'fingerprints/60_product_cn_oa.py',
     '    if not path or path == \'/\':\n        return body',
     '    if True:\n        return body',
     'tests/test_product_detectors.py::test_404_path_echo_is_not_product_evidence'),
]

def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def run(selector):
    return subprocess.run([PY, '-m', 'pytest', selector, '-q', '-p', 'no:cacheprovider'],
                          cwd=str(ROOT), capture_output=True, text=True, timeout=300)

def main():
    results = []
    for name, rel, old, new, selector in MUTATIONS:
        path = ROOT / rel
        if old not in path.read_text(encoding='utf-8'):
            results.append((name, 'SKIP-未找到注入点', rel))
            continue
        bak = pathlib.Path('/tmp/opencode') / (path.name + '.mutbak')
        bak.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, bak)
        before = sha(path)
        try:
            path.write_text(path.read_text(encoding='utf-8').replace(old, new, 1), encoding='utf-8')
            proc = run(selector)
            caught = proc.returncode != 0
            results.append((name, 'CAUGHT' if caught else 'MISSED', selector.split('::')[-1]))
        finally:
            shutil.copy2(bak, path)
            assert sha(path) == before, '还原失败: {}'.format(rel)
    print()
    width = max(len(r[0]) for r in results) + 2
    for name, verdict, sel in results:
        print('{:<{w}} {:<7} {}'.format(name, verdict, sel, w=width))
    missed = [r for r in results if r[1] != 'CAUGHT']
    print('\n{} / {} 变异被抓住'.format(len(results) - len(missed), len(results)))
    return 0 if not missed else 1

if __name__ == '__main__':
    sys.exit(main())
