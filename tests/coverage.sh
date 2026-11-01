#!/usr/bin/env bash
# 覆盖率测量：pytest 主进程 + ss.py 子进程（端到端测试）一起统计。
#
#   bash tests/coverage.sh          # 全量（约 3 分钟）
#   bash tests/coverage.sh fast     # 只跑非 slow（约 30 秒）
#
# 输出：终端报表 + htmlcov/index.html（逐行未覆盖标记）
set -euo pipefail
cd "$(dirname "$0")/.."

PY=.venv/bin/python
export COVERAGE_PROCESS_START="$PWD/.coveragerc"
export COVERAGE_FILE="$PWD/.coverage"
export PYTHONPATH="$PWD/tests:$PWD${PYTHONPATH:+:$PYTHONPATH}"

rm -f .coverage .coverage.* .coveragerc.abs.*

if [ "${1:-}" = "fast" ]; then
    $PY -m coverage run -m pytest -q -p no:cacheprovider -m "not slow"
else
    $PY -m coverage run -m pytest -q -p no:cacheprovider
fi

$PY -m coverage combine -q
$PY -m coverage report --sort=cover
$PY -m coverage html -q -d htmlcov
echo
echo "明细：htmlcov/index.html"
