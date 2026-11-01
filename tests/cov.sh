#!/usr/bin/env bash
# 局部覆盖率：只看指定源文件 + 指定测试文件。
#
#   bash tests/cov.sh "utils/network.py,utils/sockets.py" tests/test_network_deep.py
#   bash tests/cov.sh "ss.py" tests/test_engine_flow.py
#
# 用于写测试时确认「哪些行还没被覆盖」，避免盲写。
# 子进程（ss.py 端到端）的覆盖率由 tests/sitecustomize.py 负责绝对化 source/数据路径。
set -euo pipefail
cd "$(dirname "$0")/.."

INCLUDE="${1:-}"
TESTS="${2:-tests}"
PY=.venv/bin/python

export COVERAGE_PROCESS_START="$PWD/.coveragerc"
export COVERAGE_FILE="$PWD/.coverage"
export PYTHONPATH="$PWD/tests:$PWD${PYTHONPATH:+:$PYTHONPATH}"

rm -f .coverage .coverage.* .coveragerc.abs.*
$PY -m coverage run -m pytest -q -p no:cacheprovider $TESTS
$PY -m coverage combine -q
$PY -m coverage report --include="$INCLUDE" --sort=cover
$PY -m coverage html -q -d htmlcov --include="$INCLUDE"
echo
echo "未覆盖行明细：htmlcov/index.html"
