"""utils/__init__：PluginType 枚举与 CSV 写出。

save_csv 是四态结果的落盘出口，它的截断与编码行为直接决定客户拿到的证据文件。
"""

import csv
import pathlib

import pytest

from utils import DEFAULT_USER_AGENT, LANG, PLUGIN_TYPE, PluginType, save_csv


# ---------------------------------------------------------------- PluginType

def test_plugin_type_values_sorted():
    assert PluginType.values() == [20, 80, 100]
    assert PluginType.keys() == ['MODULE', 'POC', 'EXP']


def test_plugin_type_v2k():
    assert PluginType.v2k(100) == 'EXP'


def test_plugin_type_instance_exposes_same():
    assert PLUGIN_TYPE.keys() == PluginType.keys()


def test_lang_is_language_instance():
    assert hasattr(LANG, 't')


def test_default_user_agent_non_empty():
    assert len(DEFAULT_USER_AGENT) > 10
    assert all(isinstance(x, str) and x for x in DEFAULT_USER_AGENT)


# ---------------------------------------------------------------- save_csv

def test_save_csv_writes_dicts_with_header(tmp_path):
    path = tmp_path / 'out.csv'
    save_csv([{'a': '1', 'b': '2'}], path)
    rows = list(csv.DictReader(path.read_text(encoding='utf_8_sig').splitlines()))
    assert rows == [{'a': '1', 'b': '2'}]


def test_save_csv_writes_lists_without_header(tmp_path):
    path = tmp_path / 'out.csv'
    save_csv([['a', '1'], ['b', '2']], path)
    # QUOTE_STRINGS 会给所有字符串加引号，防止 Excel 把 1e5 之类当数字
    lines = path.read_text(encoding='utf_8_sig').strip().splitlines()
    assert lines == ['"a","1"', '"b","2"']


def test_save_csv_empty_input_creates_file_with_header(tmp_path):
    """空列表也要建文件并写出表头（审计 CORE-1 F7）。

    原实现 `if not values: return` 让纯 SKIP 场景只落 *-skip.csv，缺主结果文件，
    下游按固定文件名取证据会拿不到文件。空列表没有行可推列名，故由调用方
    通过 fieldnames 显式提供（与其它状态文件列名一致）。
    """
    path = tmp_path / 'out.csv'
    save_csv([], path, fieldnames=['NAME', 'HOST', 'PORT'])
    assert path.exists(), '空列表也应建文件'
    rows = list(csv.DictReader(path.read_text(encoding='utf_8_sig').splitlines()))
    assert rows == [], '空列表文件应无数据行'
    reader = csv.DictReader(path.read_text(encoding='utf_8_sig').splitlines())
    assert reader.fieldnames == ['NAME', 'HOST', 'PORT'], '表头应与传入列名一致'


def test_save_csv_empty_input_without_fieldnames_still_creates_file(tmp_path):
    """空列表未传 fieldnames：文件仍存在（可被 csv 解析器读取为空行集）。"""
    path = tmp_path / 'out.csv'
    save_csv([], path)
    assert path.exists(), '空列表未传 fieldnames 也应建文件'
    assert list(csv.reader(path.read_text(encoding='utf_8_sig').splitlines())) == []


def test_save_csv_empty_input_overwrites_existing(tmp_path):
    """空列表覆盖已有文件：旧内容清掉，只剩表头。"""
    path = tmp_path / 'out.csv'
    save_csv([{'a': '1'}], path)
    save_csv([], path, fieldnames=['a'])
    rows = list(csv.DictReader(path.read_text(encoding='utf_8_sig').splitlines()))
    assert rows == []
    assert csv.DictReader(path.read_text(encoding='utf_8_sig').splitlines()).fieldnames == ['a']


def test_save_csv_truncates_long_cells(tmp_path):
    """单元格超过 column_limit 必须截断：CSV 单元格硬上限 32767 字符，超了写坏文件。"""
    path = tmp_path / 'out.csv'
    save_csv([{'a': 'x' * 50}], path, column_limit=10)
    rows = list(csv.DictReader(path.read_text(encoding='utf_8_sig').splitlines()))
    assert rows[0]['a'] == 'x' * 10


def test_save_csv_truncates_list_rows_too(tmp_path):
    path = tmp_path / 'out.csv'
    save_csv([['y' * 50]], path, column_limit=10)
    lines = path.read_text(encoding='utf_8_sig').strip().splitlines()
    assert lines == ['"' + 'y' * 10 + '"']


def test_save_csv_leaves_non_string_values(tmp_path):
    path = tmp_path / 'out.csv'
    save_csv([{'n': 42, 's': 'x'}], path)
    rows = list(csv.DictReader(path.read_text(encoding='utf_8_sig').splitlines()))
    assert rows[0]['n'] == '42'


def test_save_csv_quotes_values_with_commas(tmp_path):
    path = tmp_path / 'out.csv'
    save_csv([{'a': 'x,y'}], path)
    rows = list(csv.DictReader(path.read_text(encoding='utf_8_sig').splitlines()))
    assert rows[0]['a'] == 'x,y'


def test_save_csv_utf8_sig_bom_for_excel(tmp_path):
    """必须带 BOM：不带的话 Excel 打开中文列是乱码。"""
    path = tmp_path / 'out.csv'
    save_csv([{'a': '中文'}], path)
    raw = path.read_bytes()
    assert raw.startswith(b'\xef\xbb\xbf')


def test_save_csv_overwrites_existing(tmp_path):
    path = tmp_path / 'out.csv'
    path.write_text('old\n', encoding='utf-8')
    save_csv([{'a': 'new'}], path)
    assert 'old' not in path.read_text(encoding='utf_8_sig')


def test_save_csv_accepts_str_filename(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    save_csv([{'a': '1'}], 'str-out.csv')
    assert (tmp_path / 'str-out.csv').exists()


def test_save_csv_dict_rows_mutate_input_on_truncate(tmp_path):
    """实现直接改 row[key]，所以入参会被就地截断 —— 记录该副作用，
    调用方若在写盘后还要用原值会拿到被截断的版本。"""
    row = {'a': 'z' * 50}
    save_csv([row], tmp_path / 'out.csv', column_limit=5)
    assert row['a'] == 'z' * 5
