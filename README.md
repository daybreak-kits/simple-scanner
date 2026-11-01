# Simple Scanner

Simple Scanner，尽可能简单化的安全扫描器。核心定位：**不漏报优先**，凡是无法确证不匹配的探测一律执行（fail-open），结果按四态输出，可人工核验。

## 能力概览

- **三层服务识别**（端口号不参与适用性判定）：L1 传输层（TCP/UDP）→ L2 应用层协议（HTTP/HTTPS/SSH/Redis/T3/MySQL/Postgres/MongoDB/LDAP/SMB/IMAP/POP3/Telnet/RDP/MSSQL/Memcached/DNS/SNMP/IPMI）→ L3 产品（Elasticsearch/GitLab/Tomcat/WebLogic/WordPress/phpMyAdmin/Spring-Boot/Nacos/Druid/JBoss/泛微/致远/蓝凌/通达/万户/用友/金蝶 等）。
  - 分层依据：协议层回答「这个端口在说什么协议」，产品层回答「这个协议上跑的是哪个产品」。两者混在同一序列会互相遮挡——命中即定案的协议探测器会把产品探测器挡在门外。
- **指纹门控**：插件声明 `requires` 标签（如 `['http','product:gitlab']`），引擎只在「高置信度识别 + 正向证据不匹配」时 SKIP；协议/产品判不出来一律放行。门控只能删掉有证据证明无关的探测，不能删掉不确定的探测。
- **内置插件语料库**：`plugins_corpus/` 下 2000+ 个证据型插件（响应回显证据，非版本对照），按 `risk_class` 分档加载。
- **UDP 暴露面识别**：v1 探 53/161/623 三个协议端口，无响应只报 `open|filtered`，永不报 closed。
- **四态输出**：VULN / SAFE / WARN / SKIP，每条结论带证据，人工可核验。

## 依赖

- Python 3.11+ 64bit
- `pip install -r requirements.txt`

## 用法

```bash
usage: ss.py [-h] -t TARGETS [TARGETS ...] [-m MODULE [MODULE ...]] [-p PROCESS_NUMBER]
             [-o OUTPUT_FORMAT] [-i INTERVAL] [-is] [-dps] [--include-risky]

  -t TARGETS              扫描目标（IP / IP:端口 / IP:1-65535 / CIDR / 主机名，可多个）
  -m MODULE [MODULE ...]  漏洞插件选择器，默认加载全部 read_only 插件（样例："CVE-2021-*"）
  -p PROCESS_NUMBER       调用进程数，默认 8 个进程
  -o OUTPUT_FORMAT        输出文件格式：json / csv，默认 csv
  -i INTERVAL             向进程池提交任务之间的时间间隔（秒）
  -is, --is-silent        静默模式：控制台不输出测试信息
  -dps, --disable-port-scan
                          禁用端口扫描。注意：端口未开时发 PAYLOAD 会浪费等待时间
  --include-risky         同时加载 risky 插件（写入/上传/执行类探测，需目标方明确授权）
```

示例：

```bash
# 单主机，默认端口表（1766 端口），全部 read_only 插件
python3 ss.py -t 192.168.245.128

# 指定端口
python3 ss.py -t 192.168.245.128:8080

# 全端口（用于「默认端口表没覆盖的服务」二次确认，局域网约 13s/主机）
python3 ss.py -t 192.168.245.128:1-65535

# CIDR 批量
python3 ss.py -t 192.168.245.0/24

# 只跑某个插件族
python3 ss.py -t 192.168.245.128 -m CVE-2021-*
```

## 端口发现策略

- 默认扫 1766 个端口（Shodan 2026 live facet ∪ nmap-2008 top-1000 互补 + {2049}，静态表上限 4096）。
- 不区分内外网，统一默认策略；需要更多面时用户自己选全端口（`-t host:1-65535`）或指定端口。
- 端口号与协议无绑定（SSH 可能在 222、HTTP 可能在 8081）——适用性由指纹判定，不由端口号判定。

## 输出

扫描产出（同目录）：

| 文件 | 内容 |
|---|---|
| `hosts-plugin-result-*.csv` | 主结果（VULN / SAFE / WARN 行，含证据 DATA） |
| `hosts-plugin-result-*-warn.csv` | WARN 行（需人工核验的异常/超时/参数缺失） |
| `hosts-plugin-result-*-skip.csv` | SKIP 行（门控拦掉的探测，含原因） |
| `hosts-info-*.csv` | 端口扫描 / 服务识别明细（含 PORTS_STATE 列） |
| `hosts-udp-*.csv` | UDP 暴露面（53/161/623，`open|filtered` 语义） |
| `.cache/ss.log` | 运行日志，按天零点滚动（保留 53 天），行格式 `[I 2026-10-31 23:45:26]: msg` |

四态语义（每条结论带证据）：

- **VULN**：响应回显证据命中（payload 算术结果、命令输出、注入反射等），可直接给客户看。
- **SAFE**：发了请求、拿到响应、没有匹配——「目标没这个漏洞」的有效负结果。
- **WARN**：执行异常/超时/必需参数缺失/返回结构非法——**潜在漏报信号，必须人工核验**。
- **SKIP**：高置信度识别 + 正向证据不匹配（如 SSH 端口上的 http 插件），**零请求**。

## 插件开发

- 用户插件放 `plugins/`（全部加载）；内置语料放 `plugins_corpus/`（按 `risk_class` 过滤）。
- 插件契约：`Info.requires`（标签列表，`product:` 前缀为产品维度）+ `run(url, **params)` 返回 `(bool, evidence)`。
- 产品指纹：`fingerprints/` 目录（协议/产品探测器，引擎按需加载，结果全插件共享）。

## 测试

```bash
pip install -r requirements-dev.txt

pytest                  # 全部（约 2 分钟）
pytest -m "not slow"    # 单元测试（约 20 秒，不起子进程）
pytest -m slow          # 端到端（起子进程跑 ss.py）
```

| 文件 | 覆盖 |
|---|---|
| `test_fingerprint_gate.py` | `is_applicable` 语义矩阵、fail-open 红线、requires 维度规则、探测预算精度 |
| `test_detectors.py` | 真实 mock 服务上的协议/产品探测（含慢速 TLS、正文污染） |
| `test_protocol_detectors.py` | L2 协议判据：正例 + **弱判据反例**（回显/纯二进制/多字节应答不得误判） |
| `test_product_detectors.py` | L3 产品判据：分层归属、404 路径回显剔除、品牌误判回归 |
| `test_port_scan.py` | TCP 三态（open/closed/filtered）、UDP `open\|filtered` |
| `test_udp_detectors.py` | UDP 探测器（DNS/SNMP/IPMI）与 `open\|filtered` 语义 |
| `test_target_parsing.py` | `host:port` / 端口区间 / CIDR / URL 解析 |
| `test_urlutil.py` | URL 解析边界（单标签主机名、端口、编码） |
| `test_plugin_contract.py` | `Info` 契约、四态产出、异常传播 |
| `test_corpus_template.py` | 语料模板渲染语义（RootURL、matcher AND/OR、注解污染） |
| `test_engine_flow.py` | 引擎主流程：重复 `-t/-m`、单标签主机名、目标去重、早退分支 |
| `test_engine_resilience.py` | 单任务异常不拖垮整轮收集（结果不丢）、四态兜底 |
| `test_engine_cli.py` | 端到端：全新 clone、四态守恒、fail-open、结果文件唯一性 |

mock 服务跑在**独立子进程**（`tests/mock_servers.py`），因为 `utils/network.py`
在 import 期执行 `monkey.patch_socket()`，gevent socket 不能跨线程使用——
线程版 mock 会静默失效（历史上出过假绿）。

## TODOLIST

- 配置文件控制插件参数（用户名字典、密码字典等）；
- 产品维度目前只做参考、不参与 SKIP（反向代理会把真实产品藏在后面，按产品跳过就是漏报）；等指纹库能覆盖「反代后的真实产品」再考虑接线。

## CHANGE LOG

### 0.3.3 2026-11-01

- 白名单外的 `risk_class` 不再静默跳过：启动阶段打一条 WARN，报总数、按标记值分组计数与示例文件名。
  背景：`plugins_corpus/supplement/` 下 5 个手工补的插件自创了 `intrusive` / `param-oob` 标记，
  引擎只认 `read_only`/`risky`/`excluded`，不认识的直接不加载——连 `--include-risky` 也进不去，
  日志里也看不出来。现在不加载的行为不变（fail-safe），但“没加载什么”是可见的。
- 修正 `risk_class` 取值解析：说明文字紧跟在标记后（如 `param-oob（需 OOB）`）会把括号内容混进标记值，
  中英文括号都拦到值为止。

### 0.3.2 2026-10-31

- 日志改为**按天滚动**（`when='midnight', interval=1`，保留 53 天），原默认是 7 天一次——客户现场一个文件横跨一周，按天排查切不开。
- 日志行格式改为 `[I 2026-10-25 20:50:48]: msg`：级别首字母 + 秒级时间戳，去掉毫秒与 `%6d|%6d|no:%3d|` 这类进程/线程/行号噪声。原格式 `2026-10-25 20:58:48,166 [INF]:` 既长又难按秒对齐。

### 0.3.1 2026-10-31

验证口径：`pytest` 624 条全套连续两遍全绿（含端到端子进程用例）。变异验证：探测器判据 7 项已脚本化在 `tests/_mutate_detectors.py`（退回缺陷形态 → 用例必红）；引擎修复点（`-t/-m` 累加、单标签主机名、预算裁剪、单任务异常）由 2026-10-31 独立审计逐条注入同形态缺陷验证，全部被对应用例抓住。

- **漏报红线级修复**：
  - 重复 `-t` / `-m` 被 argparse 静默覆盖（`-t A -t B` 只扫 B）→ `action='append'`；
  - 单标签主机名（`localhost` / 容器名 / 内网短名）解析失败，静默扫 0 个目标 → 合法目标；
  - telnet / postgres / mssql 三处弱判据会把非目标服务判成 high 置信度协议，使该端口上**全部 http 插件被 SKIP** → 收紧到协议强制字段；
  - 一个子进程任务异常会终止结果收集生成器，已收结果全丢、结果文件一个不写 → 单任务降级为 WARN 行（仍落盘、可审计）；
- **引擎正确性**：
  - 域名目标的「域名」与「解析后 IP」被当作两个目标重复派发（重复请求 + 重复结果行）；
  - `-dps` 模式下对未知端口（port=0）做服务识别，产出无意义结论并误导操作者；
  - 纯 SKIP 场景不落主结果文件（下游按固定文件名取证据会拿不到）；
  - 指纹探测预算只在「探测器之间」检查，最后一个探测器花满超时（实测超预算 0.52s），且 L3 阶段此前没有预算检查 → 逐次 I/O 超时裁剪为 `min(原超时, 剩余预算)`，溢出降到 ~2ms；
  - `-p` help 文案写「默认 5 进程」而实际 8。
- **指纹判据**：删除 Elasticsearch 协议探测器（ORDER 排在 http 之后且命中即 break，**永远跑不到**，是死代码；ES 本质是 HTTP 产品，改由 L3 承接）；删除 banner 的 MySQL 死签名（要求版本出现在偏移 0，对真实握手永不成立）；移除泛微对通用 `/login/login.jsp` 的认领；产品证据剔除 404 路径回显。
- **测试体系**：新增 L3 产品指纹、引擎韧性、目标解析回归用例；修正 3 条「把缺陷当期望」的用例；`http_client` / `urlutil` / `plugin` 三个 I/O 模块行覆盖 99/98/77% → 100%。

### 0.3.0 2026/10/30

- 三层服务识别 + 指纹门控（`requires` 语义，端口门控废除）；
- 引擎接入 `plugins_corpus/`（2000+ 证据型插件，按 `risk_class` 分档，`--include-risky` 开启 risky）；
- UDP 暴露面识别（53/161/623，`open|filtered` 语义）；
- 四态输出（VULN/SAFE/WARN/SKIP）取代原「检出/未检出」；
- 修复：慢速 TLS 误判漏报、产品门控正文误触发、RootURL 丢端口、`@TIMEOUT` 注解解析、regex AND 语义、`Info.ports` 死字段、`.cache` 缺失崩溃、结果文件互覆盖；
- 删除 DNS 反射功能（v0.2.4 已移除，本版清档）。

### 0.2.4 2024/07/29

- 增加端口扫描，优化执行逻辑；
- 删除 DNSLOG 功能。
