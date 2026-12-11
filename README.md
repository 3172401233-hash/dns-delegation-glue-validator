# DNS Delegation Glue Validator

纯 Python 标准库实现的 **DNS 父区委派、NS/glue 完整代次、地址复用与递归收敛验证器**。它在进程内确定性复现“父区 NS、child zone A/AAAA glue、权威服务器地址同时切换”的事故，并提供安全解析器、原子更新器、独立审计器、朴素故障对照、100,000 查询 SLO 负载和真实条目/字节上限压力测试。

项目不发送真实 DNS 报文、不监听端口、不连接网络，也不依赖第三方包；所有耗时都是场景携带的整数逻辑毫秒。开发验证环境为 Python 3.14，代码按任务约定保持 Python 3.8+ 标准库与 `unittest` 兼容。

## 一分钟运行

```bash
# 编译、29 个 unittest、17 项验收门禁、100,000 查询 SLO 和内存压力
./run_checks.sh

# 只运行单元测试
python3 -m unittest discover -s tests -p 'test_*.py' -v

# 完整验收并写入 artifacts/
python3 run_validator.py acceptance

# 快速验收（5,000 查询，约 2 秒）
python3 run_validator.py acceptance --quick

# 单独运行四类状态的条目/字节上限压力
python3 run_validator.py pressure --output artifacts/memory-pressure-report.json

# 查看故意不安全的朴素对照解析器复现的四类病理
python3 run_validator.py naive
```

最近一次 `./run_checks.sh` 结果：

- `29/29` 个 `unittest` 通过。
- 完整验收 `17/17` 个门禁通过，总体 `ok=true`、独立审计违规 `0`。
- Canonical 切换在逻辑时间 `t=1000ms` 提交 G2，24 个安全解析器最慢在 `t=1080ms` 完成验证，最大收敛耗时 `80ms`，远低于 `4000ms` 上限。
- 100,000 个确定性负载查询最终成功 `100,000`，失败 `0`，成功率 `1.0`（门禁阈值 `0.9999`）；错误代次/跨租户答案 `0`。
- 注入 26 次确定性传输故障后，重试或备用 NS 使全部查询最终成功。
- 朴素对照稳定复现 `NAIVE_STALE_NS_GLUE_SPLIT`、`NAIVE_REVOKED_AUTHORITY`、`NAIVE_DELEGATION_LOOP`、`NAIVE_CROSS_TENANT_ENDING`。
- 8 个内存上限用例全部复现硬拒绝；24 个解析器的 NS、glue、委派链和等待查询容器均未超过条目/字节上限，运行结束后 pending 全部清空。

完整报告位于 `artifacts/dns-delegation-glue-report.json`，摘要位于 `artifacts/acceptance-summary.json`，事件轨迹位于 `artifacts/dns-delegation-glue-trace.jsonl`，压力报告位于 `artifacts/memory-pressure-report.json`。

## 题面事故到安全机制

| 题面现象/强制要求 | 本项目的建模与强制机制 | 验证证据 |
| --- | --- | --- |
| 新 NS 集合与旧 glue 被混合缓存 | `NSRRSet.generation_id` 与每个 `GlueSet.generation_id` 必须一致；装配完整委派时任一 glue 缺失或代次分裂即拒绝缓存视图并回父区刷新 | `test_new_ns_set_with_old_glue_is_refreshed_without_using_old_glue`；注入在 `1200ms` 的分裂缓存后未访问旧 `192.0.2.10` |
| 解析器继续使用已撤销服务器 | 更新提交后旧服务器状态变为 `revoked/healthy=false`；响应校验检查服务器状态、响应 zone 代次和租户；旧应答进入拒绝与隔离路径 | `test_revoked_authority_response_is_rejected_and_g2_recovered`；结果含 `SERVER_REVOKED`，重试后得到 G2 |
| 新主机复用旧地址并返回旧 zone 数据 | `Network` 维护带有效区间的 `AddressLease`；`192.0.2.10` 在 `1400ms` 释放、`1500ms` 租给另一租户 `globex`，该主机保留 `shop.example.com` 的 G1 陈旧视图 | 攻击响应同时触发 `RESPONSE_GENERATION_STALE`、`RESPONSE_TENANT_CROSS`、`ADDRESS_REUSE_MISMATCH` |
| 错误 glue 被新查询继续命中 | 坏地址写入带 TTL 的 `quarantine`，删除对应 glue；后续候选跳过隔离地址，刷新后写入完整 G2 | 首次坏地址命中 1 次；修复后 500 个新查询对该地址命中增量为 `0`，且 500/500 成功 |
| 更新失败导致循环或跨租户结尾 | `DelegationUpdateManager` 先校验完整 NS/glue、地址租约、服务器状态、租户和 zone 版本，再原子发布；失败事务不替换当前委派。朴素器保留无环检测/无代次校验路径，复现缺 glue 递归环和跨租户结尾 | G3 loop/cross 均为 `REJECTED_VALIDATION`；当前 zone 始终为 G2；`test_failed_g3_updates_keep_g2` |
| 必须收敛到唯一委派链 | 每次解析构建从根到目标 zone 的有序链，检测重复 zone、超深链和重复端点；成功链记录完整 `ResolutionHop` 与 G2 fingerprint | 24 个解析器均记录同一 G2 fingerprint；最大收敛 `80ms` |
| 4 秒收敛、成功率 ≥ 99.99% | 逻辑时钟、每跳 RTT、截止时间和重试预算；舰队时间线加 100k 固定种子负载；门禁直接读取报告指标 | `G05`、`G11`–`G13`；成功率 `1.0` |
| NS、glue、委派链、等待查询内存有真实上限 | `BoundedMap` 同时限制条目数和确定性记账字节；`BoundedCache` 有 TTL/LRU 淘汰；pending 为严格 `BoundedMap` | `test_foundation.py`、`test_memory_pressure_reproduces_caps`、`G15`–`G16` |
| 未受影响域名正常解析 | 保留独立的 `example.com`、`example.net`、`other.example.net` 委派链和权威数据；负载包含这些域名与大量唯一子域 | `test_unaffected_domains_keep_resolving`；100k 负载零错误 |

## Canonical 场景

目标 zone 为 `shop.example.com.`，属于租户 `acme`。另有不受切换影响的 `example.com.`、`example.net.` 和租户 `globex` 的 `other.example.net.`。

| 逻辑时间 | 事件 |
| ---: | --- |
| `0ms` | G1 完整委派生效：`ns-old-a/ns-old-b.shop.example.com.`，glue 为 `192.0.2.10/11` 与 `2001:db8:10::a/b`；权威 zone 版本 `shop-zone-v1`，`api` 返回 `203.0.113.10` / `2001:db8:20::10` |
| `1000ms` | G2 完整事务提交：NS 变为 `ns-new-a/ns-new-b`，A/AAAA glue 变为 `198.51.100.50/51` 与 `2001:db8:30::50/51`；新权威返回 `203.0.113.50` / `2001:db8:40::50` |
| `1100ms` | G1 权威服务器被撤销并标记不健康 |
| `1200ms` | 向 `safe-r00` 注入“新 NS 集合 + G1 glue”的分裂缓存；安全解析器立即检测代次分裂并刷新 G2 |
| `1400ms` | 释放旧地址租约 |
| `1500ms` | `192.0.2.10` 被租户 `globex` 的 `other-tenant-auth-a` 复用；该主机仍携带陈旧 `shop-zone-v1` 数据。向 `safe-r01` 注入同代次但错误的 glue，验证拒绝、隔离和修复后 500 次查询 |
| `3000/3100ms` | 尝试 G3-loop（缺少 in-bailiwick glue，会递归回到同一 zone）和 G3-cross（glue 指向跨租户复用地址）；安全更新器均拒绝，当前完整委派保持 G2 |
| `6000ms` 起 | 运行 100,000 查询确定性 SLO 负载，覆盖目标 A/AAAA、普通域名、未受影响域名和大量唯一子域 |

## 核心不变量

1. **一个 zone 委派只有一个完整代次**：`DelegationGeneration` 同时包含单调 `generation`、`generation_id`、租户、NS RRset、每个 NS 的 A/AAAA `GlueSet`、权威 zone generation 和 fingerprint。
2. **发布是原子交换**：更新管理器先执行结构、地址租约、服务器状态、租户和 zone 版本校验；只有通过后才调用拓扑发布。模拟父区发布失败时不发生当前指针切换。
3. **缓存不能拼接代次**：NS 缓存和 glue 缓存分开记账，但读取时必须按同一 `generation_id` 装配；不完整或分裂的缓存不会用于发查询。
4. **响应必须通过委派上下文校验**：响应 zone、zone generation、tenant、权威服务器、地址租约和服务器状态全部匹配；陈旧或跨租户应答绝不作为成功答案。
5. **坏 glue 有隔离和修复闭环**：拒绝坏响应后删除该 glue、写入 quarantine，并触发父区刷新；后续查询跳过隔离地址。
6. **链有界且无环**：显式 zone 链、重复 zone 检测、最大跳数、每查询尝试次数和 `4000ms` 逻辑截止时间。
7. **缓存不会长期固定错误**：安全解析器把委派/链 TTL 上限设为 `1000ms`，成功链记录 topology revision；代次变更或校验失败会使相关 zone 缓存失效。
8. **所有主要状态有硬上限**：条目数和字节数同时受限；缓存可 TTL/LRU 淘汰，严格 Map 超限抛出 `CapacityExceeded` 并计入拒绝数。

## 内存上限

默认配置 `ResourceLimits`：

| 状态 | 条目上限 | 字节上限 | Full run 24 解析器最高峰值（条目/记账字节） |
| --- | ---: | ---: | ---: |
| `ns_records` | 4,096 | 262,144 | 6 / 6,155 |
| `glue_records` | 16,384 | 1,048,576 | 9 / 10,867 |
| `delegation_chains` | 4,096 | 524,288 | 49 / 524,187（字节上限触发 LRU 淘汰） |
| `pending_queries` | 512 | 131,072 | 1 / 389；运行结束为 0 |
| `glue_quarantine`（防御性附加） | 1,024 | 262,144 | 1 / 1,498 |

字节数是确定性的协议记账值（字符串 UTF-8 长度、dataclass 字段和嵌套结构递归估算），用于验证状态容量和背压逻辑；它不是进程 RSS 测量。`python3 run_validator.py pressure` 使用极小上限真实触发 4 类状态的条目溢出和 4 类单条字节溢出，并验证 200 条缓存写入后仍在限制内。

## Python API

```python
from dns_delegation_glue_validator import run_canonical, run_acceptance, run_memory_pressure

report = run_canonical(workload_queries=10_000, resolver_count=8)
assert report["ok"]
assert report["convergence"]["max_convergence_ms"] <= 4_000
assert report["workload"]["success_rate"] >= 0.9999
assert report["workload"]["wrong_answers"] == 0

acceptance = run_acceptance(
    output_path="artifacts/dns-delegation-glue-report.json",
    summary_path="artifacts/acceptance-summary.json",
    trace_path="artifacts/dns-delegation-glue-trace.jsonl",
    workload_queries=100_000,
)
assert acceptance["ok"]

pressure = run_memory_pressure()
assert pressure["cap_reproduction_ok"]
```

低层也可以直接构造场景和解析器：

```python
from dns_delegation_glue_validator.scenario import build_canonical_scenario
from dns_delegation_glue_validator.resolver import SafeResolver

scenario = build_canonical_scenario()
scenario.apply_cutover(1_000)
resolver = SafeResolver("my-resolver", scenario.topology)
result = resolver.resolve_name("api.shop.example.com.", "A", now_ms=1_000)
assert result.success
assert result.expected_value() == "203.0.113.50"
```

## 模块结构

```text
dns_delegation_glue_validator/
  names.py       # 域名规范化、最长 zone 匹配、IP 校验、稳定摘要
  bounded.py     # BoundedMap/BoundedCache、条目+字节硬上限、TTL/LRU
  model.py       # NS/glue/DelegationGeneration/Authority/Resolution/Pending
  topology.py    # 区域拓扑、地址复用租约、确定性传输和故障注入
  validation.py  # 完整代次、拓扑绑定和权威响应独立校验
  update.py      # 原子更新事务、校验、提交和失败回滚
  resolver.py    # SafeResolver：链遍历、代次围栏、隔离、重试、有界缓存
  naive.py       # 故意不安全的朴素解析器和四类事故复现
  scenario.py    # Canonical 场景、时间线导演和固定实体数据
  campaign.py    # 舰队时间线、攻击注入、500 次修复后打击、SLO 负载
  pressure.py    # 四类状态条目/字节上限压力
  verifier.py    # 独立 InvariantMonitor 审计
  engine.py      # 执行、17 项门禁、JSON 报告和 trace 落盘
  cli.py         # acceptance/run/pressure/naive 命令
tests/           # 29 个 unittest
run_validator.py # 根入口
run_checks.sh    # 编译 + 测试 + 完整验收 + 压力
```

## 真实 DNS 落地边界

该仓库验证协议顺序、代次围栏和容量口径，不替代真实 DNS 网络、TTL 传播、DNSSEC 验签或操作系统缓存。生产实现应在此基础上组合：

- 切换前把父区 NS/glue TTL 降到收敛预算内，并使用带单调 serial/版本的原子发布；
- NS RRset 与 glue additional section 作为同一个提交代次处理，缓存写入必须校验 generation/serial；
- 对 in-bailiwick NS 强制完整 glue，避免“解析 NS 又回到待委派 zone”的递归环；
- 对地址复用使用 SOA serial、zone generation、DNSSEC/签名链和租户/Owner 边界做响应认证，不能只凭 IP 路由；
- 坏 glue/坏权威进入短期隔离和负缓存，并主动刷新父区；
- 对 NS、glue、委派链、待决查询、重试队列和审计事件设置条目数与字节数上限及背压指标；
- 用真实 RTT、超时、TCP/UDP 重试、父区传播和解析器缓存 TTL 替换本项目的整数逻辑时钟，再做混沌压测。
