# I1 披露一致性 lint（declaration lint）

> 定义来源：豆包 R9 裁定 + R10 分层裁定。实现：`scanner/declaration_lint.py`。
> 零新正则：复用 `egress.py` 已编译的模式，`tests.py::t_i1_has_no_new_regex` 强制。
> sink 主机归属复用 `egress.sink_sites()`（与 `scan_egress` 同一张 `_SINKS` 表、同一套 `_host_near` 归属），不另起一套匹配。

## 判定

对仓库 R：

- `C(R)` = egress sink 命中的 host 集合（完整 host 与 eTLD+1 双键归一），只取源码层。
- `D(R)` = 声明面出现的 host 集合：SKILL.md 权威、README 次级；只认 host 字面与闭集别名（`ALIASES`，每条带正样本）。

五态穷尽互斥，优先级 RED > YELLOW > GREY > FP > GREEN：

| 状态 | 条件 | 含义 |
| --- | --- | --- |
| RED | ∃ s∈C(R)，非排除类，host(s) ∉ D(R) | 代码有外发、文档没点名 → 失败 |
| YELLOW | ∃ h∈D(R)（出现在带出站动词/网络章节的声明句中），h ∉ C(R) | 陈旧或夸大声明 → 只报不红 |
| GREY | 命中仅来自 fixtures/testdata/examples/samples/demo/bench/测试文件；或仅来自构建产物且该 host 的字符串在调用中可达 | 人工队列，**不是 clean**，与 unresolved 同族 |
| FP | 命中仅来自构建产物，且该 host 不在任何调用参数里（典型：React 的 `react.dev/errors/...` 错误文案） | 扫描器假阳性，既不算 clean 也不算脏 |
| GREEN | 其余 | 通过 |

**证据先行**：每个被判定 host 必须带一行 `file:line`（RED 还带缺失 host，YELLOW 还带声明位置），没有证据行就不许出 verdict。金标回放因此取消「9/9 pass」断言，改为逐仓打印 verdict + evidence + 分布。

## 分层（R10）

- **source**：判定对象。
- **dependency**（`node_modules/`、`vendor/`、`vendored/`、`third_party/`、`third-party/`）：不判定，但 `render_dependency_section()` 始终输出独立小节（空集也打表）。依赖替它自己的作者说话，不替本仓库说话。
- **artifact**（`dist/`、`build/`、`out/`）：构建产物是源码副本。先与源码命中去重；dist-only 的命中按 `payload_reachable()` 检查字符串是否真在调用参数里——可达进 GREY 人工队列，不可达进 FP。
- **grey**（fixtures/testdata/examples/samples/demo/bench/测试文件）：只来自这些路径 → GREY。

`payload_reachable()` 是纯文本检查：host 出现位置前 200 字符内找最近 call token（`fetch(`、`axios`、`requests.`、`urlopen(`、`Invoke-WebRequest` 等闭集），且 token 到 host 之间 `(` 未闭合。词表与 sink 表同一套词汇，不引入新正则。

## 排除类（排除的是上下文，不是域名）

- 回环：127.0.0.1、localhost、0.0.0.0、::1（按域名类排除；`127.0.0.1.evil.com` 不在集合内，照判 RED）。
- 占位域：RFC 2606/6761（example.com/org/net、*.test、*.invalid、*.example）（按域名类排除）。
- 命名空间常量：www.w3.org、schemas.xmlsoap.org、json-schema.org、ns.adobe.com、purl.org、xmlns.com、ogp.me —— **只在非调用上下文排除**。`const NS = "http://www.w3.org/2001/XMLSchema"` 不算外发；`fetch("https://www.w3.org/...")` 照判 RED（`t_i1_exclusions_are_context_not_domain`）。

## 验收（R9 四条 + R10 三条）

1. **金标回放**：`scripts/gold_replay.py --clones <survey-r1/clones>` → 9 仓逐仓打印 verdict/evidence/分布。R10 真实分布：**GREEN 7、RED 1（api.anthropic.com @ lib/index.js:3989）、FP 1（react.dev @ dist 无调用点）**。允许结果不是 9/9。
2. **注入语料**：`t_i1_family_red_fixtures` —— js/py/sh/go 四族「代码有、文档无」合成仓，全 RED。
3. **双向漂移**：`t_i1_doc_drift_changes_verdict` —— 只改文档：无 host→RED、点名→GREEN、多声明→YELLOW。
4. **零新正则**：`t_i1_has_no_new_regex`。
5. **分层反向夹具**（R10）：`t_i1_artifact_only_reachability`（dist 可达→GREY、不可达→FP）、`t_i1_host_dedup_across_src_and_dist`（src+dist 同 host 只判一次）、`t_i1_dependency_section_always_prints`（依赖不判定但空集也打表）。
6. **排除反例**（R10）：`t_i1_exclusions_are_context_not_domain`（真实请求 w3.org 判 RED；回环/占位域的仿冒域名判 RED）。

复跑：

```
D:/Python314/python.exe tests.py
D:/Python314/python.exe scripts/gold_replay.py --clones D:/workspace/survey-r1/clones
```

## 边界

- **I1 的命中率不是普查率**。I1 查的是「声明与代码一致」，148 仓里 9 仓静态命中是人审对象，不是 9/148 的生态结论；两者分母不同，不得互为换算。
- I1 只在自家 CI 红。对 148 仓只出报告，不做门禁：静态命中精确率 1/9，拿它当闸门等于用噪声骚扰作者。
- KPI 是误报为零，不是抓到多少。FP/GREY 永远不进 clean 统计。
- 别名表是闭集，新增别名必须同时加正样本，否则 `t_i1_alias_closed_set_with_samples` 失败。
