# I1 披露一致性 lint（declaration lint）

> 定义来源：豆包 R9 裁定（可验收形式）。实现：`scanner/declaration_lint.py`。
> 零新正则：复用 `egress.py` 已编译的模式，`tests.py` 里 `t_i1_has_no_new_regex` 强制。

## 判定

对仓库 R：

- `C(R)` = egress sink 命中的 host 集合（完整 host 与 eTLD+1 双键归一）。
- `D(R)` = 声明面出现的 host 集合：SKILL.md 权威、README 次级；只认 host 字面与闭集别名（`ALIASES`，每条带正样本）。

四态穷尽互斥，优先级 RED > YELLOW > GREY > GREEN：

| 状态 | 条件 | 含义 |
| --- | --- | --- |
| RED | ∃ s∈C(R)，非排除类，host(s) ∉ D(R) | 代码有外发、文档没点名 → 失败 |
| YELLOW | ∃ h∈D(R)（出现在带出站动词/网络章节的声明句中），h ∉ C(R) | 陈旧或夸大声明 → 只报不红 |
| GREY | 命中仅来自 fixtures/、testdata/、examples/、samples/、demo/、bench/、测试文件 | 人工队列，不进红绿 |
| GREEN | 其余 | 通过 |

## 排除类（不是外发目标）

- 回环：127.0.0.1、localhost、0.0.0.0、::1。
- 占位域：RFC 2606/6761（example.com/org/net、*.test、*.invalid、*.example）。
- 命名空间常量：www.w3.org、schemas.xmlsoap.org、json-schema.org、ns.adobe.com、purl.org、xmlns.com、ogp.me。

## 分层口径

- **artifact**（vendored/vendor/third_party/node_modules/dist/build/out）：不参与判定。构建产物是其源码的副本，计入会把同一命中报两次，也会让 vendored 依赖替仓库说话。
- **grey**（fixtures/testdata/examples/samples/demo/bench/测试文件）：命中只来自这些路径 → GREY，交人工。
- 声明句判定只取「带出站动词」或「网络/隐私/数据章节」下的单位；markdown 链接目标（`](...)`）与行内代码（`` `...` ``）在取 host 前剥离，避免链接和 API 标识被当成声明。

## 验收（四条，豆包 R9）

1. **金标回放**：`scripts/gold_replay.py --clones <survey-r1/clones>` → 9/9 与人工复核一致（8 GREEN、1 RED）。
2. **注入语料**：`tests.py::t_i1_family_red_fixtures` —— js/py/sh/go 四族各一个「代码有、文档无」合成仓，必须全 RED（与 `t_every_sink_has_a_positive_sample` 同构）。
3. **双向漂移**：`tests.py::t_i1_doc_drift_changes_verdict` —— 代码不动只改文档：无 host→RED、点名→GREEN、多声明一个→YELLOW。
4. **零新正则**：`tests.py::t_i1_has_no_new_regex` —— I1 模块出现 `re.compile` 或 `import re` 即红。

复跑：

```
D:/Python314/python.exe tests.py
D:/Python314/python.exe scripts/gold_replay.py --clones D:/workspace/survey-r1/clones
```

## 边界

- I1 只在自家 CI 红。对 148 仓只出报告，不做门禁：静态命中精确率 1/9，拿它当闸门等于用噪声骚扰作者。
- KPI 是误报为零，不是抓到多少。
- 别名表是闭集，新增别名必须同时加正样本，否则 `t_i1_alias_closed_set_with_samples` 失败。
