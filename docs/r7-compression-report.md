# R7 执行报告：等价压缩 / 规范化战报

日期：2026-12-08。依据豆包 R7 裁定 3：删半目标不可达（证明见 README「性能与删减」），
本轮只做裁定允许的两件事——通知渲染的表现层压缩（①），普查聚合的单一 canonical
输出（②）；普查脚本（③）按裁定**禁碰**，只允许逐字节等价重构。

## ① 通知渲染 `scripts/render_notifications.py`

| 项 | 值 |
| --- | --- |
| 行数 | 202 → 181（-21，-10.4%） |
| 逐字节等价 | 真实日志在固定时刻（`now=2026-12-07T13:00:00Z`）渲染结果与改前**完全一致** |
| README 同步 | `render_notifications.py --check` → `notifications table in sync`，退出 0 |
| 测试 | `t77`（原行为）+ `t77b`（窗口天数与撤回原因）+ 属性 `P-Window-Header`/`P-Status-Cell` |

**分账**（R8 裁定要求，不得混计）：-21 行属于**等价压缩**，计入删减战果；下面两处
bugfix 属于**契约内修正**（实现写错了，约定没变），**不计入删减战果**，用属性测试钉住：

1. 表格抬头里的「默认 7 天窗口」原先是硬编码 `{7}`，日志 `window_days` 改了表也照写 7。
   → `P-Window-Header`：任意 `window_days`，抬头数字必须等于日志值。
2. 撤回原因原先拼在行尾闭合管道符**之外**；原因里带 `|` 或换行时直接产出畸形行
   （实测：`a|b` 多开一格，`x\ny` 把表格断成两行）。现在 `_cell()` 转义 `|`、折叠换行。
   → `P-Status-Cell`：任意备注文本，行仍是一行 6 格、原因留在状态格内。
   这条属性先红后绿：加属性时复现了两种畸形，修完 `21/21` 通过。

## ② 普查聚合 `scripts/export_census.py`

这不是一次压缩，是一次**规范化**，先说清楚：

| 项 | 值 |
| --- | --- |
| 行数 | 234 → 271（+37：`--md` 视图 28 行 + 参数 3 行 + 文档 8 行） |
| JSON 等价 | R1 数据集（`--manifest manifest.jsonl`，148 解析）除 `generated_at` 外与改前**完全相同**（148 scanned / 148 published / 0 held） |
| 新增视图 | `--md`：从**同一个 aggregate dict** 派生的人类表，不另建聚合路径 |
| 新增作用域 | `--manifest`：把统计锁到一个数据集，混存目录不再可能被当成一个分母 |
| 测试 | `t92`（表视图与聚合数字一致）+ `t93`（两处窗口计算实现落在同一时刻） |

**数据集口径**（R8 裁定要求）：`survey-r1/results/` 混存多轮批次，直接对目录导出会得到
492 之类的混跑数——已实测并列在 [census-datasets.md](census-datasets.md) 作反面示例。
发布一律带 `--manifest`：R1 149 声明/148 解析、R4 338/290、A 62/55、A2 17/11，
各集数字互不合并；README 的静态候选 9/148 是 R1 分母，复核后对外口径为
「需补披露 1/148（0.7%）、坐实未披露 0、静态命中精确率 1/9」（README 九仓复核表）。

规范化内容：声明 `export_census.py` 为唯一发布口径（一份 JSON + 一张表），并在 README
写明 `survey.py` 的 `summary.json/summary.md` 是单次运行诊断、会被覆盖、不得引用。
已知欠账：通知窗口计算在 `export_census._window_ends` 与
`render_notifications.repo_states` 各有一份实现——`t93` 钉住二者对同一事件必须给出
同一窗口终点，作为一致性约束而不是合并（合并需要新共享模块，净增代码）。

## I8 结构闭合：sink 表由代码派生

R8 裁定把 I8 从「文档对上这一次」升级为「下次漂移必须报错」。落地方式：

- `scanner/egress.py` 的 `_SINKS` 是唯一事实源，`SINK_FAMILIES` 给每条 sink 挂族标签
  （js/py/sh/go 四族，18 条；`sink_rows()` 在缺标签或多标签时直接 raise）。
- `render_sink_table()` 生成 SKILL.md 里的 `<!-- SINKS:BEGIN … -->` 块；
  `tests.py::t_doc_sink_table_matches_code` 做**双向**比对（整块相等，多一条少一条都红）。
- `tests.py::t_every_sink_has_a_positive_sample` 给 18 条各钉一条正样本，命中 sink 名必须一致。
- `tests.py` 在 CI（`.github/workflows/ci.yml`）三个 OS 上跑；属性套件同样进 CI。
- 口误修正：`_SINKS` 实测 **18** 条，此前对外写 19 的地方以此为准。

## ③ 普查脚本

`scripts/survey.py` 未改动。裁定：它是独占轴本体、闸门②③的命根，只能逐字节等价重构，
不得列进砍候选。

## 不可达证明

业务代码 4,981 → 2,228（删 2,753）；死代码 0、完全重复 2 行；非纯逻辑共 1,468 行，
全删仍剩 3,513 行纯逻辑，距目标差 1,285 行——只能砍检测引擎/不变量/属性测试，
与「不破坏功能」互斥。目标冲突的处置权在下令者，执行者不自砍。全文见 README。

## 复跑

```bash
python tests.py                                   # 122/122
python property_tests/main.py                     # 21/21
python skills/dsh-skill-link-sentinel/scripts/render_notifications.py --check
python skills/dsh-skill-link-sentinel/scripts/export_census.py \
  --results D:/workspace/survey-r1/results \
  --manifest D:/workspace/survey-r1/manifest.jsonl --md
```
