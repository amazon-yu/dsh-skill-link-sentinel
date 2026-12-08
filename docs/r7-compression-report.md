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
| 测试 | `t77`（原行为）+ `t77b`（新增：窗口天数与撤回原因） |

压缩点：`_validate` 合并证据判定、`repo_states` 用 `dict.update` 折叠分支、
`render_table` 单循环、`main` 参数与输出路径去重。

**两处声明的行为修正**（真实日志没有触发，故上面仍是逐字节等价；属 bugfix 不是压缩）：

1. 表格抬头里的「默认 7 天窗口」原先是硬编码 `{7}`，日志 `window_days` 改了表也照写 7。
   现在从日志取值；`window_days=10` 的合成用例渲染出「默认 10 天窗口」。
2. 撤回原因原先拼在行尾闭合管道符**之外**，产出畸形 Markdown 行。现在并入「状态」单元格：
   `已撤回（原因：…）`，行仍保持 6 列。

## ② 普查聚合 `scripts/export_census.py`

这不是一次压缩，是一次**规范化**，先说清楚：

| 项 | 值 |
| --- | --- |
| 行数 | 234 → 271（+37：`--md` 视图 28 行 + 参数 3 行 + 文档 8 行） |
| JSON 等价 | `survey-r1/results` + `docs/notifications.json` 实跑，除 `generated_at` 外**完全相同**（492 scanned / 491 published / 1 held） |
| 新增视图 | `--md`：从**同一个 aggregate dict** 派生的人类表，不另建聚合路径 |
| 测试 | `t79`（表视图与聚合数字一致）+ `t80`（两处窗口计算实现落在同一时刻） |

规范化内容：声明 `export_census.py` 为唯一发布口径（一份 JSON + 一张表），并在 README
写明 `survey.py` 的 `summary.json/summary.md` 是单次运行诊断、会被覆盖、不得引用。
已知欠账：通知窗口计算在 `export_census._window_ends` 与
`render_notifications.repo_states` 各有一份实现——`t80` 钉住二者对同一事件必须给出
同一窗口终点，作为一致性约束而不是合并（合并需要新共享模块，净增代码）。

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
python skills/dsh-skill-link-sentinel/scripts/render_notifications.py --check
python skills/dsh-skill-link-sentinel/scripts/export_census.py \
  --results D:/workspace/survey-r1/results --log docs/notifications.json --md
```
