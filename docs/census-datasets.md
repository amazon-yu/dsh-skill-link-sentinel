# 普查数据集：一个 manifest 一个分母

`survey-r1/results/` 目录里混存了多轮普查的逐仓 JSON。直接用目录跑聚合会把不同批次
加到一个分母下（实测混跑 492 scanned），**混跑数不是发布数**。发布口径的唯一做法：
每次导出都带 `--manifest`，结果只统计该 manifest 声明的仓库。

```bash
python skills/dsh-skill-link-sentinel/scripts/export_census.py \
  --results D:/workspace/survey-r1/results \
  --manifest D:/workspace/survey-r1/manifest.jsonl --md
```

## 各数据集（2026-12-08 实测，工具 commit 51980e6 之后）

| 数据集 | manifest | 声明 | 解析 | 缺 | clean | egress | monetised | unresolved | undeclared-egress |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| R1 首轮 | `manifest.jsonl` | 149 | 148 | 1 | 60 | 8 | 0 | 80 | **9** |
| R4 扩样 | `manifest-r4.jsonl` | 338 | 290 | 48 | 78 | 22 | 26 | 164 | 24 |
| A 批 | `manifest-a.jsonl` | 62 | 55 | 7 | 14 | 5 | 4 | 32 | 5 |
| A2 批 | `manifest-a2.jsonl` | 17 | 11 | 6 | 1 | 2 | 0 | 8 | 2 |

- 「缺」= manifest 声明但目录里没有可用结果（仓已删除、克隆失败、只跑了 tree 视图等）。
- 「undeclared-egress」取自 `egress_verdict` 维度，与 overall `verdict` 不同维度；
  README 的静态候选 **9/148** 用的是这一列；复核后对外口径是「需补披露 1/148、坐实未披露 0」（见 README 九仓复核表）。
- A2 的 `mzhz666/dsh-plugin-lingxi` 与 A 批重名（不同运行各留一份结果），
  两个数据集各自计数，不做跨集去重。
- R4/A 批次是扩样样本，**不与 R1 合并报数**；要合并必须先重算分母并在文中同时给出
  各集数字。

## 混跑是什么样（反面示例，勿引用）

不带 `--manifest` 直接对 `results/` 导出：scanned 492 / published 491 / held 1，
`undeclared-egress` 35。这个数横跨 148+290+55+11 四个样本，既不是任何单一分母，
也不对应任何一次普查，只能作为程序自检，不能进 README、issue 或对外话术。
