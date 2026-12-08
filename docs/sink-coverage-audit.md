# 检测口径核对（I8）：18 条 sink 是否都在已声称的族内

日期：2026-12-08。目的：I8 要求「文档声称的必有条目+测试，文档没声称的不进命中口径」。
核对对象：`skills/dsh-skill-link-sentinel/scanner/egress.py` 的 `_SINKS` 表 vs
`SKILL.md` / `README.md` 对外声称的检测面。

## 方法

1. 从 `_SINKS` 直接枚举（不读文档、不手抄）：18 条。
2. 给每条 sink 挂族标签（`SINK_FAMILIES`，代码内唯一事实源）。
3. 与对外声称的四语言族（JS/TS、Python、shell、Go）比对，检查是否有「未声称却参与命中」的 sink。
4. 检查文档清单与代码是否双向一致（新增 `tests.py::t_doc_sink_table_matches_code`）。

## 结果

| 族 | 条数 | sinks |
| --- | --- | --- |
| JS/TS | 7 | `fetch` `sendBeacon` `axios` `xhr` `node-http` `websocket` `got` |
| Python | 7 | `py-requests` `py-httpx` `py-urlopen` `py-http-conn` `py-urllib3` `py-socket` `py-session` |
| shell | 3 | `curl` `wget` `ps-webrequest` |
| Go | 1 | `go-http` |

## 发现

1. **条数漂移：声称 19，实际 18。** 这是手写文档的典型漂移，不是有 sink 被静默删除。已改为由代码派生，文档不再手抄数字。
2. **`session.post` 的族归属写错位置。** 原文把它列在 JS/TS 族，但 sink 名是 `py-session`、正则 `\.session\.(?:post|put|patch)\s*\(`，命中的是 client session 属性（最常见为 Python `requests.Session`）。已归入 Python 族。
3. **没有族外 sink。** 18 条全部落在已声称的四族内，没有「文档没声称却参与命中」的条目。因此 9 仓静态候选的分母与口径**不需要重算**；但对外口径已按人工复核结果改为「需补披露 1/148（0.7%）、坐实未披露 0、静态命中精确率 1/9」（见 README 九仓复核表），6.1% 只作静态候选率使用。本次修的是文档与代码的一致性机制，不是普查数字。
4. **机制化收尾**：`_SINKS` 增条目未挂族会直接抛 `AssertionError`；`SKILL.md` 的完整表由 `render_sink_table()` 生成，`tests.py` 双向校验，CI 跑 `python tests.py` 即可拦截漂移。claim 单位是族，正文只列主干族。

## 复跑

```bash
python tests.py -v            # 含 t_doc_sink_table_matches_code
python -c "import sys; sys.path.insert(0,'skills/dsh-skill-link-sentinel'); from scanner import egress; print(egress.render_sink_table())"
```
