# property_tests/ — 属性测试护栏（R6）

对 `skills/dsh-skill-link-sentinel` 的 hypothesis 属性测试。无 pytest 依赖，裸 runner。

## 运行

```
D:/Python314/python.exe property_tests/main.py           # 全部
D:/Python314/python.exe property_tests/main.py sink      # 前缀过滤
D:/Python314/python.exe property_tests/main.py unicode
```

退出码：全绿 0，否则 1。`REJECT` = hypothesis 找到反例；`ERROR` = 断言失败（含预期红）。

## 现状（2026-12-08）

6/9 绿，3 条**预期红**——它们是被修复 bug 的机器可检验规格，修复落地即翻绿：

| 红的性质 | 对应 bug | 规格 |
| --- | --- | --- |
| P-Sink.kind-counters-complete | FIX-B1：egress.py by_kind 构建后未赋给 det.findings_by_kind，report 恒渲染 {} | `metrics.findings_by_kind == Counter(f.kind for f in findings)` |
| P-Unicode.extract-wide-normalize | FIX-B2：_ZW_RE 不含 U+202A–E / U+00AD，混淆 host 携带控制符 | 宽规范化后与裸 URL 一致 |
| P-Unicode.strike-set-stripped | 同 FIX-B2 | strike 字符不得进入 host |

## 文件

- `harness.py` — SKILL_DIR 路径注入、`Property(name, fn)`、`collect(module)`
- `main.py` — runner（前缀过滤、汇总、退出码）
- `test_sink.py` — 6 条：canonical-sample-hits-rule / samples-rule-exclusive / sink-alone-not-convicted / pairing-within-window / pairing-beyond-window-fails / kind-counters-complete
- `test_unicode.py` — 3 条：extract-wide-normalize / pipeline-never-demotes / strike-set-stripped

## 设计约定

- P-Sink 断言 finding/rule 对而非 verdict：websocket (wss://) 因 `_REMOTE_HOST` 只认 https?:// 而降级 unknown-incomplete，属设计内（test_sink.py 头注）。
- P-Unicode 的 `_normalize` 是**实现剥离集的诚实超集**——属性要求判定不变，测试规范化必须更宽；实现与测试规范化不一致处即反例。
- scheme 区插入零宽使 URL 整体提取不到（_URL_RE 前缀失配）——recall 性质，不在本类断言，见 invariant 清单 I11 第三档（待裁定）。
