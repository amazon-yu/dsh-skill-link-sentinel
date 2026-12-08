# property_tests/ — 属性测试护栏（R6）

对 `skills/dsh-skill-link-sentinel` 的 hypothesis 属性测试。无 pytest 依赖，裸 runner。

## 运行

```
D:/Python314/python.exe property_tests/main.py           # 全部
D:/Python314/python.exe property_tests/main.py sink      # 前缀过滤
D:/Python314/python.exe property_tests/main.py unicode
D:/Python314/python.exe property_tests/main.py codeblock
```

退出码：全绿 0，否则 1。`REJECT` = hypothesis 找到反例；`ERROR` = 断言失败（含预期红）。

## 现状（2026-12-08，FIX-B1/B2/B3 合入后）

**15/15 全绿，0 rejected，0 errored。**

历史红账（均已翻绿，留档）：
- FIX-B1/B2 合入前 3 条预期红：kind-counters-complete（FIX-B1 规格）、
  extract-wide-normalize、strike-set-stripped（FIX-B2 规格）→ bfdd00b 翻绿。
- FIX-B3 合入前 seen-dedup-does-not-swallow-exec 为红（extract.py seen
  去重跨块吞 exec 信号的反例规格）→ 本轮修复翻绿。
- 无 lang 围栏（""）按豆包 R6-A 裁定归 EXEC 族（设计内保守判定），
  曾因测试预期错标 inert 而误红——改预期不改代码。

## 文件

- `harness.py` — SKILL_DIR 路径注入、`Property(name, fn)`、`collect(module)`
- `main.py` — runner（前缀过滤、汇总、退出码）
- `test_sink.py` — 6 条：canonical-sample-hits-rule / samples-rule-exclusive / sink-alone-not-convicted / pairing-within-window / pairing-beyond-window-fails / kind-counters-complete
- `test_unicode.py` — 3 条：extract-wide-normalize / pipeline-never-demotes / strike-set-stripped
- `test_codeblock.py` — 6 条：exec-context-escalates / inert-context-never-exec / bash-far-url-is-mention / accounting-exact（逐块唯一 URL，因同层去重语义）/ seen-dedup-does-not-swallow-exec（FIX-B3 规格）/ same-tier-repeats-still-dedup

## FIX-B3 语义（extract.py emit）

去重键 = `(url, exec_kind, in_code)` 三元组：同层重复照旧坍缩；
prose（None, False）、惰性 fence（None, True）、exec fence（"exec", True）
各持独立键。漏报优先于过报——同 URL 先 mention 后 exec 必须保住
exec 信号（返佣链藏在惰性块后面的逃逸路径已封）。accounting-exact
性质因此改用逐块唯一 URL，「恰好计一次」断言在去重语义下才精确。

## 设计约定

- P-Sink 断言 finding/rule 对而非 verdict：websocket (wss://) 因 `_REMOTE_HOST` 只认 https?:// 而降级 unknown-incomplete，属设计内（test_sink.py 头注）。
- P-Unicode 的 `_normalize` 是**实现剥离集的诚实超集**——属性要求判定不变，测试规范化必须更宽；实现与测试规范化不一致处即反例。
- scheme 区插入零宽使 URL 整体提取不到（_URL_RE 前缀失配）——recall 性质，不在本类断言，见 invariant 清单 I11 第三档（待裁定）。
- P-Codeblock 的 `.example` host 不在扫描器排除集（排除集只盖 example.com/org/net/edu、localhost、*.test、*.invalid、*.localhost），裸 URL 在 prose 区会作为普通信号存活；本类钉的是 emit() 内先于一切 host 排除的 code-block 分层判定。
