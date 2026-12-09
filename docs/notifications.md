# 仓主通知记录

公开普查与人工复核的仓主通知台账，源数据为 [notifications.json](notifications.json)，普查明细见 [census-and-benchmarks.md](census-and-benchmarks.md)。

<!-- notifications:start -->
## 仓主通知状态

扫描命中经人工复核后，坐实或披露粒度类结论先开 issue 通知仓主，
默认 7 天窗口；窗口内逐仓处理，沉默不扣押其他仓的发布。
事件日志 append-only：撤回也留记录（带原因），证据只认 issue/PR 链接、
邮件 Message-ID、commit SHA 三种。日志：`docs/notifications.json`，
本表由 `scripts/render_notifications.py` 渲染。

| 仓库 | 结论类型 | 状态 | 证据 | 通知时间 | 窗口至 |
| --- | --- | --- | --- | --- | --- |
| GeekRicardo/claude-in-dsh | disclosure-granularity | 窗口中 | [issue](https://github.com/GeekRicardo/claude-in-dsh/issues/1) | 2026-12-07 | 2026-12-14 |

<!-- notifications:end -->
