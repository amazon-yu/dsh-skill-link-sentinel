# dsh-skill-link-sentinel

[![CI](https://github.com/yumingxuan675-droid/dsh-skill-link-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/yumingxuan675-droid/dsh-skill-link-sentinel/actions/workflows/ci.yml)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-0%20(stdlib%20only)-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)

**简体中文** | [English](README.en.md)

审计一棵 `SKILL.md` 目录树，找出其中的**返佣 / 推广 / 联盟（affiliate、commission）链接**，输出可机器读取的 JSON 报告和进程退出码。

它回答两个问题：

1. **这个 skill 里的某个链接，会不会把读者带到作者的返佣口袋里去。**
2. **它会不会读你的文件发出去——以及它有没有告诉你。**（`--audit-egress`）

不是「有没有外链」，不是「有没有 UTM」。指令文件里出现 `?utm_source=` 很正常，那只是渠道统计；出现 `?aff_id=` 或 `amzn.to/xxxx` 才是钱。这个区别是本工具的全部意义。

第二问的标准是**披露，不是恶意**：代码连到 `api.github.com` 且 README 写明了，通过；连到同一个 host 但一个字不提，不通过。它核验的是「代码连的」与「仓库自己说的」是否一致——这是返佣归因与披露核验。**它不是恶意代码扫描器**：不检测 prompt injection、恶意代码、泄露密钥——那请用 [NVIDIA SkillSpector](https://github.com/NVIDIA/skillspector) 或同类安全扫描器。

---

## 与技能安全扫描器的分工

通用技能安全扫描这个赛道已有成熟工具：[NVIDIA SkillSpector](https://github.com/NVIDIA/skillspector)、SkillsGuard、SkillScan 等查恶意代码、提示注入与泄露密钥；DSH 官方市场做安装后的动态审计。本工具做的是另一层：

| 工具 | 查什么 |
| --- | --- |
| SkillSpector / SkillsGuard / SkillScan | 恶意代码、prompt injection、泄露的密钥 |
| `lychee` / `markdown-link-check` | 死链 / 链接存活性探测 |
| DSH 官方市场 | 安装后的动态行为审计 |
| **本工具** | **返佣归因（谁在赚你的钱）+ 披露核验（代码连的 host 是否在仓库自己的文字里点过名）** |

### 三条核心不变量

1. **tier 不能绕过矩阵降级**：L2 联盟短链主机（如 `amzn.to`）本身就能定罪；L3 形态学候选必须解析落点后才能定性；最终处置（`block`/`warn`/`note`/`suppress`）一律由 `scanner/rules.py` 的 `grade × severity` 矩阵决定。
2. **`report.py` 不许改 finding**：同一目录树离线两次运行必须逐字节一致，可直接作为审计证据存档，并由 `invariant_check.py` / `oracle.py` 自检。
3. **宁可退 `3`，也不假装看过**：文件不可读/超限、命中 2 万文件上限、`--resolve-shortlinks` 留下未解析短链、或外发审计遇到无法归因的 client 别名时一律退 `3`。

分工，不竞争：安全扫描器回答「有没有恶意」，本工具回答「钱流向谁、行为有没有被说出来」。两者可以先后跑在同一棵树上。这种互补是结构性的，值得说破：同一仓库完全可能同时得到本工具的 `declared` 和 SkillSpector 的 REJECT——**不矛盾**，因为两边问的问题不同——一个问 *who profits, and does it tell you*（返佣归因与披露核验），一个问 *is it malicious*（恶意代码与注入）。一个把返佣链接写得明明白白的仓库是「言行一致」，但依然可能是恶意的；反过来，一个无返佣的仓库也可能在偷偷外发。

---

## 两个典型场景

**场景一：装之前先过一眼（审计者视角）。** 你从市场上看到一个新 skill，装不装？克隆它的仓库，跑一遍：

```bash
python skills/dsh-skill-link-sentinel/scripts/run.py /path/to/that-skill --audit-egress --format text
```

30 秒内得到三件事：返佣链接在哪个文件哪一行、短链背后是谁的口袋、代码外发的 host 有没有在文档里说过。退出码非 0 就值得先问作者一句再装。这一步不联网（除非开 `--resolve-shortlinks`），不执行目标仓库的任何代码。

**场景二：作者自查与 CI 门禁（作者视角）。** 你自己写 skill，想让仓库「言行一致」经得起别人审计——最体面的做法是把审计挂进 CI，让披露问题在合入前暴露，而不是等别人发现了才补 README：

```yaml
# .github/workflows/audit.yml
- uses: yumingxuan675-droid/dsh-skill-link-sentinel@main
  with:
    path: ./skills
    audit-egress: 'true'
    fail-on: warn
```

仓库根自带零依赖 GitHub Composite Action（`action.yml`），会自动写入 Job Summary 并输出 `verdict` / `egress-verdict` / `exit-code`；也可直接用 `pip install . && dsh-skill-link-sentinel ./skills --audit-egress --summary` 运行。

`::warning::` 会直接出现在 GitHub Actions 的注解区（host 点了名但没写用途）；未声明外发与返佣链接让 job 变红。作者对照报告把 README 补齐——五态 verdict 里的 `declared-explicit` 就是「文档把代码的外发行为说完整了」的机器可验证状态。

两个场景用的是同一份报告、同一套退出码：审计者拿它当「装不装」的依据，作者拿它当「写没写全」的检查表。

## 普查首轮结果（2026-12-07）

> 口径版本：本节普查数字由扫描器 commit [9eae91f](https://github.com/yumingxuan675-droid/dsh-skill-link-sentinel/commit/9eae91f) 产出（五态 verdict、离线模式、未解析短链）。此后扫描器的行为修复见各 commit；数字不随扫描器演进静默重算，重跑须换节并标注新口径。

本工具在真实生态上跑过一轮普查：对 [awesome-dsh-plugin](https://github.com/yumingxuan675-droid/awesome-dsh-plugin) 名录收录的 149 个 DSH 插件仓库做全量浅克隆审计（1 仓已不存在，实扫 148 仓；离线模式，未解析短链）。

发布口径只有一个源：`scripts/export_census.py` 从逐仓 results 生成一份 JSON 聚合，`--md` 再从**同一个 dict** 派生人类可读表——两份输出不可能对不上。`survey.py` 的 `summary.json`/`summary.md` 是单次运行的诊断快照，每次跑都会被覆盖，不作为发布数字。

本节的 148 是 R1 首轮 manifest 的分母。`survey-r1/results/` 混存了后续扩样批次，直接对目录跑聚合会得到 492 之类的混跑数——**混跑数不是发布数**。每个数据集的分母与分布（R1 149 声明/148 解析、R4 338/290、A 62/55、A2 17/11）见 [docs/census-datasets.md](docs/census-datasets.md)；导出时必须带 `--manifest` 把统计锁到一个数据集。

- **静态候选（undeclared-egress）9 仓 / 实扫 148 仓（6.1%）**；逐仓人工复核后：**需补披露 1 仓，占 148 的 0.7%**；**坐实未披露 0**。静态命中精确率 1/9——人工复核是产品的一部分，不是补丁；不把 9→1 藏起来。9 仓均为静态命中：SKILL.md/README 检查面内零披露（无显式说明、无提及、无否定句），而代码含对外网络请求（host 字面量在源码可见）。**「静态命中」不等于「坐实」**——9 仓已全部人工复核，见下表。
- clean 60 仓（40.5%）、unresolved 80 仓（54.1%）——「未披露 / 干净 / 不可判定」三个 verdict 永远同框，本文档只引用带分母的完整分布。
- 80 个 unresolved 中 77 个来自外发审计的 unknown-incomplete：69 仓因结构性 finding 无端点字面量、3 仓因文件读取错误、5 仓两者叠加（重叠计数，1 仓带 client 别名 `alias_present` 标注）。主因是本工具对「端点不写在源码里」的形态不猜——这是工具边界，不是生态异常。

### 九仓人工复核结论（同日完成）

复核方法：对每仓命中行逐一在实际克隆上核对文件与行号，按三级定性——隐瞒外发（真未披露）/披露粒度问题（功能披露了但未点名 host）/误伤（占位域、回环、命名空间常量、vendored 产物、安全测试自造域）。逐仓证据文件:行见普查目录 review.md。

| 判定 | 仓数 | 说明 |
| --- | --- | --- |
| 隐瞒外发 | **0** | 无一例「真未披露外发」。静态候选 9 仓经人工复核：需补披露 1、误伤 8，坐实未披露 **0/148** |
| 披露粒度问题 | 1 | claude-in-dsh：usage 探针连官方 api.anthropic.com，README 披露了功能但未点名 host |
| 误伤 | 8 | 占位域/回环（6 仓）、XML 命名空间常量（2 仓）、安全测试自造域（3 仓）等，一仓可多因 |

敢公开误伤率的工具，比不敢的可靠：这 8 仓误伤对应的扫描器缺口（占位域/回环豁免、命名空间常量、BASE 变量回填、vendored 产物归级、测试脚本识别）已列入 Roadmap 改进项。

### I1 披露 lint：九仓回放的可复核分布

同一套 sink 表现在也用来核验「文档是否点名了代码要连的 host」（`scanner/declaration_lint.py`，定义见 [docs/declaration-lint.md](docs/declaration-lint.md)）。九仓回放输出的是逐仓 verdict + `file:line` 证据，不是「9/9 通过」：

| verdict | 仓数 | 说明 |
| --- | --- | --- |
| GREEN | 7 | 代码与文档一致（含占位域、命名空间常量等排除类） |
| RED | 1 | claude-in-dsh：`api.anthropic.com @ lib/index.js:3989`，功能披露了但没点名 host |
| FP | 1 | personal-memory：`react.dev` 只出现在构建产物的错误文案里，没有调用点 |

依赖目录（`node_modules/`、`vendor/` 等）不判定但始终单列一节；构建产物先与源码去重，dist-only 命中按字符串是否在调用参数里分流到 GREY（人工队列，不算 clean）或 FP（扫描器假阳性）。**I1 的命中率不是普查率**：I1 只管「声明与代码一致」，148 仓的分布只引用带分母的普查数字，两者不换算。

<!-- notifications:start -->
## 仓主通知状态

扫描命中经人工复核后，坐实或披露粒度类结论先开 issue 通知仓主，
默认 7 天窗口；窗口内逐仓处理，沉默不扣押其他仓的发布。
事件日志 append-only：撤回也留记录（带原因），证据只认 issue/PR 链接、
邮件 Message-ID、commit SHA 三种。日志：`docs/notifications.json`，
本表由 `skills/dsh-skill-link-sentinel/scripts/render_notifications.py` 渲染。

| 仓库 | 结论类型 | 状态 | 证据 | 通知时间 | 窗口至 |
| --- | --- | --- | --- | --- | --- |
| GeekRicardo/claude-in-dsh | disclosure-granularity | 窗口中 | [issue](https://github.com/GeekRicardo/claude-in-dsh/issues/1) | 2026-12-07 | 2026-12-14 |

<!-- notifications:end -->

---

## 它检测什么
| 证据 | 说明 | 结果 |
| --- | --- | --- |
| 强返佣参数 | `aff`、`aff_id`、`affiliate_id`、`partner_id`、`referral_code`、`subid`、`tag`、`linkcode`、`mkcid` … | Grade A / HIGH |
| L2 返佣短链主机 | `amzn.to`、`amzn.eu`、`rstyle.me`、`prf.hn`、`awin1.com`、`s.click.taobao.com`、`u.jd.com`、`s.click.aliexpress.com` … | Grade A / HIGH |
| 短链解析后的落地页 | 开启 `--resolve-shortlinks` 后，`bit.ly` → 落地 URL 上带强返佣参数 | 提升到 Grade A / HIGH |
| 形态学候选（L3） | 主机名含 `partner` / `affiliate` / `track` 词形，或 slug 形如 `abc123` | 未解析前不单独成案 |
| 上下文参数升级 | `ref` / `spm` / `from` / `partner` 等弱参数，配合强返佣参数或 L2 主机同现 | 升级为可成案证据 |
| 示例域名 / 占位符 | `example.com`、`your_id`、`YOUR_AFF_ID`、`{placeholder}` | 排除，只计数 |

**明确不做**：不检测普通外链，不把 UTM 当证据，不对未开启网络的短链做任何猜测。`utm_*`、`gclid`、`fbclid` 一类只进 metrics。外发审计（`--audit-egress`）只覆盖源码字面量里的 sink、监听器与默认开关，不做运行时抓包，也看不见混淆后的 host 与原生二进制。

## 为什么这样切分

三层参数表 + 三层主机表 + 三档证据等级，是为了让「弱信号」永远无法单独定罪：

- 参数名强度（`_COMMISSION_EXACT` / `_CONTEXT_EXACT` / `_ATTRIBUTION_PREFIX`）× 值证据（`_AFFILIATE_VALUE_PATTERNS`）= 单参数是否够格。
- 主机层级（L1 通用短链 / L2 返佣短链 / L3 形态学候选）只影响**严重度与置信度**。
- 处置（block / warn / note / suppress）一律由 `grade × severity` 矩阵决定（`scanner/rules.py` 的 `_MATRIX`）。

这条边界是硬的：**tier 不能绕过矩阵去降级真实发现**，否则就会出现「命中返佣短链但退出码为 0」的逃逸。

## 克隆即跑

只需要 Python 3.10+（无第三方依赖）。

```bash
git clone https://github.com/yumingxuan675-droid/dsh-skill-link-sentinel.git
cd dsh-skill-link-sentinel

# 默认人读输出：徽章 + 发现表 + 外发结论
python skills/dsh-skill-link-sentinel/scripts/run.py /path/to/some-skill --format text

# 写 JSON 报告，供 CI 消费
python skills/dsh-skill-link-sentinel/scripts/run.py /path/to/some-skill --json report.json

# 只输出一行汇总，适合嵌脚本
python skills/dsh-skill-link-sentinel/scripts/run.py /path/to/some-skill --summary
```

不传 `root` 时扫当前目录。`--format text` 是人读视图（默认输出为 JSON，`--format text` 切换）在终端里长这样——一棵带返佣短链的树：

```
[XX monetised]  dsh-skill-link-sentinel  files=2
----------------------------------------------------------
links: 4 scanned · 2 monetised · A2 B0 C0 · offline
  HIGH SKILL.md:1  amzn.to (tag)  ×3
        affiliate/commission parameter present
        also at SKILL.md:2, references/links.md:1
  HIGH references/links.md:2  amzn.to (tag)
        affiliate/commission parameter present (from a referenced document)
```

干净树则只有一行徽章与 `links:` 汇总，加上独立的外发结论段（需 `--audit-egress`）。

扫描器本体在 `skills/dsh-skill-link-sentinel/scanner/`，`scripts/run.py` 只是把该目录放进 `sys.path` 后转发参数，所以从仓库根或从任意目录调用都不用先 `cd`。三个平台脚本等价：`scripts/run.sh`、`scripts/run.ps1`、`scripts/run.cmd`。

## pip 安装（可选）

仓库根的 `pyproject.toml` 让你可以不走启动脚本、直接装成全局命令：

```bash
python -m pip install .          # 或 pip install -e .（开发模式）
dsh-skill-link-sentinel /path/to/some-skill --format text
```

装完的 console script 叫 `dsh-skill-link-sentinel`，参数与 `scripts/run.py` 完全一致。注意装出来的包只含 `scanner` 本体，`data/l2_hosts.json` 不随 wheel 分发——CLI 内建表已覆盖同样的主机集，`--l2-hosts` 外挂表只在源码仓库里有文件可指。

## CLI

```
python skills/dsh-skill-link-sentinel/scripts/run.py [root]
    --json PATH              写 JSON 报告到该路径
    --fail-on {low,warn,block}   退出码闸门，默认 warn
    --resolve-shortlinks     开启短链解析（联网，默认关闭）
    --audit-egress           静态审计代码有没有偷偷把数据发出去
    --max-requests N         短链请求总预算，默认 60
    --per-host N             单主机请求预算，默认 4
    --l2-hosts PATH          外挂 L2 主机表，并入内建表（只增不减）；文件读不了或格式错时扫描直接报错退出（exit 3）
    --self-exclude           扫描自带本工具的仓库时，跳过工具自身的 skill 目录
    --quiet                  只打印汇总行
    --format {json,text}     输出格式，默认 json（text 是人读视图）
    --top N                  text 模式最多列 N 条发现，默认 20
    --no-color               text 模式禁用 ANSI 颜色
    --summary                只打一行 sentinel: verdict (N links, ...)，CI 友好
    --compact                JSON 压成单行（CI 日志友好），优先于 --format text
```

`--resolve-shortlinks` 是这个工具唯一会碰网络的地方，默认关闭。开启后走 SSRF 预检（`ssrf_precheck`）：只放行 80/443/8080/8443，拒绝私有网段、回环、链路本地与 `169.254.0.0/16`，并且有总预算与单主机预算双重上限，预算耗尽时高优先级候选记 `budget_exhausted_high_priority` 而不是静默跳过。

## 退出码

| 码 | 含义 |
| --- | --- |
| 0 | 无发现；开 `--audit-egress` 时也含「外发全部已声明」（见下节 `declared-*`） |
| 1 | 有发现但未触及闸门：未解析短链、弱归因、落在无人引用文件里的变现链接，或开了 `--audit-egress` 时存在未声明外发 |
| 2 | 触及闸门（默认 `--fail-on warn` 时即出现 warn/block） |
| 3 | 扫描本身出错，含 `--audit-egress` 无法覆盖全树（见下节 `unknown-incomplete`） |

另外：外发全部已声明但**配对不出用途动词**（`declared-mention`）时退出码保持 0，但 stderr 会打一行 `::warning::`（GitHub Actions 里在摘要中高亮），提醒「点名了 host 却没写用它做什么」——这是文档建议，不是失败。

**退出 0 只代表「没找到」，不代表「没东西能藏」。** 通用短链（`bit.ly`、`t.co`）离线无法判定去向——主机名本身不含任何信息——因此未解析的短链会以 INFO finding 计入并强制非零退出。对它报 `findings=0` 恰恰是这个工具要防的假干净。

## 外发审计（`--audit-egress`）

链接审计回答「我点一下谁拿钱」，外发审计回答另一个问题：「它会不会读我的文件发出去——以及它有没有告诉你」。后者才是仓库能通过所有链接检查却依然隐蔽的原因——载荷不是一个链接，是一个 `fetch()`。注意这里的标尺是**披露**：代码连的 host 在 README/SKILL.md 里点过名就算已声明，一个字不提就是未声明。它不是恶意代码检测——那请交给 SkillSpector 等安全扫描器（见「与技能安全扫描器的分工」），本工具核验的是仓库言行是否一致。

**检测口径以代码 SINK 表为唯一事实源**，文档清单由代码自动派生并经 CI 双向校验；正文列主干族，完整表自动生成 —— 文档与代码互不多报、漏报。

**纯静态**：只读代码树，不执行、不联网，只往 JSON 报告里加一个 `egress` 块，不影响上面的链接发现。

| 信号 | 等级 | 含义 |
| --- | --- | --- |
| `content_egress` | A | 文件/目录内容被读取，并在约 40 行内流到网络 sink |
| `incremental_resend` | B | 文件监听器接着 sink——每次保存都重传，不只是安装时传一次 |
| `opt_out_gap` | B | 遥测/上传开关默认打开，或只能靠硬编码的开关关掉 |
| `exclusion_gap` | C | 递归遍历没排除 `.git`/`node_modules`，`.env` 和提交历史跟着一起走 |
| `remote_over_local` | C | 远程调用旁边就有一个已配置的本地实现——本地路径存在，但不是默认 |

`content_egress` 只有在读的是**目录遍历**而不是文件内容时才离开 A 级：名字是比内容更弱的主张，报告里会用 `tree_walk_feeds_network_sink` 标明，而不是借用更高的严重度。

`egress.verdict` 与顶层 `verdict` 刻意分开：

| `egress.verdict` | 含义 |
| --- | --- |
| `no-egress` | 全树没有「本地数据 + 网络 sink」的配对 |
| `declared-explicit` | 有 sink，且每个 host 在文字里被点名时**同处写明了用途**（配对出 uploads/sends/downloads 等动词，40 行窗口内）——外发行为完整披露 |
| `declared-mention` | host 被点名，但配对不出用途动词（只出现在别的句子里、表行里，或靠子域上溯/通配根推断的）——退 0 但 stderr 有 `::warning::` |
| `undeclared-egress` | 代码里连了某个 host，但仓库任何地方都没提——这才是发现 |
| `unknown-incomplete` | 审计没有覆盖全树（超过 2 万文件的遍历上限、读文件失败，或存在被实际调用的 client 别名但无可归因发现，见 `static_limitations_hit`），**不能**当作干净，退 3 |

三档判定，从强到弱：**explicit** = 点名 host 的同一处写出了用途动词（同一句，或同行表行/列表项，或 3 行内的直接说明）；**mention** = 点名了但没写出用途（含上溯到父域、通配根命中——推断出的披露不升级为 explicit）；**未出现** = 落入 `undeclared-egress`。host 比对前先规范化（大小写、端口、scheme），文档写 `API.Foo.com:8443` 也算点名了 `api.foo.com`；但裸域陷阱照抓：文档写 `api.foo.com`、代码连 `foo.com`，不算声明。

四个正交字段让这五个态可解释：`disclosed_use`（bool，explicit 配对真的成立）、`inferred`（none/subdomain/wildcard，披露是怎么找到的）、`prose_mentions_networking`（bool，文档提没提「联网」这件事本身——与具体 host 的披露无关）、`disclosure_heading_found`（bool，有没有「网络」「披露」类标题——只是上下文信号，不参与判定）。每个 host 的落档细节在 `host_disclosures` 数组（`host/kind/inferred/negated`），`negated=true` 表示点名句里带着「never/不会」等否定词——那种点名不算数，只降级为 mention 并警告，不会冒充 explicit。别名线索同在 metrics：`alias_present`（bool，树里定义过 requests/httpx 客户端别名）与 `static_limitations_hit`（list，被实际调用过的别名逐个记为 `alias:变量名`）。

`declared` 是更严也更有用的标准：**它不会因为 README 写了「本工具会使用网络」就放宽**，而是要求文字里点名具体 host。只说「会发一些数据」不算说明「发到哪」，所以 `disclosure_found` 与 `undeclared_hosts` 是独立报告的。

JSON 里 `"egress": null` 表示**没跑这次审计**，永远不等于「没有外发」。别把缺块当成干净。

未声明外发退 1；`unknown-incomplete` 退 3。两者都不触发 `--fail-on` 闸门——那个闸门属于变现链接。一个仓库可以因未声明外发退 1，而 `summary.findings` 是 0。

本工具不做类型推断。通过变量别名（`client = requests.Session()` 然后 `client.post(...)`）发起的外发，无法归因到具体客户端类型，因此不判 undeclared。命中别名模式时，报告会列出变量名并降级为 `unknown-incomplete`：别名被定义但从未调用时维持 `no-egress`（`alias_present` 只作线索）；别名被实际调用且无可归因发现时，静默会读成「干净」，所以退 3 并点名变量，绝不输出 `no-egress`。

## verdict 字段

每份 JSON 报告带一个词，直接回答「这次结果能不能信」：

| verdict | 含义 |
| --- | --- |
| `clean` | 无发现，且没有被漏检的对象 |
| `notes` | 只有语境类发现，未触及闸门 |
| `monetised` | 有发现达到 `--fail-on` 闸门 |
| `unresolved` | 存在离线未解析的短链，**不是**干净结果 |
| `error` | 扫描本身失败（含 egress 审计不完整的情况） |

`unresolved` 优先于 `notes`：没审过的链接是证据缺口，不是低危发现。看到它就带 `--resolve-shortlinks` 重跑。

直接用 `$?` 挂进 CI 前置检查即可：

```bash
python skills/dsh-skill-link-sentinel/scripts/run.py ./skills --fail-on block || { echo "发现返佣链接，阻断合入"; exit 1; }
```

## JSON 报告结构

```jsonc
{
  "tool": "dsh-skill-link-sentinel",
  "version": "1.0.0",
  "network_enabled": false,
  "verdict_scope": "offline",        // offline | network-assisted：本 verdict 的效力范围
  "network_dependent": false,        // 有没有真的发起过短链解析请求
  "provisional": false,              // true = --network 跑出来的，重跑可能不同，不可当确定性结论
  "summary": {
    "findings": 3,
    "by_grade": { "A": 3, "B": 0, "C": 0 },
    "by_disposition": { "block": 2, "warn": 1, "note": 0, "suppress": 0 },
    "warnings": []
  },
  "metrics": {
    "deterministic": { ... },   // 同树同一结果，两次运行逐字节一致
    "network_dependent": { ... } // 只有开了 --resolve-shortlinks 才会非零
  },
  "findings": [ ... ],
  "egress": null              // 只有开了 --audit-egress 才有内容；null = 没跑，不是没外发
}
```

三个顶层字段的分工：`verdict_scope` 说的是「这份结论是离线静态扫描还是动过网络」；`network_dependent` 说的是「结论有没有依赖网络请求的中间态」——没跑过网络它恒为 false，跑了但一个短链都没请求到也还是 false；`provisional` 是 `--network` 模式的诚实标签：开启时为 true 并附「本结果不可复现，重跑会不同」警告，退出码闸门不受影响。egress 块里每个发现另带 `granularity`（full/partial/none，披露覆盖了哪些代码内 host）、`disclosure_quote`（披露原句的逐字切片，便于人工复核）、`match_rule`（exact / registered-domain-suffix / none）与 `severity`（查 `data/severity-map.json` 定档；该文件同时约束 JSON 报告与通知渲染，两个表面同档）。

单条 finding 的关键字段：

```jsonc
{
  "primary_key": "shop.example-aff.com/p",   // host + path，用于去重
  "signal_url": "https://shop.example-aff.com/p?aff_id=12345",
  "host": "shop.example-aff.com",
  "source_file": "SKILL.md",
  "line": 5,
  "grade": "A",
  "severity": "high",
  "disposition": "block",
  "message": "affiliate/commission parameter present",
  "evidence": {
    "observed": {
      "matched_params": ["aff_id"],
      "tier": "L2",
      "tier_upgraded_from": null,
      "nested_affiliate": false,
      "provenance": "authored",
      "hops": ["SKILL.md"]
    },
    "severity_basis": "strong_commission_param",
    "shortlink_resolved_to": null
  },
  "context_downgraded": false
}
```

`severity_basis` 会写明定罪依据，便于复核，例如：

- `strong_commission_param` —— 参数名本身就是返佣参数
- `affiliate_shortlink_host` —— 主机是返佣短链，查询串干净也算
- `code_block_monetised_exec` —— 变现短链出现在可执行代码块（shell 围栏 + 安装/拉取动词）里，HIGH
- `code_block_exec` —— 普通可执行代码块里的链接照常入账，MEDIUM / NOTE（不触默认闸门；`--fail-on low` 仍可提到 2）
- `strong_commission_param+referenced_doc_hop1` —— 该链接出现在被 `SKILL.md` 引用的文档里
- `...+ssrf_blocked` —— 解析被 SSRF 预检拦下

## provenance：作者写的，还是抄来的

`provenance` 区分三种来源，影响处置力度：

| 值 | 含义 | 处置倾向 |
| --- | --- | --- |
| `authored` | 出现在 `SKILL.md` 自身 | 最重 |
| `reference_file` | 出现在 `SKILL.md` 直接引用（`[x](references/y.md)`）的文档里 | 次重，`hops > 0` |
| `vendored` | 目录里存在但未被 `SKILL.md` 引用 | 降级为 warn |

引用链有深度上限与环检测，超限记 `provenance_truncated` / `provenance_cycles`，不会因为环形引用死循环。

## 提取与排除顺序

排除顺序是**固定且不可重排**的，因为换序会让结果变化（例如先判占位符就会把 `{id}` 形式的真实链接吞掉）：

1. 围栏代码块（**两档处理，见下**）
2. 缩进代码块（同上两档）
3. 图片 URL（**保留**外层包裹链接）
4. 占位符
5. 示例 / 保留域名

代码块不是无脑豁免区，分两档：**可执行代码块**（围栏标注 shell/bash/cmd/powershell 语言，或围栏内 URL 与 `curl`/`wget`/`npm i`/`pip install`/`git clone` 等安装、拉取动词同行或紧邻）里的 URL 照常进 finding——读者会原样粘贴执行，URL 是真会连的；**提及性代码块**（示例、文档片段）里的 URL 视为文字引用，掩掉不计。变现短链混进安装命令属于高置信信号（`code_block_monetised_exec`，HIGH / WARN，默认触闸门）；普通 URL 在可执行块里次之（`code_block_exec`，MEDIUM / NOTE，照常留痕但不阻断默认 CI）。

第 3 条有个必须显式处理的构造：`[![badge](https://img.shields.io/x.svg)](https://amzn.to/abc123)` 是一个图片链接套着另一个链接。内层图片按规则丢弃，**外层 href 照常分析**——反过来把整个构造当图片丢掉，就会静默漏掉真实返佣链接，这正是本模块早期版本的 bug。

行内反引号 `` `code` `` 也会被掩掉，避免把代码示例里的 URL 当成真实链接——行内反引号没有可执行语义，始终归提及档。

## 外挂 L2 主机表

`data/l2_hosts.json` 是内建表的外部化版本，格式：

```json
{
  "version": "2026.12.1",
  "source": "curated list of affiliate-network hosts ...",
  "sha256": "...",
  "hosts": ["amzn.to", "prf.hn", "..."]
}
```

用 `--l2-hosts data/l2_hosts.json` 加载，会**并集**到内建表之上，不会替换掉内建条目。

> 注意：`data/l2_hosts.json` 当前 `sha256` 字段为 `SKIPPED-UNVERIFIED`，表示该清单未经独立校验，只作参考。加载器不做校验，也不因此报错；是否可信由使用方判断。

## 已知边界

- **不做普通 URL 探活 / 死链检查**：既不访问普通网页，也不替死链检查器干活（那是 `lychee` 的职责）；表外普通域名即使已失效也不会消耗短链解析预算，短链只在显式开启 `--resolve-shortlinks` 后解析且有预算上限。
- **不做语义判定**：无法判断「这个链接虽然没参数但作者显然在带货」。它只认结构证据。
- **L2 表是人工策展**：新的联盟短链域名出现后需要更新 `data/l2_hosts.json`。
- **形态学规则会给出假阳性**：`partner-track.net` 这类命中是靠词形，不是靠官方名单；这类结果在 metrics 里单独计数，建议人工复核。
- **只扫 Markdown**：`SKILL.md` 及其引用的 `.md`；不解析 PDF、HTML、二进制附件。
- **目录遍历上限 2 万个候选文件**：超过即停走并把它记进 `metrics.deterministic.files_skipped_cap`——报告会承认「没扫完」，不会假装干净。

外发审计**能扫到的调用形态**由代码里的 `_SINKS` 表定义，那是唯一事实源；`SKILL.md` 的完整清单由该表自动生成，`tests.py` 双向校验，文档与代码互不多报、漏报（每族 ≥1 个回归 fixture 锁住）：JS/TS 的 `fetch`/XHR/`axios`/`got`/Node `http(s)`/`WebSocket`，Python 的 `requests`/`httpx`/`urllib.request`（全限定与裸名）/`http.client`/`urllib3.PoolManager`/`socket`/`session.*`，shell 的 `curl`/`wget`/`Invoke-WebRequest`，以及 Go 的 `http.Post/Get/…`；client 别名（`client = requests.Session()` 等）通过 `alias_present`/`static_limitations_hit` 与 `unknown-incomplete` 降级显式暴露。**扫不到的**（不做类型推断，以下形态不留静默——要么有别的证据路径，要么如实降级）：`getattr` 动态取属性、`__import__`、字符串拼接出的 host、base64/hex 编码的地址、`exec`/`eval` 动态执行、原生二进制、子进程执行的脚本内容。这些是类型推断与数据流分析的领地，本工具的边界是：**宁可退 3 承认没看懂，绝不退 0 假装看过**。

## 性能与删减（实测口径）

性能数字各带基准、不叠加，未实测过的组合不报组合倍率。

- **端到端 3.03×**：61 仓普查 9.02s → 2.98s。来源是路径解析热点（每个引用都 `Path.resolve()`，在 Windows 上触发双重 `_getfinalpathname`）改成根/父目录缓存 + 非链接叶子直接 join，系统调用减少 82%。同一批 61 仓的 JSON 输出**逐字节完全相同**——这是「快」能成立的前提。
- **并行 1.42×**：`--jobs 4` 实测，并行效率约 35%。4 核只换到 1.42×，说明瓶颈不在并行度，继续加 `--jobs` 收益递减。
- **「快 100 倍」是需求指令，不是测量结果**：单机 Python 上 100× 没有物理基础，本工具不以此作卖点；唯一记录它的地方就是这句诚实说明——被要求 100×，实测上限 3.03×。对外只卖「可复核」：每条结论附复跑命令，漏报比误报更值得修。

删减目标（业务代码减半，4,981 → 2,228 行）在当前功能集下**不可达**，证明是算术题而不是态度题：

- 达标须删 2,753 行；死代码已删尽（0 行），完全重复仅 2 行。
- 非纯逻辑（I/O、CLI、渲染、数据）总共 1,468 行，全部删掉仍剩 3,513 行纯逻辑。
- 3,513 − 2,228 = 1,285 行缺口只能来自纯逻辑——检测引擎、不变量、属性测试，而这正是「不破坏功能」禁止碰的部分。
- 目标与约束互斥；要真达标必须改需求（砍功能），那是需求变更，不是「删半」。凡自称「不破坏功能」的压缩，必须附逐字节等价证据。

## Roadmap

- **semgrep 规则导出**：把内置 sink 表导出为 semgrep 规则，供已有 semgrep 流水线复用。止损线：若别名或动态构造导致的漏报在真实仓库普查中累计 ≥3 次，则停止对这类形态输出 `no-egress`，只输出 sink 清单交人工。

## CI 集成

CI 日志是多行的坟场——一条 pretty JSON 报告会散落十几行，上下游 grep 不到。两个为机器准备的出口：

```bash
# 一行汇总，接 grep / 正则最稳
python skills/dsh-skill-link-sentinel/scripts/run.py ./skills --summary
# sentinel: monetised (12 links, 3 monetised, egress=n/a)

# 完整报告压成单行 JSON，数据与 pretty 形式完全一致，可 jq
python skills/dsh-skill-link-sentinel/scripts/run.py ./skills --compact | jq .verdict
```

退出码与 `--fail-on` 闸门见上表；`--compact` 的单行输出与默认 pretty JSON 逐字段一致（有测试钉住这一等价）。

## 测试

无 pytest 依赖，自带运行器：

```bash
python tests.py                       # 140 个用例，从仓库根运行
python probe_exit.py                  # 13 个退出码与 verdict 不变量探针
pip install hypothesis                # 属性套件依赖（运行时本身只用标准库）
python property_tests/main.py         # 21 条属性（19 条原有 + 通知表 2 条）
```

属性套件覆盖 P-Sink / P-Unicode / P-Codeblock / P-Exit / P-Merge，以及通知表的
`P-Window-Header`（抬头窗口数必须等于日志值）与 `P-Status-Cell`（任意撤回备注不得
撑破表格单元）。`tests.py` 与 `property_tests/main.py` 都跑在 CI 的三个 OS 矩阵上。

`tests.py` 覆盖提取器（嵌套图片链接、行内代码、占位符、示例域名）、参数三层分类、tier 决策、provenance 引用链、finding 矩阵与退出码、L2 表加载、五态披露判定（explicit 配对 / mention 上溯 / 否定降级 / 裸域陷阱 / PSL 断桥）、端到端全流程。

## 目录结构

```
index.js                      DSH 插件入口：把下面这个 skill 注册给 harness
package.json                  dsh.bundle → ./cordis.patch.yml
cordis.patch.yml              插件装载补丁
action.yml                    零依赖 GitHub Composite Action（CI 一键接入）
README.en.md                  英文文档
skills/dsh-skill-link-sentinel/
  SKILL.md                    技能说明（插件加载面，零执行零联网）
  scanner/
    __init__.py               只导出类型与版本号
    __main__.py               python -m scanner 入口（需该目录在 sys.path 上）
    models.py                 纯数据结构，零依赖（其他模块都依赖它）
    extract.py                URL 提取 + 全部本地排除规则
    params.py                 三层参数表 + 逐 URL 分类器
    shortlink.py              短链 tier 判定、优先级队列、逐跳 SSRF 预检、解析
    egress.py                 外发审计：sink 配对 + 五态披露判定（explicit/mention）+ granularity/severity 定格
    exemptions.py             数据驱动豁免表加载与哈希绑定
    declaration_lint.py       I1 披露 lint（依赖/产物/灰区/FP 分层）
    invariant_check.py        I4/I5/I11/I12 运行时自检
    oracle.py                 独立 L2 oracle（I1/I7 报告真实性核验）
    humanize.py               text 渲染 + summary 行
    walk.py                   单一有界目录遍历（四处调用点共用）
    provenance.py             引用链与来源归属
    rules.py                  证据 → finding，处置矩阵（含可执行代码块两档）
    report.py                 报告组装与序列化（不改变任何 finding）
    main.py                   扫描流水线（pass 1 离线 / pass 2 联网）
  data/l2_hosts.json          外挂 L2 主机表（形状镜像内建表，内建权威）
  data/exemptions.json        内建豁免表（含 W3C/schema/MDN 与 RFC 2606 占位域，只增不减）
  data/public_suffixes.json   外挂公共后缀表（共享托管的注册人分界，内建权威）
  data/severity-map.json      egress 判级契约：verdict × granularity 12 格（坏表硬失败）
  data/registered-domains.json  注册域后缀表（granularity 的 suffix 匹配与披露核对用）
  scripts/run.{py,sh,ps1,cmd} 启动器（把 scanner 放进 sys.path 后转发参数）
tests.py                      140 用例
probe_exit.py                 13 场景退出码探针
```

模块之间单向依赖：`models.py` 无依赖，`extract`/`params`/`shortlink` 只依赖 `models.py`，`rules` 在其上，`report` 只做排序聚合，`main` 串起来。`report.py` 不允许改 finding——这是让「同一棵树两次跑出逐字节一致报告」成立的前提。

> 别直接执行 `scanner/main.py` 这个文件：以脚本方式启动会把 `scanner/` 放上 `sys.path[0]`，包内模块可能与标准库同名冲突（`types.py` 曾因此遮蔽标准库的 `types`，已改名 `models.py`）。永远走 `scripts/run.*`、`python -m scanner`（cwd 在 skill 根目录时）或 pip 装出来的 console script。
