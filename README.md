# dsh-skill-link-sentinel

[![CI](https://github.com/amazon-yu/dsh-skill-link-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/amazon-yu/dsh-skill-link-sentinel/actions/workflows/ci.yml)
[![Awesome DSH Plugin](https://awesome-dsh-plugin.com/badge.svg)](https://awesome-dsh-plugin.com)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
![Zero Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen)
![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)

简体中文 | [English](README.en.md)

面向 `SKILL.md` 仓库与 AI Agent 技能的静态审计器：**所有支持 `SKILL.md` 规范的 Agent 均可直接挂载**（Claude Code、Codex、Cursor、Antigravity、DSH 等），也可作为独立 CLI 与 CI 门禁运行。

## 它检测什么

装第三方 skill 时，肉眼看仓库容易踩两类坑：`amzn.to/abc` 路径干净但整条链接用于返佣，而满地 `utm_source=` 其实不赚钱；或者代码读取本地文件后发往远端接口，README 却只字未提目标主机。

`dsh-skill-link-sentinel` 按**披露标准（不是恶意标准）**回答两个问题：

1. **返佣与联盟链接**：识别带返佣参数的链接、联盟短链与可执行代码块里的变现 URL；普通 `utm_*`/`gclid`/`fbclid` 只进统计，不告警。
2. **代码外发披露核验**（`--audit-egress`）：提取代码里的网络调用目标主机，逐一核对是否已在仓库文档中点名。

不在覆盖范围内：不做恶意代码或提示注入扫描（用 SkillSpector），也不做普通死链探活（用 lychee）。

## 安装与运行

需要 Python 3.10+，零第三方依赖（仅标准库）。

**Agent 直接挂载**：将 `skills/dsh-skill-link-sentinel/` 复制到任意支持 `SKILL.md` 的 Agent 技能目录（如 `~/.claude/skills/`、`.agents/skills/` 或 DSH `skills/`）即可使用，核心扫描器无任何框架耦合（仓库根 `index.js` 仅用于 DSH 自动注册）。

**未发布到 PyPI / npm registry**——`pip install dsh-skill-link-sentinel` 与 `npm install dsh-skill-link-sentinel` 都会 404。可用的安装方式只有下面三种：

```bash
# 1) 克隆即跑（不安装）
git clone https://github.com/amazon-yu/dsh-skill-link-sentinel
cd dsh-skill-link-sentinel
python skills/dsh-skill-link-sentinel/scripts/run.py /path/to/skill --audit-egress --format text

# 2) 克隆后本地安装成全局命令
python -m pip install .
dsh-skill-link-sentinel /path/to/skill --audit-egress --json report.json

# 3) 直接引用 git 或 Release 上的 wheel（tag 发布后可用）
python -m pip install "dsh-skill-link-sentinel @ git+https://github.com/amazon-yu/dsh-skill-link-sentinel@v1.1.2"
python -m pip install https://github.com/amazon-yu/dsh-skill-link-sentinel/releases/download/v1.1.2/dsh_skill_link_sentinel-1.1.2-py3-none-any.whl
```

DSH 侧同理：`npm install github:amazon-yu/dsh-skill-link-sentinel#v1.1.2`（未发布到 npm registry）。

GitHub Actions 接入（复用仓库根的 `action.yml`）：

```yaml
- uses: amazon-yu/dsh-skill-link-sentinel@v1
  with:
    path: ./skills
    audit-egress: 'true'
    fail-on: warn
```

`--format text` 输出示例：

```text
[XX monetised]  dsh-skill-link-sentinel  files=1
----------------------------------------------------------
links: 1 scanned · 1 monetised · A1 B0 C0 · offline
  HIGH SKILL.md:3  amzn.to
        affiliate/commission parameter present
```

## 常用参数

```text
dsh-skill-link-sentinel [root]
  --json PATH                  写 JSON 报告到指定路径（默认 stdout 输出 JSON）
  --format {json,text}         输出格式（默认 json）
  --summary / --compact / --quiet  CI 单行汇总 / 单行 JSON / 精简计数
  --fail-on {low,warn,block}   退出码 2 的闸门（默认 warn，只作用于链接发现）
  --resolve-shortlinks         显式联网解析短链（别名 --network，默认关闭）
  --max-requests N             短链总请求预算（默认 60）
  --per-host N                 单主机请求预算（默认 4）；超出部分记为 per_host_skipped，退 1 不退 3
  --audit-egress               开启静态外发与披露核验（默认关闭）
  --strict / --strict-egress   严格模式（vendored 升 warn 退 2；declared-mention 退 1）
  --l2-hosts PATH              合并外挂联盟主机表（只增不减；坏文件退 3）
  --exempt-file PATH           合并外挂豁免表（只增不减；坏文件退 3）
  --self-exclude               跳过扫描器自身目录
  --top N / --no-color         text 模式条数上限（默认 20）/ 禁用颜色
```

## 退出码

| 退出码 | 含义 |
| --- | --- |
| **0** | 无需要报告的项（UTM 噪音不计）；开了 `--audit-egress` 时外发已全部声明 |
| **1** | 有发现但未触及 `--fail-on` 闸门：弱归因、未引用文档里的链接、离线未解析短链、普通 `code_block_exec`，或 `undeclared-egress` |
| **2** | 至少一条链接发现达到 `--fail-on` 闸门（默认 `warn`；`--fail-on low` 时 `note` 也退 2） |
| **3** | 审计未完成（不是通过）：文件不可读/超 2MB、命中 2 万文件上限、坏配置表、高优先级短链（L2）耗尽 `--max-requests` 总预算，或 `unknown-incomplete` |

**exit 3 只表示"扫描器没能完成工作"**：全局预算耗尽、文件读不了、走查截断。单个短链解析失败、per-host 预算跳过、SSRF 拒绝、死 host 都是**已记录的发现**（`unresolved` finding），退 1 而不是 3——它们已经在报告里，读者能看见。区分这两者之前，任何短链数超过 `--per-host` 的仓库都会必然退 3。

**`--fail-on` 只约束链接发现，不约束外发审计**：仓库可以 `summary.findings=0` 但因 `undeclared-egress` 退 1。`declared-mention` 默认退 0 并在 stderr 打印一条 GitHub Actions `::warning::`（传 `--strict-egress` 或 `--strict` 时退 1）；未被引用的 `vendored` 链接默认封顶 `note` 退 1（传 `--strict` 时升 `warn` 退 2）。

## 严重度与计数口径

- 链接证据分级：强返佣参数（`aff_id`/`affid`/`partner_id` 等，或 Amazon 域名/`foo-20` 形态下的 `tag`）或 L2 联盟短链（`amzn.to`/`rstyle.me` 等）为 Grade A / HIGH / `block`；普通站点的 `?tag=python`/`?subid=123`/`?camp=` 与 `ref`/`spm`/`partner` 归入上下文参数，仅在同现强证据或值命中时升为 Grade B；`utm_*`/`gclid`/`fbclid`/`mc_cid` 只进 `metrics.deterministic.attribution_param_count`，不产 finding。
- 可执行 shell 围栏内的 URL 分两档：含 L2 主机或强返佣参数记 `code_block_monetised_exec`（Grade B / HIGH / `warn`，默认阻断）；普通安装命令（`pip install -i`、`git clone`）记 `code_block_exec`（Grade C / MEDIUM / `note`，默认退 1，`--fail-on low` 退 2）。
- 处置一律由 `scanner/rules.py` 的 `Grade × Severity` 矩阵决定，tier 不得绕过矩阵；离线扫描同一目录树两次，JSON 报告 SHA-256 逐字节一致。
- `--audit-egress` 五态结论（未传该参数时 JSON 中 `"egress": null`）：

| `egress.verdict` | 含义 | 退出码 |
| --- | --- | --- |
| `no-egress` | 未发现本地读取与网络 sink 配对 | `0` |
| `declared-explicit` | 所有外发主机均在文档同句/同行/3 行内配对出境动词 | `0` |
| `declared-mention` | 权威文档点名了主机（或父域/通配符），但未配对出境用途动词 | `0`（stderr 警告；`--strict-egress` 退 `1`） |
| `undeclared-egress` | 代码连接的主机未在权威文档出现 | `1` |
| `unknown-incomplete` | 读取失败/超 2MB、超文件上限、存在无主机 finding，或存在被调用客户端别名 | `3` |

## 已知边界

- 默认完全离线，遍历默认跳过 `.git`/`node_modules`/`__pycache__`/`.venv` 并拒绝越界符号链接；仅 `--resolve-shortlinks` 联网，逐跳校验全部 DNS 记录并做 IP 直连绑定防 SSRF/DNS 重绑定（逐跳扣减请求预算）。每个候选只解析一次 DNS：precheck 的 `(allowed, reason, pinned_ip)` 直接传给解析器，不再二次解析。
- 外发审计仅扫字面量 sink（清单由 `scanner/egress_probe.py` 派生到 `SKILL.md` 并由单测双向校验），不做类型推断；对 `client = requests.Session()` 这类已调用别名降级为 `unknown-incomplete` 退 3，不覆盖 `getattr`/`exec`/动态拼接域名/原生二进制。
- `data/exemptions.json` 内置 W3C/schema/MDN 与 RFC 2606 占位域，命中项记录在 `excluded_exempt` 与报告同目录 `<report>.exemptions.json`（由 `exemptions_sha` 绑定）。
- 148 仓普查复核、I1 声明 lint、性能实测与仓主通知台账见 [docs/census-and-benchmarks.md](docs/census-and-benchmarks.md)、[docs/declaration-lint.md](docs/declaration-lint.md) 与 [docs/notifications.md](docs/notifications.md)。

## 目录结构与测试

`skills/dsh-skill-link-sentinel/scanner/` 按两层组织：

- 采集层（看到了什么）：`walk.py`、`extract.py`、`shortlink.py`、`doc_refs.py`、`egress_probe.py`。
- 判定层（意味着什么）：`params.py`、`exemptions.py`、`rules.py`、`egress_match.py`、`egress.py`、`report.py`、`format_text.py`。
- 共享模型与入口：`models.py`、`main.py`、`__main__.py`、`__init__.py`。

仓库级普查/回放脚本位于 `scripts/`，属性测试与报告校验器位于 `property_tests/`，不随插件安装包分发。

```bash
python tests.py                   # 165 项单元与集成测试（仅标准库）
python property_tests/main.py     # 21 项属性与穷举测试（需 pip install hypothesis）
python probe_exit.py              # 13 场景退出码与 verdict 探针
```
