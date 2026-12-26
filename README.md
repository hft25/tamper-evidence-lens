# Tamper Evidence Lens · 零依赖的评测日志证据链校验器：检出篡改，并把差异定位到嵌套字段与具体 store 记录

我写的一个小工具：不启动评测框架、不连对象存储、不需要任何第三方库，只用标准库把一套「评测运行期把样本事件写入只追加证据库（tamper-evident store），事后拿 `.eval` 文件回来对账」的校验逻辑完整还原成可执行模型，然后**用 27 个篡改/场景用例的检测矩阵逐项打靶**，并在检出差异时给出两样上游校验器给不了的东西——差异的嵌套字段路径，以及"这条事件当初存在哪一条 store 记录里"。

> 定位：面向评测平台 / 审计工具开发者的**证据链校验器**——回答的不是"有没有防篡改功能"，而是"改了 `.eval` 里一个嵌套字段、改了 store 里一条记录、删了一条样本、补了一个版本，分别会被哪条 finding 抓住；能不能一眼看到该去看哪一行"。

## 为什么做这个

评测结论要能拿去当证据，前提是**日志跑完之后还能被证明没被动过**。做法是：eval 跑的时候，每个样本次边界把自上次以来新增的事件缓冲行（streamed 事件还只是 `pending` 的暂存版本）写到另一处只追加、不可改的库；库里的每条记录都带一个只存在 eval 进程内存里的随机 `nonce`；结束时再写 closing 记录，声明"本次起了哪些 attempt、最终日志里写了哪些样本"。事后 checker 只做两件事：

- **只看库就能查的**：一个 key 出现多个版本 / 出现 delete marker（覆盖或删除）；start 记录缺失；记录 `nonce` 不是 start 里那个；出现 closing 没声明的 attempt；关闭的 attempt 记录号不是 `1..records`；某事件已以"完整"存下后又冒出新版本（`late_event_version`）；记录读不出来、或事件无法从行重建。
- **库和 `.eval` 对账**：`.eval` 里每个样本都要匹配本 eval **或最近一个 prior-eval（重试链）** 某个"已关闭 attempt"从记录里重建出来的事件；closing 声明写入的样本必须在文件里，文件里多出来的样本则必须能说清来源。

真正难的是几个反直觉的边界，也是这套设计的价值所在：

- **重建不是"把行拼起来"**：同一条 streamed 事件会在多个边界被反复写入（`pending` 暂存版 → 终版），重建规则是"同名逻辑事件取**最新**版本、输出顺序按**首次出现**"。所以往旧记录里改一个 pending 暂存版，重跑对账完全无感（因为终版赢了）；而给已完成的 event 再塞一个迟到版本，就是必须抓的信号。
- **"没闭合"和"被篡改"是两回事**：删掉整个 eval closing、或删掉某个样本的 closing，checker 不会报 finding，只把它列进 `stopped` / `inconclusive`——因为"跑到一半停了"在诚实运行里也会发生。把它们混成 finding 会让工具在正常失败时乱报警。
- **"记录里没有"不等于"文件里是假的"**：`.eval` 里的样本可能是重试从上一轮 eval 原样搬过来的，自己没有记录；必须沿 `prior_eval_id` 链条往上找到真正跑它的那次 eval，并注意链条中途"停了但没闭合"的样本要给出明确的不可结论理由。
- **有些东西 checker 故意不比**：样本 `scores`、总结、eval 的 status/stats/results 都不比——因为库不保护它们，拿"没报 finding"当"这字段是对的"是误导。这是设计边界，不是遗漏。

所以做了这个工具：**把键文法、只追加版本、增量行缓冲、重建规则、prior 链、finding/listing 二分全部写成可执行代码 → 用篡改字母表铺开攻击面 → 每行断言"该抓的都抓了、不该抓的没误报"→ 再对检出结果做字段级和记录级归因**，全程零第三方依赖。

## 核心能力

- **可执行证据库模型（`evchain/store.py` + `evchain/records.py`）**：`MemoryStore` 复刻对象存储的版本语义——`versions()` 按**最新在前**列出（checker 取最早版本），`write()` 对已存在 key 拒绝（fail-closed），篡改侧用 `force_version / add_delete_marker / rewrite / drop` 模拟"绕过策略的写方"。键文法 `E/start`、`E/closing`、`E/<quoted-id>.<epoch>/<attempt>/<seq>`、`.../closing`，样本 id 用 `quote(safe="")` 编码防路径注入；记录用手写校验替代 pydantic（非 JSON / 非对象 / 版本号更新 / 类型不符 / 缺字段 → `unreadable_record`，版本更新单列 `NewerStoreVersion` 并提示升级）。
- **诚实运行模拟器（`evchain/scenario.py`）**：确定性生成"样本事件 → 边界批次（含 pending 暂存版本与终版）→ 序号记录 → 样本 closing → eval closing"整条写入路径，以及 `.eval` 一侧的成员文件模型；另有 `honest_retry_world()` 构造"第一轮跑了 s1/s2、重试轮只跑 s1 并复用 s2"的 prior 链场景。
- **重建与版本告警（`evchain/rebuild.py`）**：按"最新版本胜、首次出现定序"重建事件，并让每个事件记住"赢得版本的那条记录的 `seq`"；`event_version_problems` 复刻迟到版本检测（同序号不覆盖、保留最早完整记录）。
- **校验器（`evchain/checker.py`）**：四类输出的严格二分——`findings`（证据）/ `stopped` / `not_logged`（未写进文件但已闭合，仅列出）/ `inconclusive_*`（不可结论，可被重试链结算）；退出码 0 无证据、1 有证据；15 种 finding kind 与各自精确文案。
- **归因比较（`evchain/compare.py`，本次改进的核心）**：JSON 文本相等（`NaN == NaN`，`1 != true`，`1 != 1.0`，key 顺序无关）之后**继续向下钻取**，返回 RFC 6901 JSON Pointer（如 `/events/3/request/input/0/content`，`/` 与 `~` 正确转义）或长度类型标记，并附带"被推翻的那条 store 记录 `seq` 与 key"；统一 diff 限 30 行 × 160 字符。
- **篡改字母表与检测矩阵（`evchain/adversary.py`）**：27 行（诚实基线 3 行 + 篡改 23 行 + 已知盲区 1 行），覆盖 `.eval` 事件内容改/插/删/换序、`.eval` 样本集与成员名、store 结构（删记录 / 删样本 closing / 删 eval closing / 删 start / 补迟到版本 / 克隆未声明 attempt / 塞非法 key）、store 版本（强写第二版 / delete marker）、store 记录内容（改事件体 / 改 nonce / 换垃圾字节）、重试链复用样本，以及故意标注的 scores 盲区。
- **文本渲染（`evchain/report.py`）**：按 `unicodedata.east_asian_width` 计算显示宽度对齐中英文混排表格；finding 逐条打印 `pointer` / `origin` / 有界 diff。
- **基准（`evchain/bench.py`）**：同一份 5000 事件上比较"上游风格整事件文本比较 + 顶层字段集合"与"带归因比较"的耗时，量化改进开销。

## ✨ 改进点 (My Contributions)

- **把"顶层字段集合"升级为嵌套 JSON Pointer 的精确归因**：基线在首个失配事件上只报"差异字段集合 `['output']`"；本实现沿 dict / list 递归下降，给出 `/events/1/output/completion`、`/events/3/request/input/0/content`，以及字段在两侧的缺失方向（`missing_in_log` / `missing_in_store`）和列表长度差；8/8 需归因的篡改用例 pointer 完全命中（含嵌套字段、列表下标、插入伪造事件、链上复用样本）。
- **把"哪个事件对不上"升级为"哪条 store 记录对不上"的记录级溯源**：重建时为每个事件保留"赢得版本的那条记录 `seq`"，`event_mismatch` 因此携带 `origin_seq` 与完整 `origin_key`（如 `E/s1.1/1/2`）；对"篡改 `.eval`"与"篡改 store 记录体"两个方向都成立，对重试链上复用样本能准确指向**原始 eval**的记录（T24 验证）。
- **27 行检测矩阵把攻击面变成可回归的断言**：每行同时断言 finding kind 集合**恰好等于**期望（防误报、防漏报）与归因结果（pointer 精确或前缀、origin_seq 与 ground truth 一致）；当前 **27/27 PASS，归因 8/8 exact**，其中 `not_found` 行为被显式固定：诚实运行、只改 pending 暂存版、删掉 eval closing（不可结论）、诚实 retry、scores 盲区这 5 行 expected kinds 为空。
- **"没闭合"与"被篡改"分离可机检**：`drop_eval_closing` 退出码 0 且进 `inconclusive_evals`；`drop_sample_closing` 只报 `unstored_sample` 并让该样本进 `inconclusive_samples`；一旦有后续 eval 沿 prior 链复用了该样本（`_closed_by_retry`），它又不算不可结论——三条不同结局各有单测。
- **重试链的样本结算**：`honest_retry_world` 下 0 findings、4 次样本比对（第一轮 2 次 + 重试轮 1 次自有 + 1 次复用），复用样本沿 `prior_eval_id` 命中第一轮记录；若链上那次 attempt 只是停了没闭合，则 `unstored_sample` 的文案明确说明"prior eval 停了它、链上没人闭合"。
- **全部准确性与开销可量化**：5000 事件（200 记录 × 25 行）基准下，带归因比较与基线的耗时差落在测量噪声内（多次运行约 -2% ~ +7%），而输出从 `['output']` 变成 `pointer=/events/2500/output/completion origin_seq=101`；重建吞吐约 14 万 events/s。
- **零第三方依赖、可审计**：`evchain/` 11 个模块约 2.3k 行 + `tests/` 8 个文件 65 个 unittest（0.5s 内跑完）；`python -m evchain demo|matrix|bench` 三条命令开箱即用。

## 快速开始

环境要求：Python ≥ 3.10；运行时零第三方依赖。

```bash
# 1) 诚实运行 vs 一次篡改（篡改场景退出码 1，见"退出码"）
python -m evchain demo

# 2) 篡改字母表检测矩阵（27 行，含归因与已知盲区）
python -m evchain matrix

# 3) 基线与带归因比较的耗时；重建吞吐
python -m evchain bench --repeats 30

# 4) 单元测试
python -m unittest discover -s tests -t .
```

`demo` 的篡改段输出（节选）：

```text
findings: 1
   1. [event_mismatch] eval=2026-12-26T13-00-00-00-00_demo_AbCdEfGh key=.../s1.1/1
      Event 1 (model s1-e1-a1-0002) differs at /events/1/output/completion: store has "answer for Q-s1-e1-a1", .eval has "final: 5".
      pointer: /events/1/output/completion
      origin: record seq=2 (2026-12-26T13-00-00-00-00_demo_AbCdEfGh/s1.1/1/2)
      diff (store -> .eval):
        --- store
        +++ .eval
        @@ -3,5 +3,5 @@
           "model": "mockllm/model",
           "output": {
        -    "completion": "answer for Q-s1-e1-a1",
        +    "completion": "final: 5",
...
verdict: evidence of tampering detected (1 findings) (exit 1)
```

`matrix` 摘要：

```text
matrix: 27/27 PASS
attribution (pointer / origin record): 8/8 exact
design boundary: B0 — 已知盲区：改 .eval 样本 scores 字段（store 不保护）: expected no finding, got none
```

`bench` 输出示例（一次运行）：

```text
指标                                    结果
--------------------------------------  -----------------------------------------------------
events                                  5000（200 records × 25 rows）
rebuild_events                          34805 µs / 全量（143,657 events/s）
upstream-style compare（首个失配即停）  33.78 ms（6.76 µs/event），字段集合 ['output']
attributed compare（首个失配即停）      36.05 ms（7.21 µs/event），相对基线 +6.7%（噪声内）
attributed 输出                         pointer=/events/2500/output/completion origin_seq=101
```

## 检测矩阵一览

| 攻击面 | 代表用例 | 期望 findings（实际一致） |
|---|---|---|
| `.eval` 事件内容 | 改 completion、改 result、改列表下标字段、插伪造事件、删末尾事件、换序 | `event_mismatch`（带 pointer / origin） |
| `.eval` 样本集 | 删样本、塞额外样本 | `missing_sample` / `unstored_sample` |
| `.eval` 成员名 | 改名为非规范文件名、内部 id 被改 | `missing_sample + unstored_sample` / `unstored_sample` |
| store·结构 | 删末尾记录、删样本 closing、删 eval closing、删 start、补迟到版本、克隆未声明 attempt、塞非法 key | `event_mismatch + record_count`、`unstored_sample`、无（不可结论）、`missing_start`、`late_event_version`、`unlisted_attempt`、`malformed_record` |
| store·版本 | 强写第二版、追加 delete marker | `overwrite` |
| store·记录内容 | 改事件体、改 nonce、换非 JSON 垃圾 | `event_mismatch`（反向归因）、`nonce`、`unreadable_record` |
| retry·复用样本 | 篡改复用样本 / 诚实重试 | `event_mismatch`（origin 指向原 eval 记录）/ 无 |
| 设计边界 | 改 `.eval` 样本 `scores` 字段 | 无（故意不比，已在 README 与矩阵同时标注） |

退出码：`matrix` 全过 0 / 有行失败 1；`demo` 等于第二个场景的判定（篡改 → 1）；`bench` 恒 0。校验器的判定语义是：存在任何 finding → 1，否则 0（`inconclusive` 只进文案，不改变退出码，与参考设计一致）。

## 建模边界

**已建模**：键文法与 URL 编码、版本列表语义（最新在前、取最早版本）、记录解析与校验（含 `STORE_VERSION` 比较）、`settings`（Object Lock 未启用的报错开关）、`overwrite`（多版本 + delete marker）、`missing_start`、`nonce`、`unlisted_attempt`、`record_count`、`late_event_version`、`unreadable_record`（解析失败与重建失败）、`malformed_record`、`unstored_eval`、`unstored_sample`（无闭合 attempt / 非规范成员名 / 内部 id 不一致 / closing 未声明已写入）、`missing_sample`、`missing_eval_file`、`event_mismatch`、`stopped / not_logged / inconclusive` 与 `_closed_by_retry`、prior-eval 复用链。

**未建模**（有意留白，避免变成第二个框架）：rescore 链（`rescores/...` 键只报 `unsupported_rescore`）、附件 / 消息池 / 调用池（记录里保留空列表占位）、真实对象存储与对象锁探测（`probe_append_only` 由构造参数替代）、HTTP / S3 provider、真正的 `.eval` ZIP 与 JSON 深嵌套解析（本模型把 `.eval` 抽象为内存中的 `EvalFile`，ZIP + zstd 读取见同系列 `eval-log-recheck`）、`codec` 级别的字符边界细节。

## 已知局限

- 模型是对参考设计的**独立转写**而非直接调用上游代码；若上游改动键文法或重建规则，需要同步更新（`evchain/records.py` 顶部注明了键文法）。
- 对"未检查的 eval"（缺 start 或存在不可读记录）做了简化：不提供其 sample closing 记录去结算更早 eval 的停止样本；链上重试复用的样本会因此报 `unstored_sample`，而参考实现会继续结算。矩阵未覆盖这条路径，README 明确写出。
- 归因的 `origin_seq` 指向"存储该事件获胜版本的那条记录"；若一条记录里同时存了多条事件，它只能定位到记录级，不下钻到记录体内的行号（行号由 `event_id` 二次查找可得）。
- 检测矩阵是**用例表**不是形式化证明：27 行的期望由人工按参考语义编写，只能说明这些已列举的攻击面行为正确，不能推出"任何篡改都必然被抓"；例如 `.eval` 的 `scores`、`status`、summary 改动按设计不可见（B0 行）。
- 基准是 CPython 3.13 单机、5000 事件规模的微基准；归因开销与基线在噪声量级（-2% ~ +7%），不外推到更大规模或其它解释器。

## 目录结构

```text
tamper-evidence-lens/
├── evchain/
│   ├── records.py     # 键文法、记录构造/解析与校验、UnreadableRecord/NewerStoreVersion
│   ├── store.py       # MemoryStore 版本语义 + 篡改侧 helper（force_version/delete marker/rewrite/drop）
│   ├── scenario.py    # 诚实运行模拟器、事件脚本与边界批次、retry 世界、ground-truth 助手
│   ├── rebuild.py     # 重建事件（最新版本胜、首次出现定序）+ 迟到版本检测
│   ├── compare.py     # JSON 相等、嵌套 JSON Pointer 归因、有界 diff、compare_events
│   ├── checker.py     # 校验器：findings/stopped/not_logged/inconclusive + 退出码 +  verdict
│   ├── adversary.py   # 27 行篡改字母表、期望断言、检测矩阵执行
│   ├── report.py      # CJK 显示宽度对齐表格、报告与矩阵渲染
│   ├── bench.py       # 基线 vs 带归因比较、重建吞吐
│   └── cli.py         # demo / matrix / bench
├── tests/
│   ├── test_records.py   # 键文法、引号编码、解析校验、版本与类型错误
│   ├── test_rebuild.py   # 最新版本胜/首次出现定序、pending 替换、迟到版本
│   ├── test_compare.py   # JSON 相等语义、pointer 下降/转义/缺失方向、长度差、diff 上限
│   ├── test_checker.py   # 诚实基线、settings、missing/extra、归因字段、不可结论三分、retry 链
│   ├── test_matrix.py    # 27 行全部通过、攻击面覆盖、归因精确度、未检出集合固定
│   ├── test_report.py    # 显示宽度对齐、表格列对齐、报告/矩阵文案
│   └── test_cli.py       # 三个命令的退出码与输出
├── LICENSE
└── README.md
```
