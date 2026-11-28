# 经典 EVT 碎片取证证据力评估报告

**对象**：`dissect/eventlog/evt/evt.py`（完整文件迭代 `Evt.__iter__` 与片段解析 `parse_chunk`）、`dissect/eventlog/evt/c_evt.py`（结构定义）、`examples/scrape_evt.py`（磁盘刮取示例）。
**问题**：脱离完整文件的 EVT 碎片仍能解析出可读事件，但其记录号与时间戳不足以证明该事件属于"当前活动日志"。本报告基于代码实际行为，评估两条解析路径建立事件身份与顺序的不同依据，并给出判据建议。

---

## 1. 两条解析路径的代码现状

### 1.1 完整文件迭代（`Evt` 类，`evt.py:46-184`）

完整文件路径在解析任何事件内容之前，先建立三层"外部框架"：

1. **文件头（`EVENTLOGHEADER`，`c_evt.py:11-24`）**
   - 校验 `Signature == b"LfLe"`（`evt.py:62-63`），签名不符直接抛错；
   - 读取 `StartOffset` / `EndOffset`（活动记录区边界）、`CurrentRecordNumber` / `OldestRecordNumber`（活动记录号区间）、`MaxSize`、`Flags`、`Retention`（`evt.py:67-71`）。

2. **脏文件与 EOF 记录交叉验证（`evt.py:73-92, 133-147`）**
   - 若 `Flags` 含 `ELF_LOGFILE_HEADER_DIRTY`，认为文件头可能过期，用 `find_needle` 搜索浮动 EOF 记录的特征字节（`DIRTY_NEEDLE`，`evt.py:43`），以 `EVENTLOGEOF` 中的 `BeginRecord` / `EndRecord` / `CurrentRecordNumber` / `OldestRecordNumber` **覆盖**文件头元数据；
   - 迭代途中遇到 EOF 记录时（`is_eof_record`，`evt.py:263-268`），将其元数据与已知值比对：一致则正常终止，不一致则更新元数据并从头重读（`evt.py:138-147`）。即文件头与 EOF 记录互为佐证。

3. **记录链式遍历与回绕处理（`evt.py:94-184`）**
   - 从 `start_offset` 起，按 `pos + record.Length` 顺序推进，记录之间通过长度字段形成**连续链**；
   - 记录跨越文件末尾时，按日志回绕语义拼接"文件尾部 + 文件头之后"的两段（`evt.py:152-169`）；
   - 有 `UserSidOffset > MaxSize` 的合理性检查，异常记录被跳过（`evt.py:175-179`）；
   - 有防死循环保护（同一位置不重复、`start_offset` 最多读两次）。

因此，完整文件路径下每条产出记录的身份由**链上位置 + 记录号落在 `[OldestRecordNumber, CurrentRecordNumber]` 区间 + 文件头/EOF 双重元数据**共同锚定；顺序由链式遍历顺序与记录号区间共同保证。

### 1.2 片段解析（`parse_chunk`，`evt.py:276-282`）与刮取示例（`scrape_evt.py`）

- `parse_chunk(chunk)` 只要求输入"以 `EVENTLOGRECORD` 头开头"的字节串，仅做两件事：排除 EOF 记录和文件头记录（`is_eof_record` / `is_header_record`），然后直接 `parse_record`。
- `scrape_evt.py` 在原始磁盘上搜索 `b"LfLe\x00"`（即记录 `Reserved` 字段的签名值 `0x654c664C`），回退 4 字节到 `Length` 字段，按固定 0x10000 字节截取尝试解析，异常即静默吞掉（`scrape_evt.py:83-97`）。

片段路径**没有**以下任何一项：

| 缺失项 | 在完整文件路径中的作用 |
|---|---|
| 文件头签名与版本校验 | 证明文件是 EVT 日志 |
| `StartOffset`/`EndOffset` 范围 | 证明记录位于活动记录区内 |
| `CurrentRecordNumber`/`OldestRecordNumber` | 证明记录号属于当前活动区间 |
| EOF 记录交叉验证 | 元数据第二来源，检测头过期 |
| `Length` 链与回绕拼接 | 建立记录间顺序与边界 |
| 记录尾部 `Length` 副本校验 | （格式上有尾部长度副本，但**代码两条路径都未校验**，见 §4） |
| `UserSidOffset > MaxSize` 检查 | 剔除结构异常记录（`parse_chunk` 无此检查） |

`parse_chunk` 甚至不校验 `Reserved == 0x654c664C`——签名检查只存在于刮取示例的 needle 里，库函数本身对任何 56 字节以上、碰巧能按结构体解析的字节串都会产出"可读事件"。

---

## 2. 三类证据各自能支持的取证结论

### 2.1 原始范围（文件头 `StartOffset`/`EndOffset`/`MaxSize` + 记录链）

- **能支持**：记录是否位于日志的活动写入区；记录边界是否完整（链上前后记录长度衔接、回绕拼接）；该文件作为日志的整体容量与回绕状态（`ELF_LOGFILE_HEADER_WRAP`）。
- **不能支持**：单条记录内容的真实性（范围只框定"在哪里"，不证明"写了什么"）。
- **碎片场景**：完全缺失。一个脱离文件的 chunk 没有偏移上下文，`parse_chunk` 连 chunk 来自哪个文件、哪个偏移都不知道。

### 2.2 控制信息（`Flags`、`CurrentRecordNumber`/`OldestRecordNumber`、EOF 记录、`Retention`）

- **能支持**：活动记录号区间（判断某记录号是否"在册"）；日志是否脏关闭（dirty）、是否已回绕、是否归档（`ELF_LOGFILE_ARCHIVE_SET`）；文件头与 EOF 记录是否一致（不一致时代码以 EOF 为准，这本身提示文件被异常截断或正在写入）。
- **不能支持**：`CurrentRecordNumber`/`OldestRecordNumber` 只是计数器快照，不携带哈希或校验和，无法防止记录内容被篡改后重放。
- **碎片场景**：完全缺失。碎片中的 `RecordNumber` 是一个**没有参照系的裸数字**——日志每回绕一代，旧记录号就被复用，同一 `RecordNumber` 可对应多代不同事件。

### 2.3 事件内容（`RecordNumber`、`TimeGenerated`/`TimeWritten`、`EventID`、`SourceName`、`Computername`、`UserSid`、`Strings`、`Data`）

- **能支持**：事件"说了什么"——来源、计算机名、用户 SID、消息字符串、二进制数据。这些内容对**线索发现**（lead generation）有直接价值，例如从残留碎片中恢复出一台计算机名、一个用户名、一条登录失败消息。
- **不能支持**：
  - **归属**：`Computername`/`SourceName` 只是事件自报字段，不能证明碎片来自哪台机器的哪个日志文件；
  - **时序**：`TimeGenerated`/`TimeWritten` 是写入时的自报时间戳（`evt.py:232-233` 直接 `fromtimestamp` 转换，无任何合理性检查），无法与日志的写入顺序互相印证；
  - **完整性**：`parse_record` 按 `StringOffset`/`DataOffset` 在缓冲区内寻址读取（`evt.py:216-228`），只要偏移落在 chunk 内就能读出内容——chunk 被截断时可能读到邻接记录的残留字节而毫无报错。

---

## 3. 可读片段何时仍缺少完整性或日志归属证据

依据上述代码行为，以下情形中 `parse_chunk`/刮取**会产出可读事件，但证据链不成立**：

1. **记录号无区间可对照**：没有文件头/EOF 记录时，`RecordNumber` 无法判定是否落在活动区间 `[Oldest, Current]` 内。它可能属于已被回绕覆盖的旧一代日志（残留字节），也可能是当前活动事件——二者在碎片层面不可区分。
2. **时间戳无锚点**：`TimeGenerated`/`TimeWritten` 是 32 位秒级时间戳，碎片场景下没有相邻记录链可验证其单调性，也没有文件元数据（文件时间、日志代际）可对照。旧记录被覆盖后，其时间戳仍然"可读"。
3. **结构自洽但来源不明**：`Reserved == 0x654c664C` 只证明这 4 字节像记录签名，不证明它仍是日志的一部分。未分配空间、交换文件、内存转储中都可能有完整可解析的记录残留。
4. **截断污染**：`scrape_evt.py` 固定截取 0x10000 字节，`parse_record` 按记录内偏移寻址。若真实记录比截取窗口短，或 `Length` 字段本身损坏，`Strings`/`Data` 可能读入后续无关字节，产出"可读但拼接错误"的内容，且无任何报错。
5. **无尾部校验**：EVT 记录在末尾有 `Length` 副本，但代码（两条路径）均未校验首部长度与尾部长度一致，因此"结构完整"这一最基本的完整性指标在当前实现中从未被验证。

**结论**：可读性（parse 成功）只证明"字节模式与结构体兼容"，既不证明完整性，也不证明归属。记录号和时间戳是**事件级自报字段**，其证明力依赖于日志级控制信息（范围区间、记录号区间、EOF 交叉验证），而后者在碎片中全部缺失。

---

## 4. 判据建议：保留可用内容，但不把残留字节认成完整活动事件

### 4.1 代码现状（已实现）

- 完整文件路径：头签名校验、dirty 时 EOF 元数据覆盖、EOF 交叉验证、链式遍历、回绕拼接、`UserSidOffset` 合理性检查（`evt.py:175-179`）。
- 片段路径：仅排除 EOF/文件头记录（`evt.py:280-281`）；刮取示例用 `LfLe` needle 定位（`scrape_evt.py:83`）。
- 两条路径共用的 `parse_record` 不做任何长度/边界/尾签校验。

### 4.2 建议（未实现，按证据强度分级）

**A. 输出分级——给每条碎片记录标注证据等级，而不是静默产出与完整文件记录同构的 `Record`：**

| 等级 | 判据 | 可下的结论 |
|---|---|---|
| L3 活动事件 | 有完整文件头 + EOF 交叉验证 + 记录号在活动区间 + 链上位置有效 | 属于当前活动日志，顺序可信 |
| L2 归属可信的残留 | 碎片来自已识别的 `.evt` 文件镜像，文件头可解析但记录不在活动链上（如已被覆盖区） | 属于该日志的历史一代，时间/记录号可参考但顺序不可信 |
| L1 来源不明的可读记录 | 仅结构可解析（如裸磁盘刮取），无文件上下文 | 仅作线索：内容可引用，归属、时序、完整性均不可断言 |

**B. 解析时校验（低成本、可立即加入 `parse_chunk`）：**

1. 校验 `record.Reserved == 0x654c664C`（记录签名），把刮取示例里的隐式前提变成库函数的显式检查；
2. 校验 `record.Length >= EVENTLOGRECORD_SIZE` 且 `record.Length <= len(chunk)`，并校验 chunk 末尾 4 字节等于 `record.Length`（EVT 尾部长度副本）——三者同时满足才可视为"结构完整"；
3. 将 `UserSidOffset`、`StringOffset`、`DataOffset` 及对应长度全部约束在 `[EVENTLOGRECORD_SIZE, record.Length)` 内，越界即降级或拒绝，避免截断污染被静默读入；
4. 对 `TimeGenerated`/`TimeWritten` 做合理性检查（非零、不晚于分析时间、`TimeWritten >= TimeGenerated`），失败时保留字段但标记可疑。

**C. 归属与顺序的表述纪律：**

- 碎片记录不得仅凭 `RecordNumber` 排序或去重——记录号跨代复用，只有与同一文件头的 `[Oldest, Current]` 区间对照后才有意义；
- 报告中应区分"事件内容称 X 发生于 T"（自报字段）与"日志在 T 时刻写入了事件 X"（需要控制信息佐证），碎片只能支持前者；
- 保留全部可解析内容（包括 L1 级），但在数据模型中携带 `evidence_level` 与来源偏移，使下游消费者无法把残留字节误当作完整活动事件。

---

## 5. 总结

完整文件迭代通过**文件头范围 + 记录号区间 + EOF 交叉验证 + 长度链**四重外部框架建立事件身份与顺序；片段解析只有事件自报字段，可读性不等于证据力。当前代码中 `parse_chunk` 缺少签名、长度、尾签与偏移边界校验，会把结构上碰巧可解析的残留字节产出为与活动事件无差别的 `Record`。建议以"结构完整性校验 + 证据等级标注"的方式保留碎片内容的线索价值，同时阻止其被解释为当前活动日志的完整事件。
