# 脏关闭 EVT 文件的游标、采用顺序与事件可见性

分析对象：`dissect.eventlog`（提交 `45265aa`，`dissect/eventlog/evt/evt.py`）。
样本：`tests/_data/TestLog.evt`（干净关闭）、`tests/_data/TestLog-dirty.evt`（脏关闭）。
运行环境：Python 3.12 + `dissect.cstruct 4.7`；`python3 -m pytest tests/test_evt.py` 结果 `2 passed`。

本报告只依据源码与文件中的原始控制信息（文件头、EOF 记录、记录头）下结论；所有实测输出均由独立脚本在样本的逐字节副本上重放得到，构造方法见附录 A，场景编号见附录 B。
报告中的"pass1 / pass2"统一指对**同一个 `Evt` 实例**连续两次 `iter()`；每次 `iter()` 都从当时的 `start_offset` 重新开始，因此中途采纳会改变后续 pass 的起点。

---

## 0. 结论摘要

1. **采用顺序**：构造时先无条件用文件头填四个游标字段（`evt.py:67-71`），**只有** `Flags & DIRTY` 为真时才用"文件中第一个 EOF 特征串"整体覆盖（`evt.py:76-81`、`evt.py:88-92`）。之后**任何**文件的遍历若读到 EOF 记录，都会在 Begin/End 不等时再次覆盖并跳到新起点重读（`evt.py:142-147`）。因此同一文件存在三个游标写入点，最后一次写入生效。
2. **`EndOffset` 不是循环边界**：`__iter__` 从不以 `end_offset` 约束读取范围——它唯一的**读取点**是 `evt.py:138` 的相等比较（写入点在 `evt.py:68` / `90`）。可见记录集由"起点游标 + 记录链 + 位置/次数守卫"决定，文件头声明的结束偏移只在"能否在链中遇到一条 Begin/End 恰好相等的 EOF 记录"这件事上起作用。
3. **首事件**由迭代开始时的 `start_offset` 决定：可能是文件头 `StartOffset`、脏文件第一个 EOF 的 `BeginRecord`，或上一次遍历中途采纳的 `BeginRecord`。**末事件**由终止条件决定，而终止条件与 `EndOffset` 基本无关。
4. **记录号不做任何校验**：`RecordNumber` 原样输出，不排序、不按 `Oldest/Current` 过滤、不检查单调性；`CurrentRecordNumber` 是"下一个待分配号"，不是最后一条记录的号。
5. **尾部字节数是隐藏开关**：进入 EOF 判定要求当前位置剩余 `≥ 56` 字节，而 EOF 记录本身只有 40 字节。链尾之后只留 40 字节时 EOF **读不到**，终止退化为"短尾 + `start_offset == 0x30`"；再补 ≥ 16 字节（共 ≥ 56）即可读到并参与判断。相同头/EOF 语义下，仅尾部长度不同，`pass 1` 的可交付集合就会从完整变为截断（实测：EOF 后填充 0/4/8/12/15 字节 → `[4,5,1,2,3]`；填充 16/20/24 字节 → `[4,5]` 且游标被修正）。
6. 源码**不保证**恢复完整性：首个特征串命中即采纳、命中点可落在任意字节、记录可被静默跳过、可重复交付、且存在多种无界循环路径（详见第 7 节）。

---

## 1. 控制信息来源（原始事实）

### 1.1 文件头 `EVENTLOGHEADER`（`c_evt.py:11-24`，48 字节）

| 字段 | 偏移 | 本报告关注点 |
| --- | --- | --- |
| `HeaderSize` | 0x00 | 解析器不校验；`_post_header_offset` 取"读完 48 字节后的 `tell()`"（`evt.py:65`），实际恒为 0x30 |
| `Signature` | 0x04 | 仅此处校验 `LfLe`（`evt.py:62-63`） |
| `StartOffset` | 0x10 | 非脏文件的首个起点 |
| `EndOffset` | 0x14 | **仅**参与 `evt.py:138` 的相等比较 |
| `CurrentRecordNumber` | 0x18 | 下一个待分配记录号 |
| `OldestRecordNumber` | 0x1C | 存活区间最老号 |
| `MaxSize` | 0x20 | 记录接受阈值（`evt.py:175`），**不被 EOF 更新** |
| `Flags` | 0x24 | bit0 = DIRTY，决定是否扫描特征串（`evt.py:85-86`） |

### 1.2 文件尾控制记录 `EVENTLOGEOF`（`c_evt.py:45-56`，40 字节）

`RecordSizeBeginning=0x28, One=0x11111111, Two=0x22222222, Three=0x33333333, Four=0x44444444, BeginRecord, EndRecord, CurrentRecordNumber, OldestRecordNumber, RecordSizeEnd=0x28`。

两处判定标准**不一致**：

- 特征串 `DIRTY_NEEDLE`（`evt.py:43`）= 前 20 字节（`RecordSizeBeginning/One/Two/Three/Four`），用于构造期扫描；
- 记录级判定 `is_eof_record`（`evt.py:263-268`）只要求 `Length==0x28 且 Reserved==0x11111111 且 TimeWritten==0x44444444`，**不要求** `Two/Three`。

后果：一条 `Two/Three` 被破坏的 EOF 记录会被遍历识别为终止符（B4），但脏文件的构造期扫描找不到它（I2）——同一结构"可作终止符但不可被发现"。

### 1.3 两个样本的实际控制信息

干净样本 `TestLog.evt`（984 = 0x3D8 字节）：

```
header: HeaderSize=0x30 Sig=LfLe Start=0x30 End=0x3B0 Current=6 Oldest=1
        MaxSize=0x3D8 Flags=0x0 Retention=0x93A80
raw   : 30000000 4c664c65 01000000 01000000 30000000 b0030000
        06000000 01000000 d8030000 00000000 803a0900 30000000
EOF @0x3B0: Begin=0x30 End=0x3B0 Current=6 Oldest=1
raw      : 28000000 11111111 22222222 33333333 44444444
           30000000 b0030000 06000000 01000000 28000000
```

脏样本 `TestLog-dirty.evt`（65536 = 0x10000 字节）：

```
header: HeaderSize=0x30 Sig=LfLe Start=0x30 End=0x30 Current=1 Oldest=0
        MaxSize=0x10000 Flags=0x1(DIRTY) Retention=0x15180
raw   : 30000000 4c664c65 01000000 01000000 30000000 30000000
        01000000 00000000 00010000 01000000 80510100 30000000
EOF @0x3B0: Begin=0x30 End=0x3B0 Current=6 Oldest=1   （与干净样本逐字节相同）
```

记录链（两文件一致，记录头 56 = 0x38 字节）：

| # | 偏移 | Length | RecordNumber | TimeGenerated (UTC) | EventID |
| --- | --- | --- | --- | --- | --- |
| 1 | 0x030 | 0xA8 | 1 | 2021-07-21T02:40:16 | 1 |
| 2 | 0x0D8 | 0x9C | 2 | 2021-07-21T02:40:46 | 2 |
| 3 | 0x174 | 0xA0 | 3 | 2021-07-21T02:41:00 | 3 |
| 4 | 0x214 | 0xCC | 4 | 2021-07-21T03:11:38 | 65534 |
| 5 | 0x2E0 | 0xD0 | 5 | 2021-07-21T03:16:51 | 5 |

0x2E0 + 0xD0 = 0x3B0，恰好是 `EndOffset` 与 EOF 记录位置。两文件后部内容不同：

- 干净文件在 0x3B0+0x28=0x3D8 处结束。
- 脏文件在 0x3B0 之后还有 0xFC28 字节：0x3D8–0x1000 全为零，0x1000 之后为大量非零字节（实测该区域 `LfLe` 出现 0 次、EOF 特征串出现 0 次）。其长度足以让 0x3B0 处的 EOF 被迭代读到（`size - 0x3B0 = 0xFC50`，远大于 56）。

两个样本的文件头**并不相同**（干净的是 `Start=0x30 End=0x3B0 Current=6 Oldest=1`，脏的是 `Start=End=0x30 Current=1 Oldest=0`），但 0x3B0 处的 EOF 记录逐字节相同。结果二者都交付 5 条，却走了**不同路径**：干净文件靠 T3（短尾 + `start==0x30`）终止，且从未解析 EOF；脏文件靠构造期采纳 EOF 得到游标，再由 T5（读到相等 EOF）终止。

**关键对照**：脏文件的文件头描述的是"刚创建、无事件"的状态（Start==End、Current=1、Oldest=0），而 EOF 记录描述的是"5 条事件"的状态（Begin=0x30、End=0x3B0、Current=6、Oldest=1）。谁被采纳，直接决定恢复结果。

---

## 2. 采用顺序

### 2.1 构造阶段（`evt.py:60-92`）

```
60   header = EVENTLOGHEADER(fh)          # 读 48 字节
65   _post_header_offset = fh.tell()      # 恒 0x30
67-71 游标 = header.{StartOffset, EndOffset, CurrentRecordNumber, OldestRecordNumber}
76   if Flags & DIRTY:
77       for offset in find_needle(fh, DIRTY_NEEDLE):
78-80        seek(offset); 游标 = EOF.{BeginRecord, EndRecord, Current, Oldest}
81           break                        # 只用第一个命中
82       else: raise ValueError("Dirty evt file with no floating EOF record")
```

要点：

- 扫描起点是 `_post_header_offset`（0x30），**0x30 之前写入的特征串永远不会被看到**。实测：只在 0x24 处放 needle → 核心仍按头部的 `0x30/0x30` 初始化；让 needle 从 0x20 开始跨越 0x30 → 扫描报 `ValueError: Dirty evt file with no floating EOF record`（因为它从 0x30 才开扫，看到的只是 needle 的后半段）。
- 扫描是 **20 字节字节模式**匹配，不是记录遍历；不做对齐、范围、序号校验。
- `find_needle`（`evt.py:187-201`）每次读 4096 字节、回溯 19 字节，每次读取只报告**一个**命中，然后无条件跳到 `块起点 + 4096 − 19`（`evt.py:201`）。因此：跨块边界的 needle 能命中（起点 4095 命中 4095）；同一扫描窗口内命中点之后的后续 needle 被跳过（needle 在 100 与 200 → `[100]`；在 4096 与 5000 → `[4096]`）。只有第一个返回值被 `break` 采纳。
- `_update_meta_from_eof_record`（`evt.py:88-92`）只复制 `BeginRecord/EndRecord/Current/Oldest` 四个字段，**不复制 `MaxSize`**（`MaxSize` 属于文件头，且之后不再变化）。

### 2.2 迭代阶段的中途回滚（`evt.py:133-147`）

遍历中读到 `is_eof_record` 为真的记录时：

```
138  if eof.BeginRecord == self.start_offset and eof.EndRecord == self.end_offset:
141      break                       # 视为终止符
145  self._update_meta_from_eof_record(eof)
146  fh.seek(self.start_offset)      # 用新起点重读
147  continue
```

- 相等判定**只看 Begin/End**，不看 `Current/Oldest`。所以 EOF 的序号字段单独不一致时完全被忽略（B3、B4 实测游标保持 6/1，EOF 却写 9/7）；而一旦因 Begin/End 不等而进入采纳分支，`Current/Oldest` 会被**整体照抄**——E3 的 EOF 写 `Begin=0xd8 End=0x214 Current=7 Oldest=2`，遍历后游标正是 `0xd8/0x214/7/2`，尽管交付序列只有 `[1,2]`。构造期（`evt.py:88-92`）同样是一次性照抄，不比较新旧：A8 的 EOF 写 `Current=3 Oldest=2`，游标就是 3/2，但仍交付 1..5。
- 回滚后用新 `start_offset` 重读；但 `read_from_start_limit` 是在"`pos == self.start_offset`"时递减的（`evt.py:113-114`），新起点立刻触发递减，导致本次遍历立即结束（`evt.py:116-117`）。所以中途采纳**不会**在同一个迭代器里补读前缀：C2 的 pass1 只交付 `[4,5]`（采纳把起点从 0x214 改成 0x30，随即因次数限制结束），要到 pass2 才交付 `[1..5]`。B2 同理，pass1 已走完全链故为 `[1..5]`，仅 `end_offset` 被改为 0x2E0。

### 2.3 三个游标写入点与优先级

| 顺序 | 位置 | 触发条件 | 生效字段 |
| --- | --- | --- | --- |
| 1 | `evt.py:67-71` | 总是 | Start/End/Current/Oldest（来自文件头） |
| 2 | `evt.py:77-81` | `Flags & DIRTY` 且找到特征串 | 同上 4 字段（来自第一个 needle） |
| 3 | `evt.py:145` | 遍历中读到 EOF 且 Begin/End 与当前游标不符 | 同上 4 字段（来自链中 EOF） |

优先级即"最后写入者胜出"。注意写入点 3 在"相等"时不写入（`break` 之前没有赋值），所以一条与游标相等的 EOF 记录既不改序号、也不改范围——它只是终止符。

### 2.4 被采纳的 EOF 不修复 `MaxSize`

`evt.py:175` 用 `record.UserSidOffset > self.header.MaxSize` 作为唯一的记录接受判据。`MaxSize` 永远取自文件头。因此：

- 脏文件即使范围被 EOF 修正，若头部 `MaxSize` 过小，所有记录仍会被整体丢弃（实测 H1：`MaxSize=0x40` 时 5 条记录一条不出）。
- 反之，`MaxSize` 偏大时任何记录的 `UserSidOffset` 都能通过，等于不做有效性筛选。

---

## 3. 终止条件

### 3.1 条件清单

`__iter__` 中真正能结束或改写循环的位置：

| # | 行 | 条件 | 后果 | 用到 `end_offset`？ |
| --- | --- | --- | --- | --- |
| T1 | 108-111 | `pos == last_pos`（连续两轮同位置） | break | 否 |
| T2 | 113-117 | 第 2 次到达 `start_offset`（`read_from_start_limit` 2→1→0） | 在第 2 次到达处 break | 否 |
| T3 | 119-126 | 剩余 `< 56` 字节且 `post_header_offset == start_offset` | break | 否 |
| T4 | 119-129 | 剩余 `< 56` 字节且 `post_header_offset != start_offset` | 跳回 0x30 继续 | 否 |
| T5 | 133-141 | 读到 EOF 且 `Begin==start && End==end` | break | **是**（仅此一处） |
| T6 | 133-147 | 读到 EOF 但 Begin/End 不等 | 采纳 + 跳到新起点重读 | 是（作为比较对象） |
| T7 | 152-169 | `next_pos > size` | 从文件头处拼接记录剩余部分 | 否 |
| T8 | 171-173 | `next_pos == size` | 跳回 0x30（回绕） | 否 |
| T9 | 175-179 | `UserSidOffset > MaxSize` | 跳过该记录 | 否 |

`last_pos` 只在成功 `yield` 之后更新（`evt.py:183`）；T9 的 `continue` 路径**不更新** `last_pos`，这是后面无界循环的一个成因。

### 3.2 干净文件真正的终止原因

干净样本单次遍历的实测轨迹（逐行插桩）：

```
pos=0x030 读记录1 (len 0xA8) → yield 1
pos=0x0D8 读记录2 (len 0x9C) → yield 2
pos=0x174 读记录3 (len 0xA0) → yield 3
pos=0x214 读记录4 (len 0xCC) → yield 4
pos=0x2E0 读记录5 (len 0xD0) → yield 5 → next_pos=0x3B0
pos=0x3B0: size-pos = 0x3D8-0x3B0 = 0x28 < 0x38
           post_header_offset(0x30) == start_offset(0x30) → T3 break
```

即：**EOF 记录从未被解析**（它只有 40 字节，而进入读取分支需要剩余 ≥ 56 字节）。终止依赖的是"`StartOffset` 恰好等于 0x30"。两种反例可区分代码的真实机制：

- `StartOffset` 是**可达的记录边界**但非 0x30（K1，`Start=0xD8`）：尾部 T3 不成立 → T4 跳回 0x30 → 顺序读出 `[2,3,4,5,1]` → 链回绕到 0xD8（等于 `start_offset`）→ T2 的计数用尽而 break。终止靠"回到起点"而非 `EndOffset`。
- `StartOffset` **不可达**（M3 `0x40`、D4 `0x0`、D5 `0x800`）：T3 与 T2 都不触发，T4 反复跳回 0x30，遍历不终止。

对**回绕（wrapped）**的干净文件则不同：EOF 标记位于 `EndOffset` 处，其后方仍有余量（F1 实例中 `EndOffset=0x174`、文件长 0x8A0，自 EOF 起至文件尾共 0x72C 字节），因此剩余 ≥ 56 字节，EOF 会被读到并由 T5 正常终止（实测 F1：`[12,10,11]` 后 break）。若该标记缺失，F2 会多交付陈旧记录 9 并直到零长度伪记录才停止（`[12,10,11,9,0]`）。

### 3.3 尾部字节数是隐藏开关

链尾之后剩余不足 56 字节时，EOF 记录不可见；达到 56 字节（本例需在 40 字节 EOF 后再有 ≥ 16 字节）即可见。实测：

| 场景 | 尾随字节（EOF 之后） | pass1 交付 | 遍历后游标 |
| --- | --- | --- | --- |
| C1：头 `Start=0x214`，EOF 在文件最后 40 字节 | 0（剩余 40 < 56） | `[4,5,1,2,3]` | 不变（0x214 / 0x3b0 / 6 / 4） |
| C2：同上 + 100 字节填充 | 100（剩余 140 ≥ 56） | `[4,5]` | 被 EOF 修正为 0x30 / 0x3b0 / 6 / 1 |
| F1：回绕，EOF 在 `EndOffset` 且后有旧数据 | 0x72C | `[12,10,11]` | 不变 |
| F2：回绕，`EndOffset` 处无标记 | — | `[12,10,11,9,0]` | 不变 |

同一份"头 + EOF"的控制语义，仅因尾部长度不同，pass1 的可见集从 5 条变为 2 条（C1/C2）。这不是记录内容变化，而是终止条件切换导致的。

### 3.4 无界循环条件（源码未设迭代上限）

实测可复现的无界路径：

1. **采纳的起点在链中不可达**（`Begin` 指向空洞或超过文件尾）：D5（`Begin=0x800`，文件仅 0x3D8）。T2 永不触发、T3 因 `start != 0x30` 不成立、T1 因位置持续变化不触发，于是回绕后无限重复。M4 则是在**跨 pass**层面因两条 EOF 交替改写游标而反复切换起点。
2. **起点未对齐到记录边界**：M3（头部 `Start=0x40`）、M2（`Begin=0x40`）。两处落在记录头内部的字节被当作 `EVENTLOGRECORD` 解析，`UserSidOffset` 超出 `MaxSize`，T9 直接跳过，随后回绕重复。
3. **零长度记录 + `UserSidOffset > MaxSize`**：`Length==0` 使 `next_pos==pos`，T9 的 `continue` 又跳过 `last_pos` 更新，于是 T1 也失效，同一位置被无限重读。实测在记录链之后追加 64 字节的 `Length=0, UserSidOffset=0xFFFFFFFF` 块时，`EVENTLOGRECORD` 被解析 200 次仍未结束（脚本在第 200 次强制中断）。注意这与第 4.2 节 X1 的 `Length=0, UserSidOffset=0` 不同：后者通过 T9，会走到 `parse_record` 并在尾部不足时抛 `EOFError`。
4. **`Begin == 0`/`End == 0`**：D4 从 0x0 开始把文件头当成一条记录（`Length=0x30, RecordNumber=1`）输出，然后进入 1..5 的重复。

源码中没有任何"最多尝试 N 次"或访问集合去重；唯一的环检测是 T1。

---

## 4. 首末事件与记录号如何被共同约束

记一次遍历（一个 `iter(evt)` 对象）的输出序列为 `R = (r₁, …, rₙ)`。

### 4.1 首事件 `r₁`

`r₁` 是遍历开始时 `self.start_offset` 处、能通过 `EVENTLOGRECORD` 解析与 T9 判定的第一条记录。`start_offset` 的取值顺序：

```
文件头 StartOffset                     （总是先写入）
  → 脏文件第一个 needle 的 BeginRecord   （构造期覆盖）
  → 遍历中遇到的 EOF 的 BeginRecord      （运行时覆盖，且当次遍历随即结束）
```

所以首事件与 `EndOffset`、`Current/Oldest` 无关；它完全是"最后一个写入游标的 BeginRecord"的函数。实测：

- 干净样本：`start=0x30` → 首事件记录号 1，时间 02:40:16Z，EventID 1。
- 脏样本：构造期用 EOF 覆盖为 `start=0x30` → 首事件同样是记录号 1。若把 DIRTY 位清掉让构造期不扫描（I4），首事件仍是 1，但游标初始是 `0x30/0x30/1/0`（"0 条事件"），要等遍历读到 EOF 才被修正为 `6/1`——即首事件"恰好正确"，依据却来自遍历副作用而非头部。
- C1：`start=0x214` → 首事件是记录号 4（时间 03:11:38Z），而不是最老的记录 1。
- D6：伪造 needle 落在记录 2 的头部字节上 → 首事件是 4，且记录 2 因头部被破坏被静默丢弃，序列为 `[4,5,1,3]`。
- K1：`start=0xD8` → 首事件是记录号 2，序列 `[2,3,4,5,1]`（回绕后才出现记录 1，末事件反而是 1）。

### 4.2 末事件 `rₙ`

`rₙ` 是触发 T1–T6 中任一终止条件之前最后一条成功 `yield` 的记录。由于终止条件大多数是位置/次数型，`rₙ` 与 `EndOffset` 没有必然关系，也**不一定**是记录号最大或时间最新的那条：

- 干净样本：`r₅` = 记录 5，T3 触发（短尾 + start==0x30）。
- 脏样本：`r₅` = 记录 5，T5 触发（0x3B0 处 EOF 与游标完全相等，`evt.py:138`）；此时 `EndOffset` 才真正参与。
- E1：链中 rec3 处存在一条与游标相等的 EOF（`Begin=0x30, End=0x174`）→ 在该处 break，记录 3–5 **永远不可见**，末事件变成记录 2。
- DUPB：链中 rec4 处存在一条与游标相等的 EOF → `[1,2,3]` 后 break，记录 4–5 不可见，末事件变成记录 3。
- E2：链中 rec3 处的 EOF `Begin=0xd8`（与游标不等）→ 采纳后本次遍历结束，pass1 末事件为记录 2（DUPA 的采纳点在 rec4，末事件为记录 3）。
- K1：`start=0xD8`、无 EOF 记录 → 序列 `[2,3,4,5,1]`，末事件是记录 1；终止由 T2 在**第二次**回到 `start_offset` 时触发（插桩可见 `lim` 从 2→1→0 三步）。
- H2：链尾为零填充 → 额外产出一条 `RecordNumber=0` 的伪记录（`Length=0`、各偏移为 0 时能被 `parse_record` 读出空字符串），随后 T1 结束。
- X1：零长度尾部 56–58 字节（记录头吃满，其后不足 2 字节可读源名）：`Length=0`、`UserSidOffset=0` 通过 T9，进入 `parse_record` 后读源/计算机名时越界，抛 `EOFError`，遍历以异常中止。尾部达到 60 字节则改为交付伪记录 0 后由 T1 结束（H2）。

### 4.3 记录号

`RecordNumber` 直接来自记录头偏移 +8（`parse_record` 不做任何过滤）。因此：

- 传递的记录号可以**从任意值开始**（C1 从 4 开始）、**回绕**（D2 为 `[4,5,1,2,3]`、K1 为 `[2,3,4,5,1]`）、**重复**（D4 为 `[1,1,2,3,4,5,1,…]`）、**跳号**（D6 为 `[4,5,1,3]`，缺 2）。
- `CurrentRecordNumber` 是"下一个待分配号"，不是最后一条的号。干净/脏样本都是 `Current=6`、最后一条 `5`，`Current - Oldest = 5` 与交付条数一致——这是**该文件内容自洽**的结果，不是代码保证。
- 实测 G1：文件头写 `Current=3, Oldest=2`，遍历仍交付 `[1,2,3,4,5]`；A8：EOF 写 `Current=3, Oldest=2`，同样交付 5 条。`Oldest/Current` 从不参与筛选。
- 实测 G4：陈旧 EOF 给出 `Current=3, Oldest=1`，实际交付 `[1,3,4,5]`（4 条，缺 2），用序号推算条数（2）与交付条数（4）完全不吻合。

### 4.4 汇总公式（源码实际语义）

```
首事件      = record_at(最后写入的 start_offset)        若可解析且未被 T9 跳过
传递集合    = 自 start_offset 沿 Length 链推进的记录      直到 T1/T2/T3/T5/T6 或异常
末事件      = 终止条件触发前的最后一条成功 yield
记录号      = 记录头 RecordNumber                       原样，不校验
事件总条数  ≠ Current - Oldest                          （代码不以此约束）
EndOffset   ∈ {EOF 相等比较的操作数}                     （不是边界）
```

---

## 5. 范围/元数据变更 → 可见性变化（实测矩阵）

| 变更 | 机制 | 实测结果 | 归类 |
| --- | --- | --- | --- |
| 脏样本：头 `Start=End=0x30, Cur=1, Old=0`，EOF `Begin=0x30 End=0x3B0 Cur=6 Old=1` | 构造期采纳 EOF | 交付 `[1..5]`，游标 0x30/0x3B0/6/1 | 正确恢复 |
| 干净样本：头与 EOF 完全一致 | 头生效，T3 终止 | 交付 `[1..5]`，两遍一致 | 正确恢复 |
| 头部 `Start` 0x30→0x214（干净，EOF 在文件尾 40 字节） | 首事件前移 | 每遍 `[4,5,1,2,3]`，游标不变 | 顺序错位 |
| 同上 + 尾部 100 字节填充 | EOF 变得可读 → 中途采纳 | pass1 `[4,5]`、游标修正；pass2 `[1..5]` | 重复交付 |
| 头部 `End` 0x3B0→0x2E0（干净 + 尾部填充，Begin 不变） | 不是读取边界；仅作为 EOF 比较对象 | 交付 `[1..5]`，游标 End 被改成 0x2E0 | 无影响（范围未收缩） |
| 链中 rec3 处插入与游标相等的 EOF 副本 | T5 提前终止 | pass1 `[1,2]`，记录 3–5 不可见 | 隐藏 |
| 链中 rec4 处插入与游标相等的 EOF 副本 | T5 提前终止 | `[1,2,3]`，记录 4–5 不可见 | 隐藏 |
| EOF `Begin` 改为 0xd8（尾部，加填充使其可读） | T6 采纳 + T2 终止 | pass1 `[1..5]`→游标 0xd8；pass2 `[2..5]` | 重复交付 |
| EOF 仅 `Current/Oldest` 不一致（Begin/End 相同） | 相等判定不看这两个字段 | 游标不变（6/1），交付 `[1..5]` | 无依据可判 |
| 脏文件：EOF 的 `Current/Oldest` 为 3/2 | 构造期整体照抄 4 字段 | 游标变 3/2，仍交付 `[1..5]` | 无依据 |
| 第一个 needle 落在记录负载内（B=0x214） | 首个命中 | 游标 0x214/0x3B0/5/4；`[4,5,1,2,3]` | 无依据 |
| 第一个 needle 落在记录头内（0x100） | 破坏记录头 | `[4,5,1,3]`，记录 2 静默丢失 | 无依据 + 丢失 |
| needle `Begin=0x250`（记录中部） | 未对齐 | 交付空集 | 无依据 |
| needle `Begin=0`/`End=0` | 起点=文件头 | 文件头被当作记录输出（`RecordNumber=1`、`EventID=0x30`），随后无限重复 | 无界 |
| needle `Begin=0x800`（超出文件） | 起点不可达 | 无限重复 `[1..5]`（文件仅 0x3D8） | 无界 |
| `MaxSize` 改 0x40 | T9 全拒 | 交付空集 | 整体丢弃 |
| 尾部零填充（干净，无 EOF，填充 60+ 字节） | 零长度记录 | `[1..5,0]` 后 T1 结束 | 伪记录 |
| 尾部零填充 56–58 字节 | 零长度记录、其后再无足够字节 | `[1..5]` 后抛 `EOFError` | 异常 |
| 脏文件无 needle | 构造直接失败 | `ValueError: Dirty evt file with no floating EOF record` | 拒绝 |
| 脏文件 needle `Two/Three` 被清零 | 20 字节模式不匹配 | 同上 ValueError | 拒绝 |
| 脏文件 needle 在文件尾被截断 | `EVENTLOGEOF` 读越界 | `EOFError` | 异常 |
| 脏样本但清掉 DIRTY 位 | 构造不扫描，遍历中补采纳 | pass1 `[1..5]`，游标被修正 | 侥幸恢复 |

---

## 6. 三类判断的区分

### 6.1 已恢复的活动记录（有控制信息支持）

- **脏样本记录 1–5**：文件头声称 0 条（`Start==End`、`Current=1`、`Oldest=0`），EOF 记录声称 5 条（`Begin=0x30 End=0x3B0 Current=6 Oldest=1`）；`Current - Oldest = 5` 与交付条数一致，且 5 条记录长度之和恰好覆盖 `[0x30, 0x3B0)`。三项独立事实互相印证，可判定"已恢复"。
- **干净样本记录 1–5**：文件头与 EOF 逐字段一致，交付集 1..5 与 `Current - Oldest` 一致，且记录链严格连续到 `EndOffset`。
- 这两组是本仓库测试唯一断言的对象（`tests/test_evt.py:32` 断言 `len(records) == 5`）。

注意：即使这两组，代码也**没有验证**"记录链覆盖了 `[Begin, End)`"；恢复正确是文件内容自洽的结果，不是 `Evt` 的校验结论。

### 6.2 重复交付

两类：

1. **单次遍历内的重复**（因起点不可达而回绕）：
   - D5：`Begin=0x800` 超出文件 → 无限重复 `[1,2,3,4,5,…]`；
   - M3：`Start=0x40` 未对齐 → 0x40 处落在记录 1 头内部的伪记录因 `UserSidOffset` 过大被 T9 跳过，随后 `next_pos` 越界触发 T4 跳回 0x30，之后无限重复 `[1,2,3,4,5,…]`（0x3B0 处因 `post_header_offset != start_offset` 再次跳回，而非终止）；
   - D4：`Begin=0` → 先输出一次"文件头记录"（`Length=0x30`、`RecordNumber=1`、`EventID=0x30`、字符串为空），再输出 1..5，然后循环；
   - M4：链中 EOF 与尾部 EOF 交替改写游标 → 跨 pass 交替 `[]` / `[2,3,4,5]`。
2. **跨 pass 的重复**（迭代器是"每遍重新开始"的）：
   - B1：pass1 `[1,2,3,4,5]`、pass2 `[2,3,4,5]`（记录 2–5 被交付两次）；
   - DUPA（链中 rec4 处 EOF `Begin=0xd8`）：pass1 `[1,2,3]`、后续 `[2,3]`；
   - C2：pass1 `[4,5]`、pass2 `[1..5]`（记录 4–5 重复）。

源码既不维护"已交付记录"集合，也没有跨迭代的持久游标；重复在语义上"合法"，但任何把多次遍历结果合并的消费者必须自行去重。

### 6.3 缺乏依据的范围判断

以下情形中，代码采纳了一个"范围/状态"结论，但文件内没有足以支持它的证据，或证据被忽略：

1. **首个 needle 即真相**（`evt.py:77-81`）：20 字节模式没有对齐/序号/时间校验；同一扫描窗口内更晚的 needle 不可见；不比较新旧。D2 采纳了记录 4 负载中的伪 EOF（游标 5/4），D6 采纳的伪 EOF 覆盖了记录 2 的头部，G4 采纳的伪 EOF 号段为 3/1 而交付集为 `[1,3,4,5]`。
2. **只比较 Begin/End**（`evt.py:138`）：当两条控制记录仅 `Current/Oldest` 不同时，代码既不更新也不报冲突，游标保持文件头值（B3/B4），等于默认"文件头序号更可信"——源码没有给出这个判断的任何依据。
3. **整体照抄不校验**：一旦 Begin/End 不同就复制 4 个字段（E3、A8、G4），不检查 `Current >= Oldest`、不检查 `Current - Oldest` 是否等于链中记录数，也不检查 Begin/End 是否记录对齐（D3/M1）。
4. **`EndOffset` 的权威性是条件性的**：只有当一条 EOF 记录恰好被读到且 Begin/End 相等时它才定义终止位置（干净样本、F1）；只改 `End` 而不存在对应 EOF 记录时它被完全忽略（B2 改成 0x2E0、M3 保持 0x3B0，交付集不变）；而链中插入的相等副本又会**提前**截断后续记录（DUPB：`[1,2,3]`）。所以它既不是读取边界，也不是稳定的终止依据。
5. **`MaxSize` 一刀切**：单个头部字段决定全部记录的去留（H1），且该字段从不随 EOF 更新（2.4）。
6. **`Oldest/Current` 不参与任何判断**：G1（头）、A8（EOF）都写 `Current=3, Oldest=2`，按其解释只有 1 条事件，遍历却交付 5 条；同样的文件把 EOF 改成 `6/1`（暗示 5 条）或 `1/1`（暗示 0 条），交付集仍是 `[1..5]`。源码没有"应以序号为界"或"应以记录链为界"的裁决逻辑，二者冲突时静默偏向记录链。

---

## 7. 源码不保证的恢复完整性（明确清单）

以下均为实测可复现的"源码不保证"，不是文件损坏的猜测：

1. **特征串只取第一个命中**；`find_needle` 的块内推进方式（`evt.py:201` 固定 `block_start + 4096 − 19`）使命中点之后的同窗口命中被跳过（`evt.py:77-81`、`evt.py:187-201`）。陈旧 EOF 与最新 EOF 并存时，谁被采纳由物理位置决定，而非记录号/时间。
2. **两套 EOF 判定标准**：构造期要求全部 20 字节，遍历期只要求 3 个字段（`evt.py:43` vs `evt.py:263-268`）。存在"遍历能终止但构造期报 `ValueError`"的文件（I2/B4 对照）。
3. **`end_offset` 不是边界**：迭代不检查 `pos < end_offset`，也不检查记录是否落在 `[start, end)` 内（`evt.py:94-184` 全文）。
4. **截断拼接**：`next_pos > size` 时从 `_post_header_offset` 取字节补足记录（`evt.py:152-169`）。若文件并未回绕，这会把**文件头/首条记录**的字节当作最后一条记录的内容。实测把记录 5 的 `Length` 增大 0x20、`DataOffset=0xD0`，交付的 `Data` 恰为记录 1 的头部字节 `a8000000 4c664c65 …`。该记录交付后 `next_pos = 0x30 + 0x20 = 0x50`，落在记录 1 头内部的乱码处；后续位置全部被 T9 跳过、不再 `yield`，但也不终止（实测 `next()` 只成功 5 次，其后在 `EVENTLOGRECORD` 解析计数达到 300 次时由脚本强制中断）。
5. **静默跳过**：`UserSidOffset > MaxSize` 时跳过记录且不报错（`evt.py:175-179`）。D6/G4 中各丢失一条记录，输出序列仍"看起来正常"。
6. **记录内部不做长度校验**：`parse_record`（`evt.py:204-247`）用 `StringOffset/DataOffset` 直接定位，不与该记录的 `Length` 比较；损坏的偏移会读到相邻记录的数据（实测把记录 1 的 `StringOffset` 指向记录 3 区域，读出了跨记录字符串）。
7. **零长度记录可导致无限循环**：`Length=0` 且被 T9 跳过时，位置不变、`last_pos` 不更新、T1 不触发（`evt.py:171-179`、`evt.py:183`）。实测 200 次解析未终止。
8. **无界循环没有上限**：起点不可达/未对齐/`Begin=0` 时只有 T1 可能生效，而 T1 依赖"位置连续两次相同"，回绕路径使位置持续变化（D5/M2/M3）。源码没有迭代次数上限或访问位图。
9. **尾部 EOF 在典型干净文件中不可达**：进入 EOF 判定需要剩余 ≥ 56 字节，而干净文件末尾只有 40 字节（`evt.py:119` vs `EVENTLOGRECORD_SIZE=56`）。干净文件的终止依赖 `StartOffset == 0x30` 这一巧合条件。
10. **`_is_dirty` 只看文件头 `Flags`**（`evt.py:85-86`）。DIRTY 位被错误清除的脏文件不会在构造期扫描，只能寄希望于遍历中恰好读到 EOF（I4：恰好成功；若 EOF 被裁掉则只剩陈旧头信息）。
11. **不修复 `MaxSize`**（`evt.py:88-92`），范围修好后仍可能整体丢弃（H1）。
12. **`is_header_record` 存在但 `__iter__` 不使用**（`evt.py:271-273`、`evt.py:276-282` 仅 `parse_chunk` 使用）。`StartOffset=0` 时文件头会被当作事件记录输出（D4）。

因此，"遍历结束且未抛异常"**不等于**"文件已完整恢复"；"交付条数 = Current − Oldest"也**不是**代码保证，只是自洽文件的现象。

---

## 8. 对使用方的可操作建议

1. 把 `Evt` 的 `start_offset/end_offset/current_record_number/oldest_record_number` 当作"最后一次控制记录声明"，而不是已验证事实；需要可信度就回读文件头/EOF 原始字段自行交叉校验。
2. 对脏文件，`StartOffset` 的采纳依赖首个 20 字节模式命中；若同一文件可能存在多条 EOF 记录（多次异常关闭），不要假设被采纳的是最新一条——可自行按 `BeginRecord/EndRecord/Current` 比较后重建。
3. 遍历时设置外部超时/条数上限：源码存在多种无界循环，且没有任何内建上限。
4. 若发现候选 `BeginRecord` 未对齐或越界，应视为"范围不可信"，而不是"文件为空"（D3/M1 会得到空集或异常）。
5. 只以 `RecordNumber` 去重并保留原始记录头，才能在重复交付/顺序错位时仍还原出事件集。

---

## 附录 A：复现构造

样本中的记录以 `[0x30,0x3B0)` 为链；下列原语用于构造第 5 节的对照文件（均可直接对样本字节操作）：

```python
# 1) 复制样本并把文件头改成指定游标（48 字节，字段见 c_evt.py:11-24）
def header(start, end, cur, old, flags, maxsize):
    h = c_evt.EVENTLOGHEADER(clean[:0x30])   # clean = TestLog.evt 的字节
    h.StartOffset, h.EndOffset = start, end
    h.CurrentRecordNumber, h.OldestRecordNumber = cur, old
    h.Flags, h.MaxSize = flags, maxsize      # 通常传文件实际长度
    return h.dumps()

# 2) 构造 EOF 记录（40 字节，字段见 c_evt.py:45-56）
def eof(begin, end, cur, old, two=0x22222222, three=0x33333333):
    e = c_evt.EVENTLOGEOF()
    e.RecordSizeBeginning, e.One, e.Two, e.Three, e.Four = 0x28, 0x11111111, two, three, 0x44444444
    e.BeginRecord, e.EndRecord, e.CurrentRecordNumber, e.OldestRecordNumber = begin, end, cur, old
    e.RecordSizeEnd = 0x28
    return e.dumps()

# 3) 三种关键文件（均已实测复现第 5 节对应行）
clean  = open("tests/_data/TestLog.evt", "rb").read()
dirty  = open("tests/_data/TestLog-dirty.evt", "rb").read()
body   = clean[0x30:0x3B0]                      # 5 条记录的原始字节

#   (a) 干净 + 尾部填充 → 让尾部 EOF 变得可读（不改变语义：仍交付 [1..5]）
f = header(0x30, 0x3B0, 6, 1, 0, 0x43C) + body + eof(0x30, 0x3B0, 6, 1) + b"\x00" * 0x64
#   (b) 脏文件 + 在记录 4 负载里植入伪 EOF（首次命中；游标变为 0x214/0x3B0/5/4）
f = bytearray(header(0x30, 0x30, 1, 0, 1, len(dirty)) + body + eof(0x30, 0x3B0, 6, 1))
f[0x250:0x250+0x28] = eof(0x214, 0x3B0, 5, 4)
#   (c) 在 rec2 之后插入与游标相等的 EOF 副本（End=0x174；pass1 交付 [1,2]）
parts = body[:0xA8] + body[0xA8:0x144] + eof(0x30, 0x174, 6, 1) + body[0x144:]
f = header(0x30, 0x174, 6, 1, 0, len(parts) + 0x30) + parts
```

以回调 `fh`（需暴露 `size`）执行 `list(Evt(fh))` 即可复现第 5 节表格中对应行；`pass1/pass2` 指对同一 `Evt` 实例连续两次 `iter`。注意 `Evt.__init__` 读头后即固定所有游标，`Evt` 实例可重复迭代，每次迭代都从当时的 `start_offset` 重新开始。

## 附录 B：场景编号索引

正文所有编号均可在样本副本上重建。`body` = `TestLog.evt[0x30:0x3B0]`；"填充"指在 EOF 之后追加的字节数。

| 编号 | 构造要点 | 观察结果 |
| --- | --- | --- |
| A1 | 原样 `TestLog.evt` | `[1..5]`，游标不变 |
| A2 | 原样 `TestLog-dirty.evt` | `[1..5]`，游标被构造期 EOF 覆盖为 0x30/0x3B0/6/1 |
| B1 | 干净 + 填充 100，EOF Begin=0xd8 | pass1 `[1..5]` 后游标变 0xd8；pass2 `[2..5]` |
| B2 | 干净 + 填充 100，EOF End=0x2e0 | `[1..5]`，游标 End 变 0x2E0 |
| B3 | 干净 + 填充 100，EOF Current/Oldest=9/7 | `[1..5]`，游标 6/1（EOF 序号被忽略） |
| B4 | 同 B3 且 EOF `Two/Three` 损坏 | 同 B3（遍历期 EOF 判定不看 Two/Three） |
| C1 | 干净，头 Start=0x214，EOF 位于文件末 40 字节 | `[4,5,1,2,3]`，游标不变 |
| C2 | 同 C1 + 填充 100 | pass1 `[4,5]`，游标修正为 0x30/…；pass2 `[1..5]` |
| D1 | 脏，头 Start=End=0x30，尾部 EOF | `[1..5]` |
| D2 | 脏，0x250 处植入 EOF(Begin=0x214,Oldest=4) | `[4,5,1,2,3]`，游标 0x214/0x3B0/5/4 |
| D3 | 脏，0x250 处植入 EOF(Begin=0x250) | pass1 空集（起点未对齐） |
| D4 | 脏，尾部 EOF(Begin=0,End=0) | 头部字节当作记录 1 输出，随后 `[1..5]` 无限重复 |
| D5 | 脏，0x250 处植入 EOF(Begin=0x800) | 无限重复 `[1..5]`（文件 0x3D8） |
| D6 | 脏，0x100 处植入 EOF(Begin=0x214) | `[4,5,1,3]`（记录 2 头被破坏后跳过） |
| E1 | 链中 rec3 处 EOF(0x30,0x174) | `[1,2]` |
| E2 | 链中 rec3 处 EOF(0xd8,0x3B0) | pass1 `[1,2]` 后游标 0xd8；pass2 `[2]` |
| E3 | 链中 rec3 处 EOF(0xd8,0x214) | pass1 `[1,2]` 后游标 0xd8/0x214/7/2；pass2 `[2]` |
| F1 | 回绕布局，EOF 在 EndOffset 且有后续旧数据 | `[12,10,11]` |
| F2 | 同 F1 但 EndOffset 处无标记 | `[12,10,11,9,0]`（陈旧记录 9 与伪记录 0） |
| G1 | 干净，头 Current=3/Oldest=2 | `[1..5]`，游标不变 |
| G1' | 干净无 EOF，头 EndOffset 依次取 0x3B0/0x2E0/0x174/0x30 | 四种情况都交付 `[1..5]`（End 完全不影响可见集） |
| G2 | 脏，真实 EOF 在 0x3B0、陈旧 EOF 在更靠后的 0x1000 | 扫描在命中真实 EOF 后即 `break`，游标 0x30/0x3B0/6/1，`[1..5]` |
| G4 | 脏，0x100 处陈旧 EOF(Current=3) + 0x3B0 真实 EOF（同窗口早于真实） | 游标 3/1，`[1,3,4,5]` |
| H1 | 干净，MaxSize=0x40 | 交付空集（T9 全拒） |
| H2 | 干净，尾部 0x1000 全零填充 | `[1..5,0]` |
| I1 | 脏，无 needle | 构造抛 `ValueError` |
| I2 | 脏，EOF `Two/Three` 清零 | 构造抛 `ValueError` |
| I3 | 脏，EOF 只剩 36 字节 | 构造抛 `EOFError` |
| I4 | 脏样本清 DIRTY 位 | 构造后游标 0x30/0x30/1/0；遍历后修正为 6/1 |
| K1 | 干净，头 Start=0xD8，无 EOF | `[2,3,4,5,1]`，T2 终止 |
| M1 | 脏，植入 Begin=0x240 | `EOFError` |
| M2 | 脏，植入 Begin=0x40（落在记录 1 头内部） | 该位置伪记录被 T9 跳过，之后无限重复 `[1..5]` |
| M3 | 干净，头 Start=0x40 | 无限重复 `[1..5]` |
| M4 | 干净 + 填充，0x30 处 EOF(Begin=0xd8) | 跨 pass 交替 `[]` / `[2,3,4,5]` |
| DUPB | 干净 + 填充，rec4 处 EOF(0x30,0x3B0) | `[1,2,3]` |
| DUPA | 干净 + 填充，rec4 处 EOF(0xd8,0x3B0) | pass1 `[1,2,3]` 后游标 0xd8；pass2 `[2,3]` |
| X1 | 干净，尾部 56–58 字节全零 | `[1..5]` 后抛 `EOFError`；尾部 60 字节起则改为 `[1..5,0]`（H2） |
| 尾部阈值 | 头 Start=0x214，EOF（40 字节）后再填充 0/4/8/12/15/16/20/24 | 填充 ≤15 时 pass1 `[4,5,1,2,3]`；≥16 时 `[4,5]` 且游标被修正 |
| 零填充阈值 | 无 EOF，尾部 56/57/58/60/64/80 全零 | 56–58 → `[1..5]` 后 `EOFError`；≥60 → `[1..5,0]` |

## 附录 C：源码索引

| 位置 | 内容 |
| --- | --- |
| `evt.py:14` | `EVENTLOGRECORD_SIZE = 56` |
| `evt.py:42-43` | `BLOCK_SIZE=4096`、`DIRTY_NEEDLE`（20 字节） |
| `evt.py:60-71` | 读头、校验签名、`_post_header_offset`、头部游标 |
| `evt.py:76-83` | 脏文件：首个 needle 覆盖游标；无命中抛 `ValueError` |
| `evt.py:85-86` | `_is_dirty` 只看 `header.Flags` bit0 |
| `evt.py:88-92` | `_update_meta_from_eof_record`（4 字段，不含 `MaxSize`） |
| `evt.py:96-117` | 起点、`read_from_start_limit=2`、T1/T2 |
| `evt.py:119-129` | 短尾分支 T3/T4 |
| `evt.py:131-147` | 记录解析、`is_eof_record`、T5/T6 |
| `evt.py:149-173` | 链推进、截断拼接 T7、回绕 T8 |
| `evt.py:175-184` | T9 跳记录、yield、`last_pos` 更新 |
| `evt.py:187-201` | `find_needle`（4096 块、19 字节重叠） |
| `evt.py:204-247` | `parse_record`（按偏移直接定位，不校验 Length） |
| `evt.py:263-273` | `is_eof_record` / `is_header_record` 判定 |
| `tests/test_evt.py:25-32` | 两个样本均断言 5 条记录（唯一回归护栏） |
