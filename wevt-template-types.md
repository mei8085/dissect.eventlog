# WEVT 模板类型解析与取证字段语义分析报告

分析对象：`dissect.eventlog` 的 WEVT 模板清单解析（`dissect/eventlog/wevt/`）与 BXML/EVTX 运行时解析（`dissect/eventlog/bxml/`、`dissect/eventlog/evtx/`）。
验证方式：代码走查 + 对 `tests/_data/services.wevt`、`tests/_data/mpengine_etw.wevt`、`tests/_data/TestLogX.evtx` 的实际运行探测（探测脚本置于 `.analysis/`，以 `python3 -I` 运行），并复跑 `tests/wevt/` 全部 45 个用例通过。

---

## 0. 结论速览

1. WEVT 文件是**提供程序的发布清单（catalog）**，只描述“某事件模板里有哪些命名字段、每个字段的存储类型（inType）和建议展示类型（outType）”；它**不包含任何事件值**。真实事件值位于 EVTX 记录内嵌的 BXML 流中，由 EVTX 解析器独立解码。
2. 本库的 WEVT 解析与 EVTX 解析是**两条互不引用的代码路径**：`evtx.py`/`evt.py` 从不 import `wevt` 包，运行时解码只信任 BXML 流自带的描述符类型，**不读取清单的 inType/outType**。
3. 因此清单的 outType（展示建议）在本库中**没有任何消费者**：既不参与解析，也不参与模板替换或导出。inType/outType 仅被字符串化为 `win:XXX` 标签挂在 `TEMP_DESCRIPTOR` 上，供库外使用者自行参考。
4. 未识别类型不会丢失类型身份：`BxmlType._missing_` 会以数字 ID 动态造一个枚举成员（未知 ID `0x7F` → `win:127`），原始字节身份保留。但该类型没有取值读取器，真正解码该值时会走失败分支，在记录级被替换为字符串 `"<CORRUPT DATA>"`。
5. “显示/解码失败”与“事件不存在”是**两条独立判定路径**：前者产生一条仍在记录中的占位值（事件本身存在且其他字段正常），后者由 EVTX 记录/块的结构完整性与时间戳校验决定（记录被跳过或块被丢弃），二者不混淆。

---

## 1. 字段名称与原始事件值各自的定义来源

### 1.1 清单侧（WEVT）：只定义“字段叫什么、是什么类型”，不含值

WEVT 容器层次与来源对应关系：

| 层次 | 结构/类 | 代码位置 | 承担的语义 |
|---|---|---|---|
| 文件头 | `CRIM` / `CRIM_HEADER` | `wevt/wevt.py:14`、`wevt/c_wevt.py:11` | 提供程序数量；签名校验失败抛 `UnknownSignatureException` |
| 提供程序 | `WEVT` | `wevt/wevt.py:39` | 一个 Provider GUID 对应一段 payload，内含若干 WEVT_TYPE |
| 类型块 | `WEVT_TYPE`（含 `MAPS_WEVT_TYPE`、`TTBL_WEVT_TYPE` 特化） | `wevt/wevt.py:93、140、164` | 12 种合法签名：CHAN/TEMP/PRVA/TASK/KEYW/LEVL/OPCO/VMAP/BMAP/MAPS/TTBL/EVNT（`wevt.py:99-112`） |
| 模板 | `TEMP` | `wevt/wevt_object.py:110` | 一个模板 GUID（`identifier`）+ 一段 BXML 骨架 + 一组字段描述符 |
| 字段描述符 | `TEMP_DESCRIPTOR` | `wevt/wevt_object.py:136`、结构 `c_wevt.TEMP_DESCRIPTOR`（`c_wevt.py:60`） | **字段名 + inType + outType 的唯一来源** |

`TEMP_DESCRIPTOR` 中三类信息的具体来源（`wevt_object.py:136-143`）：

- **字段名称（name）**：继承自 `WevtName.extract_name`（`wevt_object.py:42-46`），按描述符的 `data_offset` 从同文件的 `DATA_ITEM`（`c_wevt.py:38`，UTF-16 字符串）读取。这是清单里静态登记的名字。
- **inType（存储类型）**：`str(BxmlType(self.header.input_type))` —— 取描述符里的单字节 `input_type`（`c_wevt.py:62`）。
- **outType（展示类型）**：`str(BxmlType(self.header.output_type))` —— 取相邻单字节 `output_type`（`c_wevt.py:63`）。

模板的 BXML 骨架由 `TEMP._extract_bxml_template`（`wevt_object.py:128-133`）用 `WevtNameReader` 解析为一个 `KeyValueCollection`，其键是字段名、值恒为 `None`（清单里没有值，只有占位替换点）。实测 `services.wevt`：

```
TEMP id=f46b32f6-... nr_names=6
  bxml template: {'ExecutionPhase': None, 'CurrentState': None, 'StartType': None,
                  'PID': None, 'ServiceName': None, 'ImageName': None}
  DESC name='ExecutionPhase' inType='win:UINT32' outType='win:UINT32' raw_in=0x08 raw_out=0x08
  DESC name='ServiceName'    inType='win:STRING' outType='win:STRING' raw_in=0x01 raw_out=0x01
```

### 1.2 运行时侧（EVTX/BXML）：字段名与值都来自记录自身

EVTX 记录的 BXML 流自带模板实例与值描述符，不依赖任何清单：

- **运行时字段名**：BXML 元素/属性名，由 `EvtxNameReader.read`（`bxml/bxml.py:483-494`）从 BXML 流或 ELF chunk 字符串表读取。
- **运行时类型**：`BxmlTemplateDescriptor`（`bxml/bxml.py:566-596`）解析 BXML 内的 `BXML_TEMPLATE_VALUE_DESC`（`bxml/c_bxml.py:54`），其 `type_id` 才是控制取值解码的类型；数组位 `0x80` 被剥离后再映射到 `BxmlType`（`bxml.py:567-574`）。
- **运行时值**：`read_value`（`bxml.py:607-654`）按运行时 `type_id` 从 `TYPE_READERS`（`bxml.py:112-137`）选读取器，从记录字节里实际解码。

实测 `TestLogX.evtx` 在**完全不加载任何 WEVT 文件**的情况下即可完整产出记录（`Provider_Name`、`EventID`、`Data`、时间戳等齐全），直接证明两条路径解耦：

```
{'Provider_Name': 'TestAppX', 'EventID': 1, ..., 'Channel': 'TestLogX',
 'Data': ['Test log message, information'], ...}
```

### 1.3 命名与值的关联由谁负责

- **清单内部的“名—类型”关联**：`TEMP` 构造时把 `TEMP_DESCRIPTOR` 列表存入 `self.names`，顺序与 BXML 骨架里的替换点（sub_id）对应，但库内不做进一步 join。
- **运行时的“名—值”关联**：`Template._createmap`（`bxml.py:204-227`）建立 `字段名 → sub_id` 映射，`read_template_instance`（`bxml.py:444-458`）按描述符顺序把解码值 `set` 进对应 `BxmlSub`，再由 `as_full_map`（`bxml.py:240-273`）输出 `KeyValueCollection`。
- **清单模板 ↔ 事件定义的关联，库内不做**：`EVNT` 结构里有 `template_offset`（`c_wevt.py:104`），但没有任何代码把它解析成 `TEMP` 引用（全仓 grep 仅在 wevt 包自身命中）。它只是 `WevtObject.__getattribute__` 透传出来的原始整数（`wevt_object.py:30-35`），是否关联、如何关联留给库外消费者。

---

## 2. 存储语义与展示语义在解析、模板替换、导出之间的责任划分

### 2.1 inType（存储语义）与 outType（展示语义）

- **inType = 发布方声明的线上存储格式**（事件被写入时字节应如何切分），**outType = 发布方建议的展示/渲染格式**（例如把数字渲染成 SID、把 FILETIME 渲染成 SYSTEMTIME）。
- 两者不同是**正常且普遍**的，不是“描述不一致”。实测：
  - `services.wevt` 中 17 个 `BinaryData` 字段为 `inType=win:BINARY(0x0E)` → `outType=win:GUID(0x0F)`：原始字节按二进制存储，建议按 GUID 展示。
  - `mpengine_etw.wevt` 中 202 个字段 in/out 不同，典型如 `Flags: win:HEXINT32(0x14) → win:SYSTEMTIME(0x12)`、`EngineId: win:SIZET(0x10) → win:SID(0x13)`、`ThreadTime: win:FILETIME(0x11) → win:ANSITRING(0x02)`。

### 2.2 三个阶段的责任矩阵

| 阶段 | 是否使用清单 inType | 是否使用清单 outType | 实际依据 | 代码位置 |
|---|---|---|---|---|
| WEVT 清单解析 | 仅字符串化为标签，不校验、不用于解码 | 仅字符串化为标签，不校验、不用于解码 | 描述符原始字节 `input_type/output_type` | `wevt_object.py:142-143` |
| BXML/EVTX 模板替换（实际取值） | 否 | 否 | BXML 记录自带描述符的 `type_id` + `TYPE_READERS` | `bxml.py:566-654` |
| 导出（splunkify 等） | 否 | 否 | 已经解码好的 Python 对象（`datetime`/`int`/`str`/`bytes`/`list`） | `examples/splunkify_evtx.py` |

要点：

1. **解析责任在 BXML 运行时**：真正决定“这几个字节怎么读”的是记录内 `BXML_TEMPLATE_VALUE_DESC.type_id`，而非清单。清单里的 inType 与运行时 type_id 理论上应一致，但库不做交叉校验——即便清单缺失或写错，EVTX 仍按记录自身描述符解码。
2. **展示语义在本库无承担者**：`TEMP_DESCRIPTOR.outType` 没有任何读取方（grep 确认 `bxml/`、`evtx/`、`evt/` 均不引用 `output_type`/`outType`/VMAP/BMAP/MAPS）。VMAP/BMAP 这类值映射表虽然能被 `MAPS_WEVT_TYPE` 解析成带名字的对象，但运行时不会用它们把数值翻译成枚举名。换言之，“按 SID/时间/GUID 渲染”的建议只停留在清单标签层面。
3. **导出不感知类型来源**：`splunkify` 只对已解码对象做字符串化，唯一的类型特判是 `datetime → ISO8601`（`splunkify_evtx.py:31-37`），既不看 inType 也不看 outType。`wevtutil.py` 走外部 `wevtutil` 命令，同样不经过库内清单。
4. 命名读取器的差异只体现在清单解析内部：清单 BXML 用 `WevtNameReader`（名字前多一个 16 位 hash，无偏移，`bxml.py:511-529`），EVTX 用 `EvtxNameReader`（带 chunk 偏移，`bxml.py:480-508`）。这是名称编码差异，与值类型语义无关。

### 2.3 取值读取器的实际覆盖范围

`TYPE_READERS`（`bxml.py:112-137`）覆盖 0x00–0x15 中的绝大多数标量类型；枚举里另有三个命名类型没有读取器：

| 类型 | ID | 在 TYPE_READERS？ | 处理分支 |
|---|---|---|---|
| `EVTHANDLE` | 0x20 | 否 | 非 BINXML → `raise BxmlException("Unknown value type 0x20")` |
| `BINXML` | 0x21 | 否，但有专门分支 | `read_binxml_fragment` 递归解析（`bxml.py:651-652、662-669`） |
| `EVTXML` | 0x23 | 否 | 同 EVTHANDLE，抛 `BxmlException` |

数组由 `0x80` 位标识，剥离后仍命中标量读取器，经 `read_descriptor_array`（`bxml.py:657-659`）循环读取。实测 `0x88 → BxmlType.UINT32, is_array=True`。

---

## 3. 未识别展示定义 / 不一致描述对可取得证据的影响

### 3.1 类型身份保留机制（不丢原始身份）

`BxmlType` 是 `IntEnum`，其 `_missing_`（`bxml.py:67-76`）对任何未命名 ID **动态创建成员**：`_name_` 设为十进制数字字符串，`__str__` 输出 `win:<数字>`（`bxml.py:78-79`），并注册进枚举映射（进程内全局，重复查找返回同一对象）。实测：

```
raw=0x7f -> 'win:127'   int(t)=127  in_READERS=False
raw=0xff -> 'win:255'   int(t)=255  in_READERS=False
raw=0x16 -> 'win:22'    （0x16-0x1F 区间未命名，同样保留数字身份）
```

因此无论 ID 出现在清单的 in/out 字段还是 BXML 运行时描述符里，**原始数值身份始终可回溯**，不会被抹平成字符串或 None。清单侧 `TEMP_DESCRIPTOR` 同时保留了原始字节 `header.input_type/output_type`，可与 `win:XXX` 标签互相核对。

### 3.2 两类证据的区分：库已解码的值 vs 仅清单建议支持的解释

| 证据层级 | 来源 | 可信度/性质 | 在本库中的形态 |
|---|---|---|---|
| A. 原始字节与类型 ID | EVTX 记录 BXML 描述符 + 值字节 | 一手证据，类型身份保留 | `descriptor.type_id`（`BxmlType`，未知时为 `win:<n>`）、`descriptor.size` |
| B. 库已解码的值 | `TYPE_READERS` 成功读取 | 库担保语义的 Python 对象（int/str/datetime/SID 字符串/GUID 字符串/hex 字符串/list 等） | `KeyValueCollection` 中的实际值 |
| C. 仅清单建议支持的解释 | WEVT 的 outType、VMAP/BMAP、EVNT/LEVEL/TASK/KEYW 名称与 message_table_id | 发布方**建议**，本库不执行、不校验；清单缺失或错误不影响 A/B | `TEMP_DESCRIPTOR.outType` 字符串标签、各 `WevtName.name` |

取证含义：

- 当 outType 建议（如 `win:SID`、`win:SYSTEMTIME`、`win:GUID`）与 inType 不同时，本库产出的值遵循的是**存储类型的读取器**，展示建议不会被自动套用。例如 `EngineId` 按 `win:SIZET` 解码为十六进制尺寸值（`bxml.py:129-131`），而**不会**被翻译为 SID——SID 解释只能由分析者依据清单 outType 另行完成，属于 C 层而非 B 层。
- 若清单本身缺失（拿不到 `.wevt`/注册表清单），A、B 两层证据完全不受影响（已由无清单解析 EVTX 实测验证）；损失的只是 C 层的字段语义提示与本地化名称。
- 若清单描述与记录实际描述符不一致，以记录内 BXML 描述符为准；库不告警，但分析者可通过对比 `TEMP_DESCRIPTOR.inType` 与运行时 `descriptor.type_id` 发现偏差。

### 3.3 失败模式：显示/解码失败 ≠ 事件不存在

#### 3.3.1 单值解码失败（事件仍存在）

- 直接调用 `read_value` 遇到无读取器且非 BINXML 的类型时抛 `BxmlException`（`bxml.py:654`）；读取器内部解析失败（如 SID/GUID 字节畸形）同样抛 `BxmlException`。
- 记录级入口 `_read_descriptor_value`（`bxml.py:599-604`）**捕获该异常并替换为字符串 `"<CORRUPT DATA>"`**，仅影响这一个替换点：

```
read_value(unknown 0x7f)            -> BxmlException: Unknown value type 0x7f
_read_descriptor_value(same)        -> '<CORRUPT DATA>'
EVTHANDLE(0x20) / EVTXML(0x23)      -> 同样降级为 '<CORRUPT DATA>'
```

- 该记录的其他字段、模板结构、时间戳仍正常产出，记录依然被 `yield`。这是**“值显示失败”**：证据占位明确、类型 ID 仍可从描述符回溯，不能解读为“事件没有发生”。

#### 3.3.2 事件/记录不存在（结构级判定，与值解码分离）

`evtx.py` 在与值解码不同的环节决定记录是否成立：

- 记录签名非 `0x2A2A` 或流自然 EOF → 终止读取（`evtx.py:48-52`）。
- `size != size_copy` 的半写记录 → `continue` 跳过（`evtx.py:55-56`）。
- 缺时间戳（或时间戳替换点为 None）→ 告警并 `continue`（`evtx.py:69-78`）。
- chunk magic 错误 → `MalformedElfChnkException`，整个 chunk 被外层跳过（`evtx.py:30-35、113-114`）；空 chunk 不计异常。

即“事件不存在/不可作为记录采信”由签名、长度、chunk 完整性、必备时间戳等**结构条件**判定，与某个字段能否解码完全独立。一个含 `"<CORRUPT DATA>"` 的记录是**存在但部分不可读**；被跳过/丢弃的记录则根本不进入输出。报告或下游分析必须把这两种状态分开标注。

#### 3.3.3 清单解析侧的失败（影响 C 层，不影响 EVTX）

- 顶层 WEVT_TYPE 签名不在 12 个合法值内：构造即抛 `UnknownSignatureException`（`wevt.py:119-120`）；CRIM/WEVT 头签名错误同样抛该异常（`wevt.py:25-26、51-52`）。这类失败会中断该清单对象的迭代，但与 EVTX 记录解码无耦合。
- `MAPS_WEVT_TYPE._get_map` 对非 VMAP/BMAP 的内部签名返回 `None`，迭代时随即抛 `TypeError: 'NoneType' object is not callable`（实测复现）。这是库内未做防御的边缘情形：单个畸形 MAPS 条目会中断整个 MAPS 块的枚举，需要分析者捕获；它同样不触碰 EVTX 路径。
- `TEMP` 构造期就会解析其 BXML 骨架（`wevt_object.py:115`），骨架畸形会在清单解析阶段抛 `BxmlException`，导致该 `TEMP` 不可得——损失的是该模板的字段名/类型建议（C 层），已落盘事件的值（A/B 层）仍可独立解析。

---

## 4. 取证处置建议

1. **分层引用证据**：报告值时同时给出运行时 `BxmlType` ID（A 层）、解码值（B 层）和清单 outType 建议（C 层），不要把 outType 的渲染建议陈述为库已验证的事实。
2. **保留原始类型身份**：对未知 ID 使用库产出的 `win:<数字>` 标签并回标十六进制 ID（如 `win:127 (0x7F)`）；不要把 `"<CORRUPT DATA>"` 当作空值或事件缺失。
3. **失败分类登记**：区分三类状态——`"<CORRUPT DATA>"`（记录存在、单值不可读）、记录被跳过（结构/时间戳不合格）、chunk 被丢弃（块级损坏），并分别计数。
4. **清单与记录交叉校验**：当 WEVT 清单可用时，比对 `TEMP_DESCRIPTOR.inType` 与 BXML 运行时 `type_id`、核对 outType 与实际解码形态，可发现清单篡改或不匹配；清单不可用时明确标注“仅基于记录内描述符解码”。
5. **注意 MAPS 边缘异常**：枚举 MAPS 块时捕获 `TypeError`，避免单个未知映射签名终止整份清单的解析。

---

## 附：关键代码索引

| 主题 | 位置 |
|---|---|
| WEVT 容器与类型块迭代 | `dissect/eventlog/wevt/wevt.py:14-174` |
| TEMP / TEMP_DESCRIPTOR（字段名、inType、outType） | `dissect/eventlog/wevt/wevt_object.py:110-143` |
| WEVT 二进制结构定义 | `dissect/eventlog/wevt/c_wevt.py:50-68` |
| BxmlType 枚举与未知 ID 动态成员 | `dissect/eventlog/bxml/bxml.py:40-79` |
| 取值读取器表 | `dissect/eventlog/bxml/bxml.py:112-137` |
| 运行时描述符与数组位 | `dissect/eventlog/bxml/bxml.py:566-596` |
| 值解码、BINXML 分支、未知类型异常 | `dissect/eventlog/bxml/bxml.py:599-669` |
| 模板名—值映射与导出映射 | `dissect/eventlog/bxml/bxml.py:189-273、444-458` |
| EVTX 记录/块级存在性判定 | `dissect/eventlog/evtx/evtx.py:24-116` |
| 异常类型 | `dissect/eventlog/exceptions.py` |
