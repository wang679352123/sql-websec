# sql-websec

> 把已经会的东西用代码记录下来，把思路转化为代码，让代码替我思考。

一套用 Python 编写的 SQL 注入检测与验证工具集，围绕 **sqli-labs / PortSwgger**等本地靶场边学边写。

搞清楚工具内部到底在做什么。

---

## ⚠️ 使用范围

本项目仅用于**学习**与**已获得书面授权**的安全测试。

| | |
|---|---|
| ✅ 允许 | 本地靶场（sqli-labs、DVWA、Pikachu）、你自己的实验环境、签署授权书的目标 |
| ❌ 禁止 | 任何未经授权的第三方系统 |

未经授权对他人系统发起扫描或测试，在多数国家和地区属于违法行为。使用者需自行承担全部后果，作者不承担任何连带责任。

---

## 功能

| 能力 | 状态 | 说明 |
|---|---|---|
| 布尔盲注 | ✅ 可用 | 二分查找逐字符猜解，支持 GET / POST（form / json） |
| 联合注入 | ✅ 可用 | `order by` 二分列数 → 找显位列 → 脱表名列名 → 取数据 |
| 时间盲注验证 | ✅ 实验 | 单脚本验证目标是否存在时间型盲注 |
| 判断标志自动探测 | ✅ 可用 | 自动对比真假两次响应，找出稳定且不复现的差异行 |
| 闭合方式自动尝试 | ✅ 可用 | 内置 10 组常见 prefix / op / suffix 组合 |
| 报错注入 | ⬜ 计划 | |
| WAF 绕过 | ⬜ 计划 | |

---

## 核心概念

| 名词 | 含义 | 例子 |
|---|---|---|
| `prefix` | 闭合原 SQL 语句的注入前缀 | `-1'` |
| `suffix` | 注释掉原查询剩余部分的注释符 | ` -- `（MySQL 中 `--` 后必须跟一个空格） |
| `op` | 连接词。原条件为真用 `AND`，为假用 `OR` | `OR` |
| `keyword` | 判断标志：页面「有数据」时才出现的一段文字 | `Your Login name` |

**为什么 `prefix` 和 `op` 要配套**：`-1'` 让原条件为假，所以必须用 `OR` 才能构造出「一真一假」的差异。搭配反了，真假两次响应会完全一样，一个字符都猜不出来。

---

## 目录结构

```text
.
├── sqli_blind.py          # 基类 SQLInjection：HTTP 请求、参数解析、判断标志探测
├── Bool_sqli.py           # BoolSQLi：布尔盲注，二分猜解 + 结果还原
├── union_injection.py     # UnionInjection：联合注入，列数 → 显位列 → 表名 → 列名 → 数据
├── argpars.py             # 命令行入口
├── time_bool.py           # 时间盲注验证脚本（实验）               
├── docs/images/           # README 中引用的运行截图
├── LICENSE
└── README.md


## 快速开始

### 环境

- Python 3.8+（开发环境为 3.11）
- 依赖：`requests`

```bash
pip install requests
```

### 准备靶场

本地起一个 sqli-labs（或用 Docker 拉现成镜像），确认能访问：

```text
http://127.0.0.1:8082/Less-8/?id=1
```

### 跑起来

**布尔盲注**（已知表名和列名，直接猜数据）：

```bash
python argpars.py -u "http://127.0.0.1:8082/Less-8/?id=1" \
  --prefix "-1'" --suffix " -- " --op OR \
  -D users -C username password
```

**联合注入**（只枚举结构）：

```bash
python argpars.py -u "http://127.0.0.1:8082/Less-1/?id=1" \
  --prefix "-1'" --suffix " -- " --op OR \
  --mode union
```

**联合注入 + 把数据也取出来**：

```bash
python argpars.py -u "http://127.0.0.1:8082/Less-1/?id=1" --mode union --dump
```

**不确定闭合方式**时，不传 `--prefix`，工具会依次尝试内置组合：

```bash
python argpars.py -u "http://127.0.0.1:8082/Less-7/?id=1"
```

**POST 型注入**：

```bash
python argpars.py -u "http://127.0.0.1:8082/Less-11/" \
  -m post -T form --post-data "uname=1&passwd=1" \
  --prefix "-1'" --suffix " -- " --op OR \
  -D users -C username password
```

### 常用参数

| 参数 | 作用 |
|---|---|
| `-u / --url` | 目标 URL（必填） |
| `-p / --params-name` | 指定注入参数，不传则自动解析 |
| `--prefix / --suffix / --op` | 手动指定闭合方式 |
| `-D / --table-name` | 目标表名（给了就走盲注猜数据） |
| `-C / --columns` | 目标列名 |
| `--keyword` | 手动指定判断标志 |
| `--mode` | `auto` / `bool` / `union` |
| `-m / --method` | `get` / `post` |
| `-T / --body-type` | `form` / `json` |
| `--extra` | 额外请求参数，可重复，如 `--extra submit=submit` |
| `--max-length` | 最多猜解多少字符，默认 250 |
| `--log-level` | `DEBUG` / `INFO` / `WARNING` / `ERROR` |

---

## 运行示例

以下截图来自 sqli-labs **Less-8**（布尔盲注靶场），命令：

```bash
python argpars.py -u "http://localhost:8082/Less-8/?id=1" --dump
```

<img width="1920" height="471" alt="322733f49d90d216c9248ec4155b3bd3" src="https://github.com/user-attachments/assets/9d3bd7fd-b3db-4d2a-a742-30da8257a342" />
<img width="1890" height="450" alt="5149178a8e838eff767278989f2ed365" src="https://github.com/user-attachments/assets/c2b0cec6-0238-4ba8-ae2b-3837ccba19a4" />
<img width="1795" height="379" alt="084e1421440097c5bf22832546ad3321" src="https://github.com/user-attachments/assets/d641c14f-b323-4d30-bb9a-ecc5d2f6d14b" />




---

## 设计说明


`SQLInjection` 只负责**和 HTTP 打交道**：发请求、管 Session、解析参数名、探测判断标志。

具体的「怎么猜数据」交给子类：

- `BoolSQLi`：二分查找逐字符猜
- `UnionInjection`：`order by` 数位、`union select` 取数

这样加一种新的注入类型（比如报错注入），只需要新写一个子类，不用碰请求层。

### 为什么用二分而不是线性猜解

线性猜一个 ASCII 字符最多要 127 次请求，二分只要 7 次。

一个 50 字符的结果，线性要 6000+ 请求，二分只要 350 次。**盲注的瓶颈永远是请求数**，所以这个优化不是锦上添花，是能不能跑完的区别。

### 判断标志怎么来的

对同一个参数发两次「真」和两次「假」：

1. 真页面里稳定出现的行
2. 假页面里从来不出现的行
3. 且这一行**不是 payload 回显**（排除页面把输入原样打印出来的情况）

三个条件都满足，才认定为判断标志。这样能过滤掉大量误判。

---

## 已知限制

1. **只支持 MySQL**。`information_schema`、`group_concat`、`concat_ws` 都是 MySQL 语法，换 Oracle / SQL Server 需要重写查询模板。
2. **串行执行，速度慢**。一次完整枚举可能要十几分钟。
3. **`group_concat` 默认上限 1024 字节**，超长结果会被静默截断。
4. **网络异常时的处理不完善**。中途断开可能返回不完整的结果，目前正在修复（见路线图）。
5. **不支持 WAF 绕过**。没有编码变形、没有随机 UA、没有请求延迟。
6. **依赖靶场式的固定闭合**。真实目标的闭合方式是未知的，自动尝试只能覆盖常见情况。

---

## 路线图

- [ ] 网络异常与「猜解结束」区分开，失败时明确报错而不是返回残缺数据
- [ ] 结果落盘缓存，支持断点续跑
- [ ] 二分猜解并发化
- [ ] 报错注入（`updatexml` / `extractvalue`）
- [ ] `--proxy` 支持，方便用 Burp 抓包对照
- [ ] 请求失败重试与退避

---

## License

[MIT](LICENSE)

---

> 本项目不提供任何形式的担保。请仅在合法授权的环境中使用。
