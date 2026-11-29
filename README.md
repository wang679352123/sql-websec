# sql-websec
把已经会的东西用代码记录下来

把思路转化为代码，让代码替我思考，参数不再靠眼睛找，代码去解析查询串和 POST 数据；模式不再靠人挑，给不给表名列名，代码自己决定走 UNION 还是盲注；显位列不再靠运气，代码往每一列塞一个标记，谁出现就用谁

这不是让代码变聪明，是让判断不再依赖记性。会的写下来，下一次就不必重新会一遍；错的也写下来，下一次就不会在同一个地方再错一次

Web 安全练习工具集，仅用于本地靶场与已授权测试。

仅用于安全学习与授权环境测试，禁止用于任何未经授权的系统。

## 项目简介

把手工做 SQL 注入时重复的步骤脚本化。目前包含一个公共底座和两种注入方式：

- **布尔盲注**：二分猜字符，适合页面有/无数据差异的站点
- **UNION 注入**：先数显列，再取表名、列名、数据

命令行入口只需要一个 URL，其余参数能自动推断的都自动推断。

## 功能

| 能力 | 说明 |
|---|---|
| 自动取参数 | 不传 `-p` 时，从 URL 查询串或 POST 数据里取第一个 |
| 自动试闭合 | 不传 `--prefix` 时，依次尝试 `-1'`、`1'`、`-1"`、`1"`、`-1`、`1` |
| 自动选模式 | 传了 `-D`/`-C` 走布尔盲注，否则走 UNION 枚举 |
| 布尔二分 | `ascii(substr(...)) > mid`，0~127 折半 |
| UNION 取数 | 先 order by 数显列，再用标记找显位列，最后取表名/列名 |

## 目录结构

```text
wang-websec/
├── sqli_blind.py    # 公共底座：请求、参数、判断标志探测
├── Bool_sqli.py     # 布尔盲注：二分猜解
├── time_bool.py     # UNION 注入：列数 → 表名 → 列名
├── argpars.py       # 命令行入口
├── README.md
└── LICENSE
```

## 环境要求

- Python 3.8+
- 第三方依赖：`requests`

```bash
pip install requests
```

## 快速开始

```bash
git clone https://github.com/wang679352123/wang-websec.git
cd wang-websec
```

### 1. 只给一个 URL（UNION 枚举）

```bash
python argpars.py -u "http://target/Less-1/?id=1"
```

会自动：

1. 从 URL 取参数 `id`；
2. 试出闭合方式；
3. 数出列数、找显位列；
4. 打印表名和列名。

### 2. 指定表名列名（布尔盲注猜数据）

```bash
python argpars.py -u "http://target/Less-8/?id=1" \
  -D users -C username password
```

输出形如：

```text
{'admin': 'admin123', 'alice': 'pass456'}
```

### 3. POST 表单（sqli-labs Less-11）

```bash
python argpars.py -u "http://target/Less-11/" \
  -m POST -T form \
  --extra passwd=admin --extra submit=Submit \
  -D users -C username password
```

### 4. 已知闭合方式时手动指定

```bash
python argpars.py -u "http://target/Less-1/?id=1" \
  --prefix "-1'" --op or
```

## 参数说明

| 参数 | 必填 | 默认 | 说明 |
|---|---|---|---|
| `-u/--url` | 是 | – | 目标 URL |
| `-p/--params-name` | 否 | 自动 | 注入参数名 |
| `--prefix` | 否 | 自动尝试 | 闭合前缀，如 `-1'` |
| `--suffix` | 否 | `" -- "` | 注释后缀 |
| `--op` | 否 | 按前缀推断 | `and` / `or` |
| `-D/--table-name` | 否 | – | 表名；传了就按布尔盲注猜数据 |
| `-C/--columns` | 否 | – | 列名；可传多个 |
| `--keyword` | 否 | 自动探测 | 判断标志 |
| `--timeout` | 否 | 10 | 单次请求超时（秒） |
| `--max-length` | 否 | 250 | 最多猜解字符数 |
| `-m/--method` | 否 | `get` | GET / POST |
| `-T/--body-type` | 否 | `form` | POST 体：form / json |
| `--extra` | 否 | – | 额外请求参数，`KEY=VALUE`，可重复 |
| `--post-data` | 否 | – | POST 数据，`KEY=VALUE`，可重复 |
| `--mode` | 否 | `auto` | `auto` / `bool` / `union` |
| `--log-level` | 否 | `INFO` | DEBUG / INFO / WARNING / ERROR |

## 闭合方式怎么选

`prefix` 让原条件变真还是变假，决定 `op` 用 AND 还是 OR：

| prefix | 原条件 | 用 |
|---|---|---|
| `-1'` | 假 | OR |
| `1'` | 真 | AND |
| `-1` | 假 | OR |
| `1` | 真 | AND |

选错的话，`1=1` 和 `1=2` 的响应会一模一样。

## 已知限制

- 只支持 MySQL 的 `information_schema`
- `group_concat` 默认 1024 字节，结果过长会被截断
- 布尔盲注只处理 ASCII 0~127，暂不支持多字节字符
- UNION 取数时 `prefix` 要用查不到数据的值（如 `-1'`）
- 自动试闭合会多打几组请求；已知时建议手动传 `--prefix`

## 后续计划

- [ ] 时间盲注模块
- [ ] 报错注入模块
- [ ] 结果导出（JSON / CSV）
- [ ] 接入ssrf漏洞，xxe漏洞

## 免责声明

本项目仅供安全学习、CTF 与已获得书面授权的测试使用。

使用者应自行确保测试行为合法合规，因滥用造成的后果由使用者自行承担。

## 许可证

见 [LICENSE](LICENSE) 文件。
