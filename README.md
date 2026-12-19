<div align="center">
  <img src="assets/banner.svg" alt="SuperBakFileScan banner" width="100%">
</div>

# SuperBakFileScan

> 高并发网站备份文件泄露扫描器 · Python / Go / Rust 三语言实现 · 同一规则集、同一校验流水线、同一输出格式。

**⚠️ 仅限合法授权测试使用，严禁非法扫描。**

---

## 目录

- [项目简介](#项目简介)
- [核心特性](#核心特性)
- [规则体系与查漏补缺](#规则体系与查漏补缺)
- [高并发架构](#高并发架构)
- [验证与防误报流水线](#验证与防误报流水线)
- [安装与构建](#安装与构建)
- [快速开始](#快速开始)
- [命令行参数](#命令行参数)
- [输出格式](#输出格式)
- [三语言实现对比](#三语言实现对比)
- [融合上游优点与取舍](#融合上游优点与取舍)
- [rust-anything 验证](#rust-anything-验证)
- [测试与验证结果](#测试与验证结果)
- [目录结构](#目录结构)
- [更新日志](#更新日志)
- [合法授权声明](#合法授权声明)

---

## 项目简介

SuperBakFileScan 是一款面向**网站备份文件泄露排查**的高并发扫描器。它会根据目标域名自动生成变体，结合内置前缀、备份后缀、显式高价值文件名、常见备份目录路径和自定义字典，批量探测 `.zip`、`.sql`、`.tar.gz`、`.7z`、`.rar`、`.bak`、`.env`、`WEB-INF.zip` 等常见备份文件；并通过站点指纹、catch-all 识别、同后缀负样本对照、魔数、SQL 签名、响应解码等手段过滤软 404、WAF 页面与动态陷阱，降低误报。

项目同时提供 **Python、Go、Rust** 三个行为一致的实现：

- 默认候选列表逐行一致（含自定义字典），确定性排序，便于复现与对比；
- 12 种误报陷阱矩阵在三个实现上均要求 FP = 0、FN = 0；
- 特性测试覆盖规则、编码解码、响应头、断点续扫、JSONL、reject-log、并发多站点等。

### 主要能力

| 能力 | 说明 |
| --- | --- |
| 高并发 | 默认 `-t 250` 并发请求，跨站点 round-robin 调度，`--site-workers` 控制同批站点数 |
| 规则完整 | 107 个前缀 × 51 个后缀 + 328 条显式规则 + 67 条路径规则 + 域名变体 + 自定义字典 |
| 特化规则 | `WEB-INF.zip` 等 110 条 `WEB-INF` / `web-inf` 相关候选、`.env`、配置文件备份、HTML 备份、入口源码备份 |
| 低误报 | 三随机探针指纹、catch-all、同后缀负样本对照、魔数校验、SQL 签名、错误页 / 中文 WAF 识别 |
| 响应还原 | 支持 `Content-Encoding: gzip / deflate` 解码、分块响应、`Content-Range` 总大小、`Content-Disposition` |
| 流程控制 | HEAD 预筛 + Range GET 权威确认、`--no-head`、`--loose`、`--delay`、`--max-timeouts`、`--no-retry` |
| 可观测 | `result.txt`、`--jsonl`、`--reject-log`、`--resume`、`-q`、`--list-candidates`、`--version` |
| 代理 | 支持 HTTP / HTTPS / SOCKS5 代理（Python 依赖 `requests[socks]`，Go 原生支持，Rust 通过 reqwest `socks`） |

---

## 核心特性

### 1. 高并发与效率

- **全局并发池**：请求任务跨站点轮转派发，避免单站点顺序阻塞拖慢整体吞吐。
- **连接复用**：每个工作线程 / 协程保持长连接；小响应体会被 drain 以维持 keep-alive。
- **轻量预筛**：默认先用 HEAD 过滤 404、指纹一致响应、重定向陷阱和弱类型魔数后缀；需要时再用 `Range: bytes=0-1023` GET 做权威确认。
- **单请求模式**：`--no-head` 直接发 Range GET，在允许更大流量的场景下减少一半请求往返。
- **按需读取**：仅读取前 1 KiB（SQL 后缀最多 8 KiB）样本，不下载完整备份文件。
- **智能重试**：只对连接层做 1 次重试（`--no-retry` 可关闭），读超时不重试，避免拥堵放大。
- **超时熔断**：单站点超时次数超过 `--max-timeouts` 后自动停止该站点的剩余候选。
- **站点分批**：`--site-workers`（默认 32）控制一批同时展开的站点数，兼顾高并发与内存 / 状态占用。

### 2. 规则查漏补缺

在原始备份字典基础上新增：

- 31 个常见前缀（应用、部署、构建、上传、中文备份名等）；
- 22 个缺失后缀（`.accdb`、`.bak.zip`、`.ear`、`.lz4`、`.lzma`、`.mdb`、`.old`、`.old.zip`、`.orig`、`.phar`、`.save`、`.sql.7z`、`.sql.bz2`、`.sql.old`、`.sql.rar`、`.sql.tar.gz`、`.sql.xz`、`.sql.zip`、`.tar.zst`、`.wpress`、`.zip.bak`、`.zst`）；
- 328 条显式规则和 67 条目录路径规则；
- `WEB-INF` 大小写归档、`WEB-INF/classes.zip`、`WEB-INF/lib.zip`、`WEB-INF/web.xml` 及备份、`WEB-INF/classes/*.properties` 备份等；
- 多词备份名、`ROOT` 系列归档、PHP / ASP.NET / Java 配置备份、`.env*`、`.htaccess*`、Nginx / Apache / PHP / MySQL 配置备份、入口源码备份。

### 3. 面向真实站点的鲁棒性

- `http://` 目标可自动跟随 `Location: https://...` 升级，并在协议失败时回退尝试另一种 scheme；
- `Content-Encoding: gzip / deflate` 手动解码，识别被压缩包装的 WAF 页面和真实 SQL 备份；
- `Content-Range` 优先用于展示真实总大小；
- `Transfer-Encoding: chunked` 样本读取正确；
- 容忍不规范头部（如 `Content-Length: 123, 123`）；
- 内置中文 WAF / 拦截页 / 错误页关键词，避免把中文 200 页面当真备份；
- 重定向到登录页、首页、错误页等“陷阱跳转”直接拒绝。

### 4. 三语言行为一致

Python、Go、Rust 共用同一套规则常量、候选优先级、验证阈值、输出字段和测试夹具；`tests/run_features.py` 会直接比较候选列表与命中集合。详见[三语言实现对比](#三语言实现对比)。

---

## 规则体系与查漏补缺

### 候选生成优先级

1. **域名变体 + 备份后缀**：`www.example.com`、`example`、`example.com`、`example_com`、`www_example_com` 等变体优先；
2. **显式规则 + 自定义路径**：如 `WEB-INF.zip`、`WEB-INF/web.xml`、`config.php.bak`、`.env`、用户字典路径；
3. **路径规则**：`backup/backup.zip`、`db/database.sql`、`uploads/backup.zip` 等；
4. **高频前缀 × 备份后缀**：`www`、`web`、`backup`、`bak`、`db`、`data`、`sql`、`dump`、`admin`、`wwwroot`、`root`、`test`、`app`、`src`、`dist` 等；
5. **普通前缀 × 备份后缀**：其余内置前缀和自定义前缀。

所有候选按 `(优先级, URL)` 确定性排序并去重。以 `https://www.example.com/` 为例，默认生成 **6209** 个候选。

### 规则规模

| 规则类型 | 数量 | 示例 |
| --- | ---: | --- |
| 默认前缀 | 107 | `www`、`backup`、`htdocs`、`public_html`、`数据库备份`、`网站备份` |
| 备份后缀 | 51 | `.zip`、`.sql.gz`、`.tar.gz`、`.7z`、`.rar`、`.sql.old`、`.wpress`、`.tar.zst` |
| 显式规则 | 328 | `WEB-INF.zip`、`WEB-INF/web.xml.bak`、`.env.bak`、`wp-config.php.bak`、`ROOT.war` |
| 路径规则 | 67 | `backup/backup.zip`、`db/database.sql`、`dump/site.zip`、`old/backup.sql` |
| 魔数后缀集合 | 36 | ZIP / GZIP / BZ2 / XZ / ZSTD / LZ4 / 7Z / RAR / SQLite / ACCESS / TAR |
| 内置 UA 池 | 53 | Chrome / Firefox / Safari / Edge 常见桌面 UA |

### WEB-INF 专项覆盖

针对 Java / Servlet / Tomcat 站点，显式内置：

- `WEB-INF.zip`、`web-inf.zip`、`WEB-INF.rar`、`WEB-INF.tar`、`WEB-INF.tar.gz`、`WEB-INF.tgz`、`WEB-INF.tar.bz2`、`WEB-INF.tar.xz`、`WEB-INF.tar.zst`、`WEB-INF.7z`、`WEB-INF.war`、`WEB-INF.jar`、`WEB-INF.ear`；
- 备份变体：`.bak`、`.backup`、`.old`、`.orig`、`.save`、`.sql`、`.sql.gz`、`.sql.zip`、`.db`、`.zip.bak`、`.bak.zip`、`~`；
- 目录内归档：`WEB-INF/classes.zip`、`WEB-INF/lib.zip`；
- 部署描述符：`WEB-INF/web.xml` 及其 `.bak` / `.old` / `.orig` / `.save` / `~` / `.swp` / `.swo` / `.zip` / `.tar.gz` / `.bak.zip`；
- 配置备份：`WEB-INF/classes/application.properties`、`application.yml`、`application.yaml`、`config.properties`、`database.properties`、`jdbc.properties`、`log4j.properties` 的 `.bak` / `.old` / `.orig` / `.save` / `~` / `.swp` / `.zip` 变体。

> `WEB-INF` 同时覆盖大写与全小写形式；`WEB-INF/web.xml` 等 XML 配置不会被 `<?xml` 误判为 HTML 页面。

### 自定义字典

`-d dict.txt` 每行一条：

- 不含 `/`、`~`、点号后缀的词视作**前缀**（与全部 51 个后缀组合）；
- 包含 `/`、`~`、常见扩展名或完整 URL 的行视作**显式路径**；
- 空行和 `#` 开头注释忽略；自动去除 UTF-8 BOM。

```text
# 前缀
secretprefix
# 显式路径
big/archive.zip
attachment/notes.dmp
https://cdn.example.com/backup.tar.gz
```

---

## 高并发架构

![高并发扫描架构](assets/architecture.svg)

- **Python**：`ThreadPoolExecutor` 全局线程池 + thread-local `requests.Session`，每连接独立连接池；`site-workers` 批次并发执行站点预探测，随后 cross-site round-robin 扫描。
- **Go**：仅使用标准库 `net/http`，固定 worker 池 + 连接复用，零第三方依赖，单二进制部署。
- **Rust**：`tokio` 多线程运行时 + `reqwest` 异步 HTTP 客户端 + 有界并发信号量，`flate2` 解码，连接池复用。

扫描流程：

1. 读取并归一化目标（去重，补全 `http://`，保留路径前缀）；
2. 每批最多 `--site-workers` 个站点并发执行 3 个随机探针（`.txt` / `.zip` / `.sql`），建立响应指纹并判定 catch-all；
3. 生成候选列表，按优先级调度；
4. 候选先 HEAD 预筛；对可疑响应执行 Range GET 确认并分类；
5. 命中去重后写入结果文件；每个站点整批完成后写入 `<output>.state`。

---

## 验证与防误报流水线

![候选验证流水线](assets/detection.svg)

### 1. 响应指纹与 catch-all

- 每站点用 3 个随机文件名（`.txt` / `.zip` / `.sql`）探测，记录状态码、Content-Type、Content-Length、Location、ETag、Last-Modified、前 64 字节样本；
- 状态码 200/206、非弱 Content-Type 且响应体非空时判定为 catch-all 站点；
- 候选响应与任一指纹匹配（同状态码且 Location / ETag / Last-Modified+Length / 同类型且同长度或同 64 字节样本 / 跨类型同样本）即拒绝。

### 2. 内容分类

| 类别 | 判定方式 | 拒绝 / 接受条件 |
| --- | --- | --- |
| 魔数后缀（ZIP / GZIP / BZ2 / XZ / ZSTD / LZ4 / 7Z / RAR / SQLite / ACCESS / TAR） | 检查文件头魔数；TAR 检查 offset 257 `ustar`；ACCESS 前 64 字节 | 魔数不匹配拒绝；`--loose` 下强二进制类型 + 非 HTML 可放宽 |
| SQL 文本后缀（`.sql`、`.bak.sql`、`.dump`、`.dump.sql`、`.sql.bak`、`.sql.old`） | 命中 SQL 签名（`CREATE TABLE`、`INSERT INTO`、`-- MySQL/MariaDB dump`、`/*!`、`/*M!`、`pg_dump` 等），且样本 >= 64 字节、非 HTML | 无签名拒绝 |
| HTML 备份（`.html.bak` 等） | 文本可打印比例 >= 90% 或 HTML 标记，且 >= 32 字节 | 二进制拒绝 |
| 文本 / 配置备份（`.php.bak`、`.env`、`.xml`、`.properties.bak` 等） | 文本启发式；`.env` 最小 16 字节，其余最小 64 字节 | 非文本或过小拒绝 |
| 模糊后缀（`.bak`、`.dmp`、`.old` 等） | 文本时需 SQL 签名；二进制时需强二进制类型或 `Content-Disposition: attachment`，且 > 64 字节 | catch-all 站点直接拒绝；`--loose` 放宽 attachments / 二进制 |

### 3. 启发式二次校验

所有非魔数命中（SQL 签名、文本 / HTML / 二进制启发式、`--loose` 放宽命中）都会用**同后缀随机负样本**做站点级对照：

- 对照响应与候选响应指纹一致，或同非弱 Content-Type 且带响应体 → 判定 `catchall_same_suffix` 拒绝；
- 候选没有可识别后缀（如 `.env`、`WEB-INF/web.xml`）时，若站点已判定为 catch-all 则直接拒绝，防止随机文本误报。

### 4. 其他过滤

- 弱 Content-Type（`html`、`xml`、`json`、`javascript`、`image/` 等）仅对对应备份类型放行（如 HTML 备份、`application/json` 的 JSON 备份）；
- 重定向到 `login` / `signin` / `auth` / `index.` / `home` / `error` / `404` / `denied` 的陷阱；
- 中文与英文 WAF / 错误页 token；
- `Content-Encoding` 解码后再做内容判定；
- `Content-Disposition` attachment 辅助判定；
- `Content-Range` 优先提取真实总大小。

---

## 安装与构建

### Python

需要 Python 3.9+，唯一第三方依赖为 `requests`（含 SOCKS 支持）。

```powershell
pip install -r requirements.txt
python SuperBakFileScan.py --version
```

### Go

Go 1.27+，零第三方依赖。

```powershell
cd go
go build -o sbfs.exe .
.\sbfs.exe --version
```

Linux / macOS：

```bash
cd go && go build -o sbfs . && ./sbfs --version
```

### Rust

稳定版 Rust 工具链（edition 2021）。依赖：`tokio`、`reqwest`（含 SOCKS / native-tls）、`futures-util`、`flate2`、`regex`。Windows 下若使用 `x86_64-pc-windows-gnu` 工具链且缺少 MinGW `dlltool`，需保证 `dlltool` 在 `PATH` 中再构建（本项目验证时将其放在已忽略的 `rust/.tools/binutils/`）。

```powershell
cd rust
cargo build --release
.\target\release\superbakfilescan.exe --version
```

Linux / macOS：

```bash
cd rust && cargo build --release && ./target/release/superbakfilescan --version
```

---

## 快速开始

目标文件每行一个 URL（支持 `http://`、`https://`、端口和子路径前缀）：

```text
https://www.example.com
http://test.example.com:8080
https://sub.example.com/shop/
```

### 基础扫描

```powershell
python SuperBakFileScan.py -u https://www.example.com -t 250 -o result.txt
```

```powershell
python SuperBakFileScan.py -f targets.txt -t 250 --site-workers 32 -d custom.txt -o result.txt
```

```powershell
go\sbfs.exe -f targets.txt -t 250 --jsonl hits.jsonl --reject-log rejects.log -o result.txt
```

```powershell
rust\target\release\superbakfilescan.exe -f targets.txt -t 250 --jsonl hits.jsonl --reject-log rejects.log -o result.txt
```

### 常用组合

```powershell
# 纯 GET 模式（跳过 HEAD 预筛，流量换延迟）
python SuperBakFileScan.py -u https://www.example.com -t 250 --no-head -o result.txt

# 使用代理
python SuperBakFileScan.py -f targets.txt -t 150 -p socks5h://127.0.0.1:1080 -o result.txt

# 断点续扫（跳过 <output>.state 中已完成的站点，结果自动去重）
python SuperBakFileScan.py -f targets.txt -t 250 -o result.txt --resume

# 更宽松的启发式判定（命中更多，误报风险更高）
python SuperBakFileScan.py -u https://www.example.com --loose -o result.txt

# 导出候选列表用于审计 / 对比
python SuperBakFileScan.py -u https://www.example.com --list-candidates > candidates.txt
```

![终端输出示例](assets/demo.svg)

---

## 命令行参数

三个实现使用同一套参数名与语义（Go 同时支持单双横线，Rust 使用与 Python 一致的双横线长参数）。

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `-u, --url URL` | 无 | 单个目标 URL |
| `-f, --url-file FILE` | 无 | 目标 URL 文件，每行一个；空行和 `#` 注释忽略 |
| `-t, --thread N` | `250` | 全局最大并发请求数 |
| `-d, --dict-file FILE` | 无 | 自定义字典：前缀或显式路径 |
| `-o, --output-file FILE` | `result.txt` | 结果输出文件；启动时自动加载去重 |
| `-p, --proxy URL` | 无 | HTTP / HTTPS / SOCKS 代理，如 `socks5h://127.0.0.1:1080` |
| `--connect-timeout SEC` | `3.0` | 连接超时 |
| `--read-timeout SEC` | `10.0` | 读取 / 响应超时 |
| `--max-timeouts N` | `10` | 单站点超时次数上限，超过后取消该站点剩余候选 |
| `--head-first` | 默认开启 | 兼容别名；HEAD 预检默认启用 |
| `--no-head` | 关闭 | 跳过 HEAD 预筛，直接使用 Range GET |
| `--delay SEC` | `0` | 每个候选请求前的延迟（限速） |
| `--site-workers N` | `32` | 同批并发处理的站点数量 |
| `--resume` | 关闭 | 跳过 `<output>.state` 中已完成的站点 |
| `--loose` | 关闭 | 放宽模糊后缀和二进制 / 附件判定 |
| `--reject-log FILE` | 无 | 记录每个被拒绝候选及原因（`URL<TAB>reason`） |
| `--jsonl FILE` | 无 | 以 JSON Lines 追加写入命中详情 |
| `--no-retry` | 关闭 | 关闭连接层单次重试 |
| `--list-candidates` | 关闭 | 打印生成的候选 URL 后退出 |
| `-q, --quiet` | 关闭 | 不输出命中行与摘要（仍写入结果文件） |
| `--version` | 无 | 输出版本号 `SuperBakFileScan 2.1.0` |
| `-h, --help` | 无 | 显示帮助 |

---

## 输出格式

### `result.txt`

每行一个命中：

```text
https://www.example.com/WEB-INF.zip size: 2.4 MiB
https://www.example.com/.env size: 286 Bytes
```

大小未知时显示 `unknown`；文件为追加写入，启动时会读取已有 URL 去重。

### `--jsonl`

每行一个 JSON 对象，字段顺序固定：

```json
{"url":"https://www.example.com/WEB-INF.zip","size":2516582,"size_human":"2.4 MiB","verify":"magic","content_type":"application/zip"}
```

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `url` | string | 命中 URL |
| `size` | int | 字节数；优先 `Content-Range` 总大小，其次 `Content-Length`，未知为 0 |
| `size_human` | string | 人类可读大小 |
| `verify` | string | 命中依据，如 `magic`、`sql_signature`、`text_heuristic`、`html_heuristic`、`binary_heuristic`、`attachment_text_loose` |
| `content_type` | string | 响应 Content-Type（不含参数） |

### `--reject-log`

```text
https://www.example.com/redirect/backup.zip	head_redirect_trap
https://www.example.com/www.zip	head_fingerprint
```

### `<output>.state`

每个完成站点一行；仅 `--resume` 时读取并跳过。

---

## 三语言实现对比

| 维度 | Python | Go | Rust |
| --- | --- | --- | --- |
| 入口 | `SuperBakFileScan.py` | `go/` | `rust/` |
| 依赖 | `requests[socks]` | 仅标准库 | `tokio`、`reqwest`、`futures-util`、`flate2`、`regex` |
| 并发模型 | `ThreadPoolExecutor` + thread-local Session | 固定 worker 池 + `net/http` | `tokio` 多线程 + 有界异步并发 |
| 规则与候选 | 基准实现 | 与 Python 逐行一致 | 与 Python 逐行一致 |
| 输出一致性 | 基准实现 | result / JSONL / reject-log / state 同格式 | result / JSONL / reject-log / state 同格式 |
| 适用场景 | 快速使用、易二次开发 | 单二进制、部署方便、高性能 | 高吞吐、低内存占用 |

---

## 融合上游优点与取舍

本项目在自身规则和高并发架构基础上，吸收并融合了 [VMsec/ihoneyBakFileScan_Modify](https://github.com/VMsec/ihoneyBakFileScan_Modify) 中提升**扫描精度与可控性**的特性，同时去除不必要的重量级依赖与噪音。

### 吸收的精华

| 上游特性 | 融合方式 |
| --- | --- |
| 三随机后缀探针指纹、catch-all 识别 | 保留并扩展到 `Location` / `ETag` / `Last-Modified` / 64 字节样本匹配 |
| 同后缀负样本对照 | 缓存每个后缀的负样本指纹，抑制动态 catch-all 和文本类软 404 |
| HEAD 预筛 + GET 权威确认 | 默认开启；`--no-head` 强制纯 GET；记录 HEAD 弱类型 + 魔数后缀快速拒绝 |
| 魔数兜底检测 | 扩展为 36 个魔数后缀集合（新增 zstd / lz4 / rar / access / tar 等） |
| SQL 签名校验 | 支持 MySQL / MariaDB `/*M!` / PostgreSQL / SQLite 等特征，拒绝 HTML 假 SQL |
| 文本 / HTML / 二进制启发式 | 加入最小字节数、可打印比例、文本错误页与中文 WAF 词表 |
| `Content-Encoding` 压缩响应 | 手动 gzip / deflate 解码后再分类，识别压缩包装的 WAF 与 SQL |
| `Content-Range` / `Content-Disposition` | 修正显示大小为真实总大小；attachment 辅助 `--loose` 判定 |
| `--resume`、`--loose`、`--delay`、`--max-timeouts`、`--site-workers`、`--no-retry` | 全部保留并统一到三语言 |
| 代理、UA 轮换、输出去重、长驻文件句柄 | 保留；UA 池内置 53 条，`trust_env=False` 避免环境代理干扰 |
| `Content-Length: 123, 123` 容错 | `safe_int` 取逗号前整数 |

### 去除的糟粕

| 上游负担 | 本项目处理 |
| --- | --- |
| `fake-useragent` 运行时依赖（易受网络 / 数据更新影响） | 内置确定性 UA 池，零额外依赖 |
| `humanize` 依赖 | 内置二进制单位格式化（Byte / KiB / MiB / GiB / TiB） |
| `tqdm` 进度条（高并发下刷新开销大、日志难解析） | 结束时输出单行统计（sites / candidates / scanned / hits / timeouts / rate / elapsed），适合脚本与批量任务 |
| 单实现重复维护三份规则 | Python / Go / Rust 共用同一规则常量与测试夹具，自动校验候选和命中一致性 |
| 过于宽松或过于保守的启发式 | 通过同后缀对照、最小字节数、弱 Content-Type 约束和中文 WAF 词表平衡 FP / FN |

---

## rust-anything 验证

Rust 版本的开发与验证使用 [erkamyaman/rust-anything](https://github.com/erkamyaman/rust-anything) 工具链进行静态分析与录制回放对比。

1. **静态分析**（分析 Python 参考实现，梳理行为与风险点）：

   ```powershell
   rust-anything analyze . --whole-app --lang python -o .rust-anything/analyze.md
   ```

   产物：[.rust-anything/analyze.md](.rust-anything/analyze.md)。分析识别出规则表 / 候选生成、HTTP 探测、内容分类与 CLI 等行为单元，并标出哈希顺序、字符串切片、正则、时钟与随机数等需要保持跨语言一致的关注点，据此确定“Rust 作为独立 CLI、与 Python 输出逐字节对齐”的移植边界。

2. **录制行为用例**（以 Python 版本为参考，录制 15 个确定性用例，不包含网络陷阱）：

   ```powershell
   rust-anything app record . --no-traps --inputs rust/app-inputs.jsonl -- python SuperBakFileScan.py
   ```

   产物：[rust/app-inputs.jsonl](rust/app-inputs.jsonl) 与 [rust/app-cases/](rust/app-cases/)（含 15 个用例的 stdout / stderr / 退出码及 `rust-anything.json` 摘要）。用例覆盖 `--version`、`--help`、多种 URL 形态的候选列表（端口、路径/查询、scheme/host、userinfo、IPv6）、自定义字典、URL 文件、多目标、参数错误等。

3. **回放对比**（用录制用例验证 Rust 构建产物）：

   ```powershell
   rust-anything app replay . --build "rust/target/release/superbakfilescan.exe"
   ```

   结果：**15/15 全部通过**，所有用例的 stdout、stderr 与退出码一致。报告：[rust/app-cases/replay-report.md](rust/app-cases/replay-report.md)。

> 除 rust-anything 的 CLI 回放外，网络扫描行为由 `tests/run_matrix.py` 与 `tests/run_features.py` 覆盖（见下一节），因为那部分依赖本地假站点而非静态输入。

---

## 测试与验证结果

### 12 种误报陷阱矩阵

测试夹具：`tests/fake_sites.py`；测试脚本：`tests/run_matrix.py`。

| 模式 | 场景 | 期望命中 |
| --- | --- | --- |
| `clean` | 真实备份 + 其他 404 | 7 个真实文件 |
| `catchall_bin` | 任意路径返回随机二进制 | 0 |
| `catchall_text` | 任意路径返回中文 WAF 文本 | 0 |
| `gzip_waf` | gzip 压缩的 HTML WAF | 0 |
| `spa` | 任意路径返回 SPA HTML 壳 | 0 |
| `tiny_head` | HEAD 200 长度 2，GET 404 | 0 |
| `mislabel_zip` | ZIP 被标为 `text/html` | 6（排除误标 ZIP） |
| `soft404_text` | 任意路径 200 中文“页面不存在” | 0 |
| `catchall_dynbin` | 任意路径随机动态二进制 | 0 |
| `head_liar` | HEAD 谎报 1 MiB，GET 404 | 0 |
| `sql_mariadb` | MariaDB `/*M!` 转储 | 1（`db.sql`） |
| `chunked_zip` | chunked 传输的 ZIP | 1（`www.zip`） |

运行方式：

```powershell
python tests/run_matrix.py --cmd "python SuperBakFileScan.py" -t 80
python tests/run_matrix.py --cmd "go\sbfs.exe" -t 80
python tests/run_matrix.py --cmd "rust\target\release\superbakfilescan.exe" -t 80
```

验证状态：

- **Python**：默认模式 12/12 通过；`--no-head` 12/12 通过；
- **Go**：默认模式 12/12 通过；`--no-head` 12/12 通过；
- **Rust**：默认模式 12/12 通过；`--no-head` 12/12 通过；`--loose` 模式与 Python 命中集合一致。

### 特性与一致性测试

测试夹具：`tests/feature_sites.py`；测试脚本：`tests/run_features.py`。

覆盖 21+ 项检查：

- `WEB-INF.zip`、`web-inf.tar.gz`、`WEB-INF/web.xml`、`WEB-INF/classes/application.properties.bak`；
- `.env`、`config.php.bak`、`index.html.bak`；
- gzip / deflate `Content-Encoding` 包装的 SQL；
- `Content-Range` 总大小解析（`1.0 MiB`）；
- `Content-Disposition` 附件在 `--loose` 下的命中与严格模式下的拒绝；
- 重定向陷阱进入 reject-log；
- `--no-head` + `-q`；
- `--resume` 跳过已完成站点且不重复写入；
- JSONL 字段顺序、类型与大小；
- `--version`、候选列表确定性、自定义字典；
- 候选列表与 Python 参考实现逐行一致；
- 多站点并发批处理与 state 写入。

```powershell
python tests/run_features.py --cmd "python SuperBakFileScan.py" -t 80
python tests/run_features.py --cmd "go\sbfs.exe" --ref-cmd "python SuperBakFileScan.py" -t 80
python tests/run_features.py --cmd "rust\target\release\superbakfilescan.exe" --ref-cmd "python SuperBakFileScan.py" -t 80
```

验证状态：

- **Python**：21/21 通过；
- **Go**：23/23 通过（含候选一致性两项）；
- **Rust**：23/23 通过（含候选一致性两项）；
- rust-anything 回放：15/15 通过。

### 本地扫描吞吐参考

在 `tests/fake_sites.py` 的 `clean` 场景、80 并发、约 6000 候选下（本地 `127.0.0.1`，仅作相对参考）：

| 实现 | 耗时（默认 HEAD 预筛） | 说明 |
| --- | ---: | --- |
| Python | ~3.6 s | ThreadPoolExecutor + requests Session |
| Go | ~0.8 s | 标准库 net/http worker 池 |
| Rust | ~0.8 s | tokio 异步 + reqwest |

---

## 目录结构

```text
SuperBakFileScan/
├── SuperBakFileScan.py      # Python 实现（规则、扫描器、CLI）
├── requirements.txt         # Python 依赖
├── README.md
├── assets/
│   ├── banner.svg           # 项目横幅
│   ├── architecture.svg     # 高并发架构图
│   ├── detection.svg        # 验证流水线图
│   └── demo.svg             # 终端输出示例
├── go/
│   ├── go.mod
│   ├── main.go              # CLI / 目标读取
│   ├── rules.go             # 规则与候选生成
│   ├── detect.go            # 纯检测函数
│   └── scan.go              # HTTP 扫描引擎
├── rust/
│   ├── Cargo.toml
│   ├── Cargo.lock
│   ├── src/main.rs          # Rust 单文件实现
│   ├── app-inputs.jsonl     # rust-anything 录制输入
│   └── app-cases/           # rust-anything 录制用例与回放报告
├── .rust-anything/
│   └── analyze.md           # rust-anything 静态分析报告
├── tests/
    ├── fake_sites.py        # 12 种误报陷阱夹具
    ├── feature_sites.py     # 规则与响应头特性夹具
    ├── run_matrix.py        # 矩阵测试
    └── run_features.py      # 特性与跨语言一致性测试
```

---

## 更新日志

### 2.1.0

- 重写 Python 扫描引擎：全局线程池、跨站点 round-robin、thread-local Session、连接复用、Range 预探测；
- 新增 Go（stdlib-only）与 Rust（tokio + reqwest）行为一致的实现，并通过 rust-anything 录制回放验证（15/15）；
- 规则查漏补缺：新增 31 个前缀、22 个后缀、328 条显式规则、67 条路径规则；专项覆盖 `WEB-INF.zip` 等 `WEB-INF` 家族；
- 融合上游精度特性：随机探针指纹、catch-all、同后缀负样本对照、SQL 签名、魔数扩展、gzip / deflate 解码、中文 WAF 词表、`Content-Range` / `Content-Disposition`、`--loose`、`--resume`、`--reject-log`、`--jsonl` 等；
- 修复 XML 配置备份（如 `WEB-INF/web.xml`）被 `<?xml` 误判为 HTML 的问题；
- 重写 `README.md` 并替换全部图片为本地 SVG。

---

## 合法授权声明

**仅限合法授权测试使用，严禁非法扫描。**

使用本工具对目标进行扫描前，请确认已获得目标所有者的明确书面授权，并遵守当地法律法规。因未授权扫描造成的一切后果由使用者自行承担。
