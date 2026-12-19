<h1 align="center">
  <img src="assets/banner.png" alt="SuperBakFileScan · 网站备份文件扫描工具" width="100%">
</h1>

**SuperBakFileScan** 是一款用于渗透测试学习与技术交流的网站备份文件扫描工具，提供 Python、Go 和 Rust 三个独立版本。支持多站点批处理、自定义字典、响应内容校验和断点续扫。

[安装与构建](#安装与构建) · [架构与调度](#架构与调度) · [规则与校验](#规则与校验) · [输出格式](#输出格式) · [回归测试](#回归测试) · [更新日志](#更新日志) · [合法授权声明](#合法授权声明)

> 仅限自有或已取得明确书面授权的测试环境。请遵守授权范围和期限。

## 项目特点

- **跨站点轮转。** 多个站点共享一组执行任务。即使某个站点的候选列表很长，同一批里的其他站点也能轮到执行机会。每站单独维护超时计数和取消状态。
- **区分文件内容和站点模板。** 有些站点给所有路径返回相同的首页，甚至把错误页标成二进制。程序会比较站点响应指纹，再结合文件头、文本特征和响应头判断，保留命中依据。
- **分开处理结果和进度。** 命中后随即写入结果，批次结束时再记录已完成的站点。中途退出时，已经写入的结果仍可用于去重。
- **三种实现可以互相核对。** 规则分别维护，测试用同一份输入检查候选顺序、预期命中集合和输出字段。改了某个版本的规则，能区分差异发生在候选生成还是响应判断。

## 安装与构建

三个版本任选其一。以下命令从仓库根目录执行，版本检查均应输出 `SuperBakFileScan 2.1.0`。

| 版本 | 运行环境 | 实现上的取舍 |
| --- | --- | --- |
| [Python](SuperBakFileScan.py) | Python 3.9+，`requests[socks]` | 单文件，规则、分类函数和调度器都在一起，适合读代码和做对照实验 |
| [Go](go/) | [go.mod](go/go.mod) 声明 Go 1.27 | 只用标准库，构建产物是一个可执行文件。规则、判断逻辑和网络层分文件实现 |
| [Rust](rust/) | Rust stable、Cargo，Edition 2021 | Tokio 管理异步任务，reqwest 复用连接，flate2 处理压缩响应。仓库包含依赖锁文件 |

### 直接下载编译版（Releases）

不想自己编译时，到 [Releases](https://github.com/TCLKS/SuperBakFileScan/releases/latest) 下载对应系统的可执行文件即可。每个版本由 GitHub Actions 自动构建并附带 `SHA256SUMS.txt`。

| 文件名模式 | 适用系统 | 说明 |
| --- | --- | --- |
| `superbakfilescan-go-<版本>-linux-amd64` / `-arm64` | Ubuntu、Debian、Kali 等主流 Linux 发行版 | Go 静态链接，不依赖系统库 |
| `superbakfilescan-go-<版本>-windows-amd64.exe` / `-arm64.exe` | Windows 10 及以上 | 单文件，无需安装 |
| `superbakfilescan-go-<版本>-darwin-amd64` / `-arm64` | macOS（Intel / Apple Silicon） | 单文件 |
| `superbakfilescan-rust-<版本>-linux-amd64` | Ubuntu 22.04+、Debian 12+、Kali | 需要系统已安装 `libssl3`（桌面版默认自带） |
| `superbakfilescan-rust-<版本>-windows-amd64.exe` | Windows 10 及以上 | 单文件 |
| `superbakfilescan-rust-<版本>-macos-amd64` / `-arm64` | macOS（Intel / Apple Silicon） | 未签名，首次运行见下方说明 |
| `SuperBakFileScan-<版本>.py` | 任意装有 Python 3.9+ 的系统 | 源码单文件，需 `pip install -r requirements.txt` |

Linux 和 macOS 下载后先加执行权限：

```bash
chmod +x superbakfilescan-go-2.1.0-linux-amd64
./superbakfilescan-go-2.1.0-linux-amd64 --version
```

macOS 从浏览器下载的文件带有隔离属性，若提示无法验证开发者，执行一次 `xattr -d com.apple.quarantine <文件名>` 后再运行。

校验下载文件（Linux / macOS，在同一目录执行）：

```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

Windows PowerShell：

```powershell
Get-FileHash .\superbakfilescan-go-2.1.0-windows-amd64.exe -Algorithm SHA256
```

输出的哈希值应与 `SHA256SUMS.txt` 中对应行一致。

维护者发布新版本时，先把三个实现中的版本号与 `rust/Cargo.toml` 保持一致，再推送版本标签即可触发构建和发布：

```bash
git tag v2.1.0
git push origin v2.1.0
```

也可以在 Actions 页面手动运行 `Build and Release` 工作流：填写 `tag`（如 `v2.1.0`）会发布对应 Release，留空则只构建并保留工作流产物。发布标签必须与 `rust/Cargo.toml` 的版本号一致（`v` 前缀），否则工作流会报错退出。

### Python

```bash
python -m pip install -r requirements.txt
python SuperBakFileScan.py --version
```

[requirements.txt](requirements.txt) 只列出一个直接依赖。2.1.0 把大小格式化和进度统计收回到程序内部，也不再依赖 `fake-useragent`、`humanize` 和 `tqdm`。

### Go

Linux 和 macOS

```bash
(cd go && go build -o sbfs .)
./go/sbfs --version
```

Windows PowerShell

```powershell
go -C go build -o sbfs.exe .
.\go\sbfs.exe --version
```

### Rust

```bash
cargo build --release --locked --manifest-path rust/Cargo.toml
./rust/target/release/superbakfilescan --version
```

Windows 下的默认产物是 `rust\target\release\superbakfilescan.exe`。使用 Windows GNU 工具链时，如果链接阶段提示找不到 `dlltool`，检查 MinGW 的 binutils 是否在 `PATH` 中。[Cargo.toml](rust/Cargo.toml) 的 release 配置启用了 Thin LTO，并将 `codegen-units` 设为 1。

## 架构与调度

### 一批任务如何执行

以 Python 版为例，`Scanner.run` 管理整个生命周期。站点准备和候选处理分两个阶段，共用线程池。每个站点有自己的 `SiteState`，其中保存候选列表、指纹、对照结果缓存、超时计数和取消标记。

![Python 版从站点准备、批内调度到结果和完成状态的写入路径](assets/architecture.svg)

这里有两个不同的上限。**批次大小**决定同时为多少个站点展开候选列表，**执行任务数**决定同时处理多少条候选。站点列表很长时，队列里只需要保留当前批次的候选及其处理进度。

候选仍会按站点生成完整列表。原始站点列表、历史结果去重集合也会占内存，因此总内存仍受输入规模影响。同一批需要等待准备阶段结束，慢站点也可能推迟下一批开始。

### 同一份工作，三种调度方式

| 实现 | 如何分派任务 | 如何管理连接和共享状态 |
| --- | --- | --- |
| Python | `scan_batch` 为每个站点保留一个迭代器。`wait(FIRST_COMPLETED)` 返回后再补充任务 | 每个线程复用自己的 `requests.Session`。写入前在锁内检查 URL 是否重复 |
| Go | `scanBatch` 通过 `reqCh` 派发工作，`resCh` 回收结果，`WaitGroup` 等待工作协程退出 | 共享 `http.Client` 和 `Transport`。站点状态、输出和完成记录分别加锁 |
| Rust | `Scheduler` 用 `VecDeque` 存活跃站点，用 `positions` 保存各自进度。固定数量的 Tokio 任务循环取工作 | 取下一项时才锁定调度器，在等待网络响应前释放锁。计数器使用原子类型 |

下面用 A、B、C 三个站点举例。它们分别有 3、2、1 项任务，两个执行槽同时工作。横轴是示意时间，任务时长仅用于说明调度顺序。

![轮转调度的提交顺序、两个执行槽和实际完成顺序](assets/scheduling.svg)

A1 先提交，B1 却先完成。空出来的位置可以继续执行 C1。**候选顺序可以复现，命中写入顺序受响应时间影响。** 这也是一致性测试逐行比较候选、按集合比较命中的原因。

## 规则与校验

### 候选列表如何保持稳定

2.1.0 的 [Python 规则定义](SuperBakFileScan.py) 包含 107 个默认前缀、51 个基础后缀、328 条显式规则和 67 条目录规则。主机名派生项和自定义字典也会参与合并。这些数字不能直接相乘或相加来估算最终候选数。

同一地址可能来自多条规则。三个版本都会为它保留优先级最高的一项，最后按优先级和 URL 排序。这样即使底层映射表的遍历顺序不同，相同输入仍有稳定的对照结果。复合后缀按长度从长到短匹配，避免被较短的后缀先截走。

- 输入文件兼容 UTF-8 BOM，跳过空行和注释。站点地址保留路径前缀，去掉查询串和片段。
- 自定义字典区分前缀和完整路径。完整 URL 会保留原地址，**导入外部字典前请核对每个地址是否在授权范围内**。
- Go 将这部分独立在 [rules.go](go/rules.go)。Rust 用 `OnceLock` 缓存展开后的显式规则和排好序的后缀表。

### 为什么不能只看状态码

[本地测试服务](tests/fake_sites.py) 里有一个叫 `head_liar` 的用例。它给 HEAD 返回成功状态和 1 MiB 的长度，读取正文却返回 404。这组测试的预期命中数是 **0**。

默认流程先用 HEAD 检查响应元数据，需要进一步判断的响应再通过 GET 读取样本。下面是几个最容易混淆的情况。

| 现象 | 判断依据 |
| --- | --- |
| 不存在的页面也返回 200 | 将状态码、媒体类型、长度、重定向位置、ETag、修改时间和内容片段与站点常见响应比较，识别统一首页和软 404 |
| 不同地址返回相似的动态内容 | 部分启发式判断还会参考同后缀对照响应。对照结果按站点缓存，减少重复工作 |
| HTTP 压缩和文件自身压缩同时出现 | 先处理 `Content-Encoding` 中的 gzip 或 deflate，再判断解码后样本的文件类型 |
| 返回的是归档、数据库或文本 | 归档和数据库检查格式标识，SQL 文本看语句特征，其他文本结合可打印内容、类型和错误页特征判断 |
| 返回的是部分内容 | 优先读取 `Content-Range` 中的总长度。无法取得时再参考 `Content-Length` 和先前的响应头 |

**样本大小、网络读取量和文件大小是三个概念。** 常规样本读取上限为 1 KiB，SQL 文本分支为 8 KiB。为复用连接，程序可能继续读完较小响应的剩余部分。样本上限不能当作实际流量上限。

### 一个可复核的 206 响应

[feature_sites.py](tests/feature_sites.py) 中的测试服务只返回 1,024 字节，却声明资源总长为 1,048,576 字节。[run_features.py](tests/run_features.py) 同时检查文本中的 `1.0 MiB` 和 JSONL 中的整数 `1048576`，可以直接发现把片段长度当成资源大小的回归。

![本地 206 响应中的片段长度、资源总长、文件头与 JSONL 字段的对应关系](assets/range-result.svg)

## 输出格式

| 输出 | 内容 | 记录时机 |
| --- | --- | --- |
| `result.txt` | 每行一个 URL 和可读大小，大小未知时显示 `unknown` | 命中并通过去重后追加 |
| `--jsonl` | 每行一个 JSON 对象，包含下表五个字段 | 与新增文本结果一同写入 |
| `--reject-log` | URL 和排除原因，以制表符分隔 | 进入带原因的排除分支时写入，不能用作完整请求日志 |
| `<output>.state` | 每行一个已完成站点的基础地址 | 批次正常结束后写入，跳过已中止的站点 |

### JSONL 字段

| 字段 | 类型 | 含义 |
| --- | --- | --- |
| `url` | string | 命中地址，也是结果去重的键 |
| `size` | integer | 程序从响应中得到的大小，单位为字节 |
| `size_human` | string | 便于展示的大小，例如 `1.0 MiB` |
| `verify` | string | 判断依据，例如 `magic`、`sql_signature`、`text_heuristic` |
| `content_type` | string | 规范化后的媒体类型，去掉字符集等参数 |

### 复测时容易看错的三个数

- **`hits`** 只统计新增记录。启动时程序会读取旧文本结果做 URL 去重。同一地址再次命中，即使大小变了，也不会自动更新原记录或补写 JSONL。
- **`scanned`** 按已处理的候选计数。一个候选可能涉及多次 HTTP 交互，超时项也计入已处理数。
- **`rate`** 的计算公式是 `scanned / elapsed`。终端虽标为 `req/s`，实际反映每秒处理的候选数。核对网络请求量时应以测试服务的日志为准。

**断点续扫按站点记录进度。** `--resume` 读取完成状态，普通结果去重独立生效。中断后，尚未登记完成的站点可能重新处理。要比较两次实验，请分开保存结果文件和状态文件。

## 回归测试

仓库提供两套只监听本机回环地址的测试服务。第一套检查误报和漏报，第二套检查输出协议、状态恢复和跨语言一致性。

### 12 组响应场景

[run_matrix.py](tests/run_matrix.py) 逐组比较实际和预期的文件名集合。多出来的是误报，缺少的是漏报。只比较命中总数会漏掉两者刚好相抵的情况。

| 本地用例 | 测试内容 | 每组预期命中 |
| --- | --- | ---: |
| `clean` | 正常归档和数据库样本 | 7 |
| `mislabel_zip` | 将一个 ZIP 的媒体类型误标为 HTML，检查默认策略的取舍 | 6 |
| `sql_mariadb`、`chunked_zip` | MariaDB 文本、分块传输的 ZIP | 1 |
| `catchall_bin`、`catchall_text`、`catchall_dynbin` | 静态二进制、文本和动态二进制兜底响应 | 0 |
| `spa`、`soft404_text`、`gzip_waf` | 单页应用首页、软 404 和压缩的拦截页 | 0 |
| `tiny_head`、`head_liar` | 响应头与实际内容不一致 | 0 |

### 特性与一致性

[run_features.py](tests/run_features.py) 的基础检查有 21 项。指定参考实现后，额外比较默认规则和自定义字典两份候选列表，所以 Go 和 Rust 的记录各多两项。恢复测试还会逐字节比较前后两份文本和 JSONL 文件，检查是否重复写入。

以下为 [2.1.0 合并记录](https://github.com/TCLKS/SuperBakFileScan/pull/1) 中的本地测试结果，仅代表仓库中的这些样本。

| 实现 | 默认模式 | 不使用 HEAD | 特性及一致性 |
| --- | ---: | ---: | ---: |
| Python | 12/12 | 12/12 | 21/21 |
| Go | 12/12 | 12/12 | 23/23 |
| Rust | 12/12 | 12/12 | 23/23 |

Rust 另有 [15 个命令行回放用例](rust/app-cases/)，覆盖版本、帮助、输入解析、错误退出和候选输出。[回放报告](rust/app-cases/replay-report.md) 记录为 15/15。命令行回放与 HTTP 行为测试分别验证不同的部分。

## 源码导航

| 想了解的部分 | 入口 |
| --- | --- |
| Python 主流程 | [SuperBakFileScan.py](SuperBakFileScan.py) 中的 `Scanner.run`、`scan_batch`、`ResultWriter` |
| Go 模块分工 | [参数与输入](go/main.go) · [规则](go/rules.go) · [内容判断](go/detect.go) · [调度与写入](go/scan.go) |
| Rust 异步实现 | [main.rs](rust/src/main.rs) 中的 `Scheduler::next`、`scan_batch`、`run_scanner` |
| 测试数据 | [响应场景](tests/fake_sites.py) · [特性样本](tests/feature_sites.py) · [Rust 回放输入](rust/app-inputs.jsonl) |

## 更新日志

### 2.1.0 · 2026-12-19

- 新增独立的 Go、Rust 实现，用统一的回归用例对照 Python 版本。
- 重写 Python 调度逻辑。线程池跨批次复用，批内轮转分派工作，站点分别维护超时和中止状态。
- 扩充归档、数据库和配置文件相关规则，补充复合后缀及目录规则。
- 增加压缩响应解码、同后缀对照和分段响应大小解析，修复 XML 声明被当成 HTML 的误判。
- 恢复按站点续扫，增加 JSONL 和排除日志。移除三项 Python 直接依赖。

### 2026-08-27

[早期 Python 版](https://github.com/TCLKS/SuperBakFileScan/commit/0b6827f4) 调整了连接和线程池管理，精简了包括断点续扫在内的部分功能。

## 合法授权声明

本项目仅供网络安全技术交流学习，渗透测试学习与技术交流。测试他人系统前，须事先取得权利人的明确书面授权，严格遵守约定的对象、范围和期限。

严禁未经授权的扫描、越权访问以及非法获取、保存或传播他人数据。使用者应遵守适用的法律法规，对自己的行为和由此产生的后果依法负责。

作者和贡献者不对使用者违法、违规或超出授权范围使用本项目造成的损失承担任何责任，项目仅供网络安全技术交流学习。

## 来源与许可

项目思路灵感及部分代码源自 [VMsec/ihoneyBakFileScan_Modify](https://github.com/VMsec/ihoneyBakFileScan_Modify)，最开始应该是Tools论坛上的源程序，本项目是重构加深版，感谢上游作者和贡献者。

本项目的原创部分采用 [MIT 许可证](LICENSE)。上游代码及第三方组件的授权以各自权利人的声明为准。
