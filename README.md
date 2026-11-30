# BauduSync - NAS 云同步

仿群晖 CloudSync 的云同步应用，支持百度网盘和 115 网盘，通过 Docker 部署在 NAS 上，同时支持 x86 (amd64) 和 ARM64 架构。

## 功能特性

### 同步能力
- **双向同步** - 本地与云端文件双向同步，冲突时以较新文件为准
- **仅上传 / 仅下载** - 单向同步模式
- **实时同步** - 检测文件变化自动触发同步（watchdog 文件监控）
- **定时同步** - 按间隔自动执行同步（APScheduler 调度）
- **手动同步** - 按需一键触发
- **文件过滤** - 按扩展名、大小过滤文件

### 任务控制
- **暂停 / 恢复** - 每个任务可随时暂停和恢复
- **取消单个文件** - 正在传输的文件可单独取消（跳过该文件）
- **状态标签** - 实时显示「同步中 / 暂停中 / 等待中 / 空闲」状态

### 云盘支持
- **百度网盘** - 支持 OAuth 授权码登录和 Token 直填
- **115 网盘** - 支持扫码登录和 Cookie 直填
- **秒传支持** - 基于文件哈希的快速上传
- **分块上传** - 大文件分块上传，支持断点续传

### 其他
- **客户端加密** - 按任务开关，上传前本地加密，网盘上只有密文（文件名路径不变）；同步任务下载自动解密，「文件」页下载则是密文原样
- **解密页** - 选目录 + 输密码就能把密文还原到指定目录；密钥在文件头里，**任何一台机器都能解**（对标 Synology Cloud Sync Decryption Tool）
- **离线解密工具** - 单文件脚本，凭**密码**或任务**私钥文件**还原，不需要 Docker
- **日志系统** - 聚合展示所有任务同步日志，支持自动刷新、清除
- **下载管理** - 从网盘下载文件到本地下载目录
- **流量消耗统计** - 主页「流量消耗」由传输回调按 64 KB 累加**实际推给网盘的字节**：失败重传、被放弃的大文件、PUT 回退重发的部分全都留在里面，所以「流量消耗 − 有效传输」就是白传了多少。**没有任务在跑时它一个字节都不动**，开页面、刷新都不会让它自己涨；悬停可看「上行/下行 / 有效传输 / 白传 / 容器网卡总计」
- **数据持久化** - 数据库、日志、配置全部持久化到 `/config` 目录

## 快速开始

### 方式一：拉取预构建镜像（推荐）

镜像通过 GitHub Actions 自动构建，支持 amd64 和 arm64 双架构。

```bash
# 1. 登录 GHCR（用你的 GitHub Token）
echo YOUR_GITHUB_TOKEN | docker login ghcr.io -u ghostyubin --password-stdin

# 2. 拉取镜像
docker pull ghcr.io/ghostyubin/erscloudsync:latest

# 3. 用仓库里的 docker-compose.yml 启动（只改 volumes 的挂载路径即可）
#    远程机器和本地构建共用这一个文件，区别只是加不加 --build
docker compose up -d

# 4. 访问 Web 界面
#    http://<IP>:5566
```

### 方式二：本地构建

```bash
# 克隆仓库
git clone https://github.com/ghostyubin/erscloudsync.git
cd erscloudsync

# 构建并启动
docker compose up -d --build

# 访问 Web 界面
# http://<IP>:5566
```

### Docker 命令部署

```bash
docker run -d \
  --name baudusync \
  --restart unless-stopped \
  -p 5566:5566 \
  -v /path/to/config:/config \
  -v /path/to/sync:/sync \
  -v /path/to/downloads:/downloads \
  -e TZ=Asia/Shanghai \
  --memory 2g --memory-swap 3g \
  ghcr.io/ghostyubin/erscloudsync:latest
```

## CI/CD 自动构建

项目配置了 GitHub Actions（`.github/workflows/docker-publish.yml`），每次 push 代码到 `main` 分支会自动：

1. 构建多架构 Docker 镜像（`linux/amd64` + `linux/arm64`）
2. 推送到 GitHub Container Registry
3. 打标签：`latest`、分支名、commit SHA 短哈希

**更新镜像：**
```bash
# 其他机器拉取最新镜像
docker pull ghcr.io/ghostyubin/erscloudsync:latest

# 或用 docker-compose（仓库里只有一个 compose 文件）
docker compose pull && docker compose up -d
```

## 配置说明

### 环境变量

| 变量名 | 默认值 | 说明 |
|--------|--------|------|
| BAUDUSYNC_HOST | 0.0.0.0 | Web 服务监听地址 |
| BAUDUSYNC_PORT | 5566 | Web 服务端口 |
| BAUDUSYNC_DATA_DIR | /config | 数据目录（数据库、日志）|
| BAUDUSYNC_SYNC_ROOT | /sync | 本地同步根目录 |
| BAUDUSYNC_DOWNLOAD_DIR | /downloads | 下载文件存放目录 |
| BAUDUSYNC_CONCURRENCY | 3 | 并发同步文件数（界面上可覆盖，见下）|
| BAUDUSYNC_CHUNK_SIZE | 8388608 | 传输分块大小（字节）|
| BAUDUSYNC_NOTIFY_URL | (空) | 通知网关地址，如 `https://notify.example.com`（界面上可覆盖）|
| BAUDUSYNC_NOTIFY_KEY | (空) | 通知网关的分组 token（界面上可覆盖）|
| BAUDUSYNC_NOTIFY_QUIET | 60 | 文件夹静默多少秒后推送（界面上可覆盖）|
| BAUDUSYNC_BAIDU_DYNAMIC_UPLOAD | 1 | 上传走 locateupload 动态域名 + PUT 裸 body；`0` 退回固定域名 + multipart |
| BAUDUSYNC_BLOCK_TIMEOUT | 90 | 单个分片从开始发送到拿到响应的上限（秒）。百度限流时会把连接吊着，设太大就会出现「进度 100% 却卡好几分钟」；设太小会让慢速上行的大分片误判失败 |
| BAUDUSYNC_NET_IFACE | (空) | 容器网卡总量（悬停里那个参考值）只统计指定网卡；空 = 除 `lo` 外全部。容器用 host 网络时才需要指定 |
| BAUDUSYNC_HTTP_OVERHEAD | 1.01 | 扣除界面流量时给 HTTP 层补的协议开销系数（网卡含 TCP 头，HTTP 层拿不到）。实测 TSO 环境 1.008~1.014，只在数字明显偏大/偏小时才需要调 |
| BAIDU_APP_KEY | (内置) | 百度网盘 OAuth App Key |
| BAIDU_APP_SECRET | (内置) | 百度网盘 OAuth App Secret |
| BAIDU_REDIRECT_URI | oob | OAuth 回调方式 |

**并发上传数量**除了环境变量，还能在「全局设置 → 同步设置」里直接改（1–16）：
值存在 `settings` 表（键 `sync_concurrency`），**每一轮同步开始时读取**，改完不用重启，
下一轮生效。环境变量只是没设置过时的默认值——库里一旦有值，以库为准。

> **百度限流时的建议**：这个数指的是**同时上传几个文件**，单个文件内部还会按
> `BAUDUSYNC_UPLOAD_CONCURRENCY`（默认 4）并发传分片。百度对非会员账号的上传有
> QPS/带宽限制，超了不会返回 429，而是把连接吊住不回包（日志里表现为 `TimeoutError`、
> `SSL shutdown timed out`、`Connection lost`）。家用上行带宽只有几十 Mbps 时，
> 把它降到 **2** 通常比 4 更稳、整体反而更快——并发高了只是在排队撞限流。

### 同步完成通知

在「全局设置 → 同步完成通知」里填网关地址、分组 token 和**设备名称**，点「保存并发送测试」即可验证。
多台机器推同一个网关时，第一行就是设备名，能分清是谁发的。

按**文件夹**推送，不是按任务：同步根目录下的每个一级子文件夹单独统计，
这个文件夹这一波文件传完、并且静默 N 秒（默认 60）没有新文件后，推送一条汇总：

```
同步设备：飞牛NAS
✅ 传输完成
目录 /sync/1
共 50 个文件 · 6 个文件夹
大小 2.13 GB
用时 1分39秒 · 2026-10-29 21:16
```

只有一层分组：`/sync/1/第一天` 和 `/sync/1/第二天` 都归到 `/sync/1` 这一条。
只有一个文件时多一行文件名（`文件：IMG_0042.ARW` 比「共 1 个文件」有用）。
有失败时第二行变 `⚠️ N 个文件失败`，正文点名出错的文件，并在末尾提示去「同步记录」点重试。

设计上的几个取舍：

- **只在真的传了文件时推送**。全是「无变化」的文件夹不推，否则实时同步任务
  每轮扫描都会冒一条「同步完成 0 个文件」。
- **静默期合并**。拷贝大目录时实时任务会连续触发几十轮扫描，静默期把这一波合并成
  一条，而不是几十条。
- **整轮报错立即推**，不参与合并，第二行变成「同步失败」并带上错误信息。

### 定时汇总（每隔 N 小时的小记录）

勾选「定时汇总」并设好间隔（1–72 小时，默认 6）后，每隔 N 小时再推一条这段时间的
传输小结，用来回答「我不在的时候传了多少」：

```
同步设备：飞牛NAS
📊 近 6 小时
共 64 个文件 · 2 个文件夹
大小 2.56 GB
上传 62 个 · 下载 1 个
目录 /sync/1 41 个 · /sync/2 23 个
失败 1 个：bad.mp4
2026-11-01 02:37 → 09:37
```

- 统计口径是 `sync_records`，**不用内存计数器**：重建容器、重启进程都不会让数字归零。
- 这段时间**没有任何传输就不发**（准点推「0 个文件」只会让人把通知静音）；
  但计时照常推进，不会攒到下个周期变成双倍时长。
- 上次推送的时间点存在 `settings` 表（键 `digest_last_at`），所以重启不会重复推；
  停机超过 4 个周期时只统计最近一个周期，不会冒出一条「近 300 小时」。
- 「预览汇总」按钮会立刻按最近 N 小时真实统计并发一条，**不动**下次推送的时间点。
- 汇总和「文件夹传完」是两条独立的线，互不影响。
- **通知失败不影响同步**。推送在后台任务里做，网关连不上只会重试 3 次然后放弃，
  同步状态照常更新。

对接的是 [Heimdallr](https://github.com/LeslieLeung/heimdallr) 的 `POST /push`
（`{"key","title","body","msg_type":"text"}`）。地址只填到域名，`/push` 会自动补。
消息一律用 `msg_type=text`：在微信里看企业微信应用消息时，markdown 会显示
「不支持的消息类型」，只有纯文本正常。

自签 HTTPS 证书连不上时，勾选「跳过证书校验」。


下面三个只在 `docker-compose.yml` 里做路径插值（宿主机的卷挂载点），**不传入容器**：

| 变量名 | 默认值 | 说明 |
|--------|--------|------|
| BAUDUSYNC_CONFIG_DIR | ./config | 宿主机侧的 /config 挂载源 |
| BAUDUSYNC_SYNC_DIR | ./sync | 宿主机侧的 /sync 挂载源 |
| BAUDUSYNC_DOWNLOAD_DIR | ./downloads | 宿主机侧的 /downloads 挂载源 |

建议把它们写进 `.env`（已被 git 忽略），而不是改 compose 文件：

```bash
cat > .env <<'EOF'
BAUDUSYNC_CONFIG_DIR=/volume1/docker/baudusync
BAUDUSYNC_SYNC_DIR=/volume1/sync
BAUDUSYNC_DOWNLOAD_DIR=/volume1/downloads
EOF
```

> 关于内置百度凭据：`BAIDU_APP_KEY/SECRET` 默认值是 ES 文件管理器的公开凭据
> （来源见 [OpenListTeam 讨论](https://github.com/orgs/OpenListTeam/discussions/19)），
> 属于"公开的第三方客户端凭据"而非本项目的私有密钥，因此随代码分发。
> 如要换成自己的应用，用环境变量或界面里的设置覆盖即可，无需改代码。

### 客户端加密

每个任务可以单独勾选「客户端加密」：文件在本地加密后才传上去，网盘上只有密文。
**文件名和目录结构保持原样**（`/照片/2024/a.jpg` 仍叫这个名字），只是内容变成乱码，
所以在网盘客户端里还能认出是哪个文件，但打不开、也扫不出内容。

加密是**按任务**的：勾上加密、填一个密码（至少 8 位），和群晖 Cloud Sync 一样。
每个任务一把独立的密钥，密码只用来包裹它——所以**改密码不用重传任何文件**，
一个任务的密码泄漏也不影响别的任务。密码本身不落库。

#### 密钥文件

**保存加密任务时会自动下载一份密钥文件**（`baudusync-task-N-key.json`，里面是这个
任务的 256 位数据密钥）。它有和密码同等的解密能力，丢了密码时它是唯一出路，请离线保存。

没存下来，打开任务编辑页点「重新导出本任务密钥文件」（要输一次密码）还能再拿。

之后：

- **只影响之后新传的文件**。云端已有的明文文件不会重传，也不会被改写；
- **「文件」页里点下载，拿到的是密文原样**（文件名正常，内容打不开）。要看内容要么
  到「解密」页手动解，要么建一个**「仅下载」同步任务**让它落盘前自动解密（见下）；
- **同步任务下载时自动判断**。文件名没变，所以靠文件头判断是不是密文，是就解密、
  不是就原样落地——明文和密文可以混在同一个目录里。只认魔数不够：还要版本号和分块
  大小都合法，否则一个碰巧以 `BSENC` 开头的普通文件会被误判成密文而下载失败；
- 加密任务**不会**再命中网盘的秒传：哈希是对密文算的，同一个文件在不同任务里
  也不能互相秒传。代价是上传会慢一点，好处是网盘侧完全无法做内容比对。

**密码忘了就永远解不开，没有找回途径。** 为了让 NAS 重启后能无人值守地继续同步，
每个任务的数据密钥会用 `/config/enc.key`（权限 0600）里的本机密钥再封一份存进数据库，
启动时自动解开。**备份数据库时请把这个文件一起备份**，否则换机器时只有 `.db` 是解不开的。

反过来，如果**不**希望它自动解锁（机器要送修、怕磁盘被直接读），把 `/config/enc.key`
移走就行：库里那些封存副本立刻变成一堆解不开的密文，加密任务停下，到任务编辑页
输入密码才恢复（输密码时会重新生成 `enc.key` 并重新封存）。

#### 「仅下载」任务：同步到本地时自动解密

想把云端的密文直接拿成本地能打开的文件，就建一个**仅下载**（下载方向）任务，勾上
「下载时自动解密」，然后：

- 填**加密这些文件的源任务的密码**（不是在这个任务里新设的密码），或者
- 导入源任务导出的 `baudusync-task-N-key.json`（连密码都不用知道）。两个都填时密钥
  文件优先。

这类任务没有自己的密钥，密码只用来解每个文件头里的钥匙牌；第一个文件解开之后
DEK 会被封存进库，之后就不用再算 scrypt 了，重启也能接着跑。密码本身仍然是
用 `enc.key` 封存后存库的，库里没有明文。

「重新导出本任务密钥文件」对这类任务不可用——密钥属于源任务，要备份请回源任务导出。

#### 老版本（全局密码）任务的兼容

早期版本是「一个全局密码 + 每任务密钥」，设置在「全局设置」里。那种任务在任务编辑页
输入原密码保存一次，就会就地迁到「每任务密码」——文件不用动，密文头里存着当时的 salt，
照旧能解。迁移之后全局密码就与它无关了。

#### 文件格式的细节

想自己写脚本解密时用得上：

```
0   5B  "BSENC"      魔数
5   1B  version = 2
6   1B  flags        bit1 = 头后面跟着「钥匙牌」
7   1B  key_id
8   4B  chunk_size   默认 4 MiB，与百度分片对齐
12  8B  nonce_prefix 每文件随机
20  8B  plain_size   解密后校验
28 20B  保留
```

`flags & 2` 时，48 字节头后面紧跟一段 84 字节的「钥匙牌」：

```
48  2B  块长度（含后面的 4+16+2+wrapped）
50  4B  任务号
54 16B  salt（scrypt 用）
70  2B  包裹后的密钥长度（固定 60）
72 60B  被 KEK 包裹的任务密钥（12B nonce + 32B DEK + 16B tag）
```

有这段，**光有密码**就能解密：`密码 + salt → scrypt → KEK → 解开包裹 → 任务密钥`。
不需要数据库、不需要私钥文件。这段**恒定附带、没有开关**——关掉它意味着换台机器输
同样的密码会报「密钥不对」，跨机器解密直接废掉，省下的 84 字节不值得。

每块用 AES-256-GCM，IV = `nonce_prefix + 块序号(4 字节大端)`，块尾附 16 字节认证标签，
**头和钥匙牌一起作为 AAD 认证**。所有块都校验通过才会生成目标文件，中途任何一块被改过
都会整体失败；解密完还会拒绝「头里写的长度之外」的多余字节，所以截断、追加、块重排
都能查出来。空文件也带一个 0 长度明文的标签（密文 148 字节），否则它的头没人保护。

代价说明：加密同步每个文件多一遍磁盘读写（先加密成 `*.bsenc.part`，再上传），
这是百度要求「每 4MB 分片的 md5」、115 要求「整文件 SHA1」导致的——两者的哈希都只能
对完整的密文文件计算，没法边加密边流式上传。**中转文件写在源文件旁边**，所以同步源
目录必须可写（只读挂载的目录没法做加密上传），并且要留出至少「单个最大文件」大小的
剩余空间，否则加密会因磁盘满失败（原文件不受影响）。

### 离线解密（界面 / 命令行两种用法）

密文**不依赖本程序**，两边都能还原。而且**在哪台机器上解都行**——密钥藏在每个文件的
头里（「钥匙牌」），所以在另一台部署了本程序的机器上，不用导入任何配置、不用先设置
加密密码，输对密码就能解。

认两种密文：

| 格式 | 魔数 | 来源 |
|---|---|---|
| **BSENC** | `BSENC` | 本程序现在上传的格式 |
| **群晖 Cloud Sync** | `__CLOUDSYNC_ENC__` | 以前用群晖、或本程序旧版本加密上传到网盘的老文件 |

第二种只解不加密：本程序**不再生成**这个格式，但网盘里的存量得能打开，所以保留了
解码器。两种格式可以混在同一个目录里一次解完，各自用自己的密钥来源（BSENC 走文件头
的钥匙牌，群晖格式走文件头的 `enc_key1`）。

#### 方式一：界面里的「解密」页（推荐）

侧边栏「解密」→ 选目录 → 给凭据 → 开始解密。这就是 Synology 那个桌面工具的做法：

| 项 | 说明 |
|---|---|
| **要解密的目录** | 放密文的那一层（`/sync/xxx` 或 `/downloads/xxx`），子目录递归处理 |
| **密钥文件（可选）** | 选任务里「重新导出本任务密钥文件」得到的 `baudusync-task-N-key.json`（创建时也自动下载过一份）。可多选，只读进内存，不落盘 |
| **解密输出目录** | 明文按原来的相对路径写到这里，目录不存在会自动建。**不能选源目录或它的子目录** |
| **加密密码** | 用来当场解开文件头里的钥匙牌，**不存库、不写日志**，解完就从输入框清掉 |

凭据二选一，也可以都给：

- **只给密码** —— 常规做法，适用于任何带钥匙牌的新密文
- **只给任务密钥文件** —— 里面就是明文数据密钥，**不用密码**也能解；密码忘了、或者是很早版本加密的「文件头没钥匙牌」的密文，只有这条路
- **给密钥包** —— 密钥包里是仍被密码包着的密钥，**得配密码**才能展开

两个选项：

- **未加密的文件也一并复制** —— 用来还原一个明文密文混合的目录
- **覆盖已存在的同名文件** —— 默认**跳过**，避免手滑覆盖别的东西

点「开始」之前会先扫一遍并验凭据（拿第一个密文真解一块），**密码不对、密钥对不上都会
立刻报错**，不会跑到一半才失败。页面上有进度、当前文件、失败明细，可以随时取消。同一
时间只跑一个任务（解密是重 IO + 重 CPU，并发只会互相拖慢）。

安全边界：两个目录都必须落在容器挂载的 `/sync` 或 `/downloads` 之下，输出目录不能是
源目录或它的子目录——否则解出来的明文会混回待解密的目录树，下次再跑就越解越乱。

#### 方式二：命令行工具

`tools/bsenc-decrypt.py` 是单文件脚本，只需要 Python 3.9+ 和 `cryptography`，拷到任何
机器都能用，**密码和私钥文件都能单独解密**。适合没有 Docker、或者只想解一批文件的场景：

```bash
pip install cryptography

# ① 只凭密码：不需要数据库、不需要私钥文件
python3 tools/bsenc-decrypt.py decrypt --password '你的密码' -o ./plain ~/cloud/照片

# ② 只凭任务私钥文件（连密码都不用，密码忘了走这条）
python3 tools/bsenc-decrypt.py decrypt --key baudusync-task-1-key.json -o ./plain ~/cloud

# 其它常用动作
python3 tools/bsenc-decrypt.py info --password '你的密码' ~/cloud   # 看概况 + 统计里面有几个密文，不写文件
python3 tools/bsenc-decrypt.py decrypt --password '…' --verify-only ~/cloud   # 只校验
python3 tools/bsenc-decrypt.py decrypt --password '…' --in-place ~/cloud/照片   # 原地覆盖
python3 tools/bsenc-decrypt.py decrypt --password '…' --copy-plain -o ./plain ~/cloud
```

`--key` 可以给多次（例如同时给几个任务的 `*-key.json`），工具会挨个试。
容器里也带着这个脚本，可以不给 NAS 装任何东西直接跑：

```bash
docker exec baudusync python /app/tools/bsenc-decrypt.py \
    decrypt --password '你的密码' -o /downloads/plain /sync/照片
```

#### 凭据的取舍

| 凭据 | 命令参数 | 单独能解吗 | 什么时候用 |
|---|---|---|---|
| **密码** | `--password` | ✅ 能 | 最省事，默认路径 |
| **任务私钥** | `--key baudusync-task-N-key.json` | ✅ 能 | 密码忘了；或者老版本曾把钥匙牌关掉时上传的文件 |
| BauduSync 数据库 | `--db baudusync.db` | 需配合密码或 `enc.key` | NAS 还在，想用**当前**密码解所有老文件 |
| 任务密钥文件 | `--key task-key.json` | 不需要 | 只想解某一个任务的文件 |

**为什么密码能单独用**：每个加密文件头里都附了一段「钥匙牌」——salt 加上被密码
派生的 KEK 包裹的任务密钥，工具拿密码现推 KEK 解开它。代价写在下面的威胁模型里。

**改过密码要注意**：钥匙牌是**加密那一刻**的密码封的，改密码之后老文件用老密码、
新文件用新密码；想用当前密码一次解全部，就用 `--db` 或 `--keys`（库里存的永远是最新
的包裹密钥），或者干脆用私钥文件（它不随密码变化）。

任务编辑页「重新导出本任务密钥文件」得到 `baudusync-task-N-key.json`
（**要重新输一次密码确认**），里面是该任务的明文数据密钥。建议和 `enc.key`、数据库备份
分开放，别和密码放同一处。

早年的「全局设置 → 导出解密密钥包」（`baudusync-keys-*.json`）已经下线，但工具和
解密页都还认那种文件，手里有旧文件的照样能用（它里面的密钥还套着密码）。

密钥文件既给上面的命令行工具用（`--key` / `--keys`），也可以**直接拖进界面的
「解密」页**——页面上的「密钥文件」就是这个入口，选上它就不用再输密码（旧版密钥包除外，
它里面的密钥还套着密码）。

脚本的行为和本体保持一致：靠文件头判断是不是密文，不是就跳过（`--copy-plain`
可以把明文也一并复制，用于还原整个混合目录）；每块都验 GCM 标签，改过一位就报错且
不落地任何半成品；一个文件失败不影响同批其它文件，退出码非 0。

### 卷挂载说明

| 容器路径 | 用途 | 持久化 |
|----------|------|--------|
| /config | 数据库、日志、配置 | 必须 |
| /sync | 同步文件根目录 | 必须 |
| /downloads | 从网盘下载的文件 | 可选 |

在创建同步任务时，本地目录是相对于 `/sync` 的路径。例如：
- 任务本地目录设为 `/photos`，实际路径为 `/sync/photos`

### 百度网盘连接

**方式一：OAuth 授权码（推荐）**
1. 在 Web 界面点击「添加连接」→「百度网盘」
2. 点击授权链接，登录百度网盘
3. 复制页面显示的授权码
4. 将授权码粘贴回 BauduSync

**方式二：直接输入 Token**
1. 通过其他方式获取百度网盘 access_token
2. 在 Web 界面直接填入 Token

### 115 网盘连接

**方式一：扫码登录（推荐）**
1. 在 Web 界面点击「添加连接」→「115 网盘」
2. 点击「获取二维码」
3. 使用 115 手机 App 扫码
4. 在手机上确认登录

**方式二：Cookie 直填**
1. 从浏览器获取 115 网盘的 Cookie（UID, CID, SEID）
2. 填入对应输入框

## 同步模式说明

| 模式 | 说明 |
|------|------|
| 双向同步 | 本地和云端双向同步，冲突时以较新文件为准 |
| 仅上传 | 只将本地文件上传到云端 |
| 仅下载 | 只将云端文件下载到本地 |

## 跳过与重试

传输列表里的「跳过」是**持久决定**，不是「中断这一次」：

- 点击后该文件写入 `sync_ignored` 表，后续扫描一律跳过，重启也在
- 同时会在**传输记录**里留一条 `已跳过` 的行（状态 `skipped`，灰色标记），
  状态下拉可筛「仅已跳过」，任务编辑弹窗里也可以逐个恢复

失败和跳过的记录都带「重试」按钮，点它会：

1. 清掉该文件的忽略标记和失败退避计时
2. 立即起一轮同步（若正在同步则并入当前这一轮）
3. 成功之后，这条失败/跳过行会被自动清掉——成功行就是最新状态，
   留着旧行会让人误以为还没修好

工具栏还有「重试全部」（在「清空」左边）：一次重试所有失败/跳过的记录，
按任务分组各自起一轮同步；没有失败/跳过时置灰。

每条记录右侧有删除按钮（垃圾桶图标），只删这条历史，不动本地或云端文件；
某文件反复失败时它下一轮还会写出新的失败行，删除不等于忽略。

行左侧有状态色条：**绿=成功、红=失败、灰=已跳过**，扫一眼就能分出来。

> 传输记录里的失败行是按「同任务 + 同动作 + 同目标」合并的：
> 同一个文件反复失败只占一行，`retry_count` 递增（显示为 `失败 ×N`），
> 不会像早期版本那样每轮刷出一条新记录。

## 排错

### 容器内所有域名解析失败（`Temporary failure in name resolution`）

表现：添加百度授权时报
`❌ Code exchange failed: Cannot connect to host openapi.baidu.com:443 ssl:default [Temporary failure in name resolution]`，
但宿主机上网、容器内直接 `ping 223.5.5.5` 都正常。

原因不在网络，而在 Docker 的内嵌 DNS。用户自定义网络（compose 默认建的
`<项目名>_default`）里，每个容器的 `127.0.0.11` 由 dockerd 在容器 netns 内插一条
DNAT 规则来支撑：

```
-t nat -I DOCKER_OUTPUT -d 127.0.0.11 -p udp --dport 53 -j DNAT --to-destination 127.0.0.11:<port>
```

如果宿主机 dockerd 是以 `iptables='0'` 运行的（OpenWrt 的 UCI 配置
`dockerd.globals.iptables='0'`，或 `daemon.json` 里关了 iptables），这条规则插不进去，
dockerd 日志会出现：

```
level=error msg="Resolver Start failed for container ..., \"setting up IP table rules failed: ...\""
```

内嵌解析器根本没起来，容器里任何域名查询都返回 `[Errno -3]`。此时
**只有默认 `bridge` 网络能用**，自定义网络全军覆没。

注意 `docker run --dns` / compose 的 `services.*.dns:` **解决不了**——它只是给那个
（已经死掉的）内嵌解析器配置上游地址。

可行的修法（选一）：

1. **挂载自定义 resolv.conf（改动最小，推荐）**。文件被挂载后 Docker 不再自动生成它，
   查询直接发给列出的 DNS，绕过坏掉的内嵌解析器：

   ```yaml
   volumes:
     # 必须写宿主机绝对路径，原因见下面的「相对路径陷阱」
     - /path/to/stack/resolv.conf:/etc/resolv.conf:ro
   ```

   `resolv.conf` 内容：

   ```
   nameserver 223.5.5.5
   nameserver 119.29.29.29
   options timeout:2 attempts:2
   ```

#### 相对路径陷阱：`./resolv.conf` 在 Dockge / Portainer 下会炸

如果你是用 **Dockge / Portainer 这类容器化的面板**管理 compose，绑定挂载**必须写宿主机
绝对路径**，不能写 `./resolv.conf`。

原因是面板自己在容器里跑 `docker compose`：Dockge 把宿主机的 `.../dockge/stacks` 挂成
容器内的 `/opt/stacks`，执行时工作目录是 `/opt/stacks/<栈名>`，于是 `./resolv.conf` 被解析成
`/opt/stacks/<栈名>/resolv.conf`。这个路径在**宿主机上不存在**，Docker 会贴心地**自动建成
一个同名空目录**，然后挂载时才发现类型不对：

```
error mounting "/opt/stacks/<栈名>/resolv.conf" to rootfs at "/etc/resolv.conf":
  flags: 0x5000: not a directory: ... Are you trying to mount a directory onto a file?
```

坑在于：**从宿主机手动 `cd` 到栈目录跑 `compose up -d` 是好的**（相对路径解析正确），
只有在面板里点「更新/重启」才会炸，所以很容易误判成"面板有 bug"。

修复两步：

```bash
# 1. compose 里改成绝对路径
sed -i 's|\./resolv\.conf:|/mnt/.../stacks/<栈名>/resolv.conf:|' compose.yaml

# 2. 删掉 Docker 误建的空目录（否则它会一直挡着）
rmdir /opt/stacks/<栈名>/resolv.conf /opt/stacks/<栈名> /opt/stacks
```

验证方式（在面板容器内部解析，这才是面板的真实视角）：

```bash
docker exec dockge-dockge-1 sh -c 'cd /opt/stacks/<栈名> && docker compose config' | grep -A1 resolv
# source 应该是宿主机绝对路径
```

2. 让 dockerd 重新接管 iptables（清掉 `iptables='0'`），然后重启 dockerd。
   副作用是 OpenWrt 上的防火墙规则会多出 Docker 的链，视路由器策略而定。

验证方式：

```bash
docker exec baudusync python -c "import socket;print(socket.gethostbyname('openapi.baidu.com'))"
docker exec baudusync python -c "import urllib.request;print(urllib.request.urlopen('https://openapi.baidu.com/oauth/2.0/token',timeout=10).status)"
```

### compose 里写了空的 `BAIDU_APP_KEY=` 导致授权失败

compose 的 `environment` 若写成 `- BAIDU_APP_KEY=`（值为空），变量会被设成空字符串，
从而**覆盖**内置的 ES 文件管理器凭据，授权请求会带着空 `client_id` 发出去。
代码里已按「空值视为未配置」处理（`os.environ.get(k) or DEFAULT`），
但更稳妥的做法是**不要写这一行**。需要自定义凭据时才填非空值。

## 安全与脱敏

仓库和镜像里**不含**任何用户凭据：

- 凭据（百度 access/refresh token、115 的 UID/CID/SEID Cookie）只存在
  `/config/baudusync.db`，这个目录是宿主机挂载进来的，既不会进镜像也不会进仓库
- Dockerfile 只 `COPY app/ frontend/` 两个目录，`data/`、`config/`、`.env`
  在 `.dockerignore` 里也被排除
- `.gitignore` 覆盖 `data/ config/ sync/ downloads/ *.db *.log .env`
- `GET /api/connections` 返回的 `credentials` 全部替换成 `***`
  （`access_token` / `refresh_token` / 115 的 Cookie 都在内），
  只额外给出 `token_expired`、`token_expires_at` 这类元信息
- 应用密钥接口对 `app_secret` 永远返回 `***`；`app_key` 仅在用内置凭据时明文回显
  （它本来就会出现在授权页 URL 里），自定义的 key 只显示前 4 位
- 错误信息拼接的是 `errno` 和 `errmsg`，不拼 URL，因此 `access_token`
  不会随异常写进日志、任务历史或下载记录

唯一硬编码的是**内置的百度公开凭据**（见上面的说明），可用环境变量覆盖。

### 客户端加密的威胁模型

这部分不是"开了加密就等于安全"，边界要说清楚：

**能防住**

- 网盘方、任何拿到云盘账号的人看不到文件内容（上传的是 AES-256-GCM 密文）；
- 云端数据泄漏、共享链接被转发——拿到密文也解不开（前提是密码没被试出来，
  见下面「钥匙牌」那条）；
- 改动、截断、拼接云端文件会被检测出来（每块都有认证标签，头和块序号都参与认证）。

**防不住**

- **拿到 NAS 磁盘或 `/config` 备份的人**。为了重启后能无人值守跑，KEK 用
  `/config/enc.key` 封了一份在库里，这个文件和解密程序在同一台机器上。密码本身
  的强度对"能读磁盘的人"没有作用——需要的是磁盘加密（LUKS 之类）。
- **密码忘了没有找回途径**。没有后门、没有恢复码，忘了就基本等于丢失——除非你留着
  创建任务时导出的私钥文件（那东西不依赖密码）。
- **文件头里的「钥匙牌」给了云端一份可以离线验证密码猜想的样本**。为了让「只凭密码」
  能解密，每个加密文件都带着 salt 和被 KEK 包裹的任务密钥；拿到密文的人可以拿它
  逐条试密码（每条都要跑一遍 scrypt，32MB / 0.1 秒级）。强密码下这不构成实际威胁，
  但确实比「云端什么都不给」弱一档。**这是换取「换台机器输密码就能解」必须付的代价，
  现在没有关掉的开关**——所以密码本身要够强，别用那种能被字典试出来的。
- **导出的密钥包 `baudusync-keys-*.json` 和任务私钥文件**泄漏 + 密码泄漏 = 全部文件。
  它们是把解密权打包带走，所以导出要求重新输一次密码，也请别和密码放在同一处、
  别扔进同一个网盘。
- **密码在 HTTP 请求体里明文传输**。BauduSync 只监听 HTTP，在内网/USB 网段之外
  暴露端口时，请在前面挂一层 TLS 反代。

另外注意：**不要让两个任务指向同一个云端目录并混用加密开关**。加密任务上传密文、
明文任务上传明文，后同步的会覆盖先同步的，看起来"加密失效"或"文件打不开"。
多个任务共用云端目录时，请让它们的加密开关保持一致。

### 空文件（0 字节）上传报 `Precreate failed: {'errno': 2}`

百度 `precreate` 对 0 字节文件要求 `block_list` **至少有一项**，传空数组 `[]` 会返回
`errno 2`——这个错误码看着像"文件或目录不存在"，很容易误判成远端子目录没建好（其实目录好好的）。

正确做法是把空内容的 MD5 当唯一分片传：

```
block_list = ["d41d8cd98f00b204e9800998ecf8427e"]
```

`precreate` 会返回 uploadid 且 `block_list: []`（没有分片要传），跳过超级上传直接
`create` 即可落地一个 0 字节文件。代码里由 `EMPTY_FILE_MD5` 常量处理。

### 大文件传到一半报 `31299 Invalid param part_id`

`superfile2` 的 `partseq` 只接受 **0–2047**，也就是单个文件最多 2048 个分片。
旧版本把分片大小写死 4 MiB，10 GiB 的文件会切成 2601 片，第 2049 片（partseq=2048）
起必然被拒，报 `31299`——而官方文档把这个错误码解释成「第一个分片小于 4MB」，
照着查会完全跑偏（其中一个 10.16 GiB 的 zip 就因此每轮白传 8 GiB 才失败）。

现在分片大小按文件大小动态选（4 / 8 / 16 / 32 / 64 MiB），保证片数 ≤ 2048：

| 文件大小 | 分片 | 片数 |
|---|---|---|
| ≤ 8 GiB | 4 MiB | ≤ 2048 |
| ≤ 16 GiB | 8 MiB | ≤ 2048 |
| ≤ 32 GiB | 16 MiB | ≤ 2048 |
| ≤ 64 GiB | 32 MiB | ≤ 2048 |
| ≤ 128 GiB | 64 MiB | ≤ 2048 |
| > 128 GiB | — | 上传前直接报错，提示分卷 |

超过 128 GiB 的文件会在**上传第一个字节之前**就失败，不会再白传一遍。另外要注意
百度自己的单文件上限：普通用户 4 GB、会员 10 GB、超级会员 20 GB，超了会在 `create`
阶段报 `31365`。

分片传输本身也换成了 `locateupload` 拿到的就近上传域名 + `PUT` 裸 body（少一层
multipart 包装，长连接/移动网络下更稳）。如果这套凭据不接受 PUT，代码会自动回退到
原来的 multipart POST，并在日志里留一条 warning；想强制关掉可以设
`BAUDUSYNC_BAIDU_DYNAMIC_UPLOAD=0`。

### 某个文件一直失败、同步记录刷屏

历史版本对失败的文件没有任何记忆：`upload_only` 的判定是
`if not remote_file or local_changed → 上传`，远端没有这个文件就**每个周期都重试一次**，
realtime 任务于是每 30 秒写一条失败记录。

现在失败会记入 `sync_failures` 表并退避 **1 → 5 → 15 → 60 分钟**（封顶 1 小时）；
本地文件被修改后会立即重置，不等退避结束。同一文件的相同失败在同步记录里只占一行，
重复次数记在 `retry_count`。

要立刻重试，把任务暂停再启动（或改一下文件 mtime）即可。

## 项目结构

```
erscloudsync/
├── app/
│   ├── main.py              # FastAPI 主应用 + 日志配置
│   ├── config.py             # 配置管理
│   ├── database.py           # SQLite 数据库 CRUD
│   ├── api/                  # REST API 端点
│   │   ├── connections.py    # 云连接管理
│   │   ├── tasks.py          # 同步任务 + 暂停/恢复/取消
│   │   ├── downloads.py      # 下载管理
│   │   ├── logs.py           # 日志查询/清除
│   │   ├── decrypt.py        # 离线解密（选目录 + 密码）
│   │   └── system.py         # 系统信息/健康检查
│   ├── providers/            # 云存储 Provider
│   │   ├── base.py           # Provider 基类
│   │   ├── baidu.py          # 百度网盘 (OAuth + PCS API)
│   │   └── p115.py           # 115 网盘 (扫码 + Cookie)
│   ├── services/
│   │   ├── sync_engine.py    # 同步引擎 (暂停/恢复/取消)
│   │   ├── crypto.py         # 客户端加密 (AES-256-GCM + 每任务密钥)
│   │   ├── decrypt_job.py    # 独立解密任务（不看数据库，走文件头钥匙牌）
│   │   ├── notify.py         # 同步完成通知 / 定时汇总
│   │   └── scheduler.py      # 任务调度 (定时/实时监控)
│   └── utils/
│       └── helpers.py        # 工具函数
├── frontend/                 # Web 前端 (原生 HTML/CSS/JS)
│   ├── index.html
│   └── static/
│       ├── css/style.css
│       └── js/app.js
├── tools/
│   └── bsenc-decrypt.py      # 离线解密工具（独立运行，不依赖本程序）
├── .github/workflows/
│   └── docker-publish.yml    # CI/CD 自动构建
├── Dockerfile                # 多架构 Docker 构建
├── docker-compose.yml        # 唯一部署文件（GHCR 镜像，含 2G 内存上限）
├── build.sh                  # 本地多架构构建脚本
└── requirements.txt          # Python 依赖
```

## 技术栈

- **后端**: Python 3.11 + FastAPI + Uvicorn
- **数据库**: SQLite (aiosqlite)
- **HTTP**: aiohttp (异步 HTTP 客户端)
- **调度**: APScheduler + Watchdog (文件监控)
- **加密**: cryptography (AES-256-GCM + scrypt 派生)
- **日志**: RotatingFileHandler (5MB, 3 backups)
- **前端**: 原生 HTML/CSS/JS
- **Docker**: python:3.11-slim 基础镜像
- **CI/CD**: GitHub Actions → GHCR

## 开发

```bash
# 克隆仓库
git clone https://github.com/ghostyubin/erscloudsync.git
cd erscloudsync

# 本地运行（开发模式）
pip install -r requirements.txt
python -m uvicorn app.main:app --host 0.0.0.0 --port 5566 --reload

# 修改代码后推送，自动触发 CI 构建
git add -A && git commit -m "你的修改" && git push
```
