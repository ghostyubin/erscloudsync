"""Baidu Netdisk (百度网盘) cloud provider.

Implements Baidu Pan Open API for file sync operations.
Supports OAuth2 authorization and manual token entry.
"""

import aiohttp
import asyncio
import hashlib
import io
import json
import logging
import os
import time
import math
from collections import OrderedDict
from typing import Optional
from urllib.parse import urlencode

from app.providers.base import CloudProvider, FileInfo, AuthResult, ProgressReader
from app.config import BAIDU_APP_KEY, BAIDU_APP_SECRET, BAIDU_REDIRECT_URI, BAIDU_DEFAULT_APP_KEY, BAIDU_DEFAULT_APP_SECRET, BAIDU_OAUTH_TOOL_URL, UPLOAD_CONCURRENCY, BAIDU_DYNAMIC_UPLOAD, BLOCK_UPLOAD_TIMEOUT
from app.services.retry import retry_async, PermanentError, TransferAborted
from app.services.traffic import traffic
from app import database as db

logger = logging.getLogger(__name__)


class _BlockPayload(aiohttp.Payload):
    """In-memory bytes payload that streams content with progress updates.

    We can't use IOBasePayload for our block bytes because:
    1. BytesIO has no fileno(), so IOBasePayload.size returns None
       and aiohttp falls back to Transfer-Encoding: chunked.
    2. Baidu superfile2 returns errno=31211 "transfer-encoding can't be
       chunked" on chunked uploads.

    We can't use BytesPayload because it writes everything in one shot,
    giving no chance to report progress between chunks.

    This class sets _size explicitly (so aiohttp sends Content-Length) and
    writes data in 64KB chunks, invoking ``on_progress(len(chunk))`` after
    each chunk. A callback (rather than a direct ``transfer`` reference) is
    used because blocks are uploaded concurrently: each block adds its own
    delta into a shared counter, so out-of-order completion can't make the
    reported byte count jump backwards.
    """

    def __init__(self, data: bytes, on_progress=None, filename: str = None,
                 content_type: str = "application/octet-stream"):
        super().__init__(value=data, content_type=content_type,
                         filename=filename)
        self._size = len(data)
        self._on_progress = on_progress
        self._read_bytes = 0
        self._body_data = data

    async def write(self, writer):
        await self.write_with_length(writer, None)

    async def write_with_length(self, writer, content_length):
        limit = self._size if content_length is None else content_length
        pos = 0
        while pos < limit:
            end = pos + 65536
            chunk = self._body_data[pos:end] if end < limit else self._body_data[pos:limit]
            if not chunk:
                break
            await writer.write(bytes(chunk))
            pos += len(chunk)
            self._read_bytes = pos
            if self._on_progress is not None:
                self._on_progress(len(chunk))
            # Yield to event loop so concurrent block uploads and the
            # polling task get a chance to run between our writes.
            await asyncio.sleep(0)

    def decode(self, encoding: str = "utf-8", errors: str = "strict") -> str:
        return self._body_data.decode(encoding, errors)


# API endpoints
OAUTH_AUTHORIZE_URL = "https://openapi.baidu.com/oauth/2.0/authorize"
OAUTH_TOKEN_URL = "https://openapi.baidu.com/oauth/2.0/token"
PAN_API_BASE = "https://pan.baidu.com/rest/2.0/xpan"
PCS_API_BASE = "https://d.pcs.baidu.com/rest/2.0/pcs"

# Upload thresholds
DOWNLOAD_CHUNK_SIZE = 256 * 1024  # 256KB chunks for download progress reporting

# 分片上传的硬上限：superfile2 的 partseq 实测只接受 0..2047。
# 写死 4MiB 时，>8GiB 的文件第 2049 片起全部被拒，报 errno 31299
# "Invalid param part_id"（官方文档把这个码解释成「第一个分片小于 4MB」，
# 是误导；AList issue #5757 也是同一现象）。10.16GiB 的文件会切成 2601 片，
# 每轮白传 8GiB 才失败。所以分片大小按文件大小分档，保证片数 <= 2048。
MAX_BLOCK_COUNT = 2048
BLOCK_SIZE_STEPS_MB = (4, 8, 16, 32, 64)
BLOCK_SIZE = BLOCK_SIZE_STEPS_MB[0] * 1024 * 1024  # 最小分片（0 字节/小文件）
MAX_BLOCK_SIZE = BLOCK_SIZE_STEPS_MB[-1] * 1024 * 1024

# 同时驻留内存的分片总预算。大分片时按它压低并发，避免
# workers × block_size 把 2GB 限制的容器撑爆。
UPLOAD_MEMORY_BUDGET = 256 * 1024 * 1024

# locateupload 返回的上传域名缓存时长（参考实现用 6 小时）
UPLOAD_SERVER_TTL = 6 * 3600
# locateupload 的 appid：百度网盘 Web 端固定值，和 access_token 的应用无关
LOCATE_UPLOAD_APPID = "250528"

# MD5 of the empty string. A 0-byte upload must send this as its single block
# MD5: precreate rejects an empty block_list with errno 2, which reads like
# "file not found" and sent us hunting for a path bug that was never there.
EMPTY_FILE_MD5 = "d41d8cd98f00b204e9800998ecf8427e"

# create（合并）的超时。实测正常 0.6~1.1s、满载 3.5~18s，被限流时会一直吊着
# 不回包。原来给 120s：一旦吊住，「等待云端确认」就白停两分钟，用户看到的是
# 100+ 秒不动。25s 足够区分「慢」和「死了」。
CREATE_TIMEOUT = 25

# create 的命名策略（rtype）：
#   1 = 冲突则重命名（百度默认）——会悄悄造出 `xxx_2026...` 副本，原路径
#       还是旧内容，而同步器只核对大小，于是当成功、下一轮又判 unchanged，
#       永远修不回来；
#   2 = 冲突且 block_list 不同才重命名（实测后缀是 `xxx(1)`）；
#   3 = 覆盖（实测 2026-11-29：路径不变、fs_id 换新、旧文件被原子替换）。
# 文档要求它和 precreate 的 rtype 保持一致，所以两处都用同一个值。
# 注意 rtype=3 对**同名目录**是把整个目录删掉换成文件，用之前必须确认类型
# （见 _pick_create_rtype）。
CREATE_RTYPE_OVERWRITE = 3

# 这两个 errno 表示「这个 uploadid 已经不能再用」：
#   31355 — 超时/断连之后再调 create（实测 2026-11-28，130.8s 那一例）
#   31500 — 分片没传全 / uploadid 无效
# 复用只会一直错，必须让上层重新 precreate 拿新 uploadid。
SESSION_LOST_ERRNOS = frozenset({31355, 31500})

# 控制面（列目录、查文件）用的短超时：只为确认一个事实，不值得排队等太久。
PROBE_TIMEOUT = 20

# 目录列表的短缓存时长。同一个父目录在一轮同步里会被查很多遍：扫描刚列过、
# 上传前要预检同名目录（rtype）、create 失败后要核对云端、建目录前要查存在性。
# 2 秒足够把同一批并发上传的重复查询合并掉，又不至于让下一轮读到旧数据
# （list_all_files 每次进扫描都会清一次缓存）。设 0 可关闭。
LIST_CACHE_TTL = float(os.environ.get("BAUDUSYNC_LIST_CACHE_TTL", "2"))

# 递归扫描的硬上限。list_all_files 用 BFS 走目录树，如果云端回了一个自引用
# 目录（X/sub -> X），或者接口返回脏路径（每层都在原路径后面再拼一节），
# 队列就永远排不空、路径无限加长，内存会一路涨到把整台机器打爆——实测 90 秒
# 能吃掉 10GB。这里加两道闸：已访问集合去环 + 层数上限。64 层对网盘目录树
# 绰绰有余，真撞上了说明数据有问题，跳过该子树比把机器拖死强。
MAX_SCAN_DEPTH = int(os.environ.get("BAUDUSYNC_MAX_SCAN_DEPTH", "64"))

# 「等一片的回执」单独限时。aiohttp 的 sock_read 只在「不发数据、等响应」时
# 计时，发送阶段不计，所以 12 秒不会误杀 800KB/s 的慢速上传；它管的是
# 「服务器多久没吭声」。实测 5G 抖动时最后一片数据 2 秒就发完了，回执却拖
# 40 多秒——那段时间界面一直写「分片已发完」。12 秒不回就当这片丢了，
# 重传 2~5 秒远比干等划算。
BLOCK_ACK_TIMEOUT = float(os.environ.get("BAUDUSYNC_ACK_TIMEOUT", "12"))

# 估 total 用的保守上行速度：只求「不要误杀」，不求准。150KB/s 比实测的
# 800KB/s 慢五倍，4MB 分片算出来 27s，再给 1.5 倍余量。
_MIN_UPLOAD_RATE = 150 * 1024

# 百度 errno 的中文含义（错误表参考 baidu-netdisk-node，补了我们自己踩过的
# 31363/31365）。只用于日志与报错文案，不参与控制流——控制流只认
# SESSION_LOST_ERRNOS。
_ERRNO_HINTS = {
    -1: "权益已过期", -3: "文件不存在", -6: "身份验证失败",
    -7: "文件或目录名错误或无权访问", -8: "文件或目录已存在",
    -9: "文件或目录不存在", 2: "参数错误",
    10: "创建文件失败（分片不完整或大小不符）",
    111: "有其它异步任务正在执行",
    31023: "参数错误", 31024: "没有访问权限", 31034: "命中接口频控",
    31045: "access_token 验证未通过", 31061: "文件已存在",
    31064: "上传路径错误",
    31299: "第一个分片小于 4MB（除最后一片外每片必须 4MB）",
    31355: "参数异常（uploadid 已失效，或分片不完整）",
    31360: "url 过期", 31362: "签名错误", 31363: "分片缺失",
    31364: "超出分片大小限制", 31365: "文件总大小超限",
    31366: "分片校验失败",
}


def _errno_text(data) -> str:
    """把 ``{"errno": 31363, ...}`` 变成「errno 31363（分片缺失）: {...}」。

    日志里只有数字时，每次都得回头查表；把中文拼进去，出事那天能少花十分钟。
    """
    if isinstance(data, dict):
        code = data.get("errno")
        try:
            hint = _ERRNO_HINTS.get(int(code)) if code is not None else None
        except (TypeError, ValueError):
            hint = None
        if hint:
            return f"errno {code}（{hint}）: {data}"
    return str(data)


# 动态域名缓存。key 里带 token 前缀，换号/刷新 token 后不会复用错域名。
_UPLOAD_SERVER_CACHE: dict = {"base": "", "at": 0.0, "token": ""}


def _sync_transfer_progress(transfer, total: int, file_size: int) -> None:
    """把内部分片计数写回界面那份计数，允许「倒退」。

    重试时 state["total"] 会退回失败的字节数，界面上的 transferred 必须
    跟着退。只写 min() 不写退，字节数就再也下不来：最后一片超时重试的
    那 15 秒里，界面会停在 100% 并显示「分片已发完」。
    """
    if transfer is not None:
        transfer.transferred = max(0, min(total, file_size))



# ---------------------------------------------------------------------------
# uploadid 续传缓存（内存态，进程退出一律作废）
# ---------------------------------------------------------------------------
# 2026-11-29 对 xpan 实测得到的三条事实（三轮 15 个断言，见
# docs/resume-2026-11-29.md）：
#   1. 不带 uploadid 再 precreate 会开一个**新会话**，之前传的分片全部作废
#      —— 这就是「重试一次就白传 13MB」的根因；
#   2. 带上原来的 uploadid 再 precreate，返回同一个 uploadid，而 block_list
#      变成「还缺哪几片」（传完 0 号片后是 [1]）；
#   3. 空闲 300 秒后仍然有效，且 create 是幂等的（成功后再 create 不产生副本）。
# 所以只要记住 uploadid，重试就只补缺片。
#
# 这里刻意只放内存：覆盖「同一条 uploadid 线上分片超时、create 超时重来」
# 这些主场景，代价是「容器重启 → 退化成现在的全量重传」。不用建表、不用
# 过期清理任务、不会出现「数据库里一条陈旧记录把文件永久卡住」。
RESUME_TTL = 600.0        # 记录保留 10 分钟（实测 300s 仍可用，再留一倍余量）
RESUME_MAX_ENTRIES = 64   # 并发文件数是个位数，64 条足够，超出丢最旧的


class _ResumeRecord:
    """一次 precreate 留下的会话句柄。只存元数据，不碰文件、不留路径依赖。"""

    __slots__ = ("uploadid", "num_blocks", "block_size", "size", "at")

    def __init__(self, uploadid: str, num_blocks: int, block_size: int,
                 size: int):
        self.uploadid = uploadid
        self.num_blocks = num_blocks
        self.block_size = block_size
        self.size = size
        self.at = time.time()


_RESUME_STORE: "OrderedDict[str, _ResumeRecord]" = OrderedDict()


def _resume_key(remote_path: str, file_size: int,
                block_md5_list: list) -> str:
    """续传指纹：远端路径 + 文件大小 + 分片 MD5 列表。

    带 MD5 列表是为了让「源文件被改过」自动失效：内容一变列表就变，指纹
    对不上，不会把旧文件的分片拼进新文件（那种错误 create 也会放过，
    因为百度不校验 size，见实测 G8）。
    """
    digest = hashlib.md5("|".join(block_md5_list).encode()).hexdigest()
    return f"{remote_path}\x00{file_size}\x00{digest}"


def _resume_get(key: str) -> Optional[_ResumeRecord]:
    now = time.time()
    # 惰性清理：取用时顺手丢掉过期的，省掉一个后台清理任务。
    for k in [k for k, r in _RESUME_STORE.items() if now - r.at > RESUME_TTL]:
        _RESUME_STORE.pop(k, None)
    rec = _RESUME_STORE.get(key)
    if rec is not None:
        rec.at = now
        _RESUME_STORE.move_to_end(key)
    return rec


def _resume_put(key: str, rec: _ResumeRecord) -> None:
    rec.at = time.time()
    _RESUME_STORE[key] = rec
    _RESUME_STORE.move_to_end(key)
    while len(_RESUME_STORE) > RESUME_MAX_ENTRIES:
        _RESUME_STORE.popitem(last=False)


def _resume_drop(key: str) -> None:
    _RESUME_STORE.pop(key, None)



async def run_with_abort(make_coro, abort, message: str):
    """跑一个请求协程，同时盯着用户的取消信号，谁先完成算谁。

    百度限流时不会回 4xx，而是把连接一直吊着（sock_read 要 90s 才超时）。
    用户点了「跳过」或「暂停」以后，如果只能等这次请求自己结束，界面看着
    就是点了没反应。这里在 abort 置位的瞬间把请求任务 cancel 掉，连接随之
    关闭，取消延迟从「最长 90 秒」降到「一次事件循环」。
    """
    if abort is None:
        return await make_coro()

    task = asyncio.create_task(make_coro())
    waiter = asyncio.create_task(abort.wait())
    try:
        await asyncio.wait({task, waiter}, return_when=asyncio.FIRST_COMPLETED)
    except BaseException:
        # 自己被取消（外层 gather 中断等）：别把请求任务留成孤儿。
        task.cancel()
        waiter.cancel()
        raise
    waiter.cancel()
    # 请求已经结束就按它的结果走（哪怕取消信号同时也到了）。
    if task.done():
        return task.result()
    task.cancel()
    try:
        await task
    except (asyncio.CancelledError, Exception):  # noqa: BLE001
        pass
    raise TransferAborted(message)


def block_size_for(file_size: int) -> Optional[int]:
    """按文件大小挑分片大小，保证片数不超过 ``MAX_BLOCK_COUNT``。

    返回 ``None`` 表示即使最大分片也切不下（>128GiB），调用方应当直接报错，
    而不是让上传跑到第 2049 片才失败。
    """
    if file_size <= 0:
        return BLOCK_SIZE
    for mb in BLOCK_SIZE_STEPS_MB:
        size = mb * 1024 * 1024
        if math.ceil(file_size / size) <= MAX_BLOCK_COUNT:
            return size
    return None


def pick_upload_server(payload: dict) -> Optional[str]:
    """从 locateupload 响应里挑一个 https 上传域名。

    返回形如 ``https://c3.pcs.baidu.com/rest/2.0/pcs`` 的基地址，
    没有可用条目时返回 ``None``（调用方退回固定域名）。
    """
    for item in (payload.get("servers") or []):
        server = (item or {}).get("server") or ""
        if server.startswith("https://"):
            return server.rstrip("/") + "/rest/2.0/pcs"
    return None


def too_large_message(file_size: int, remote_path: str) -> str:
    """分片数无法压到上限以内时的可读错误（含百度单文件大小限制提示）。"""
    return (
        f"文件过大，无法上传：{os.path.basename(remote_path)} "
        f"{file_size / 1024 ** 3:.2f} GiB。百度网盘分片数上限 {MAX_BLOCK_COUNT}，"
        f"即使按最大 {MAX_BLOCK_SIZE // 1024 // 1024}MiB 分片也切不下"
        f"（上限约 {(MAX_BLOCK_COUNT * MAX_BLOCK_SIZE) / 1024 ** 3:.0f}GiB），"
        f"请分卷后再传。另注：百度单文件上限为普通用户 4GB、会员 10GB、"
        f"超级会员 20GB。"
    )


class _PutNotSupported(PermanentError):
    """superfile2 不接受 PUT 裸 body。

    只在「0 号分片试传」阶段抛出：那时候整轮还没开始，直接判死是最省事的。
    已经决定用 PUT 之后的分片不会抛它（改用普通 RuntimeError 走重试），
    否则个别分片抽风就会把整个文件判死。
    """


class _UploadSessionLost(RuntimeError):
    """create 失败，而且这个 uploadid 已经作废了。

    单独一个类型是为了和「合并失败但会话还能用」区分：遇到它不能再用同一个
    uploadid 重试（只会一路 31355/31500），必须让上层重新 precreate。
    """


def _non_json_error(what: str, text: str) -> RuntimeError:
    """百度偶尔直接吐一个 HTML 错误页（限流/风控/临时故障）而不是 JSON。

    旧文案 ``API returned non-JSON: <!DOCTYPE html>...`` 既看不出原因，前端
    日志也没法归类。把判断写进异常文本后，容器日志和运行日志都能一眼看出
    「是被限流了」，而不是让人以为是程序解析坏了。
    """
    snippet = (text or "").strip()
    low = snippet.lower()
    if "<!doctype html" in low or "<html" in low or "error_all" in low:
        hint = "百度返回了错误网页，通常是触发限流/风控或服务临时异常"
    elif "trigger security policy" in low:
        hint = "触发百度安全策略/风控"
    else:
        hint = "响应体不是 JSON"
    return RuntimeError(f"{what}：{hint}；原文 {snippet[:300]}")


class BaiduProvider(CloudProvider):
    """Baidu Netdisk provider using Pan Open API."""

    def __init__(self, credentials: dict):
        super().__init__(credentials)
        self.access_token = credentials.get("access_token", "")
        self.refresh_token = credentials.get("refresh_token", "")
        self.expires_at = credentials.get("expires_at", 0)
        self._session: Optional[aiohttp.ClientSession] = None
        # Set by the caller (API / sync engine) so a token refreshed during a
        # request is written back to the database instead of only living in
        # memory. Without this, every new provider object reloads the stale
        # token from the DB and the refresh is lost.
        self.conn_id: Optional[int] = None
        # Directories already ensured during this provider's lifetime, so a
        # task with 500 files in one folder does not issue 500 create calls.
        self._created_dirs: set[str] = set()
        # 同一个目录可能被多个并发上传同时「确保存在」：百度对已存在的目录
        # 会新建一个带时间戳的副本，两次并发 create 就是两个垃圾目录。按路径
        # 加锁，让第二个协程直接命中上面的缓存。
        self._dir_locks: dict[str, asyncio.Lock] = {}
        # 分片传输方式：None = 还没试过，True = PUT 裸 body 可用，
        # False = 已被拒、本实例后续一律走 multipart POST。
        self._superfile_put: Optional[bool] = (
            None if BAIDU_DYNAMIC_UPLOAD else False)
        # 上一轮 _chunked_upload_once 是否用到了一个续传 uploadid。
        # 只有「复用了旧会话」才值得在 31355 之后重新开一轮；全新会话报
        # 会话失效时整轮重传只是白等。每次 _chunked_upload_once 都会重置。
        self._resume_used: bool = False
        # 目录列表短缓存（见 list_files）：path -> (写入时刻, [FileInfo])
        self._list_cache: dict[str, tuple[float, list[FileInfo]]] = {}
        # 同一目录的查询去重：path -> 在飞的 Task。4 个 worker 查同一个
        # 父目录时，后到的直接等第一个的结果，不发重复请求。
        self._list_inflight: dict[str, asyncio.Task] = {}
        self._list_cache_hits = 0
        self._list_cache_misses = 0

    async def _get_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            # keepalive 默认只有 15s：precreate 走 pan.baidu.com，接下来几十分钟
            # 都在往 d.pcs.baidu.com 传分片，回到 create 时那条连接早被回收，
            # 只能重新 DNS+TCP+TLS。空载时重建约 1s，满载时一个 RTT 就要 0.5~1.5s，
            # 握手放大到 3~18s（2026-11-28 实测）。把空闲期放宽到 3 分钟，
            # 让 precreate 的连接活到 create。
            connector = aiohttp.TCPConnector(
                limit=24,
                keepalive_timeout=180,
                enable_cleanup_closed=True,
            )
            self._session = aiohttp.ClientSession(
                connector=connector,
                timeout=aiohttp.ClientTimeout(total=300),
                # Baidu sometimes answers with Content-Encoding: gzip while the
                # body is not actually gzipped, which makes aiohttp raise
                # "Can not decode content-encoding: gzip" (seen on /create).
                # Asking for identity keeps the JSON endpoints plain.
                headers={"Accept-Encoding": "identity"},
            )
        return self._session

    @staticmethod
    def _is_dir_missing(exc: BaseException) -> bool:
        """True when the error means "that remote directory does not exist".

        Baidu reports a missing directory as ``errno -9``. Anything else
        (network failure, auth error, rate limit) must NOT be treated as
        "empty directory": doing so makes the sync engine believe every
        file was deleted remotely and re-upload everything.
        """
        msg = str(exc).lower()
        if "baidu api error -9" in msg:
            return True
        for token in ("not exist", "does not exist", "no such file", "不存在"):
            if token in msg:
                return True
        return False

    async def close(self):
        if self._session and not self._session.closed:
            await self._session.close()

    async def _ensure_token(self):
        """Check if token is expired and refresh if needed."""
        if self.expires_at and time.time() > self.expires_at - 300:
            if self.refresh_token:
                await self._refresh_token()
            else:
                raise RuntimeError("Access token expired and no refresh token available")

    async def _refresh_token(self):
        """Refresh the access token using refresh_token."""
        from app.config import get_baidu_app_credentials
        app_key, app_secret = await get_baidu_app_credentials()
        if not app_key or not app_secret:
            raise RuntimeError("Baidu app key/secret not configured for token refresh")
        params = {
            "grant_type": "refresh_token",
            "refresh_token": self.refresh_token,
            "client_id": app_key,
            "client_secret": app_secret,
        }
        async with aiohttp.ClientSession() as session:
            async with session.post(OAUTH_TOKEN_URL, params=params) as resp:
                data = await resp.json(content_type=None)
                if "access_token" not in data:
                    err = str(data.get("error", ""))
                    desc = str(data.get("error_description", "") or "")
                    low = desc.lower()
                    if err in ("invalid_grant", "invalid_request", "invalid_client"):
                        raise RuntimeError("refresh_token 已失效，需要重新授权")
                    if "security policy" in low or "try again later" in low:
                        raise RuntimeError(
                            "百度风控拦截（Trigger security policy），请稍后重试；"
                            "若持续失败请用授权码重新授权")
                    raise RuntimeError(f"Token refresh failed: {data}")
                self.access_token = data["access_token"]
                self.refresh_token = data.get("refresh_token", self.refresh_token)
                self.expires_at = time.time() + data.get("expires_in", 2592000)
                self.credentials["access_token"] = self.access_token
                self.credentials["refresh_token"] = self.refresh_token
                self.credentials["expires_at"] = self.expires_at
                logger.info("Baidu token refreshed (conn_id=%s, expires_at=%s)",
                            self.conn_id, int(self.expires_at))
                await self.persist_credentials()

    async def persist_credentials(self):
        """Write current credentials back to the database (best effort)."""
        if not self.conn_id:
            return
        try:
            await db.db_update_connection(
                self.conn_id, credentials=dict(self.credentials))
        except Exception as exc:  # never let a DB hiccup break a sync
            logger.warning("Failed to persist refreshed credentials: %s", exc)

    async def force_refresh(self) -> dict:
        """Force a refresh now, ignoring ``expires_at``.

        Used by the "刷新令牌" button so the user can renew a token before it
        expires, or recover a connection whose stored expiry looks stale.
        """
        if not self.refresh_token:
            raise RuntimeError("该连接没有 refresh_token，无法自动刷新，请重新授权")
        await self._refresh_token()
        return dict(self.credentials)

    async def _api_get(self, path: str, params: dict = None) -> dict:
        """Make a GET request to the Pan API.

        errno=-6 means "access token invalid/expired". We try exactly one
        forced refresh there, because ``expires_at`` in the DB can be stale
        (or 0 for manually pasted tokens) and would otherwise make the
        connection look permanently dead.
        """
        await self._ensure_token()
        params = dict(params or {})
        params["access_token"] = self.access_token
        session = await self._get_session()
        url = f"{PAN_API_BASE}{path}"
        for attempt in (1, 2):
            async with session.get(url, params=params) as resp:
                text = await resp.text()
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                raise _non_json_error("百度接口返回非 JSON", text)
            errno = data.get("errno")
            if errno and errno == -6 and attempt == 1 and self.refresh_token:
                logger.info("Baidu token rejected (errno -6), forcing refresh")
                await self._refresh_token()
                params["access_token"] = self.access_token
                continue
            if errno:
                raise RuntimeError(f"Baidu API error {errno}: {data.get('errmsg', '')}")
            return data
        raise RuntimeError("Baidu API error: token still invalid after refresh")

    async def _api_post(self, path: str, params: dict = None, data=None) -> dict:
        """Make a POST request to the Pan API (same errno -6 handling as GET)."""
        await self._ensure_token()
        params = dict(params or {})
        params["access_token"] = self.access_token
        session = await self._get_session()
        url = f"{PAN_API_BASE}{path}"
        for attempt in (1, 2):
            async with session.post(url, params=params, data=data) as resp:
                text = await resp.text()
            try:
                result = json.loads(text)
            except json.JSONDecodeError:
                raise _non_json_error("百度接口返回非 JSON", text)
            errno = result.get("errno")
            if errno and errno == -6 and attempt == 1 and self.refresh_token:
                logger.info("Baidu token rejected (errno -6), forcing refresh")
                await self._refresh_token()
                params["access_token"] = self.access_token
                continue
            if errno:
                raise RuntimeError(f"Baidu API error {errno}: {result.get('errmsg', '')}")
            return result
        raise RuntimeError("Baidu API error: token still invalid after refresh")

    async def test_connection(self) -> bool:
        """Test if the connection is valid by getting user info."""
        try:
            await self._api_get("/nas", {"method": "uinfo"})
            return True
        except Exception:
            return False

    async def test_connection_detailed(self) -> tuple[bool, str]:
        """Test connection and return detailed error info."""
        try:
            data = await self._api_get("/nas", {"method": "uinfo"})
            return True, f"OK: user={data.get('baidu_name', 'unknown')}"
        except Exception as e:
            return False, str(e)

    async def list_files(self, remote_path: str,
                         fresh: bool = False) -> list[FileInfo]:
        """List immediate children of remote_path.

        结果缓存 ``LIST_CACHE_TTL`` 秒，同一个目录的并发查询会合并成一次
        请求。上传流程里一个文件要查 2~3 次父目录，扫描阶段刚刚也查过，
        这些都能命中。

        ``fresh=True`` 完全绕过缓存，也不写缓存。**核对云端状态时必须用它**：
        create 失败后要判断「是不是其实已经传上去了」，缓存里那份是发起
        上传之前的快照，拿它判断永远得到「不存在」，整个文件白传一遍。
        """
        remote_path = self.normalize_path(remote_path)
        if fresh or LIST_CACHE_TTL <= 0:
            return list(await self._list_files_uncached(remote_path))

        cached = self._list_cache.get(remote_path)
        if cached is not None and time.monotonic() - cached[0] < LIST_CACHE_TTL:
            self._list_cache_hits += 1
            return list(cached[1])

        pending = self._list_inflight.get(remote_path)
        if pending is not None:
            self._list_cache_hits += 1
            # shield：外面通常套着 wait_for(PROBE_TIMEOUT)，超时取消的是
            # 我这个协程；不能让取消顺着 await 传到别的上传也在等的那个
            # 任务上，否则一次超时会把几个文件一起判成「查不到」。
            return list(await asyncio.shield(pending))

        self._list_cache_misses += 1
        task = asyncio.ensure_future(self._list_files_uncached(remote_path))
        self._list_inflight[remote_path] = task
        try:
            entries = await asyncio.shield(task)
        except asyncio.CancelledError:
            # 我先走一步，但任务还活着：把它的结果/异常接管掉，否则
            # asyncio 会在 GC 时打「Task exception was never retrieved」。
            task.add_done_callback(
                lambda t: t.cancelled() or t.exception())
            raise
        finally:
            # 只删自己这一条，避免把别人的在飞任务抹掉
            if self._list_inflight.get(remote_path) is task:
                del self._list_inflight[remote_path]
        self._list_cache[remote_path] = (time.monotonic(), entries)
        return list(entries)

    async def _list_files_uncached(self, remote_path: str) -> list[FileInfo]:
        """真正发请求的分页列举（缓存层在 ``list_files``）。

        用 /xpan/file（内置凭据支持）；/xpan/multimedia 对这组凭据报
        "unsupported api"。``recursion=1`` 不支持，只返回一层。
        """
        remote_path = self.normalize_path(remote_path)
        files = []
        start = 0
        limit = 1000
        while True:
            params = {
                "method": "list",
                "dir": remote_path,
                "order": "time",
                "desc": 1,
                "start": start,
                "limit": limit,
            }
            data = await self._api_get("/file", params)
            entries = data.get("list", [])
            if not entries:
                break
            for entry in entries:
                fi = FileInfo(
                    path=self.normalize_path(entry.get("path", "")),
                    name=entry.get("server_filename", ""),
                    is_dir=entry.get("isdir", 0) == 1,
                    size=entry.get("size", 0),
                    modify_time=entry.get("local_mtime", entry.get("server_mtime", 0)),
                    md5=entry.get("md5", ""),
                    fs_id=str(entry.get("fs_id", "")),
                )
                files.append(fi)
            if len(entries) < limit:
                break
            start += limit
        return files

    async def list_all_files(self, remote_path: str) -> list[FileInfo]:
        """Recursively list all files under remote_path.

        返回 ``[]`` 和「查询失败」是两回事：前者表示「这个目录确实还没有
        文件」，后者必须抛出去。如果把瞬时失败也当成空目录，同步引擎会以为
        云端整棵树都消失了，把本地所有文件重传一遍。

        每次进扫描都先清掉目录缓存：扫描是「拿一份云端现状」的入口，读到
        上一轮留下的快照会让刚传上去的文件反过来被判成「云端没有」。

        目录树必须是**有限**的：用 visited 去环 + MAX_SCAN_DEPTH 限层，避免
        云端自引用目录或脏路径把 BFS 队列变成无底洞（见 MAX_SCAN_DEPTH 注释）。
        """
        remote_path = self.normalize_path(remote_path)
        self._list_cache.clear()
        result = []
        visited = {remote_path}
        queue = [(remote_path, 0)]
        skipped = 0
        while queue:
            current, depth = queue.pop(0)
            try:
                entries = await self.list_files(current)
            except Exception as e:
                if self._is_dir_missing(e):
                    logger.info("list_all_files: %s does not exist, treated as empty", current)
                    continue
                raise
            for entry in entries:
                if not entry.is_dir:
                    result.append(entry)
                    continue
                child = self.normalize_path(entry.path)
                if child in visited:
                    skipped += 1
                    logger.warning(
                        "list_all_files: skip revisited dir %s (cycle in remote tree)", child)
                    continue
                if depth + 1 >= MAX_SCAN_DEPTH:
                    skipped += 1
                    logger.warning(
                        "list_all_files: depth limit %s reached at %s, skipping subtree",
                        MAX_SCAN_DEPTH, child)
                    continue
                visited.add(child)
                queue.append((child, depth + 1))
        if skipped:
            logger.warning("list_all_files: skipped %s suspicious dirs under %s",
                           skipped, remote_path)
        return result

    async def get_file_info(self, remote_path: str,
                            fresh: bool = False) -> Optional[FileInfo]:
        """Get metadata for a single file.

        Uses the /xpan/file?method=list endpoint because the filemetas
        method returns errno=2 (unsupported) with the built-in credentials
        (ES File Manager's app id).

        ``fresh=True`` 绕过目录缓存：判断「这个目录要不要新建」时必须拿
        真实现状，否则会把已经存在的目录当成不存在，再 create 一次，
        百度就会造一个带时间戳的副本目录。
        """
        remote_path = self.normalize_path(remote_path)
        try:
            parent = self.parent_path(remote_path)
            filename = remote_path.rsplit("/", 1)[-1]
            entries = await self.list_files(parent, fresh=fresh)
            for entry in entries:
                if entry.name == filename:
                    return entry
            return None
        except Exception:
            return None

    async def _remote_size(self, remote_path: str) -> Optional[int]:
        """云端那个文件的字节数；确认不存在返回 None。

        和 ``get_file_info`` 的区别：这里**不吞异常**，而且强制读实时数据
        （``fresh=True``）。合并失败后要拿它判断「到底是没传上去，还是传
        上去了只是回执丢了」——缓存里那份是上传之前的快照，用它判断永远
        得到「不存在」；查询自己失败（被限流、目录读不到）也不能当成
        「不存在」，那会白白重传整个文件。
        """
        remote_path = self.normalize_path(remote_path)
        parent = self.parent_path(remote_path)
        name = remote_path.rsplit("/", 1)[-1]
        try:
            entries = await asyncio.wait_for(
                self.list_files(parent, fresh=True), PROBE_TIMEOUT)
        except Exception as exc:  # noqa: BLE001 - 只有「目录不存在」能当空
            if self._is_dir_missing(exc):
                return None
            raise
        for entry in entries:
            if entry.name == name:
                return entry.size
        return None

    async def _pick_create_rtype(self, remote_path: str) -> int:
        """上传前决定 create 用哪种命名策略。

        默认要 3（覆盖）：否则对已存在的同名文件，百度会造一个带时间戳的
        副本，原路径仍是旧内容——而同步器只核对大小，会当成成功，下一轮又
        判 unchanged，那份文件永远修不回来（实测 A 组）。

        但 rtype=3 对**同名目录**是把整个目录删掉换成文件（实测 G 组：
        目录连同里面的文件一起消失）。同步场景里「本地把目录换成文件」是
        可能发生的，代价太大，所以在拿不准的时候必须退回 1（冲突改名）：
        宁可多一个改名副本，也不能删云端目录。

        代价是每个文件多一次 list（读接口，比重传/覆盖都便宜）。查询失败
        也退回 1，降级方向永远是「不破坏云端」。
        """
        try:
            entries = await asyncio.wait_for(
                self.list_files(self.parent_path(remote_path)), PROBE_TIMEOUT)
        except Exception as exc:  # noqa: BLE001 - 查不到就不敢覆盖
            if self._is_dir_missing(exc):
                # 父目录都还没有：不可能有同名目录挡路，放心覆盖。
                return CREATE_RTYPE_OVERWRITE
            logger.warning(
                "上传前无法确认 %s 的类型（%s: %s），退回 rtype=1（不覆盖）",
                os.path.basename(remote_path), type(exc).__name__, exc)
            return 1
        name = remote_path.rsplit("/", 1)[-1]
        for entry in entries:
            if entry.name == name:
                if entry.is_dir:
                    raise PermanentError(
                        f"云端同名目录已存在，拒绝用文件覆盖：{remote_path}"
                        "（覆盖会连同目录里的文件一起删掉，请先处理云端目录）")
                break
        return CREATE_RTYPE_OVERWRITE

    async def upload_file(self, local_path: str, remote_path: str,
                          progress_callback=None, _transfer=None,
                          abort=None) -> bool:
        """Upload a local file to Baidu Pan.

        只有一条上传路径：precreate + superfile2 + create。原来按 4MB 分流的
        ``_simple_upload`` 早就退化成调 ``_chunked_upload`` 的空壳（旧的
        /pcs/file 简单上传接口对这组凭据回 "file is not authorized"），
        分流只是多绕一层，已删。

        ``abort``（asyncio.Event）由同步引擎传入：用户点「跳过」或「暂停」
        时它会被置位，正在飞的那一条分片请求立刻取消，而不是等超时。
        """
        remote_path = self.normalize_path(remote_path)
        file_size = os.path.getsize(local_path)

        if progress_callback:
            await progress_callback(0, file_size)

        # Try rapid upload first (秒传)
        if await self._try_rapid_upload(local_path, remote_path, file_size):
            if progress_callback:
                await progress_callback(file_size, file_size)
            return True

        success = await self._chunked_upload(
            local_path, remote_path, file_size, progress_callback,
            _transfer=_transfer, abort=abort)

        if success and progress_callback:
            await progress_callback(file_size, file_size)
        return success

    async def _try_rapid_upload(self, local_path: str, remote_path: str,
                                 file_size: int) -> bool:
        """Try rapid upload (秒传) by checking if file hash already exists."""
        if file_size < 256:  # Too small for rapid upload
            return False
        try:
            md5_hash, slice_md5 = await asyncio.to_thread(
                self._calc_file_hashes, local_path, file_size
            )
            params = {
                "method": "rapidupload",
                "path": remote_path,
                "content-length": file_size,
                "content-md5": md5_hash,
                "slice-md5": slice_md5,
                "type": "0",
            }
            data = await self._api_post("/file", params)
            return data.get("md5") is not None
        except Exception:
            return False

    def _calc_file_hashes(self, local_path: str, file_size: int) -> tuple[str, str]:
        """Calculate full MD5 and first 256KB slice MD5."""
        md5_full = hashlib.md5()
        md5_slice = hashlib.md5()
        slice_size = 256 * 1024
        with open(local_path, "rb") as f:
            # Read first 256KB for slice MD5
            first_chunk = f.read(slice_size)
            md5_slice.update(first_chunk)
            # Continue for full MD5
            md5_full.update(first_chunk)
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                md5_full.update(chunk)
        return md5_full.hexdigest(), md5_slice.hexdigest()

    async def _locate_upload_server(self, remote_path: str,
                                    uploadid: str) -> str:
        """取当前出口 IP 对应的上传域名，失败就退回固定域名。

        ``locateupload`` 返回一组 ``servers``（``https://c3.pcs.baidu.com``
        之类），按运营商/地域给的地址通常比固定入口稳。缓存 6 小时，
        换 access_token 后自动失效。

        这个接口不是必须的：拿不到就沿用 ``PCS_API_BASE``，上传照旧能跑。
        """
        now = time.time()
        cached = _UPLOAD_SERVER_CACHE
        token = (self.access_token or "")[-16:]
        if (cached["base"] and cached["token"] == token
                and now - cached["at"] < UPLOAD_SERVER_TTL):
            return cached["base"]

        session = await self._get_session()
        params = {
            "method": "locateupload",
            "appid": LOCATE_UPLOAD_APPID,
            "upload_version": "2.0",
            "access_token": self.access_token,
            "path": remote_path,
            "uploadid": uploadid,
        }
        try:
            async with session.get(f"{PCS_API_BASE}/file",
                                   params=params) as resp:
                text = await resp.text()
                data = json.loads(text)
            if data.get("error_code"):
                raise RuntimeError(str(data))
            base = pick_upload_server(data)
            if not base:
                raise RuntimeError(f"locateupload 没有返回 https 地址: {data}")
            cached.update(base=base, at=now, token=token)
            logger.debug("Upload host for %s: %s",
                         os.path.basename(remote_path), base)
            return base
        except Exception as exc:  # noqa: BLE001 - 纯优化项，失败不算错误
            logger.warning("locateupload 失败，改用固定上传域名：%s", exc)
            cached.update(base=PCS_API_BASE, at=now, token=token)
            return PCS_API_BASE

    async def _upload_block_once(self, session, upload_base: str,
                                  remote_path: str, uploadid: str, idx: int,
                                  block_data: bytes, on_progress,
                                  use_put: bool, probe: bool = False,
                                  abort=None) -> None:
        """上传一个分片（单次尝试，重试由调用方负责）。

        ``use_put=True`` 时把裸字节 PUT 到 ``superfile2``；否则退回
        multipart POST。前者少一层包装，也不用把整块再拷进 form 编码。

        ``probe=True`` 表示这是决定传输方式的试传：PUT 被拒要立刻抛出
        ``_PutNotSupported``（不重试），好让调用方回退到 POST。

        ``abort``（asyncio.Event）非空时，请求和「取消信号」赛跑：用户点
        跳过/暂停，正在传的这一片立刻断开连接。百度限流时不回 4xx，而是把
        连接吊住，光靠 sock_read 超时要等 90 秒。
        """
        part_params = {
            "method": "upload",
            "type": "tmpfile",
            "access_token": self.access_token,
            "path": remote_path,
            "uploadid": uploadid,
            "partseq": idx,
        }
        # A payload can only be consumed once, so it must be built
        # inside the attempt (not reused across retries).
        payload = _BlockPayload(block_data, on_progress=on_progress,
                                filename=f"block_{idx}")
        url = f"{upload_base}/superfile2"
        # 分片限时拆成两段：
        #   sock_read —— 只管「服务器多久没吐一个字」，发送阶段不计时，所以
        #                12 秒不会误杀慢速上传（4MB 在 150KB/s 下要 27 秒）；
        #   total     —— 按分片大小估个宽松上限，防止连接被彻底吊死。
        # 原来两个都是 90 秒：最后一片 2 秒发完，回执拖 40 秒，界面就在
        # 100% 干等 40 秒。现在 12 秒没回执即断，重传一片比干等便宜。
        send_est = len(block_data) / _MIN_UPLOAD_RATE
        block_total = min(max(30.0, send_est * 1.5 + BLOCK_ACK_TIMEOUT + 10),
                          BLOCK_UPLOAD_TIMEOUT)
        block_timeout = aiohttp.ClientTimeout(
            total=block_total,
            sock_connect=min(15.0, block_total),
            sock_read=BLOCK_ACK_TIMEOUT)
        if use_put:
            request = session.put(url, params=part_params, data=payload,
                                  timeout=block_timeout)
        else:
            form = aiohttp.FormData()
            form.add_field("file", payload, filename=f"block_{idx}")
            request = session.post(url, params=part_params, data=form,
                                   timeout=block_timeout)

        async def _do_request() -> None:
            async with request as resp:
                # /pcs/superfile2 sometimes returns text/html for JSON
                text = await resp.text()
                if not text.strip():
                    if use_put and probe:
                        raise _PutNotSupported(
                            f"分片 {idx} PUT 返回空响应（HTTP {resp.status}），"
                            f"该接口可能只接受 multipart POST")
                    raise RuntimeError(
                        f"分片 {idx} 上传返回空响应（HTTP {resp.status}）")
                try:
                    data = json.loads(text)
                except json.JSONDecodeError:
                    # PUT 被当成非法请求时，百度常直接回一个 HTML 错误页
                    if use_put and probe and resp.status in (400, 403, 404, 405, 501):
                        raise _PutNotSupported(
                            f"分片 {idx} PUT 被拒（HTTP {resp.status}）")
                    raise _non_json_error(f"分片 {idx} 上传返回非 JSON", text)
                if data.get("error_code"):
                    raise RuntimeError(
                        f"Block {idx} upload failed: {_errno_text(data)}")
                # /pcs/superfile2 returns {"md5": "..."} on success
                if not data.get("md5"):
                    raise RuntimeError(
                        f"Block {idx} upload no md5 in response: {data}")

        if abort is None:
            await _do_request()
            return

        await run_with_abort(_do_request, abort, f"分片 {idx} 上传已取消")

    async def _chunked_upload(self, local_path: str, remote_path: str,
                               file_size: int, progress_callback=None,
                               _transfer=None, abort=None) -> bool:
        """分片上传（precreate → 分片 → create），带 uploadid 续传。

        重试时复用上一轮的 uploadid，只补云端还缺的分片；会话已经作废
        （create 报 31355/31500）时丢掉记录、裸 precreate 重开一轮，成本
        等于原来的「整文件重传」，不会更差。只重来一次，不循环。
        """
        self._resume_used = False
        try:
            return await self._chunked_upload_once(
                local_path, remote_path, file_size, progress_callback,
                _transfer=_transfer, abort=abort)
        except _UploadSessionLost as exc:
            if not self._resume_used:
                # 全新会话也报「会话失效」：要么服务端刚把会话清了，要么
                # 是别的问题。再整轮重传一次只是白等，交给上层退避。
                raise
            logger.warning(
                "uploadid 已失效，重新开一整轮（整文件重传）：%s（%.1fMB，%s）",
                os.path.basename(remote_path), file_size / 1048576, exc)
            # 界面退回 0：这一轮传的字节确实全作废了，不能停在续传后的百分比。
            _sync_transfer_progress(_transfer, 0, file_size)
            if _transfer is not None:
                _transfer.phase = "transferring"
            if progress_callback:
                await progress_callback(0, file_size)
            # 记录已在 31355 分支里删掉，这里拿到的必然是全新会话。
            return await self._chunked_upload_once(
                local_path, remote_path, file_size, progress_callback,
                _transfer=_transfer, abort=abort)

    async def _chunked_upload_once(self, local_path: str, remote_path: str,
                                   file_size: int, progress_callback=None,
                                   _transfer=None, abort=None) -> bool:
        """上传一轮（precreate → 分片 → create），读写续传记录。"""
        # 分片大小按文件大小分档，保证片数 <= MAX_BLOCK_COUNT。
        # 切不下就直接抛可读错误：绝不先白传 8GiB 再让第 2049 片报 31299。
        block_size = block_size_for(file_size)
        if block_size is None:
            raise PermanentError(too_large_message(file_size, remote_path))
        num_blocks = math.ceil(file_size / block_size)
        upload_concurrency = UPLOAD_CONCURRENCY
        # 大分片时压低并发，(workers × block_size) 不超过内存预算。
        worker_limit = max(1, UPLOAD_MEMORY_BUDGET // block_size)

        # Calculate block MD5s in a thread to avoid blocking the event loop
        def _calc_md5s():
            md5_list = []
            with open(local_path, "rb") as f:
                for i in range(num_blocks):
                    block_data = f.read(block_size)
                    block_md5 = hashlib.md5(block_data).hexdigest()
                    md5_list.append(block_md5)
            return md5_list

        block_md5_list = await asyncio.to_thread(_calc_md5s)

        if file_size == 0:
            # An empty file yields num_blocks=0, i.e. an empty block_list, and
            # Baidu answers that precreate with errno 2 ("no such file") — the
            # message is misleading but the fix is to send the MD5 of the empty
            # string as the single (empty) block. precreate then returns an
            # uploadid with no blocks to send, so the block loop below is a
            # no-op and only the final create runs.
            block_md5_list = [EMPTY_FILE_MD5]

        # 续传指纹：路径 + 大小 + 分片 MD5 列表。源文件改过，列表就变，
        # 记录自动对不上，不会把旧文件的分片拼进新文件。
        resume_key = _resume_key(remote_path, file_size, block_md5_list)
        resume = _resume_get(resume_key)
        if resume is not None and (resume.num_blocks != num_blocks
                                   or resume.size != file_size):
            resume = None
        # 给外层看：这一轮到底有没有复用旧会话（决定 31355 后要不要重来一轮）。
        self._resume_used = resume is not None

        # 1. Precreate (retried — a hiccup here would otherwise fail the
        # whole file before a single byte is sent)
        await self._ensure_token()
        # 先定命名策略：这一步在传任何字节之前，遇到同名目录能立刻停手，
        # 不白传 13MB。查询失败会自动降级成 1（不覆盖）。
        create_rtype = await self._pick_create_rtype(remote_path)
        params = {
            "method": "precreate",
            "access_token": self.access_token,
        }
        precreate_data = {
            "path": remote_path,
            "size": file_size,
            "isdir": 0,
            "block_list": json.dumps(block_md5_list),
            "autoinit": 1,
            "rtype": create_rtype,
        }
        if resume is not None:
            # 带上原来的 uploadid：百度复用同一个会话，不走全新会话，
            # 返回的 block_list 就是「还缺哪几片」。不带它 = 前功尽弃。
            precreate_data["uploadid"] = resume.uploadid
        session = await self._get_session()

        async def do_precreate():
            async with session.post(f"{PAN_API_BASE}/file", params=params,
                                     data=precreate_data) as resp:
                # Precreate uses xpan endpoint which returns proper JSON
                text = await resp.text()
                try:
                    data = json.loads(text)
                except json.JSONDecodeError:
                    raise _non_json_error("precreate 返回非 JSON", text)
                if data.get("errno"):
                    raise RuntimeError(f"Precreate failed: {_errno_text(data)}")
                created_uploadid = data.get("uploadid")
                if not created_uploadid:
                    raise RuntimeError(f"No uploadid in precreate response: {data}")
                return created_uploadid, data.get("block_list")

        uploadid, raw_blocks = await retry_async(
            do_precreate, what=f"precreate {os.path.basename(remote_path)}")

        # 云端返回的 block_list 是「还需要上传的 partseq」，不是 MD5 列表：
        # 全新会话返回 [0, 1, ...全部]，带 uploadid 的续传只返回缺的几片
        # （实测传完 0 号片后是 [1]）。用它替代 range(num_blocks) 决定传哪些
        # 片——续传的主干逻辑就这一行，也不需要再算差集。
        if raw_blocks is None:
            # 理论上一定有；万一没有，就按「全都要传」处理，行为等于旧版。
            to_send = list(range(num_blocks))
        else:
            if isinstance(raw_blocks, str):
                try:
                    raw_blocks = json.loads(raw_blocks)
                except json.JSONDecodeError:
                    raw_blocks = None
            try:
                picked = set()
                for b in (raw_blocks or []):
                    i = int(b)
                    # 空文件时 num_blocks=0 但 block_list 可能是 [0]：
                    # 越界的 partseq 一律丢掉，正好落到「没有分片要传」。
                    if 0 <= i < num_blocks:
                        picked.add(i)
                to_send = sorted(picked)
            except (TypeError, ValueError):
                to_send = list(range(num_blocks))

        if not to_send and num_blocks and resume is None:
            # 全新会话本该返回全部 partseq；万一返回空（接口形态变了、或者
            # 服务端偷懒），按「全都要传」处理——宁可多传一遍，也不要
            # 直接 create 撞上 errno 10（分片不完整）再整轮重来。
            to_send = list(range(num_blocks))

        # 记下这一轮的会话：分片超时、create 超时之后都能靠它续上。
        # uploadid 以云端返回的为准（理论上和传进去的一样）。
        _resume_put(resume_key, _ResumeRecord(
            uploadid, num_blocks, block_size, file_size))

        if resume is not None and len(to_send) < num_blocks:
            logger.info(
                "续传命中 %s：云端已有 %d/%d 片，本次只补 %d 片（uploadid 复用）",
                os.path.basename(remote_path), num_blocks - len(to_send),
                num_blocks, len(to_send))

        # 2. 上传域名：locateupload 按当前出口 IP 挑最近的服务器。
        #    固定走 d.pcs.baidu.com 在移动网络/长连接下更容易被掐。
        upload_base = await self._locate_upload_server(remote_path, uploadid)

        # 3. Upload blocks — in parallel, each block retried independently.
        # Blocks finish out of order, so progress is aggregated through a
        # shared counter instead of a per-block absolute offset.
        state = {"total": 0, "tail": 0}
        written = [0] * num_blocks
        last_idx = num_blocks - 1
        # 尾片的实际大小（余数片），用来判断「这一片是不是已经发完了」。
        tail_bytes = max(1, file_size - last_idx * block_size)

        # 已经在云端的片直接计入进度：续传时界面不该又从 0% 爬一遍，
        # 否则用户会以为「刚才传的全丢了」。
        pending = set(to_send)

        def _block_len(i: int) -> int:
            return block_size if i < last_idx else tail_bytes

        if num_blocks:
            state["total"] = sum(_block_len(i) for i in range(num_blocks)
                                 if i not in pending)
            _sync_transfer_progress(_transfer, state["total"], file_size)

        # 最后一片的字节先挂着（state["tail"]），拿到回执才并入。
        # 「字节满 = 100%」这条兜底本身没错，但它分不清「发出去了」和「云端
        # 收下了」：5G 抖动时尾片 2 秒发完、回执拖 40 秒，界面就在 100% 上
        # 写「分片已发完」，看着像合并卡死。现在尾片没回执前进度停在
        # 97% 左右，文案是「确认最后一片」，语义对得上。
        # 单分片文件没得退（退就变 0%），所以只标 phase；字节到达时前端自己
        # 会显示「确认最后一片」。
        def make_progress_cb(idx: int):
            def cb(delta: int) -> None:
                written[idx] += delta
                state["total"] += delta
                # 实际推给网盘的字节：这里记，重试时 on_retry 只回退 UI 计数，
                # 不回退这一笔 —— 失败那一轮真发出去了，白传也要算进去。
                traffic.add_sent("upload", delta)
                if idx == last_idx and num_blocks > 1:
                    state["tail"] += delta
                # 所有分片都减掉「还没确认的尾片字节」：别的分片写进来的字节
                # 会走同一个 total，如果不一起扣，界面又会被顶到 100%。
                _sync_transfer_progress(
                    _transfer, state["total"] - state["tail"], file_size)
                if _transfer is not None:
                    if idx == last_idx and written[last_idx] >= tail_bytes:
                        # 尾片的字节全发出去了，剩下只有等这一片的回执。
                        _transfer.phase = "last_ack"
                    elif _transfer.phase != "last_ack":
                        # 别的分片还在发时不能把「尾片在等回执」覆盖掉：
                        # 尾片最小、最先发完，它的回执才是收尾的关键。
                        _transfer.phase = "transferring"
            return cb

        async def upload_block_with_retry(idx: int, block_data: bytes,
                                          use_put: bool,
                                          probe: bool = False) -> None:
            def on_retry(_attempt_no: int, _exc: BaseException) -> None:
                # Undo the byte count of the failed attempt so the retry
                # re-adds it instead of double counting.
                state["total"] -= written[idx]
                written[idx] = 0
                if idx == last_idx:
                    # 尾片重传要从头再算一遍，挂着的字节一并作废。
                    state["tail"] = 0
                # 界面上那份计数也要一起退。否则最后一片「字节发完、回执超时」
                # 时 transferred 已经顶到 file_size，接下来这 15 秒的退避里
                # 界面一直钉在 100% 并显示「等待云端确认 · 分片已发完」——
                # 看着像云端合并不动，其实是在等重试（实测 create 只用 0.8s）。
                _sync_transfer_progress(
                    _transfer, state["total"] - state["tail"], file_size)
                # 退避这 15 秒里界面要说「等待重试」，别既不涨也不动。
                if _transfer is not None:
                    _transfer.phase = "retrying"

            await retry_async(
                lambda: self._upload_block_once(
                    session, upload_base, remote_path, uploadid, idx,
                    block_data, make_progress_cb(idx), use_put, probe,
                    abort=abort),
                what=f"block {idx + 1}/{num_blocks} of "
                     f"{os.path.basename(remote_path)}",
                on_retry=on_retry,
                # 分片失败八成是百度在限流（不回应/掐 TLS），3 秒后立刻重试
                # 只会再撞一次墙。15/30 秒的间隔给风控留出冷却窗口。
                delay=15,
            )
            # 回执到手：挂着的字节现在才算数，进度顶到 100%。
            if idx == last_idx and state["tail"]:
                state["tail"] = 0
                _sync_transfer_progress(_transfer, state["total"], file_size)
                if _transfer is not None:
                    _transfer.phase = "transferring"

        # 4. 先单独传一片，用来确认「PUT 裸 body」是否被这套凭据接受。
        #    失败就整轮回退到 multipart POST，并记住这个结论（实例级），
        #    后面的文件不再重试 PUT；成功则剩下的片并发传。
        #    这里捕获所有异常而不是只看某一类：multipart 是验证过可用的老路径，
        #    与其猜 PUT 为什么不通，不如直接退回去。
        #    原来固定用 0 号片试传；续传时 0 号片可能已经在云端，所以改用
        #    「第一个还没传的分片」。
        use_put = bool(self._superfile_put)
        if to_send and self._superfile_put is None:
            probe_idx = to_send[0]
            with open(local_path, "rb") as fh:
                fh.seek(probe_idx * block_size)
                head_block = fh.read(block_size)
            try:
                await upload_block_with_retry(probe_idx, head_block,
                                              use_put=True, probe=True)
                self._superfile_put = True
                use_put = True
                to_send = to_send[1:]
            except TransferAborted:
                # 用户取消不是「PUT 不被支持」的证据，别把它记成实例结论，
                # 更别带着这个错误结论回退去传 multipart。
                raise
            except Exception as exc:  # noqa: BLE001 - 回退信号
                logger.warning(
                    "PUT 裸 body 上传分片失败（%s: %s），本实例改用 multipart POST",
                    type(exc).__name__, exc)
                self._superfile_put = False
                use_put = False
                # 连域名一起退回固定入口：试传失败也可能是这台服务器不认，
                # 而 d.pcs.baidu.com + multipart 是验证过能用的老路径。
                # 闭包在调用时才读 upload_block，改这里对后续分片即刻生效。
                upload_base = PCS_API_BASE
                state["total"] -= written[probe_idx]
                if probe_idx == last_idx:
                    state["tail"] = 0
                written[probe_idx] = 0
                _sync_transfer_progress(
                    _transfer, state["total"] - state["tail"], file_size)

        # Bounded worker pool. Each worker opens its own file handle so no
        # handle is ever seeked from two coroutines at once, and memory stays
        # bounded at (workers * block_size).
        queue: asyncio.Queue = asyncio.Queue()
        for i in to_send:
            queue.put_nowait(i)

        # 内部分片工作池的停止信号。别和上面的 ``abort``（用户的取消信号）
        # 混用：一个管「这次上传出错了，别再发新片」，一个管「用户点了跳过」。
        stop_workers = asyncio.Event()
        errors: list[BaseException] = []

        async def worker() -> None:
            with open(local_path, "rb") as fh:
                while not stop_workers.is_set():
                    if abort is not None and abort.is_set():
                        return
                    try:
                        idx = queue.get_nowait()
                    except asyncio.QueueEmpty:
                        return
                    fh.seek(idx * block_size)
                    block_data = fh.read(block_size)
                    try:
                        await upload_block_with_retry(idx, block_data, use_put)
                    except TransferAborted:
                        raise
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:  # noqa: BLE001 - collected below
                        errors.append(exc)
                        stop_workers.set()
                        return
                    if progress_callback:
                        # Doubles as the per-block cancellation check.
                        await progress_callback(
                            min(state["total"], file_size), file_size)

        worker_count = max(1, min(upload_concurrency, worker_limit,
                                  len(to_send) or 1))
        # return_exceptions=True：取消是「全体同时中断」，没有它，第一个
        # TransferAborted 会被 gather 抛出去，剩下的 worker 变成没人收的
        # 后台任务，异常被 asyncio 记成 "never retrieved" 噪音。
        results = await asyncio.gather(
            *(worker() for _ in range(worker_count)), return_exceptions=True)

        if abort is not None and abort.is_set():
            raise TransferAborted("上传已取消")
        for r in results:
            if isinstance(r, asyncio.CancelledError):
                raise r
            if isinstance(r, TransferAborted):
                raise r
            if isinstance(r, BaseException):
                raise r

        if errors:
            raise errors[0]

        # 取消信号可能在最后一个分片写完之后才到（正在等回执/等合并）。
        if abort is not None and abort.is_set():
            raise TransferAborted("上传已取消")

        # 所有分片都发完了，接下来只是等百度合并。字节计数此刻已经等于文件
        # 大小，界面会停在 100%，所以单独标一个阶段：让用户看到「等待云端
        # 确认」，而不是以为卡死。限流时这一步可能被吊到超时。
        if _transfer is not None:
            _transfer.phase = "finalizing"

        # 3. Create (finalize)
        create_params = {
            "method": "create",
            "access_token": self.access_token,
        }
        create_data = {
            "path": remote_path,
            "size": file_size,
            "isdir": 0,
            "block_list": json.dumps(block_md5_list),
            "uploadid": uploadid,
            "rtype": create_rtype,
        }

        async def _create_once() -> bool:
            async def _do() -> bool:
                async with session.post(
                        f"{PAN_API_BASE}/file", params=create_params,
                        data=create_data,
                        timeout=aiohttp.ClientTimeout(total=CREATE_TIMEOUT)) as resp:
                    text = await resp.text()
                    try:
                        data = json.loads(text)
                    except json.JSONDecodeError:
                        raise _non_json_error("create 返回非 JSON", text)
                    errno = data.get("errno")
                    if errno:
                        if errno in SESSION_LOST_ERRNOS:
                            raise _UploadSessionLost(
                                f"create errno {errno}（uploadid 已失效）")
                        if errno == 10:
                            # 分片不完整（实测 2026-11-29 B3：缺一片直接 create
                            # 就是这个码）。别整文件重传：上面的续传记录留着，
                            # 上层重试时 precreate 会只列出缺的那几片。
                            logger.warning(
                                "create errno 10（分片不完整）：%s，"
                                "保留 uploadid，重试只补缺片",
                                os.path.basename(remote_path))
                        raise RuntimeError(f"Create failed: {_errno_text(data)}")

                    # 覆盖模式下，返回的 path 必须是我们要的那个。不等于就说明
                    # rtype 没被认（或百度改了行为），云端刚多了一个改名副本：
                    # 删掉它再报错，别把「旧文件 + 新副本」留在目录里。
                    created = str(data.get("path") or "")
                    if (create_rtype == CREATE_RTYPE_OVERWRITE and created
                            and self.normalize_path(created)
                            != self.normalize_path(remote_path)):
                        logger.error(
                            "create 声称覆盖，但百度返回了改名路径 %s（期望 %s），"
                            "已删除该副本", created, remote_path)
                        try:
                            await self.delete_file(created)
                        except Exception as del_exc:  # noqa: BLE001 - 删不掉也要报错
                            logger.warning("清理改名副本 %s 失败：%s",
                                           created, del_exc)
                        raise RuntimeError(
                            f"create 返回了改名路径 {created}，覆盖未生效")
                    return True

            return await run_with_abort(_do, abort, "合并请求已取消")

        # 「等待云端确认」停了多久，日志里要能看出来：create 正常 1s
        # （含冷连接实测 0.8~1.1s），超过 5s 就得记一笔，否则下次再有人
        # 问「这一段为什么十几秒」，又只能靠猜。
        create_started = time.time()
        try:
            try:
                ok = await _create_once()
            except TransferAborted:
                # 用户点的跳过/暂停，和合并成败无关。
                raise
            except (asyncio.TimeoutError, aiohttp.ClientError, OSError,
                    _UploadSessionLost) as exc:
                if isinstance(exc, _UploadSessionLost):
                    # 会话死了，这条记录只会让人白传下一次，立刻丢掉。
                    _resume_drop(resume_key)
                # 超时 / 断连 / uploadid 失效：**请求**失败了，但云端很可能
                # 已经把文件合并好了，只是回执没回来。花一次列目录确认，
                # 比整文件重传 13MB 便宜得多（实测 130s 那一例就是这情况）。
                try:
                    remote_size = await self._remote_size(remote_path)
                except Exception as check_exc:  # noqa: BLE001 - 只是查证
                    logger.warning("create 失败后无法查证云端：%s", check_exc)
                    remote_size = None
                if remote_size == file_size:
                    logger.info(
                        "create 报错（%s: %s），但云端已有 %s（%.1fMB），"
                        "按成功处理", type(exc).__name__, exc,
                        os.path.basename(remote_path), file_size / 1048576)
                    _resume_drop(resume_key)
                    return True
                raise
        finally:
            cost = time.time() - create_started
            if cost >= 5:
                logger.warning(
                    "create %s 用了 %.1fs（%d 个分片 %.1fMB）",
                    os.path.basename(remote_path), cost, num_blocks,
                    file_size / 1048576)

        # 合并成功：会话已经用完，留着只会让「同名文件重新上传」误续传。
        _resume_drop(resume_key)
        return ok

    async def download_file(self, remote_path: str, local_path: str,
                            progress_callback=None, abort=None) -> bool:
        """Download a file from Baidu Pan.

        Uses the PCS download endpoint directly, which returns a 302
        redirect to the CDN. The /xpan/file?method=filemetas endpoint
        returns errno=2 (unsupported) with the built-in credentials, so
        we cannot obtain a dlink. The PCS download endpoint works fine.
        """
        remote_path = self.normalize_path(remote_path)
        await self._ensure_token()
        session = await self._get_session()

        # Download via PCS endpoint (follows 302 redirect to CDN)
        params = {
            "method": "download",
            "path": remote_path,
            "access_token": self.access_token,
        }
        os.makedirs(os.path.dirname(local_path), exist_ok=True)
        downloaded = 0
        # Write to a sibling .part file and rename when complete. A half
        # written file left at the final path would look like a brand new
        # local file on the next cycle and get uploaded over the intact
        # cloud copy (that is how a dropped connection turns into data loss).
        tmp_path = local_path + ".part"
        async with session.get(
            f"{PCS_API_BASE}/file", params=params, allow_redirects=True
        ) as resp:
            if resp.status != 200:
                text = await resp.text()
                raise RuntimeError(f"Download failed: HTTP {resp.status}: {text[:200]}")
            # Get file size from Content-Length header
            content_length = resp.headers.get("Content-Length", "0")
            file_size = int(content_length) if content_length.isdigit() else 0
            try:
                with open(tmp_path, "wb") as f:
                    async for chunk in resp.content.iter_chunked(DOWNLOAD_CHUNK_SIZE):
                        # 下载没有分片，只能在块边界上响应取消：256KB 一块，
                        # 正常网速下就是几十毫秒的事。
                        if abort is not None and abort.is_set():
                            raise TransferAborted("下载已取消")
                        f.write(chunk)
                        downloaded += len(chunk)
                        traffic.add_sent("download", len(chunk))
                        if progress_callback:
                            await progress_callback(downloaded, file_size)
            except BaseException:
                # Network error, timeout or a user cancel: never leave the
                # partial file behind under its real name.
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
                raise
            if file_size and downloaded != file_size:
                try:
                    os.remove(tmp_path)
                except OSError:
                    pass
                raise RuntimeError(
                    f"Download incomplete for {remote_path}: "
                    f"{downloaded}/{file_size} bytes")
            os.replace(tmp_path, local_path)
        return True

    async def delete_file(self, remote_path: str) -> bool:
        """Delete a file or directory on Baidu Pan."""
        remote_path = self.normalize_path(remote_path)
        filelist = json.dumps([{"path": remote_path}])
        data = await self._api_post("/file", {
            "method": "filemanager",
            "opera": "delete",
        }, data={"filelist": filelist})
        ok = data.get("errno", -1) == 0
        if ok:
            # 删掉的东西不能还留在缓存里：本地「目录换成同名文件」时，
            # 缓存里的旧目录会让上传前的预检误判「云端有同名目录」而拒传。
            self._list_cache.pop(self.parent_path(remote_path), None)
        return ok

    async def create_directory(self, remote_path: str) -> bool:
        """Create a directory on Baidu Pan.

        返回 True 表示目录事后存在；只有真的建不出来才返回 False。

        ⚠️ 百度这里有个坑（2026-11-28 实测）：对**已经存在**的目录再调一次
        create，它不报 errno=-8，而是**悄悄新建一个带时间戳的副本**——

            POST /xpan/file?method=create  path=/sunc/cat2  isdir=1
            → {"errno":0, "path":"/sunc/cat2_20261128_204122"}

        以前每轮同步都会对 remote_base 和每个新目录调一次 create，云端于是
        每轮堆一批空目录（`cat2_2026...`、`原素材1080p_2026...`，甚至叠成
        `..._2026..._2026...`）。所以现在必须**先查存在性，确认没有才建**，
        建完再核对返回的 path：被改名说明本来就在，删掉副本按成功处理。
        """
        remote_path = self.normalize_path(remote_path)
        if remote_path in self._created_dirs:
            return True

        lock = self._dir_locks.setdefault(remote_path, asyncio.Lock())
        async with lock:
            # 抢到锁之后再查一次缓存：并发上传时前一个协程可能已经建好了。
            if remote_path in self._created_dirs:
                return True

            # 1) 先确认是否已经存在。存在就别调 create，否则百度会造副本。
            #    这里必须读实时数据：缓存里没有这个目录，不代表云端没有
            #    （可能是上一批上传刚建的），误判就会多一个 `xxx_2026...`。
            try:
                info = await self.get_file_info(remote_path, fresh=True)
            except Exception:  # noqa: BLE001 - 查询失败就按「不存在」处理
                info = None
            if info is not None:
                if info.is_dir:
                    self._created_dirs.add(remote_path)
                    return True
                # 同名的是文件：目录建不出来，说清楚比让上传在各个分片上报错好。
                logger.warning("create_directory(%s): 同名文件已存在，无法建目录",
                               remote_path)
                return False

            try:
                # 建目录走的是 /file?method=create + isdir=1，参数必须放 **body**：
                #   POST /rest/2.0/xpan/file?method=create&access_token=...
                #   path=/a/b&isdir=1
                # 以前写成 /create?method=create_dir，百度直接回 404 的 HTML 错误页，
                # 被 _non_json_error 包装成「触发限流/风控」的警告——于是每个新目录
                # 都要白白打一次会被判失败的请求，还让日志里全是假风控，掩盖真限流。
                # 另外 block_list 不能带（哪怕空数组），带了会返回 errno=2。
                data = await self._api_post("/file", {"method": "create"},
                                            data={"path": remote_path, "isdir": 1})
            except Exception as e:
                try:
                    info = await self.get_file_info(remote_path)
                    if info is not None and info.is_dir:
                        self._created_dirs.add(remote_path)
                        return True
                except Exception:
                    pass
                logger.warning("create_directory(%s) failed: %s", remote_path, e)
                return False

            # 2) 核对百度实际建的路径。被改名 = 「原本就存在」，删掉这个副本。
            created = str(data.get("path") or data.get("name") or "")
            if created and self.normalize_path(created) != remote_path:
                logger.info("create_directory(%s): 目录已存在，百度返回了副本 %s，已清理",
                            remote_path, created)
                try:
                    await self.delete_file(created)
                except Exception as e:  # noqa: BLE001 - 删不掉也不能让上传失败
                    logger.warning("清理百度自动改名产生的副本 %s 失败：%s", created, e)
            self._created_dirs.add(remote_path)
            return True

    @staticmethod
    def get_oauth_tool_url() -> str:
        """Get the AList OAuth tool URL for the user to obtain a refresh_token.

        The user visits this URL, authorizes on Baidu, and gets a refresh_token
        from AList's callback page. They then paste the refresh_token into our app.
        """
        return BAIDU_OAUTH_TOOL_URL

    @staticmethod
    async def exchange_refresh_token(refresh_token: str, app_key: str = "",
                                     app_secret: str = "") -> dict:
        """Exchange a refresh_token for a new access_token + refresh_token.

        Uses the built-in AList credentials by default, or custom credentials
        if provided (from database settings).
        """
        if not app_key:
            from app.config import get_baidu_app_credentials
            app_key, app_secret = await get_baidu_app_credentials()
        if not app_key or not app_secret:
            raise RuntimeError("Baidu app key/secret not configured")

        params = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": app_key,
            "client_secret": app_secret,
        }
        async with aiohttp.ClientSession() as session:
            async with session.post(OAUTH_TOKEN_URL, params=params) as resp:
                data = await resp.json()
                if "access_token" not in data:
                    raise RuntimeError(f"Token refresh failed: {data}")
                return {
                    "access_token": data["access_token"],
                    "refresh_token": data.get("refresh_token", refresh_token),
                    "expires_at": time.time() + data.get("expires_in", 2592000),
                }

    @staticmethod
    async def exchange_code(code: str, app_key: str = "", app_secret: str = "",
                            redirect_uri: str = "") -> dict:
        """Exchange authorization code for access token (legacy/manual)."""
        if not app_key:
            from app.config import BAIDU_APP_KEY, BAIDU_APP_SECRET, BAIDU_REDIRECT_URI
            app_key = BAIDU_APP_KEY
            app_secret = BAIDU_APP_SECRET
            redirect_uri = BAIDU_REDIRECT_URI
        if not app_key or not app_secret:
            raise RuntimeError("Baidu app key/secret not configured")
        params = {
            "grant_type": "authorization_code",
            "code": code,
            "client_id": app_key,
            "client_secret": app_secret,
            "redirect_uri": redirect_uri,
        }
        async with aiohttp.ClientSession() as session:
            async with session.post(OAUTH_TOKEN_URL, params=params) as resp:
                data = await resp.json()
                if "access_token" not in data:
                    raise RuntimeError(f"Token exchange failed: {data}")
                return {
                    "access_token": data["access_token"],
                    "refresh_token": data.get("refresh_token", ""),
                    "expires_at": time.time() + data.get("expires_in", 2592000),
                }

    @staticmethod
    async def validate_token(access_token: str) -> dict:
        """Validate a manually provided access token and get user info."""
        params = {"access_token": access_token}
        async with aiohttp.ClientSession() as session:
            async with session.get(
                "https://pan.baidu.com/rest/2.0/xpan/nas", params={
                    **params, "method": "uinfo"
                }) as resp:
                data = await resp.json()
                if data.get("errno"):
                    raise RuntimeError(f"Invalid token: {data}")
                return data
