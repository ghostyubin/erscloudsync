"""Cumulative traffic accounting plus a live throughput estimate.

Three different numbers are needed by the UI and they come from two different
places:

* **真实流量**（wire）— how many bytes the container's network interface has
  actually sent / received since the counters were last reset. Read straight
  from ``/proc/net/dev``, so it is what the router and the ISP see: retried
  uploads, aborted 8 GiB transfers, PUT→POST fallbacks and TCP retransmits are
  all included.
* **同步流量**（sync）— the same wire numbers minus what this service itself
  served over HTTP (the dashboard polling once a second, the page reloading
  CSS/JS, downloading a file back out). Those bytes really do leave the box,
  but they are caused by the user poking at the UI, not by syncing, and having
  them in the headline number made it grow on every page refresh. Measured by
  ``netacct.NetAcctMiddleware``, subtracted in ``snapshot()``.
* **实际发送**（sent）— 真正推进到网盘 socket 的字节数，由传输回调按
  64 KB 累加。**失败、重试、被放弃的上传都留在里面**，所以「实际发送 −
  有效传输」就是白传的流量。没有任务在跑时它一个字节都不动，不会像网卡
  口径那样被界面轮询带涨 —— 这是 UI 上的主数字。
* **有效流量**（success）— bytes of files that actually landed in the cloud.
  Incremented once per finished transfer; useful to see how much of the wire
  traffic was wasted. Always <= wire.
* **实时速度** — bytes per second right now. This is *not* derived from the
  cumulative counters (they only move when a file completes, which would make
  the rate jump from 0 to file_size in one sample). It is derived from the
  in-flight counters the sync engine exposes, sampled on demand whenever the
  API is read, and the UI polls about once a second.

The wire counters are deltas over the kernel's monotonic interface counters,
so they stay correct no matter how often (or how rarely) they are sampled:
``tick()`` runs every 30 s in the background and the UI polling path does the
same work. A container recreate resets the kernel counters to zero — that is
detected (raw < last) and the new raw value is taken as the delta.

The sync engine imports this module, so this module must not import the sync
engine at module level — ``_live()`` does it lazily.
"""

import os
import time

from app.database import db_get_setting, db_set_setting

KEY_UPLOAD = "traffic_upload"
KEY_DOWNLOAD = "traffic_download"
KEY_SINCE = "traffic_since"
KEY_WIRE_UP = "traffic_wire_upload"
KEY_WIRE_DOWN = "traffic_wire_download"
KEY_WIRE_TX = "traffic_wire_tx_raw"
KEY_WIRE_RX = "traffic_wire_rx_raw"
KEY_API_IN = "traffic_api_in"
KEY_API_OUT = "traffic_api_out"
KEY_SENT_UP = "traffic_sent_upload"
KEY_SENT_DOWN = "traffic_sent_download"

# 网卡计数器比 HTTP 层多算了 TCP/IP 包头（40 B/段）和 TLS 记录头，扣界面
# 流量时要把这段补回来。理论值是 2.8%（MSS 1440），但在开了 TSO/GSO 的虚拟
# 网卡上分段由硬件做，实测只有 0.8~1.4%：飞牛上连下三次 app.js，payload
# 414,696 B，eth0 tx 只涨 418,170 B（1.008），总口径 421,470/415,583（1.014）。
# 取 1.01 是刻意偏小的：系数偏大时 sync 会被扣成 0，看着像"流量丢了"；
# 偏小只是每次打开页面残留几 KB，同步一旦跑起来就淹没了。
HTTP_WIRE_OVERHEAD = float(os.environ.get("BAUDUSYNC_HTTP_OVERHEAD", "1.01"))

# Where the kernel exposes per-interface byte counters. Overridable so the
# parsing can be exercised outside a container (macOS has no /proc).
NET_DEV_PATH = os.environ.get("BAUDUSYNC_NET_DEV", "/proc/net/dev")
# Optional: pin the accounting to one interface. Empty = every interface
# except loopback, which inside a bridge-network container is just eth0.
NET_IFACE = os.environ.get("BAUDUSYNC_NET_IFACE", "").strip()

# A sample older than this is not used for the rate calculation: if the UI
# stops polling for a while (tab hidden, app closed) the next read would
# otherwise divide the idle gap into the delta and report a fake average.
SAMPLE_WINDOW = 4.0
# Minimum spacing between two samples; below this the timing noise dominates.
MIN_DT = 0.2
# Persist at most this often while bytes keep flowing.
FLUSH_INTERVAL = 5.0


class TrafficStats:
    upload_total: int = 0
    download_total: int = 0
    # When the counters were last reset (unix ts, 0 = never).
    since: float = 0.0

    # Interface-level totals (what really left / entered the box).
    wire_upload_total: int = 0
    wire_download_total: int = 0
    # 本服务自己经手 HTTP 的收发量（界面轮询、页面加载、经 API 下载文件）。
    # 这部分也走网卡，但不是「同步」产生的，snapshot() 里会扣掉。
    api_in_total: int = 0
    api_out_total: int = 0
    # 实际推给网盘 / 从网盘拉取的字节数，按块累加。失败、重试、被放弃的
    # 上传都留在里面 —— 这正是「白传了多少」的来源。没有任务在跑时它
    # 完全不动（没有块就没有累加），所以不会像网卡口径那样被界面轮询带涨。
    sent_upload_total: int = 0
    sent_download_total: int = 0
    # Last raw reading of the kernel counters; None = no baseline yet.
    _last_tx: int | None = None
    _last_rx: int | None = None
    wire_available: bool = True

    _loaded: bool = False
    _dirty: bool = False
    _last_flush: float = 0.0
    # (time, live_upload, live_download) of the previous read
    _prev: tuple | None = None
    _speed_up: float = 0.0
    _speed_down: float = 0.0
    # In-flight bytes from transfers that do not go through the sync engine
    # (the standalone download manager). key -> bytes received so far.
    _live_extra: dict = {}

    # ---- persistence ----

    @classmethod
    async def load(cls):
        """Read the persisted counters; safe to call more than once."""
        if cls._loaded:
            return
        try:
            cls.upload_total = int(await db_get_setting(KEY_UPLOAD, "0") or 0)
            cls.download_total = int(await db_get_setting(KEY_DOWNLOAD, "0") or 0)
            cls.since = float(await db_get_setting(KEY_SINCE, "0") or 0)
            cls.wire_upload_total = int(
                await db_get_setting(KEY_WIRE_UP, "0") or 0)
            cls.wire_download_total = int(
                await db_get_setting(KEY_WIRE_DOWN, "0") or 0)
            cls.api_in_total = int(await db_get_setting(KEY_API_IN, "0") or 0)
            cls.api_out_total = int(await db_get_setting(KEY_API_OUT, "0") or 0)
            # 迁移：老库里没有这两个键。用「有效传输」做基线，免得升级后
            # 主数字从几十 GB 掉到 0，看着像数据丢了。
            sent_up = await db_get_setting(KEY_SENT_UP, "")
            sent_down = await db_get_setting(KEY_SENT_DOWN, "")
            cls.sent_upload_total = (
                int(sent_up) if sent_up else cls.upload_total)
            cls.sent_download_total = (
                int(sent_down) if sent_down else cls.download_total)
            raw_tx = await db_get_setting(KEY_WIRE_TX, "")
            raw_rx = await db_get_setting(KEY_WIRE_RX, "")
            # 空串表示这台机器还没建立过基线：第一次采样只记基线，
            # 不能把「容器启动以来」的历史流量算进本轮统计。
            if raw_tx and raw_rx:
                cls._last_tx, cls._last_rx = int(raw_tx), int(raw_rx)
        except (ValueError, TypeError):
            cls.upload_total = cls.download_total = 0
            cls.since = 0.0
            cls.wire_upload_total = cls.wire_download_total = 0
            cls.api_in_total = cls.api_out_total = 0
            cls.sent_upload_total = cls.sent_download_total = 0
            cls._last_tx = cls._last_rx = None
        cls._loaded = True

    @classmethod
    async def flush(cls):
        """Write the counters to the settings table (no-op when clean)."""
        if not cls._dirty:
            return
        try:
            await db_set_setting(KEY_UPLOAD, str(cls.upload_total))
            await db_set_setting(KEY_DOWNLOAD, str(cls.download_total))
            await db_set_setting(KEY_SINCE, str(cls.since))
            await db_set_setting(KEY_WIRE_UP, str(cls.wire_upload_total))
            await db_set_setting(KEY_WIRE_DOWN, str(cls.wire_download_total))
            await db_set_setting(KEY_API_IN, str(cls.api_in_total))
            await db_set_setting(KEY_API_OUT, str(cls.api_out_total))
            await db_set_setting(KEY_SENT_UP, str(cls.sent_upload_total))
            await db_set_setting(KEY_SENT_DOWN, str(cls.sent_download_total))
            # 基线没建立时不要写空串以外的值，否则重启后会被当成有效历史。
            if cls._last_tx is not None and cls._last_rx is not None:
                await db_set_setting(KEY_WIRE_TX, str(cls._last_tx))
                await db_set_setting(KEY_WIRE_RX, str(cls._last_rx))
            cls._dirty = False
            cls._last_flush = time.time()
        except Exception:  # noqa: BLE001 - accounting must never break a sync
            pass

    # ---- wire accounting (what really crossed the interface) ----

    @staticmethod
    def _read_net_dev() -> tuple[int, int] | None:
        """Sum (tx_bytes, rx_bytes) over the container's interfaces.

        Returns None when the counters cannot be read, in which case the UI
        falls back to the success-based numbers instead of showing zero.
        """
        try:
            with open(NET_DEV_PATH, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()
        except OSError:
            return None
        tx = rx = 0
        seen = False
        for line in lines[2:]:  # first two lines are the column headers
            name, _, rest = line.partition(":")
            name = name.strip()
            if not name or name == "lo":
                continue
            if NET_IFACE and name != NET_IFACE:
                continue
            fields = rest.split()
            if len(fields) < 9:
                continue
            try:
                rx += int(fields[0])
                tx += int(fields[8])
            except ValueError:
                return None
            seen = True
        return (tx, rx) if seen else None

    @classmethod
    def sample_wire(cls) -> None:
        """Fold the kernel's cumulative counters into our running totals."""
        reading = cls._read_net_dev()
        if reading is None:
            cls.wire_available = False
            return
        cls.wire_available = True
        tx, rx = reading

        if cls._last_tx is None or cls._last_rx is None:
            cls._last_tx, cls._last_rx = tx, rx
            cls._dirty = True
            return

        # raw < last means the namespace was recreated (container upgraded):
        # the counters restarted at zero, so everything they hold now is new.
        cls.wire_upload_total += tx if tx < cls._last_tx else tx - cls._last_tx
        cls.wire_download_total += rx if rx < cls._last_rx else rx - cls._last_rx
        cls._last_tx, cls._last_rx = tx, rx
        cls._dirty = True

    @classmethod
    async def tick(cls):
        """Background heartbeat: keeps the wire totals fresh without the UI."""
        cls.sample_wire()
        if cls._dirty and (time.time() - cls._last_flush) >= FLUSH_INTERVAL:
            await cls.flush()

    # ---- accounting ----

    @classmethod
    def add(cls, direction: str, size: int):
        """Count a completed transfer. Cheap and synchronous by design."""
        if size <= 0:
            return
        if direction == "upload":
            cls.upload_total += size
        else:
            cls.download_total += size
        if not cls.since:
            cls.since = time.time()
        cls._dirty = True

    @classmethod
    def add_api(cls, rx: int, tx: int):
        """记一笔本服务自己处理的 HTTP 流量（入站 rx / 出站 tx）。

        由 ``netacct.NetAcctMiddleware`` 在每个请求收尾时调用，纯内存累加。
        """
        if rx > 0:
            cls.api_in_total += rx
        if tx > 0:
            cls.api_out_total += tx
        if rx > 0 or tx > 0:
            cls._dirty = True

    @classmethod
    def add_sent(cls, direction: str, size: int):
        """记一笔「实际推给网盘的字节」，按块调用（64KB 粒度）。

        由 provider 的传输回调直接调用，所以必须是同步的：上传时每秒会
        被调几十上百次，不能有任何 IO。落库交给 ``flush()`` 定时批量做。

        重试不扣减 —— 失败那一轮发出去的字节是真花掉的，正是要统计的部分。
        """
        if size <= 0:
            return
        if direction == "upload":
            cls.sent_upload_total += size
        else:
            cls.sent_download_total += size
        if not cls.since:
            cls.since = time.time()
        cls._dirty = True

    @classmethod
    async def reset(cls) -> dict:
        cls.upload_total = 0
        cls.download_total = 0
        cls.sent_upload_total = 0
        cls.sent_download_total = 0
        cls.wire_upload_total = 0
        cls.wire_download_total = 0
        cls.api_in_total = 0
        cls.api_out_total = 0
        # 重新取基线：复位这一瞬间网卡上已有的累计值不能算进新一轮。
        reading = cls._read_net_dev()
        if reading is None:
            cls._last_tx = cls._last_rx = None
        else:
            cls._last_tx, cls._last_rx = reading
        cls.since = time.time()
        cls._prev = None
        cls._speed_up = cls._speed_down = 0.0
        cls._dirty = True
        await cls.flush()
        return await cls.snapshot()

    # ---- live speed ----

    @classmethod
    def set_live(cls, key: str, transferred: int):
        """Report in-flight bytes for a transfer outside the sync engine."""
        cls._live_extra[key] = max(0, transferred)

    @classmethod
    def clear_live(cls, key: str):
        cls._live_extra.pop(key, None)

    @classmethod
    def _live(cls) -> tuple[int, int]:
        from app.services.sync_engine import SyncEngine  # local: avoid a cycle
        try:
            upload, download = SyncEngine.live_transferred()
        except Exception:  # noqa: BLE001
            upload = download = 0
        return upload, download + sum(cls._live_extra.values())

    @classmethod
    def _update_speed(cls) -> None:
        live_up, live_down = cls._live()
        now = time.time()
        prev = cls._prev

        if prev is None:
            cls._prev = (now, live_up, live_down)
            cls._speed_up = cls._speed_down = 0.0
            return

        dt = now - prev[0]
        if dt < MIN_DT:
            return  # keep the last reading, the sample is too close
        if dt > SAMPLE_WINDOW:
            # Too long since the last read: the delta says nothing about the
            # current rate, so report idle and start a fresh sample.
            cls._prev = (now, live_up, live_down)
            cls._speed_up = cls._speed_down = 0.0
            return

        # A finished task drops out of the live set, so the delta can go
        # negative — never show a negative rate.
        cls._speed_up = max(0.0, (live_up - prev[1]) / dt)
        cls._speed_down = max(0.0, (live_down - prev[2]) / dt)
        cls._prev = (now, live_up, live_down)

    @classmethod
    async def snapshot(cls) -> dict:
        """Current totals + live speeds, suitable for the UI."""
        await cls.load()
        cls.sample_wire()
        cls._update_speed()

        if cls._dirty and (time.time() - cls._last_flush) >= FLUSH_INTERVAL:
            await cls.flush()

        # 网卡总量里混着「浏览器在刷界面」的字节，扣掉才是同步真正花的。
        # 应用计数器从进程启动就在累加，比网卡基线早一点点，所以扣减结果
        # 兜底不为负（同一秒内的时序错位最多差几百字节）。
        api_up_wire = int(cls.api_out_total * HTTP_WIRE_OVERHEAD)
        api_down_wire = int(cls.api_in_total * HTTP_WIRE_OVERHEAD)
        sync_upload = max(0, cls.wire_upload_total - api_up_wire)
        sync_download = max(0, cls.wire_download_total - api_down_wire)

        # 白传 = 实际发出去的 − 真正落到云端的。失败重试、被放弃的大文件、
        # PUT→POST 回退都只增加前者，所以差额就是白花的流量。
        sent_up = cls.sent_upload_total
        sent_down = cls.sent_download_total
        wasted_up = max(0, sent_up - cls.upload_total)
        wasted_down = max(0, sent_down - cls.download_total)

        return {
            "upload_total": cls.upload_total,
            "download_total": cls.download_total,
            "total": cls.upload_total + cls.download_total,
            # 实际发送（按块累加，含失败重试）。UI 主数字用它：
            # 没有任务时它完全不动，不会因为开页面/刷新而自己涨。
            "sent_upload_total": sent_up,
            "sent_download_total": sent_down,
            "sent_total": sent_up + sent_down,
            # 其中白传的部分
            "wasted_upload_total": wasted_up,
            "wasted_download_total": wasted_down,
            "wasted_total": wasted_up + wasted_down,
            # 网卡实际收发（含界面流量），留作对照
            "wire_upload_total": cls.wire_upload_total,
            "wire_download_total": cls.wire_download_total,
            "wire_total": cls.wire_upload_total + cls.wire_download_total,
            "wire_available": cls.wire_available,
            # 剔掉界面/API 之后的同步流量 —— 界面上的主数字
            "sync_upload_total": sync_upload,
            "sync_download_total": sync_download,
            "sync_total": sync_upload + sync_download,
            # 本服务自己经手的 HTTP 流量（对网卡口径的估计值）
            "api_total": api_up_wire + api_down_wire,
            "since": cls.since,
            "upload_speed": round(cls._speed_up, 1),
            "download_speed": round(cls._speed_down, 1),
            "speed": round(cls._speed_up + cls._speed_down, 1),
        }


traffic = TrafficStats()
