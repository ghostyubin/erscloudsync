"""BauduSync - Cloud sync application for NAS.

Mimics Synology CloudSync functionality with Baidu Netdisk and 115 Netdisk support.
Designed to run in Docker on x86 and ARM64 (RK3576) OpenWrt systems.
"""

import asyncio
import hashlib
import logging
import logging.handlers
import os
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from app.config import WEB_HOST, WEB_PORT, FRONTEND_DIR, LOCAL_SYNC_ROOT, LOG_DIR
from app.database import init_db
from app.services.netacct import NetAcctMiddleware
from app.services.scheduler import scheduler
from app.version import APP_VERSION
from app.api import connections, tasks, system, downloads, logs, records, decrypt

# Configure logging — console + rotating file in /config/log/
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
# Quiet down uvicorn's access log. The frontend polls /api/tasks, /api/logs,
# /api/system/info every 3s which would otherwise flood the log file with
# "200 OK" lines and make real issues hard to spot. We still log 4xx/5xx.
logging.getLogger("uvicorn.access").setLevel(logging.WARNING)
logger = logging.getLogger(__name__)


def _setup_file_logging():
    """Add a rotating file handler that writes to /config/log/baudusync.log."""
    log_dir = LOG_DIR
    log_dir.mkdir(parents=True, exist_ok=True)
    log_file = log_dir / "baudusync.log"

    root = logging.getLogger()
    for h in root.handlers:
        if isinstance(h, logging.handlers.RotatingFileHandler):
            try:
                if Path(h.baseFilename).resolve() == log_file.resolve():
                    return
            except Exception:
                pass

    handler = logging.handlers.RotatingFileHandler(
        str(log_file), maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
    )
    handler.setLevel(logging.INFO)
    handler.setFormatter(
        logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s")
    )
    root.addHandler(handler)


async def _traffic_ticker():
    """每 5 秒把累计值落库一次。

    「实际发送」是传输回调按 64KB 累加在内存里的，进程被 kill 时最多丢掉
    最后一次落库之后的量。5 秒在 10 GB/h 的速度下约等于 14 MB，占万分之
    一，比让用户等 30 秒落一次划算。网卡计数器的增量也顺便在这里并进去，
    没人开着网页时同样有效。
    """
    from app.services.traffic import traffic
    while True:
        try:
            await traffic.tick()
        except Exception:  # noqa: BLE001 - 计量坏了不能拖垮进程
            logger.debug("traffic tick failed", exc_info=True)
        await asyncio.sleep(5)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application startup and shutdown lifecycle."""
    # Setup file logging
    _setup_file_logging()

    # Startup
    logger.info("Initializing database...")
    await init_db()

    # 运行告警（百度限流、连接重置、重试退避…）以前只进容器日志，
    # 网页日志页看不到。必须在 init_db() 建表之后挂上 handler。
    try:
        from app.services.log_bridge import runtime_log_handler
        await runtime_log_handler.start()
    except Exception as e:  # noqa: BLE001 - 桥接坏了不能影响启动
        logger.warning(f"Could not start runtime log bridge: {e}")

    # Ensure sync root exists (skip if it's already a mount point)
    try:
        LOCAL_SYNC_ROOT.mkdir(parents=True, exist_ok=True)
    except OSError:
        logger.warning(f"Could not create sync root at {LOCAL_SYNC_ROOT} (may be a mount point)")

    logger.info("Starting scheduler...")
    await scheduler.start()

    # 同步完成通知：后台每 5 秒看一次，某个文件夹静默满设定秒数就推一条汇总。
    # start() 只是 create_task，不会阻塞启动。
    try:
        from app.services.notify import notifier
        await notifier.start()
    except Exception as e:  # noqa: BLE001 - 通知起不来不能影响同步
        logger.warning(f"Could not start notification service: {e}")

    # Cumulative traffic counters live in the settings table; load them before
    # the first dashboard poll so the numbers do not start at zero.
    try:
        from app.services.traffic import traffic
        await traffic.load()
    except Exception as e:  # noqa: BLE001 - never block startup on accounting
        logger.warning(f"Could not load traffic counters: {e}")

    # 真实流量（网卡收发）是按内核累计计数器的差值累加的，采样频率只影响
    # 多久落一次库，不影响准确性。这个心跳保证没人开着网页时也在走。
    traffic_task = asyncio.create_task(_traffic_ticker())

    logger.info(f"BauduSync ready at http://{WEB_HOST}:{WEB_PORT}")

    # 中转文件的残骸清理（加密中转 + 下载中转）：只在上次被 kill 时才会留下。
    # 放到后台跑，大目录树扫描不该拖慢启动。
    try:
        from app.config import DOWNLOAD_DIR, DOWNLOAD_TEMP_SUFFIX
        from app.services import crypto
        asyncio.create_task(asyncio.to_thread(
            crypto.cleanup_stale, [str(LOCAL_SYNC_ROOT), str(DOWNLOAD_DIR)],
            24 * 3600, (DOWNLOAD_TEMP_SUFFIX,)))
    except Exception as e:  # noqa: BLE001 - 清理失败不影响任何功能
        logger.warning(f"Could not schedule crypto temp cleanup: {e}")

    yield

    # Shutdown
    logger.info("Shutting down scheduler...")
    await scheduler.stop()
    traffic_task.cancel()
    try:
        await traffic_task
    except asyncio.CancelledError:
        pass
    except Exception:  # noqa: BLE001
        pass
    try:
        from app.services.notify import notifier
        await notifier.stop()
    except Exception:  # noqa: BLE001
        pass
    try:
        from app.services.traffic import traffic
        await traffic.flush()
    except Exception:  # noqa: BLE001
        pass
    # 收尾再 flush 一次，把 shutdown 期间产生的告警也落库
    try:
        from app.services.log_bridge import runtime_log_handler
        await runtime_log_handler.stop()
    except Exception:  # noqa: BLE001
        pass
    logger.info("BauduSync stopped.")


app = FastAPI(
    title="BauduSync",
    description="Cloud sync for NAS - Baidu Netdisk & 115 Netdisk",
    version=APP_VERSION,
    lifespan=lifespan,
)

# API routes
app.include_router(connections.router)
app.include_router(tasks.router)
app.include_router(system.router)
app.include_router(downloads.router)
app.include_router(logs.router)
app.include_router(records.router)
app.include_router(decrypt.router)

# 统计本服务自己处理的 HTTP 字节，供流量卡片把它从网卡口径里剔掉。
# 必须包在最外层（add_middleware 就是最外层），静态资源也要算进去。
app.add_middleware(NetAcctMiddleware)


class _VersionedStatic(StaticFiles):
    """静态资源带 ``?v=<APP_VERSION>`` 才允许长缓存。

    URL 里的版本号一变地址就变，所以缓存一整年不会拿到旧文件；不带版本的
    裸地址（有人直接访问 /static/js/app.js）仍然每次协商。
    """

    async def get_response(self, path, scope):
        response = await super().get_response(path, scope)
        if response.status_code == 200:
            versioned = b"v=" in (scope.get("query_string") or b"")
            response.headers["Cache-Control"] = (
                "public, max-age=31536000, immutable" if versioned else "no-cache"
            )
        return response


# Serve frontend
static_dir = FRONTEND_DIR / "static"
if static_dir.exists():
    app.mount("/static", _VersionedStatic(directory=str(static_dir)), name="static")


@app.get("/")
async def index(request: Request):
    """Serve the main HTML page.

    静态资源的 URL 带上了 ``APP_VERSION``：镜像一升级，CSS/JS 的地址就变，
    浏览器不用硬刷新也会去拿新的。以前改过布局但用户仍看到旧样式，多半是
    Safari/Chrome 把 style.css 缓存住了——这里既给资源加版本，也要求 HTML
    本身每次协商一遍。

    ETag 用页面内容的 hash：内容没变就回 304，省掉 60 KB 的下行。以前每次
    刷新都要把整页重传一遍，白白计入「真实流量」。
    """
    index_path = FRONTEND_DIR / "index.html"
    if not index_path.exists():
        return HTMLResponse("<h1>BauduSync</h1><p>Frontend not found.</p>")
    html = index_path.read_text(encoding="utf-8")
    for asset in ("/static/css/style.css", "/static/js/app.js"):
        html = html.replace(f'"{asset}"', f'"{asset}?v={APP_VERSION}"')

    etag = '"%s"' % hashlib.md5(html.encode("utf-8")).hexdigest()[:16]
    headers = {"Cache-Control": "no-cache", "ETag": etag}
    if request.headers.get("if-none-match") == etag:
        return Response(status_code=304, headers=headers)
    return HTMLResponse(html, headers=headers)


@app.get("/api")
async def api_root():
    return {
        "name": "BauduSync API",
        "version": APP_VERSION,
        "endpoints": [
            "/api/connections",
            "/api/tasks",
            "/api/system",
        ],
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "app.main:app",
        host=WEB_HOST,
        port=WEB_PORT,
        reload=False,
        log_level="warning",
    )
