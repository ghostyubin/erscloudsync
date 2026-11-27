"""本服务自己收发的 HTTP 字节数，用来把「界面流量」从网卡口径里剔掉。

网卡计数器（``/proc/net/dev``）分不清两件事：

* 同步引擎把文件推到百度网盘 —— 用户真正想知道的出口流量；
* 浏览器每隔一两秒拉一次 ``/api/tasks``、刷个页面重下 CSS/JS —— 用户
  自己点出来的流量。

以前两者混在一起，界面上表现就是「什么也没干、只是刷新了一下，流量又涨了」，
数字看着不可信。这里在 ASGI 层把本应用处理过的字节记下来，前端用
「网卡总量 − 应用流量」得到真正的同步流量。

**只统计 HTTP 语义层**（请求/状态行 + 头部 + 实体），TCP/IP 包头和 TLS
记录头在这层拿不到，所以扣减时会乘一个协议开销系数（见
``traffic.HTTP_WIRE_OVERHEAD``）。

用裸 ASGI 而不是 ``BaseHTTPMiddleware``：后者要求把整个响应体读进内存再
转发，下载几 GB 文件时会把进程撑爆。
"""

from app.services.traffic import traffic


# 回环访问不经过容器 eth0，网卡计数器里也没有它。要是也计入「界面流量」，
# 扣减就会过头，主数字反而变小 —— 健康检查、容器内自测都是这种流量。
_LOOPBACK_PREFIXES = ("127.",)


def _via_network(scope) -> bool:
    """这个请求是否真的从网卡进来/出去过。"""
    client = scope.get("client")
    if not client or not client[0]:
        # Unix socket 或未知来源：不进网卡，不能算
        return False
    host = client[0]
    return not (host == "::1" or host.startswith(_LOOPBACK_PREFIXES))


def _header_bytes(headers) -> int:
    """HTTP 头部线的长度：``name: value\r\n`` 每行多 4 字节。"""
    total = 0
    for key, value in headers or ():
        try:
            total += len(key) + len(value) + 4
        except TypeError:  # 万一有人传了非 bytes
            continue
    return total


class NetAcctMiddleware:
    """把每个 HTTP 请求的收发字节累加进 ``traffic``。"""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        # websocket / lifespan 不产生要计量的 HTTP 实体
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        # 回环流量网卡不计，这里也不能计（见 _via_network）
        if not _via_network(scope):
            return await self.app(scope, receive, send)

        # 入站：请求行 + 头部先算上，请求体在 receive 里补
        rx = _header_bytes(scope.get("headers")) + 18  # "GET /path HTTP/1.1\r\n"
        tx = 0

        async def _receive():
            nonlocal rx
            message = await receive()
            if message.get("type") == "http.request":
                rx += len(message.get("body") or b"")
            return message

        async def _send(message):
            nonlocal tx
            kind = message.get("type")
            if kind == "http.response.start":
                tx += 17 + _header_bytes(message.get("headers"))  # "HTTP/1.1 200 OK\r\n"
            elif kind == "http.response.body":
                tx += len(message.get("body") or b"")
            await send(message)

        try:
            await self.app(scope, _receive, _send)
        finally:
            # 客户端中途断开也要记已发出去的那部分
            traffic.add_api(rx, tx)
