"""客户端加密：文件在本地加密后才上传，云端只存密文。

**文件名和路径不变**，只有内容被加密。所以云端看到的仍是 ``/照片/2024/a.jpg``，
但用任何客户端打开都是乱码。这是刻意的——换成乱码名字之后，出问题没法排查，
也没法在网盘客户端里认出是哪个文件。

几个不显然但必须遵守的设计约束：

* **必须先落临时文件再上传**，不能流式加密边传。百度 ``precreate`` 要求每个
  4MB 分片的 md5、115 要求整文件 SHA1，两者都得先有一个完整的密文文件才能算
  出哈希。临时文件用 ``源文件 + .bsenc.part``，同目录（同一次写入，不跨盘），
  而且 ``.part`` 本来就在 ``DEFAULT_EXCLUDE_PATTERNS`` 里，扫描器不会把它当成
  新文件同步上去。
* **分块大小对齐百度分片（4MiB）**，密文分块边界和上传分块边界重合，以后想
  改成边加密边算 md5 时不用改文件格式。
* **加密文件自带魔数头**，下载时只读头就能判断要不要解密（魔数 + 版本 + 分块
  大小都要合法）。因为文件名不变，没法靠后缀区分明文和密文——「只加密新文件」
  意味着云端必然是混合的。
* **密码忘了就永远打不开**，没有找回途径。所以密码要经 scrypt 派生（不是直接
  当密钥用），数据库里只存 salt 和被包裹的任务密钥，明文密码不落库。
* **改密码只重包裹密钥**，不重传文件。salt / 新包裹必须在同一个事务里落地，
  否则崩溃会留下半新半旧、旧密码新密码都解不开的状态。

密钥层级：每个任务各自一套 ``密码 → scrypt(salt) → KEK → 包裹 → DEK → 文件块``。
密码设在任务上（和群晖 Cloud Sync 一样），不是全局一个——一个任务泄漏不影响
别的任务。为了让 NAS 无人值守，每个任务的 DEK 另有一份用本机密钥文件
（``/config/enc.key``，0600）封存的副本存在库里：备份数据库时如果没带上这个
文件，光有库是解不开的；反过来，不想要自动解锁就把这个文件移走。

**兼容**：早年是「一个全局密码 + 每任务 DEK」，老库里的任务没有 ``enc_salt``，
代码里按 legacy 分支继续解；用户在任务里重设一次密码就地迁到任务级，文件不用
重传（密文头里存的是当时的 salt，照样能解）。
"""

from __future__ import annotations

import asyncio
import base64
import logging
import os
import secrets
import struct
import time
from typing import Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from app import database as db
from app.config import DATA_DIR
from app.version import APP_VERSION

logger = logging.getLogger(__name__)

MAGIC = b"BSENC"
VERSION = 2
MIN_VERSION = 1
# <magic 5s><ver B><flags B><key_id B><chunk I><nonce prefix 8s><plain size Q><保留 20s>
HEADER = struct.Struct("<5sBBBI8sQ20s")
HEADER_SIZE = HEADER.size  # 48
CHUNK_SIZE = 4 * 1024 * 1024
TAG_SIZE = 16
KEY_SIZE = 32
MAX_CHUNK = 64 * 1024 * 1024

# 文件头后面可选的一段「钥匙牌」，见 build_key_block() 的说明。
FLAG_KEYBLOCK = 0x02
# <task id I><salt 16s><wrapped len H>
KEYBLOCK = struct.Struct("<I16sH")
KEYBLOCK_HEAD = 2
KEYBLOCK_SIZE = KEYBLOCK_HEAD + KEYBLOCK.size + 12 + KEY_SIZE + TAG_SIZE  # 84

# 中转文件后缀都以 .part 结尾，扫描器会忽略它们
SUFFIX_CIPHER = ".bsenc.part"
SUFFIX_PLAIN = ".bsenc.dec.part"

SALT_KEY = "crypto_salt"
VERIFIER_KEY = "crypto_verifier"
SEALED_KEY = "crypto_sealed_kek"
VERIFY_PLAIN = b"bsenc-verify-v1"
KEYFILE = DATA_DIR / "enc.key"

# scrypt 参数：约 32MB 内存、单次 0.1s 左右。NAS 上只在启动/解锁时跑一次，
# 每次同步不需要重新派生。
SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1

MIN_PASSWORD = 8


class CryptoError(Exception):
    """加密相关的可预期错误，消息直接给用户看。"""


class KeyLocked(CryptoError):
    """还没解锁（没设过密码，或者 enc.key 和数据库对不上）。"""


class NotEncrypted(CryptoError):
    """这个文件不是我们加密的。"""


class DecryptError(CryptoError):
    """能认出是加密文件，但解不开（密钥不对或内容被改过）。"""


# --------------------------------------------------------------------------
# 文件格式
# --------------------------------------------------------------------------
def encrypted_size(plain_size: int, key_block: bool = True) -> int:
    """密文大小 = 头 +（钥匙牌）+ 明文 + 每块 16 字节认证标签。

    空文件也会写一个「0 长度明文」的标签，所以空文件也有一块。那个标签
    唯一的用处是拿头当 AAD 认证一遍——否则空文件的头谁都能改，而不被察觉。
    """
    blocks = max(1, (plain_size + CHUNK_SIZE - 1) // CHUNK_SIZE)
    extra = KEYBLOCK_SIZE if key_block else 0
    return HEADER_SIZE + extra + plain_size + TAG_SIZE * blocks


def build_key_block(task_id: int, salt: bytes, wrapped: str) -> bytes:
    """拼出文件头后面那段「钥匙牌」：任务号 + salt + 被 KEK 包裹的任务密钥。

    放这一段的唯一目的，是让**只凭密码**就能解密——和 Synology 的
    Cloud Sync Decryption Tool 一样，不需要数据库、也不需要私钥文件。
    密码 → scrypt(salt) → KEK → 解开这里的 wrapped → 任务密钥 → 解文件。

    代价必须说清楚：云端密文里因此带了一份「可以离线验证密码猜想」的样本。
    每猜一次都要跑一遍 scrypt（32MB / 0.1 秒级），强密码下不构成实际威胁，
    但这确实比「云端什么都不给」弱一档。**这个代价是固定的，没有开关**：
    去掉它跨机器解密就不成立，密码本身要够强。
    """
    raw = _unb64(wrapped)
    body = KEYBLOCK.pack(task_id, salt, len(raw)) + raw
    return struct.pack("<H", len(body)) + body


def _parse_key_block(fh) -> Optional[dict]:
    head = fh.read(KEYBLOCK_HEAD)
    if len(head) != KEYBLOCK_HEAD:
        return None
    (blen,) = struct.unpack("<H", head)
    if blen < KEYBLOCK.size or blen > 4096:
        return None
    body = fh.read(blen)
    if len(body) != blen:
        return None
    task_id, salt, wlen = KEYBLOCK.unpack(body[:KEYBLOCK.size])
    if KEYBLOCK.size + wlen != blen:
        return None
    return {"task_id": task_id, "salt": salt,
            "wrapped": _b64(body[KEYBLOCK.size:]), "raw": head + body}


def is_encrypted(path: str) -> bool:
    """判断这个文件是不是我们加密的。

    不能只看魔数——文件名不变意味着云端是明文密文混合的，而一个恰好以
    ``BSENC`` 开头的普通文件（二进制格式碰巧撞上，或者用户自己压了个包）
    会被误判成密文，然后解密失败、下载失败。所以魔数之外还要求版本号和
    分块大小都落在合法区间，长度至少够一个空文件的密文。
    """
    try:
        if os.path.getsize(path) < HEADER_SIZE + TAG_SIZE:
            return False
    except OSError:
        return False
    header = read_header(path)
    if not header or not (MIN_VERSION <= header["version"] <= VERSION):
        return False
    chunk = header["chunk_size"]
    return 0 < chunk <= MAX_CHUNK


def read_header(path: str) -> Optional[dict]:
    """读头（含可选的钥匙牌）。返回的 aad / data_offset 解密时要用。"""
    try:
        with open(path, "rb") as fh:
            raw = fh.read(HEADER_SIZE)
            if len(raw) != HEADER_SIZE:
                return None
            magic, version, flags, key_id, chunk, prefix, plain_size, _ = \
                HEADER.unpack(raw)
            if magic != MAGIC or version > VERSION:
                return None
            block = None
            aad = raw
            offset = HEADER_SIZE
            if (flags & FLAG_KEYBLOCK) and version >= 2:
                block = _parse_key_block(fh)
                if not block:
                    return None
                aad = raw + block["raw"]
                offset = HEADER_SIZE + len(block["raw"])
    except OSError:
        return None
    return {"version": version, "flags": flags, "key_id": key_id,
            "chunk_size": chunk, "nonce_prefix": prefix,
            "plain_size": plain_size, "raw": raw,
            "block": block, "aad": aad, "data_offset": offset}


def dek_from_block(block: dict, password: str) -> bytes:
    """用密码解开文件头里的「钥匙牌」，拿到这个文件的数据密钥。

    这是「只凭密码解密」的唯一支点：密码 → scrypt(salt) → KEK → 解开包裹的
    DEK。整个过程不需要数据库、不需要本机配置，所以任何一台部署了本程序的
    机器都能解别人的密文——这也是「解密」页面的工作原理。

    失败一律抛 ``DecryptError``：密码不对和文件被改过在这里是同一件事，
    AES-GCM 的认证标签分不出来，也不该分。
    """
    kek = _derive((password or "").strip(), block["salt"])
    return _unwrap(kek, block["wrapped"], block["task_id"])


def encrypt_file(src: str, dst: str, key: bytes, key_block: bytes = b"") -> int:
    """把 src 加密写到 dst，返回密文字节数。

    阻塞调用（纯磁盘 + CPU），调用方用 ``asyncio.to_thread`` 包起来。

    按 ``plain_size`` 精确读，不用「读到 EOF 为止」：实时同步可能正好在这
    几秒里往源文件追加内容，多读的部分会被加密进密文，但头里记的还是旧
    长度，解密时就只解前 ``plain_size`` 字节、后面的块被静默丢弃——不报错、
    也没人发现。宁可这里报错重试。
    """
    plain_size = os.path.getsize(src)
    prefix = secrets.token_bytes(8)
    flags = FLAG_KEYBLOCK if key_block else 0
    header = HEADER.pack(MAGIC, VERSION, flags, 1, CHUNK_SIZE, prefix,
                         plain_size, b"\x00" * 20)
    # 钥匙牌也进 AAD：它是承重的（里面有 salt 和包裹的密钥），不能让人改。
    aad = header + key_block
    aead = AESGCM(key)
    written = HEADER_SIZE + len(key_block)
    index = 0
    remaining = plain_size
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        fout.write(aad)
        while remaining > 0:
            want = min(CHUNK_SIZE, remaining)
            data = fin.read(want)
            if len(data) != want:
                raise CryptoError("源文件在加密过程中被截断，请等它写完再同步")
            # IV = 文件级随机前缀 + 块序号，所以每块不用单独存 nonce，
            # 同一文件内也不会重复（同密钥下 IV 复用会直接毁掉 GCM）。
            blob = aead.encrypt(prefix + index.to_bytes(4, "big"), data, aad)
            fout.write(blob)
            written += len(blob)
            index += 1
            remaining -= len(data)
        if plain_size == 0:
            # 空也要一个标签，把头绑上去（否则空文件的头完全不受保护）
            blob = aead.encrypt(prefix + (0).to_bytes(4, "big"), b"", aad)
            fout.write(blob)
            written += len(blob)
    expected = encrypted_size(plain_size, bool(key_block))
    if written != expected:
        raise CryptoError(f"密文长度异常（{written} != {expected}），源文件在加密时被改过")
    return written



def decrypt_file(src: str, dst: str, key: bytes) -> int:
    """把 src 解密写到 dst，返回明文字节数。"""
    header = read_header(src)
    if not header:
        raise NotEncrypted("不是加密文件")
    if not (MIN_VERSION <= header["version"] <= VERSION):
        raise CryptoError(f"不支持的加密版本 {header['version']}")
    chunk = header["chunk_size"]
    if chunk <= 0 or chunk > MAX_CHUNK:
        raise CryptoError("加密文件头里的分块大小异常")
    plain_size = header["plain_size"]
    prefix = header["nonce_prefix"]
    raw = header["aad"]          # 头 + 钥匙牌，两者都参与认证
    aead = AESGCM(key)
    done = 0
    with open(src, "rb") as fin, open(dst, "wb") as fout:
        fin.seek(header["data_offset"])
        # 空文件这里也要走一遍：blocks 至少为 1，take 为 0，只校验那个标签。
        blocks = max(1, (plain_size + chunk - 1) // chunk)
        for index in range(blocks):
            take = min(chunk, plain_size - done)
            blob = fin.read(take + TAG_SIZE)
            if len(blob) != take + TAG_SIZE:
                raise DecryptError("文件被截断，密文长度不足")
            try:
                fout.write(aead.decrypt(prefix + index.to_bytes(4, "big"),
                                        blob, raw))
            except InvalidTag:
                raise DecryptError("解密校验失败：密钥不对，或者文件被改过")
            done += take
        # 头里写的长度之外的字节一律不认：追加数据不该被无声忽略。
        if fin.read(1):
            raise DecryptError("密文尾部有多余数据，文件可能被篡改")
    return plain_size


def verify_key(src: str, key: bytes) -> bool:
    """这把密钥能不能解开这个文件？只试第一块，不写盘。

    解密页接受「导出的密钥文件」时用它做前置校验：对不上就当场报错，而不是
    让用户等到跑完几十个文件才发现整批都失败（那种失败很难看出是密钥给错了
    还是文件坏了）。

    只认 BSENC。群晖格式没有「一把 DEK」的概念——它的钥匙是从密码推出来的，
    不由这里校验。
    """
    header = read_header(src)
    if not header:
        return False
    chunk = header["chunk_size"]
    take = min(chunk, header["plain_size"])
    try:
        with open(src, "rb") as fin:
            fin.seek(header["data_offset"])
            blob = fin.read(take + TAG_SIZE)
        # 空文件也有一个标签（take=0），所以这里不必特判。
        AESGCM(key).decrypt(header["nonce_prefix"] + (0).to_bytes(4, "big"),
                            blob, header["aad"])
        return True
    except (InvalidTag, OSError, ValueError):
        return False


# --------------------------------------------------------------------------
# 密钥
# --------------------------------------------------------------------------
def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def _unb64(text: str) -> bytes:
    try:
        return base64.b64decode(text)
    except Exception as exc:  # noqa: BLE001
        raise CryptoError("密钥数据损坏") from exc


def _derive(password: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=KEY_SIZE, n=SCRYPT_N, r=SCRYPT_R,
                  p=SCRYPT_P).derive(password.encode("utf-8"))


def _wrap(kek: bytes, dek: bytes, task_id: int) -> str:
    """用 KEK 包裹任务的 DEK。AAD 绑任务号，防止把一个任务的密钥挪到另一个。"""
    nonce = secrets.token_bytes(12)
    blob = AESGCM(kek).encrypt(nonce, dek, f"task:{task_id}".encode())
    return _b64(nonce + blob)


def _unwrap(kek: bytes, packed: str, task_id: int) -> bytes:
    blob = _unb64(packed)
    if len(blob) < 13:
        raise CryptoError("任务密钥数据损坏")
    try:
        return AESGCM(kek).decrypt(blob[:12], blob[12:],
                                   f"task:{task_id}".encode())
    except InvalidTag:
        raise DecryptError("这个任务的密钥解不开（可能换过密码但没重包裹）")


class Keyring:
    """每个任务一把密码、一把数据密钥；解出来的 DEK 缓存在内存里。

    密钥层级（单任务内）::

        任务密码 --scrypt(任务 salt)--> KEK --包裹--> DEK --加密每个文件块

    ``tasks.enc_salt`` 是这个任务密码的盐，``tasks.enc_wrapped`` 是被 KEK
    包裹的 DEK。文件头的钥匙牌里放的也是这两样，所以**只要记得密码，在哪台
    机器上都能解密**，不依赖这套数据库。

    ``tasks.enc_sealed`` 是同一把 DEK 用本机 ``/config/enc.key`` 封存的副本：
    NAS 重启后不用有人守着输密码，同步能自己跑起来。把那文件移走就等于关掉
    自动解锁，代价是每次重启都要到任务里重新输一次。

    老库（``enc_salt`` 为空但有 ``enc_wrapped``）是「全局密码」时代建的：
    那时所有任务共用一把 KEK。那批任务继续按老路子解，用户可以在任务里重新
    设一次密码，就地迁到任务级——文件不用重传，密文头里存的是当时的 salt。
    """

    def __init__(self) -> None:
        self._deks: dict[int, bytes] = {}
        self._blocks: dict[int, bytes] = {}
        # 「仅下载」任务的源密码：不落内存明文表也行，但每个文件都解一次
        # enc.key 太浪费。这里只缓存解出来的明文，进程退出即消失。
        self._remote_passwords: dict[int, str] = {}
        self._legacy_kek_cache: Optional[bytes] = None
        # 并发上传时多个文件同时进来要密钥。不串行化的话每个协程都会生成
        # 一把不同的 DEK 并写库，后写的覆盖先写的——先写那批文件就永远
        # 解不开了（实测并发 3 时会随机坏一个文件）。
        self._lock = asyncio.Lock()

    # ---- 本机密钥文件 / 封存 ----
    def _read_keyfile(self, create: bool = False) -> Optional[bytes]:
        try:
            data = KEYFILE.read_bytes()
            if len(data) == KEY_SIZE:
                return data
        except FileNotFoundError:
            pass
        except OSError as exc:
            logger.warning("读不到密钥文件 %s: %s", KEYFILE, exc)
            return None
        if not create:
            return None
        data = secrets.token_bytes(KEY_SIZE)
        KEYFILE.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(KEYFILE), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        logger.info("已生成密钥文件 %s（备份数据库时记得一起备份）", KEYFILE)
        return data

    def _seal_dek(self, dek: bytes) -> str:
        """把 DEK 用本机 enc.key 封一份，供重启后自动解锁。"""
        fk = self._read_keyfile(create=True)
        if not fk:
            return ""
        nonce = secrets.token_bytes(12)
        return _b64(nonce + AESGCM(fk).encrypt(nonce, dek, b"bsenc-dek"))

    def _open_sealed(self, sealed: str) -> Optional[bytes]:
        if not sealed:
            return None
        fk = self._read_keyfile()
        if not fk:
            return None
        try:
            blob = _unb64(sealed)
            return AESGCM(fk).decrypt(blob[:12], blob[12:], b"bsenc-dek")
        except (InvalidTag, CryptoError):
            return None

    def _seal_text(self, text: str) -> str:
        """用本机 enc.key 封一段文本（「仅下载」任务的源密码）。

        和封 DEK 一样的保护级别：库文件单独泄漏解不开，要连 enc.key 一起拿走。
        密码本身仍然不落库——放到文件里的是密文。
        """
        fk = self._read_keyfile(create=True)
        if not fk or not text:
            return ""
        nonce = secrets.token_bytes(12)
        return _b64(nonce + AESGCM(fk).encrypt(nonce, text.encode(), b"bsenc-pw"))

    def _open_text(self, sealed: str) -> Optional[str]:
        if not sealed:
            return None
        fk = self._read_keyfile()
        if not fk:
            return None
        try:
            blob = _unb64(sealed)
            return AESGCM(fk).decrypt(blob[:12], blob[12:], b"bsenc-pw").decode()
        except (InvalidTag, CryptoError, UnicodeDecodeError):
            return None

    async def _global_salt(self) -> str:
        """legacy 时代的全局 salt；老任务、老密文都还认它。"""
        return await db.db_get_setting(SALT_KEY, "")

    async def _legacy_kek(self) -> bytes:
        if self._legacy_kek_cache:
            return self._legacy_kek_cache
        sealed = await db.db_get_setting(SEALED_KEY, "")
        if not sealed:
            raise KeyLocked("本机没有可用的自动解锁密钥，请到任务里输入密码解锁")
        fk = self._read_keyfile()
        if not fk:
            raise KeyLocked(f"密钥文件 {KEYFILE.name} 不见了，请到任务里重新输入密码解锁")
        blob = _unb64(sealed)
        try:
            self._legacy_kek_cache = AESGCM(fk).decrypt(
                blob[:12], blob[12:], b"bsenc-kek")
        except InvalidTag:
            raise KeyLocked("密钥文件与数据库不匹配，请到任务里重新输入密码解锁")
        return self._legacy_kek_cache

    @staticmethod
    def _salt_of(task: dict, global_salt: str) -> str:
        return (task.get("enc_salt") or "").strip() or global_salt

    async def _unwrap_with_password(self, task: dict, password: str,
                                    global_salt: str = "") -> bytes:
        """任务密码 + 该任务（或 legacy 全局）的 salt → DEK。"""
        packed = (task.get("enc_wrapped") or "").strip()
        if not packed:
            raise CryptoError("这个任务还没有加密密钥")
        password = (password or "").strip()
        if not password:
            raise CryptoError("请输入加密密码")
        if not global_salt:
            global_salt = await self._global_salt()
        salt_b64 = self._salt_of(task, global_salt)
        if not salt_b64:
            raise CryptoError("这个任务缺少密钥参数，无法校验密码")
        kek = await asyncio.to_thread(_derive, password, _unb64(salt_b64))
        try:
            return _unwrap(kek, packed, int(task["id"]))
        except DecryptError:
            raise CryptoError("密码不正确")

    # ---- 生命周期 ----
    async def setup_task(self, task_id: int, password: str,
                         old_password: str = "") -> dict:
        """给任务设置或更改加密密码。

        第一次设置会生成这把 DEK；改密码只重包裹**同一把** DEK，文件不用
        重传。如果任务已有 wrapped 但本机打不开（enc.key 丢了、换过机器），
        必须给 ``old_password``——直接生成新 DEK 会让这个任务之前加密的文件
        永久解不开。
        """
        password = (password or "").strip()
        if len(password) < MIN_PASSWORD:
            raise CryptoError(f"密码至少 {MIN_PASSWORD} 位")
        async with self._lock:
            task = await db.db_get_task(task_id)
            if not task:
                raise CryptoError("任务不存在")
            global_salt = await self._global_salt()
            packed = (task.get("enc_wrapped") or "").strip()
            dek = (self._deks.get(task_id)
                   or self._open_sealed(task.get("enc_sealed") or ""))
            if dek is None and packed:
                # 先试原密码，再试这次给的密码：enc.key 丢了的时候用户其实
                # 是在"输原密码解锁"，他填的旧密码就在这里；真改密码时通常
                # 也两个都填。两个都不对才报错——直接生成新 DEK 会让这个
                # 任务之前加密的文件永久解不开。
                for candidate in (old_password, password):
                    if not (candidate or "").strip():
                        continue
                    try:
                        dek = await self._unwrap_with_password(
                            task, candidate, global_salt)
                        break
                    except CryptoError:
                        continue
                if dek is None:
                    if (task.get("enc_salt") or "").strip():
                        raise CryptoError(
                            "这个任务已有的密钥在这台机器上解不开（enc.key 丢了或换过机器）。"
                            "请填写原密码；直接换新密码会让之前加密的文件再也解不开")
                    # legacy 任务：KEK 还封在库里，能用老路子解出来
                    kek = await self._legacy_kek()
                    dek = _unwrap(kek, packed, task_id)
            if dek is None:
                dek = secrets.token_bytes(KEY_SIZE)
                logger.info("任务 %s 已生成新的数据密钥", task_id)

            salt = secrets.token_bytes(16)
            kek = await asyncio.to_thread(_derive, password, salt)
            await db.db_update_task(
                task_id,
                enc_salt=_b64(salt),
                enc_wrapped=_wrap(kek, dek, task_id),
                enc_sealed=self._seal_dek(dek),
                enc_key_id=1)
            self._deks[task_id] = dek
            self._blocks.pop(task_id, None)
            return {"ok": True, "message": "加密密码已设置"}

    async def unlock_task(self, task_id: int, password: str) -> dict:
        """用密码解锁一个任务，并把这次解锁变成「自动解锁」。

        legacy 任务在这里顺手迁到任务级：它的 salt 就是全局那把，填进
        ``enc_salt`` 之后文件头里的钥匙牌不用变，老密文照旧能解。
        """
        async with self._lock:
            task = await db.db_get_task(task_id)
            if not task:
                raise CryptoError("任务不存在")
            global_salt = await self._global_salt()
            dek = await self._unwrap_with_password(task, password, global_salt)
            self._deks[task_id] = dek
            self._blocks.pop(task_id, None)
            updates = {"enc_key_id": 1}
            salt_b64 = self._salt_of(task, global_salt)
            if salt_b64 and (task.get("enc_salt") or "").strip() != salt_b64:
                updates["enc_salt"] = salt_b64
            sealed = self._seal_dek(dek)
            if sealed:
                updates["enc_sealed"] = sealed
            await db.db_update_task(task_id, **updates)
            return {"ok": True, "message": "已解锁"}

    async def verify_task_password(self, task_id: int, password: str) -> bool:
        task = await db.db_get_task(task_id)
        if not task:
            return False
        try:
            await self._unwrap_with_password(task, password)
            return True
        except CryptoError:
            return False

    # ---- 「仅下载」任务的源凭据 ----
    #
    # 这类任务不上传，它的密码是**加密这批文件的源任务**的。本机拿不到源任务的
    # salt 和包裹，所以不能像上传任务那样派生 KEK 直接算——只能等真正下载到
    # 一个密文，读文件头里的钥匙牌，用密码当场解开（见 dek_from_block）。
    # 为了重启后还能继续，密码用 enc.key 封一份存进 enc_secret。
    async def set_remote_password(self, task_id: int, password: str) -> None:
        password = (password or "").strip()
        if len(password) < MIN_PASSWORD:
            raise CryptoError(f"密码至少 {MIN_PASSWORD} 位")
        sealed = await asyncio.to_thread(self._seal_text, password)
        if not sealed:
            raise CryptoError(f"读不到本机密钥文件 {KEYFILE.name}，无法保存密码")
        await db.db_update_task(task_id, enc_secret=sealed)
        self._remote_passwords[int(task_id)] = password

    async def remote_password(self, task: dict) -> Optional[str]:
        task_id = int(task["id"])
        cached = self._remote_passwords.get(task_id)
        if cached:
            return cached
        sealed = (task.get("enc_secret") or "").strip()
        if not sealed:
            fresh = await db.db_get_task(task_id)
            sealed = ((fresh or {}).get("enc_secret") or "").strip()
        if not sealed:
            return None
        password = await asyncio.to_thread(self._open_text, sealed)
        if password:
            self._remote_passwords[task_id] = password
        return password

    async def import_taskkey(self, task_id: int, data: dict) -> dict:
        """导入 ``baudusync-task-N-key.json``，把里面的 DEK 认成这个任务的。

        用于「在另一台机器上接管一个加密任务的下载」：不需要知道密码，也就
        不需要文件头里的钥匙牌。密钥用本机 enc.key 封一份存库，重启后照旧。
        """
        if not isinstance(data, dict):
            raise CryptoError("密钥文件内容不是 JSON 对象")
        fmt = str(data.get("format") or "").strip()
        if fmt != "bsenc-taskkey":
            raise CryptoError(
                "这不是任务密钥文件；要的是任务里导出的 baudusync-task-N-key.json")
        try:
            dek = _unb64(str(data["dek"]))
        except (KeyError, TypeError, ValueError) as exc:
            raise CryptoError(f"密钥文件内容不完整（{exc}）") from exc
        if len(dek) != KEY_SIZE:
            raise CryptoError(f"密钥长度不对（{len(dek)} 字节），文件可能被改过")
        sealed = await asyncio.to_thread(self._seal_dek, dek)
        if not sealed:
            raise CryptoError(f"读不到本机密钥文件 {KEYFILE.name}，无法保存密钥")
        await db.db_update_task(task_id, enc_enabled=1, enc_sealed=sealed,
                                enc_key_id=1)
        async with self._lock:
            self._deks[int(task_id)] = dek
            self._blocks.pop(int(task_id), None)
        logger.info("任务 %s 已导入密钥文件（源任务 %s）",
                    task_id, data.get("task_id") or "?")
        return {"ok": True, "message": "密钥文件已导入"}

    async def adopt_dek(self, task: dict, dek: bytes) -> None:
        """把从文件头解出来的 DEK 认成这个任务的密钥。

        仅下载任务本来没有自己的密钥。第一次解成功一个文件之后存下来，后面
        每个文件不用再跑一遍 scrypt（32MB / 0.1s），重启也能自动解锁。
        """
        task_id = int(task["id"])
        if self._deks.get(task_id) == dek:
            return
        sealed = await asyncio.to_thread(self._seal_dek, dek)
        updates: dict = {"enc_key_id": 1}
        if sealed:
            updates["enc_sealed"] = sealed
        await db.db_update_task(task_id, **updates)
        async with self._lock:
            self._deks[task_id] = dek
            self._blocks.pop(task_id, None)

    # ---- 状态 ----
    async def task_status(self, task: dict) -> dict:
        task_id = int(task["id"])
        fresh = await db.db_get_task(task_id) or task
        salt_b64 = (fresh.get("enc_salt") or "").strip()
        packed = (fresh.get("enc_wrapped") or "").strip()
        legacy = not salt_b64 and bool(packed)
        has_keyfile = self._read_keyfile() is not None
        if legacy:
            # 老任务靠全局那把封存副本自动解锁，不在任务行里
            auto = has_keyfile and bool(await db.db_get_setting(SEALED_KEY, ""))
        else:
            auto = has_keyfile and bool((fresh.get("enc_sealed") or "").strip())
        return {
            "enabled": bool(int(fresh.get("enc_enabled") or 0)),
            "has_password": bool(packed),
            "legacy": legacy,
            "auto_unlock": auto,
            "unlocked": task_id in self._deks,
            # 「仅下载」任务：有没有可比对的源密码 / 导入的密钥文件
            "has_remote_password": bool((fresh.get("enc_secret") or "").strip()),
            "download_mode": (fresh.get("sync_mode") or "") == "download_only",
        }

    async def status(self) -> dict:
        """全局概览（只给设置页展示，不再承载密钥）。"""
        try:
            tasks = await db.db_list_tasks()
        except Exception:  # noqa: BLE001 - 状态展示不该失败
            tasks = []
        enc = [t for t in tasks if int(t.get("enc_enabled") or 0)]
        return {
            "tasks": len(enc),
            "task_names": [t.get("name") or "" for t in enc[:5]],
            "legacy": sum(1 for t in enc
                          if not (t.get("enc_salt") or "").strip()
                          and (t.get("enc_wrapped") or "").strip()),
        }

    # ---- 取密钥 ----
    async def dek_for_task(self, task: dict) -> bytes:
        """取任务的数据密钥：先本机缓存，再 enc.key 封存，最后 legacy 全局。"""
        task_id = int(task["id"])
        cached = self._deks.get(task_id)
        if cached:
            return cached
        async with self._lock:
            cached = self._deks.get(task_id)
            if cached:
                return cached
            fresh = await db.db_get_task(task_id) or task
            name = fresh.get("name") or task_id
            dek = self._open_sealed((fresh.get("enc_sealed") or "").strip())
            if dek is None:
                packed = (fresh.get("enc_wrapped") or "").strip()
                if not packed:
                    raise KeyLocked(f"任务「{name}」还没设置加密密码")
                if (fresh.get("enc_salt") or "").strip():
                    raise KeyLocked(
                        f"任务「{name}」的密钥在本机解不开，请到任务里输入密码解锁")
                kek = await self._legacy_kek()
                dek = _unwrap(kek, packed, task_id)
            self._deks[task_id] = dek
            self._blocks.pop(task_id, None)
            return dek

    async def block_for(self, task: dict) -> Optional[bytes]:
        """拼出写进文件头的「钥匙牌」，让只凭密码也能解密。

        这里**恒定**附带，没有开关：去掉它跨机器解密就不成立，省下的那
        84 字节毫无意义。

        返回 None 只在两种情况下发生：任务还没有包裹好的密钥，或者还没设过
        密码（没有 salt），此时本来就无从拼装。
        """
        task_id = int(task["id"])
        cached = self._blocks.get(task_id)
        if cached:
            return cached
        async with self._lock:
            cached = self._blocks.get(task_id)
            if cached:
                return cached
            fresh = await db.db_get_task(task_id) or task
            packed = (fresh.get("enc_wrapped") or "").strip()
            salt_b64 = (fresh.get("enc_salt") or "").strip() or await self._global_salt()
            if not packed or not salt_b64:
                return None
            block = build_key_block(task_id, _unb64(salt_b64), packed)
            self._blocks[task_id] = block
            return block

    def task_keyfile(self, task: dict, dek: bytes) -> dict:
        """一个任务的「密钥文件」内容，交给用户离线保管。

        拿到它就不需要密码、不需要数据库，能解开这个任务上传过的所有文件。
        和群晖 Cloud Sync 导出的 key 是一个定位。
        """
        return {
            "format": "bsenc-taskkey",
            "version": 1,
            "task_id": int(task["id"]),
            "task_name": task.get("name") or "",
            "key_id": 1,
            "dek": _b64(dek),
            "created_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "app_version": APP_VERSION,
            "note": "这个文件等于该任务全部云端文件的解密权，和密码同等重要。"
                    "请离线保存；忘了密码时它是唯一的出路。",
        }

    def forget_task(self, task_id: int) -> None:
        self._deks.pop(int(task_id), None)
        self._blocks.pop(int(task_id), None)
        self._remote_passwords.pop(int(task_id), None)

    def forget_blocks(self) -> None:
        """设置改了之后让钥匙牌缓存失效（不用重新派生 KEK）。"""
        self._blocks.clear()


keyring = Keyring()


# --------------------------------------------------------------------------
# 给同步引擎用的高层接口
# --------------------------------------------------------------------------
async def task_key(task: dict) -> Optional[bytes]:
    """任务开了加密就返回它的 DEK，否则 None。"""
    if not int(task.get("enc_enabled") or 0):
        return None
    return await keyring.dek_for_task(task)


async def download_keys(task: Optional[dict] = None) -> list[bytes]:
    """下载时可能用到的密钥，按可能性排序。

    文件名不变，所以「这个文件是哪个任务加密的」只能靠试。自己的任务排第一，
    其它任务的密钥兜底——两个任务指向同一个云端目录时不会解不开。

    自己的任务「有密钥但本机打不开」才报错（那是 enc.key 丢了，得让用户来处理）。
    只有一把源密码、或者刚导入密钥文件还没封存好的下载任务，这里返回空表，
    由 ``settle_download`` 去文件头里现解。
    """
    keys: list[bytes] = []
    seen: set[bytes] = set()

    def _add(key: bytes) -> None:
        if key not in seen:
            seen.add(key)
            keys.append(key)

    if task and int(task.get("enc_enabled") or 0):
        try:
            _add(await keyring.dek_for_task(task))
        except KeyLocked:
            fresh = await db.db_get_task(int(task["id"])) or task
            if (fresh.get("enc_wrapped") or "").strip() or \
                    (fresh.get("enc_sealed") or "").strip():
                raise
            # 既没有包裹的密钥也没有封存副本：这是一个只拿密码接管的下载任务，
            # 密码能不能用要等文件头拿到才知道，交给调用方。
            logger.debug("任务 %s 只有源密码，密钥待从文件头解出", task.get("id"))
    try:
        for other in await db.db_list_tasks():
            if task and int(other["id"]) == int(task["id"]):
                continue
            if not (other.get("enc_wrapped") or "").strip():
                continue
            try:
                _add(await keyring.dek_for_task(other))
            except CryptoError:
                continue
    except Exception:  # noqa: BLE001 - 兜底逻辑不该拖垮下载
        logger.debug("枚举其它任务密钥失败", exc_info=True)
    return keys


async def encrypt_for_upload(task: dict, src: str) -> Optional[str]:
    """加密到 ``src + .bsenc.part``，返回中转文件路径；没开加密返回 None。"""
    if not int(task.get("enc_enabled") or 0):
        return None

    key = await task_key(task)
    if key is None:
        return None
    block = await keyring.block_for(task) or b""
    staged = src + SUFFIX_CIPHER
    try:
        size = await asyncio.to_thread(encrypt_file, src, staged, key, block)
    except Exception:
        _remove(staged)
        raise
    logger.info("已加密 %s → %d 字节", os.path.basename(src), size)
    return staged


async def settle_download(staged: str, final: str,
                          task: Optional[dict] = None,
                          keys: Optional[list[bytes]] = None) -> bool:
    """把下载下来的中转文件变成目标文件。

    是密文就解密，不是就直接改名。返回是否做过解密。

    密钥是「读到头是密文之后」才去取的：绝大多数下载都是明文（没开加密的
    任务、加密前就在云端的旧文件），每个文件都枚举一遍任务密钥纯属浪费。

    手上的密钥都不对时，还会再试一次「源密码解文件头里的钥匙牌」——「仅下载」
    任务就是这样工作的：它没有自己的密钥，密码是加密这批文件的源任务的。
    """
    if not await asyncio.to_thread(is_encrypted, staged):
        os.replace(staged, final)
        return False

    if keys is None:
        keys = await download_keys(task)

    for key in keys:
        if await _decrypt_with(staged, final, key):
            return True

    derived = None
    if task is not None:
        try:
            derived = await _dek_from_header(staged, task)
        except CryptoError:
            # 密文留着也没用（密码不对就是不对），别把中转文件留在用户目录里
            _remove(staged)
            raise
    if derived is not None and await _decrypt_with(staged, final, derived):
        return True

    _remove(staged)
    if keys or derived is not None:
        raise DecryptError(
            "文件和手上的密钥对不上：密码可能不对，或者文件被改过")
    raise KeyLocked(
        "云端的文件是加密的，请到对应任务里输入加密密码，或者导入那个任务的密钥文件")


async def _decrypt_with(staged: str, final: str, key: bytes) -> bool:
    """用一把密钥试解，成功就落到 final。失败返回 False（中转文件保留）。"""
    plain_tmp = final + SUFFIX_PLAIN
    try:
        await asyncio.to_thread(decrypt_file, staged, plain_tmp, key)
        os.replace(plain_tmp, final)
        _remove(staged)
        return True
    except DecryptError:
        _remove(plain_tmp)
        return False


async def _dek_from_header(staged: str, task: dict) -> Optional[bytes]:
    """用任务记着的源密码，解这个文件头里的钥匙牌。

    「仅下载」任务没有自己的 DEK：密码属于加密这批文件的源任务，本机也没有
    它的 salt 与包裹，只能从文件头现解。解出来就认成这个任务的密钥（封存进
    库），后面每个文件不再跑 scrypt，重启也能自动解锁。

    没配源密码返回 None（交给调用方报「没凭据」）；配了但解不开则抛
    ``DecryptError``——那是密码不对，报「请去填密码」只会让人更糊涂。
    """
    password = await keyring.remote_password(task)
    if not password:
        return None
    header = await asyncio.to_thread(read_header, staged)
    block = (header or {}).get("block")
    if not block:
        return None
    try:
        dek = await asyncio.to_thread(dek_from_block, block, password)
    except CryptoError as exc:
        raise DecryptError(
            "源任务的密码解不开这个文件：密码不对，或者这些文件不是用它加密的"
        ) from exc
    await keyring.adopt_dek(task, dek)
    return dek


def _remove(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def remove_temp(path: Optional[str]) -> None:
    """删中转文件。调用方在 finally 里用，重复删也无所谓。"""
    if path:
        _remove(path)


def cleanup_stale(roots: list[str], max_age: float = 24 * 3600,
                  extra_suffixes: tuple = ()) -> int:
    """清理上次被 kill 打断留下的中转文件。

    只删我们自己那两个后缀（加上调用方明确点名的），绝不会碰用户自己的
    ``.part``。
    """
    removed = 0
    cutoff = time.time() - max_age
    suffixes = tuple(extra_suffixes) + (SUFFIX_CIPHER, SUFFIX_PLAIN)
    for root in roots:
        if not root or not os.path.isdir(root):
            continue
        for dirpath, _dirs, files in os.walk(root):
            for name in files:
                if not name.endswith(suffixes):
                    continue
                full = os.path.join(dirpath, name)
                try:
                    if os.path.getmtime(full) > cutoff:
                        continue
                    os.remove(full)
                    removed += 1
                except OSError:
                    continue
    if removed:
        logger.info("清理了 %d 个加密中转残留文件", removed)
    return removed
