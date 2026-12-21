"""主机登录口令的静态加密（仅使用标准库）。

平台在「新增主机」时接收用户提供的 SSH 用户名与口令，为了后续体检/修复/脚本/漏扫
能自动登录目标机，口令需要落库。这里做一层最小但真实的保护：

- 密钥文件 `var/.vault-key`（32 字节随机数，权限 600）与数据库分离存放；
- 加密：HMAC-SHA256 计数器模式生成密钥流做异或，密文附带 HMAC-SHA256 认证标签；
- 格式：`v1:<nonce_hex>:<cipher_hex>:<tag_hex>`；
- 认证失败时返回空串（执行器会提示"SSH 凭据缺失"），不抛底层异常。

注意：这不是 HSM/KMS 级方案——能同时读到数据库与 var 目录的人仍可解密，
它的目标只是避免口令以明文形式出现在数据库文件与备份里。
"""

from __future__ import annotations

import hashlib
import hmac
import secrets

from . import config

_PREFIX = "v1"
_KEY_FILE = ".vault-key"


def _key_path():
    return config.VAR_DIR / _KEY_FILE


def _load_key(create: bool = True) -> bytes:
    path = _key_path()
    if path.exists():
        try:
            raw = path.read_text(encoding="utf-8").strip()
            key = bytes.fromhex(raw)
            if len(key) >= 16:
                return key
        except (OSError, ValueError):
            pass
    if not create:
        return b""
    config.ensure_dirs()
    key = secrets.token_bytes(32)
    path.write_text(key.hex(), encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return key


def _keystream(key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hashlib.sha256(key + nonce + counter.to_bytes(4, "big")).digest())
        counter += 1
    return bytes(out[:length])


def encrypt(plain: str) -> str:
    if not plain:
        return ""
    key = _load_key()
    nonce = secrets.token_bytes(16)
    data = plain.encode("utf-8")
    cipher = bytes(a ^ b for a, b in zip(data, _keystream(key, nonce, len(data))))
    tag = hmac.new(key, _PREFIX.encode() + nonce + cipher, hashlib.sha256).digest()[:16]
    return f"{_PREFIX}:{nonce.hex()}:{cipher.hex()}:{tag.hex()}"


def decrypt(stored: str) -> str:
    if not stored:
        return ""
    try:
        prefix, nonce_hex, cipher_hex, tag_hex = stored.split(":")
        if prefix != _PREFIX:
            return ""
        nonce = bytes.fromhex(nonce_hex)
        cipher = bytes.fromhex(cipher_hex)
        tag = bytes.fromhex(tag_hex)
    except (ValueError, AttributeError):
        return ""
    key = _load_key(create=False)
    if not key:
        return ""
    expected = hmac.new(key, _PREFIX.encode() + nonce + cipher, hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(expected, tag):
        return ""
    data = bytes(a ^ b for a, b in zip(cipher, _keystream(key, nonce, len(cipher))))
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return ""
