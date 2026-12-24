"""纯标准库主动探测引擎（应用漏洞扫描）。

不依赖 nmap / python-nmap（后者只是 nmap 可执行文件的外壳，仍需安装 nmap 二进制），
也不依赖任何第三方包。仅使用 Python 标准库 socket / ssl / threading：

- 端口发现：TCP connect 扫描，区分 open / closed / filtered；
- 服务识别：按端口与协议读取服务横幅（SSH / FTP / SMTP / MySQL / VNC 等），
  HTTP(S) 请求并解析响应头、标题、JSON 版本，TLS 握手与 X.509 证书 DER 解析，
  Redis INFO / Memcached version 等只读命令；
- 只发送只读探测请求，不登录、不爆破、不执行利用代码，不修改目标。

版本识别来自服务自身对外暴露的横幅或响应头，可能被修改或回移植补丁，
因此仅用于「疑似」判定与人工复核入口。
"""

from __future__ import annotations

import errno
import html
import json
import re
import select
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor

ENGINE_NAME = "python-stdlib-probe"
ENGINE_VERSION = "1.0"

# 常用端口：nmap top 100 为主，补充常见数据库、中间件、管理面与远程访问端口。
DEFAULT_PORTS: tuple[int, ...] = tuple(sorted({
    7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119, 135, 139, 143, 144,
    179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543, 544, 548, 554, 587, 631, 646, 873, 990,
    993, 995, 1025, 1026, 1027, 1028, 1029, 1110, 1433, 1521, 1720, 1723, 1755, 1900, 2000, 2001, 2049,
    2121, 2181, 2375, 2376, 2379, 2380, 2717, 3000, 3001, 3128, 3306, 3389, 3986, 4443, 4899, 5000,
    5001, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5601, 5631, 5666, 5672, 5800, 5900, 6000, 6001,
    6379, 6443, 6646, 7001, 7002, 7070, 7443, 8000, 8001, 8008, 8009, 8020, 8080, 8081, 8082, 8086,
    8088, 8090, 8161, 8200, 8443, 8500, 8761, 8848, 8888, 9000, 9042, 9090, 9091, 9092, 9100, 9200,
    9300, 9418, 9443, 9999, 10000, 10250, 11211, 15672, 27017, 32768, 49152, 49153, 49154, 49155,
    49156, 49157, 50000,
}))

TCP_REFUSED_CODES = {errno.ECONNREFUSED, 10061, 111}
TCP_TIMEOUT_CODES = {errno.ETIMEDOUT, 10060, 110, errno.EHOSTUNREACH, 10065, 113}
CONNECT_IN_PROGRESS_CODES = {errno.EINPROGRESS, errno.EWOULDBLOCK, 10035, 10036, 115, 36}

TLS_PORTS = {443, 465, 636, 853, 993, 995, 2376, 4443, 6443, 7443, 8443, 9443, 10250}
HTTP_PORTS = {80, 81, 3000, 3001, 5000, 5001, 5601, 7001, 7002, 8000, 8001, 8008, 8080, 8081, 8082,
              8086, 8088, 8090, 8161, 8200, 8500, 8761, 8848, 8888, 9000, 9090, 9091, 9100, 9200, 9418,
              10000, 15672}
BANNER_PORTS = {21, 22, 23, 25, 110, 143, 543, 587, 3306, 5900}

PROBE_PATHS = {2375: "/version", 2376: "/version", 9200: "/"}

SERVICE_LABELS = {
    "ssh": "SSH", "http": "HTTP", "https": "HTTPS", "tls": "TLS", "ftp": "FTP", "smtp": "SMTP",
    "pop3": "POP3", "imap": "IMAP", "mysql": "MySQL", "mariadb": "MariaDB", "redis": "Redis",
    "memcached": "Memcached", "mongodb": "MongoDB", "rdp": "RDP", "smb": "SMB", "telnet": "Telnet",
    "vnc": "VNC", "docker": "Docker API", "elasticsearch": "Elasticsearch", "jenkins": "Jenkins",
    "mssql": "MSSQL", "oracle": "Oracle TNS", "zookeeper": "ZooKeeper", "amqp": "AMQP", "nfs": "NFS",
    "rpcbind": "rpcbind", "ldap": "LDAP", "rsync": "rsync", "etcd": "etcd", "kubelet": "kubelet",
    "ajp": "AJP", "rmi": "Java RMI", "db2": "DB2", "netbios": "NetBIOS", "unknown": "未知服务",
}

# 端口兜底指纹：仅用于没有读到横幅/响应的常见服务端口，置信度会在结果说明里标注。
PORT_FALLBACK = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 110: "pop3", 143: "imap", 445: "smb", 543: "unknown",
    111: "rpcbind", 389: "ldap", 873: "rsync", 1099: "rmi", 1433: "mssql", 1521: "oracle", 2049: "nfs",
    2181: "zookeeper", 2375: "docker", 2376: "docker", 2379: "etcd", 2380: "etcd", 3306: "mysql",
    3389: "rdp", 5672: "amqp", 5900: "vnc", 6379: "redis", 6443: "kubelet", 8009: "ajp",
    9200: "elasticsearch", 9300: "elasticsearch", 10250: "kubelet", 11211: "memcached",
    15672: "http", 27017: "mongodb", 50000: "db2", 139: "netbios",
}

PRODUCT_LABELS = {
    "openssh": "OpenSSH", "dropbear": "Dropbear", "nginx": "nginx", "openresty": "OpenResty",
    "tengine": "Tengine", "apache": "Apache HTTP Server", "iis": "Microsoft IIS", "lighttpd": "lighttpd",
    "caddy": "Caddy", "jetty": "Jetty", "tomcat": "Apache Tomcat", "gunicorn": "Gunicorn",
    "uvicorn": "Uvicorn", "werkzeug": "Werkzeug", "kestrel": "Kestrel", "envoy": "Envoy",
    "php": "PHP", "jenkins": "Jenkins", "elasticsearch": "Elasticsearch", "docker": "Docker Engine",
    "vsftpd": "vsftpd", "proftpd": "ProFTPD", "pure-ftpd": "Pure-FTPd", "postfix": "Postfix",
    "exim": "Exim", "sendmail": "Sendmail", "opensmtpd": "OpenSMTPD", "mysql": "MySQL",
    "mariadb": "MariaDB",
}

# 探测引擎实际能自动识别并写入 product 字段的产品集合（识别分支：_server_product / _json_product /
# _http_details / _classify_banner / _probe_redis / _probe_memcached）。用于如实说明「NVD 库覆盖的产品」
# 与「引擎可自动识别的产品」之间的差异；新增识别分支时需同步维护，tests/test_units.py 有合成指纹断言核对。
RECOGNIZED_PRODUCTS = frozenset({
    "openssh", "dropbear",                                                      # SSH 横幅
    "nginx", "openresty", "tengine", "apache", "tomcat", "iis", "lighttpd",
    "caddy", "jetty", "gunicorn", "uvicorn", "werkzeug", "envoy",              # HTTP Server 头
    "kestrel",                                                                  # HTTP Server 头（不在应用漏洞库产品映射内）
    "php", "jenkins",                                                           # X-Powered-By / X-Jenkins
    "docker", "elasticsearch",                                                  # JSON 版本响应
    "vsftpd", "proftpd", "pure-ftpd",                                           # FTP 横幅
    "postfix", "exim", "sendmail", "opensmtpd",                                 # SMTP 横幅
    "mysql", "mariadb",                                                         # MySQL/MariaDB 握手包
    "redis", "memcached",                                                       # 只读协议探测
})

_SECURITY_HEADERS = (
    ("strict-transport-security", "Strict-Transport-Security"),
    ("content-security-policy", "Content-Security-Policy"),
    ("x-frame-options", "X-Frame-Options"),
    ("x-content-type-options", "X-Content-Type-Options"),
    ("referrer-policy", "Referrer-Policy"),
)


# ---------------------------------------------------------------- 端口发现

def _addr_family(target: str) -> int:
    return socket.AF_INET6 if ":" in (target or "") else socket.AF_INET


def _classify_connect_error(code: int) -> str:
    """把连接错误码归类为 closed / filtered（open 由调用方在 rc==0 时直接判定）。"""
    if code in TCP_REFUSED_CODES:
        return "closed"
    if code in TCP_TIMEOUT_CODES:
        return "filtered"
    return "filtered"


def _connect_status(target: str, port: int, timeout: float) -> tuple[str, socket.socket | None]:
    """非阻塞 connect + select 等待，跨平台区分 open / closed / filtered。"""
    sock = socket.socket(_addr_family(target), socket.SOCK_STREAM)
    sock.setblocking(False)
    try:
        rc = sock.connect_ex((target, int(port)))
        if rc == 0:
            return "open", sock
        if rc in CONNECT_IN_PROGRESS_CODES:
            _, writable, _ = select.select([], [sock], [], max(0.05, timeout))
            if not writable:
                sock.close()
                return "filtered", None
            err = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
            if err == 0:
                return "open", sock
            sock.close()
            return _classify_connect_error(err), None
        sock.close()
        return _classify_connect_error(rc), None
    except OSError:
        try:
            sock.close()
        except OSError:
            pass
        return "filtered", None


def port_state(target: str, port: int, timeout: float = 0.8) -> str:
    """TCP connect 探测单个端口：open / closed / filtered。"""
    state, sock = _connect_status(target, port, timeout)
    if sock is not None:
        try:
            sock.close()
        except OSError:
            pass
    return state


def _open_socket(target: str, port: int, timeout: float):
    state, sock = _connect_status(target, port, timeout)
    if state != "open" or sock is None:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        return None
    try:
        sock.setblocking(True)
        sock.settimeout(timeout)
    except OSError:
        try:
            sock.close()
        except OSError:
            pass
        return None
    return sock


def probe_host(target: str, ports=None, connect_timeout: float = 0.8, workers: int = 128,
               service_timeout: float = 1.4, deep: bool = False) -> dict:
    """扫描一台主机的端口并识别开放端口上的服务。返回可 JSON 序列化的结果。"""
    port_list = list(ports or DEFAULT_PORTS)
    started = time.monotonic()
    states = {"open": 0, "closed": 0, "filtered": 0}
    open_ports: list[int] = []
    if port_list:
        with ThreadPoolExecutor(max_workers=max(1, min(workers, len(port_list)))) as pool:
            futs = {pool.submit(port_state, target, p, connect_timeout): p for p in port_list}
            for fut, p in futs.items():
                try:
                    st = fut.result()
                except Exception:  # noqa: BLE001 - 单端口失败按 filtered 处理
                    st = "filtered"
                states[st] = states.get(st, 0) + 1
                if st == "open":
                    open_ports.append(p)
    open_ports.sort()
    details: list[dict] = []
    if open_ports:
        with ThreadPoolExecutor(max_workers=max(1, min(16, len(open_ports)))) as pool:
            futs = {pool.submit(identify_service, target, p, service_timeout, deep): p for p in open_ports}
            for fut, p in futs.items():
                try:
                    info = fut.result()
                except Exception as exc:  # noqa: BLE001 - 单端口识别失败保留开放事实
                    info = _base_info(p, "unknown")
                    info["evidence"] = f"端口 {p}/tcp 开放；服务识别失败：{type(exc).__name__}"
                details.append(info)
        details.sort(key=lambda d: d["port"])
    reachable = bool(open_ports) or states["closed"] > 0
    elapsed_ms = int((time.monotonic() - started) * 1000)
    return {
        "target": target,
        "engine": f"{ENGINE_NAME}/{ENGINE_VERSION}",
        "ports_scanned": len(port_list),
        "open_ports": details,
        "states": states,
        "reachable": reachable,
        "all_filtered": bool(port_list) and states["filtered"] == len(port_list),
        "duration_ms": elapsed_ms,
    }


# ---------------------------------------------------------------- 底层收发

def _recv_http(sock, limit: int = 32768, timeout: float = 1.8) -> bytes:
    buf = bytearray()
    deadline = time.monotonic() + timeout
    while len(buf) < limit:
        rem = deadline - time.monotonic()
        if rem <= 0:
            break
        sock.settimeout(rem)
        try:
            chunk = sock.recv(min(8192, limit - len(buf)))
        except (socket.timeout, TimeoutError):
            break
        except ssl.SSLError:
            break
        except OSError:
            break
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _read_banner(target: str, port: int, timeout: float = 0.9) -> bytes:
    sock = _open_socket(target, port, timeout)
    if sock is None:
        return b""
    try:
        sock.settimeout(timeout)
        deadline = time.monotonic() + timeout
        buf = bytearray()
        while len(buf) < 512 and time.monotonic() < deadline:
            try:
                chunk = sock.recv(512 - len(buf))
            except (socket.timeout, TimeoutError, OSError):
                break
            if not chunk:
                break
            buf.extend(chunk)
            if b"\n" in buf:
                break
        return bytes(buf)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _send_recv(target: str, port: int, payload: bytes, timeout: float = 1.2, limit: int = 4096) -> bytes:
    sock = _open_socket(target, port, timeout)
    if sock is None:
        return b""
    try:
        sock.sendall(payload)
        return _recv_http(sock, limit=limit, timeout=timeout)
    except OSError:
        return b""
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _client_ssl_context() -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _http_get(target: str, port: int, *, tls: bool = False, path: str = "/",
              timeout: float = 1.8) -> dict | None:
    sock = None
    try:
        sock = _open_socket(target, port, timeout)
        if sock is None:
            return None
        if tls:
            sock = _client_ssl_context().wrap_socket(sock, server_hostname=target)
        host = target if ":" not in target else f"[{target}]"
        req = (f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
               "User-Agent: CHSM-AppScan/1.0 (security assessment; read-only)\r\n"
               "Accept: */*\r\nConnection: close\r\n\r\n").encode("ascii", "replace")
        sock.sendall(req)
        raw = _recv_http(sock, limit=32768, timeout=timeout)
        return parse_http_response(raw)
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


# ---------------------------------------------------------------- HTTP 解析

def parse_http_response(raw: bytes) -> dict | None:
    """解析 HTTP 响应（状态行 + 头 + 部分正文）；不是 HTTP 响应时返回 None。"""
    if not raw:
        return None
    # 有些服务在 HTTP 之前会输出少量噪声，最多向后找 2KB
    idx = raw.find(b"HTTP/")
    if idx < 0 or idx > 2048:
        return None
    raw = raw[idx:]
    head, _, body = raw.partition(b"\r\n\r\n")
    if not body and b"\n\n" in raw:
        head, _, body = raw.partition(b"\n\n")
    lines = head.decode("iso-8859-1", "replace").split("\n")
    status_line = lines[0].strip()
    m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", status_line)
    if not m:
        return None
    headers: dict[str, str] = {}
    for line in lines[1:]:
        line = line.rstrip("\r")
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        key = k.strip().lower()
        if key and key not in headers:
            headers[key] = v.strip()
    return {"status": int(m.group(1)), "reason": status_line[m.end():].strip(),
            "headers": headers, "body": body[:16384]}


def _decode_body(body: bytes, headers: dict) -> str:
    charset = "utf-8"
    ctype = (headers.get("content-type") or "").lower()
    m = re.search(r"charset=([\w\-]+)", ctype)
    if m:
        charset = m.group(1)
    try:
        return body.decode(charset, "replace")
    except LookupError:
        return body.decode("utf-8", "replace")


def http_title(text: str) -> str:
    m = re.search(r"<title[^>]*>(.*?)</title>", text or "", re.I | re.S)
    if not m:
        return ""
    title = re.sub(r"<[^>]+>", " ", m.group(1))
    title = html.unescape(re.sub(r"\s+", " ", title)).strip()
    return title[:150]


def _server_product(server: str) -> tuple[str, str, str]:
    """从 Server 响应头提取 (product, version, label)。"""
    s = server or ""
    patterns = (
        (r"(?i)\bopenresty\s*/?\s*(\d+(?:\.\d+)*)?", "openresty", "OpenResty"),
        (r"(?i)\btengine\s*/?\s*(\d+(?:\.\d+)*)?", "tengine", "Tengine"),
        (r"(?i)\bnginx\s*/?\s*(\d+(?:\.\d+)*)?", "nginx", "nginx"),
        (r"(?i)\bApache\s*/?\s*(\d+(?:\.\d+)*)", "apache", "Apache HTTP Server"),
        (r"(?i)\bApache-Coyote\s*/?\s*([\d.]*)", "tomcat", "Apache Tomcat"),
        (r"(?i)\bmicrosoft-iis\s*/?\s*(\d+(?:\.\d+)*)?", "iis", "Microsoft IIS"),
        (r"(?i)\bIIS\s*/?\s*(\d+(?:\.\d+)*)?", "iis", "Microsoft IIS"),
        (r"(?i)\blighttpd\s*/?\s*(\d+(?:\.\d+)*)?", "lighttpd", "lighttpd"),
        (r"(?i)\bCaddy\s*/?\s*(?:v)?(\d+(?:\.\d+)*)?", "caddy", "Caddy"),
        (r"(?i)\bJetty\s*[/(]\s*(?:v)?(\d+(?:\.\d+)*)?", "jetty", "Jetty"),
        (r"(?i)\btomcat\s*/?\s*(\d+(?:\.\d+)*)?", "tomcat", "Apache Tomcat"),
        (r"(?i)\bgunicorn\s*/?\s*(\d+(?:\.\d+)*)?", "gunicorn", "Gunicorn"),
        (r"(?i)\buvicorn\b", "uvicorn", "Uvicorn"),
        (r"(?i)\bwerkzeug\s*/?\s*(\d+(?:\.\d+)*)?", "werkzeug", "Werkzeug"),
        (r"(?i)\bkestrel\b", "kestrel", "Kestrel"),
        (r"(?i)\benvoy\b", "envoy", "Envoy"),
    )
    for pat, prod, label in patterns:
        m = re.search(pat, s)
        if m:
            ver = ""
            if m.groups():
                ver = (m.group(1) or "").strip().rstrip(".")
            # Apache-Coyote 的 1.1 是协议版本，不是 Tomcat 版本
            if prod == "tomcat" and "coyote" in s.lower():
                ver = ""
            return prod, ver, label
    return "", "", ""


def _json_product(parsed: dict) -> tuple[str, str, str]:
    ctype = (parsed.get("headers", {}).get("content-type") or "").lower()
    text = _decode_body(parsed.get("body") or b"", parsed.get("headers", {})).strip()
    if not text or not text.startswith("{"):
        return "", "", ""
    if "json" not in ctype and len(text) > 4096:
        return "", "", ""
    try:
        obj = json.loads(text)
    except ValueError:
        return "", "", ""
    if not isinstance(obj, dict):
        return "", "", ""
    if isinstance(obj.get("Version"), str) and "ApiVersion" in obj:
        return "docker", obj["Version"], "Docker Engine"
    ver = obj.get("version")
    if isinstance(ver, dict) and isinstance(ver.get("number"), str):
        if any(k in obj for k in ("cluster_name", "lucene_version", "tagline", "cluster_uuid")):
            return "elasticsearch", ver["number"], "Elasticsearch"
    return "", "", ""


def _http_details(parsed: dict, tls: bool) -> dict:
    headers = parsed.get("headers") or {}
    text = _decode_body(parsed.get("body") or b"", headers)
    ctype = (headers.get("content-type") or "").lower()
    server = headers.get("server") or ""
    powered = headers.get("x-powered-by") or ""
    missing = []
    if "html" in ctype or "<html" in text[:500].lower() or "<title" in text[:1000].lower():
        if parsed.get("status", 0) < 400:
            for low, label in _SECURITY_HEADERS:
                if low == "strict-transport-security" and not tls:
                    continue
                if low not in headers:
                    missing.append(label)
    product, version, label = _server_product(server)
    if not product:
        product, version, label = _json_product(parsed)
    if not product:
        m = re.search(r"(?i)\bphp\s*/?\s*(\d+(?:\.\d+)*)", powered)
        if m:
            product, version, label = "php", m.group(1), "PHP"
    jenkins = headers.get("x-jenkins") or ""
    if jenkins and not product:
        product, version, label = "jenkins", jenkins.strip(), "Jenkins"
    return {
        "status": parsed.get("status"),
        "title": http_title(text),
        "server": server,
        "powered_by": powered,
        "content_type": ctype,
        "location": headers.get("location") or "",
        "headers_missing": missing,
        "product": product,
        "version": version,
        "product_label": label,
    }


# ---------------------------------------------------------------- TLS 与证书

def _der_read(data: bytes, pos: int):
    if pos >= len(data):
        raise ValueError("DER 越界")
    tag = data[pos]
    pos += 1
    if (tag & 0x1F) == 0x1F:
        while pos < len(data) and (data[pos] & 0x80):
            pos += 1
        pos += 1
    if pos >= len(data):
        raise ValueError("DER 长度缺失")
    ln = data[pos]
    pos += 1
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 4 or pos + n > len(data):
            raise ValueError("DER 长度非法")
        ln = int.from_bytes(data[pos:pos + n], "big")
        pos += n
    end = pos + ln
    if end > len(data):
        raise ValueError("DER 截断")
    return tag, pos, end


def _der_children(data: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    out = []
    pos = start
    while pos < end:
        tag, vs, ve = _der_read(data, pos)
        out.append((tag, vs, ve))
        pos = ve
    return out


def _der_oid(data: bytes, start: int, end: int) -> str:
    if start >= end:
        return ""
    first = data[start]
    parts = [first // 40, first % 40]
    val = 0
    for b in data[start + 1:end]:
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            parts.append(val)
            val = 0
    return ".".join(str(x) for x in parts)


def _der_string(data: bytes, tag: int, start: int, end: int) -> str:
    raw = data[start:end]
    if tag == 0x1E:
        return raw.decode("utf-16-be", "replace")
    if tag in (0x0C, 0x13, 0x16, 0x14, 0x1A):
        try:
            return raw.decode("utf-8" if tag == 0x0C else "latin-1")
        except UnicodeDecodeError:
            return raw.decode("latin-1", "replace")
    return raw.decode("utf-8", "replace")


_OID_NAMES = {
    "2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU",
}


def _der_name(data: bytes, start: int, end: int) -> str:
    parts: list[str] = []
    for tag, vs, ve in _der_children(data, start, end):
        if tag != 0x31:
            continue
        for t2, v2s, v2e in _der_children(data, vs, ve):
            if t2 != 0x30:
                continue
            kv = _der_children(data, v2s, v2e)
            if len(kv) < 2:
                continue
            oid = _der_oid(data, kv[0][1], kv[0][2])
            val = _der_string(data, kv[1][0], kv[1][1], kv[1][2])
            parts.append(f"{_OID_NAMES.get(oid, oid)}={val}")
    return ", ".join(parts)


def _der_time(data: bytes, tag: int, start: int, end: int) -> str:
    s = data[start:end].decode("ascii", "replace")
    if tag == 0x17 and len(s) >= 12:
        yy = int(s[0:2])
        year = 2000 + yy if yy < 50 else 1900 + yy
        return f"{year:04d}-{s[2:4]}-{s[4:6]}T{s[6:8]}:{s[8:10]}:{s[10:12]}Z"
    if tag == 0x18 and len(s) >= 14:
        return f"{s[0:4]}-{s[4:6]}-{s[6:8]}T{s[8:10]}:{s[10:12]}:{s[12:14]}Z"
    return ""


def _der_iso(ts: str) -> float | None:
    if not ts:
        return None
    try:
        import datetime as _dt
        return _dt.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=_dt.timezone.utc).timestamp()
    except ValueError:
        return None


def _parse_san(data: bytes, start: int, end: int) -> list[str]:
    """解析 subjectAltName 扩展 OCTET STRING 内的 GeneralNames SEQUENCE。"""
    try:
        tag, vs, ve = _der_read(data, start)
        if tag != 0x30:
            return []
        out = []
        for t, s, e in _der_children(data, vs, ve):
            if t == 0x82:
                out.append(data[s:e].decode("ascii", "replace"))
            elif t == 0x87 and e - s in (4, 16):
                raw = data[s:e]
                if len(raw) == 4:
                    out.append(".".join(str(b) for b in raw))
                else:
                    out.append(":".join(f"{raw[i]:02x}{raw[i + 1]:02x}" for i in range(0, 16, 2)))
        return out[:20]
    except ValueError:
        return []


def parse_der_certificate(der: bytes, now: float | None = None) -> dict:
    """最小 X.509 DER 解析：主题、签发者、有效期、自签名、SAN。"""
    try:
        tag, vs, ve = _der_read(der, 0)
        if tag != 0x30:
            return {}
        cert = _der_children(der, vs, ve)
        if not cert or cert[0][0] != 0x30:
            return {}
        tbs = _der_children(der, cert[0][1], cert[0][2])
        idx = 0
        if tbs and tbs[0][0] == 0xA0:
            idx = 1
        # serial(0) signature(1) issuer(2) validity(3) subject(4) spki(5) ...
        issuer = _der_name(der, tbs[idx + 2][1], tbs[idx + 2][2])
        validity = _der_children(der, tbs[idx + 3][1], tbs[idx + 3][2])
        subject = _der_name(der, tbs[idx + 4][1], tbs[idx + 4][2])
        not_before = _der_time(der, validity[0][0], validity[0][1], validity[0][2]) if len(validity) > 0 else ""
        not_after = _der_time(der, validity[1][0], validity[1][1], validity[1][2]) if len(validity) > 1 else ""
        san: list[str] = []
        for t, s, e in tbs[idx + 6:]:
            if t != 0xA3:
                continue
            # [3] { SEQUENCE OF Extension }
            for wt, ws, we in _der_children(der, s, e):
                if wt != 0x30:
                    continue
                for xt, xs, xe in _der_children(der, ws, we):
                    if xt != 0x30:
                        continue
                    ext = _der_children(der, xs, xe)
                    if len(ext) < 2:
                        continue
                    oid = _der_oid(der, ext[0][1], ext[0][2])
                    if oid == "2.5.29.17":
                        # ext 为 OID + [critical BOOLEAN] + OCTET STRING
                        for et, es, ee in ext[1:]:
                            if et == 0x04:
                                san = _parse_san(der, es, ee)
        now_ts = time.time() if now is None else now
        after_ts = _der_iso(not_after)
        before_ts = _der_iso(not_before)
        expired = bool(after_ts is not None and after_ts < now_ts)
        days_left = int((after_ts - now_ts) // 86400) if after_ts is not None else None
        return {
            "subject": subject, "issuer": issuer,
            "not_before": not_before, "not_after": not_after,
            "expired": expired, "days_left": days_left,
            "self_signed": bool(subject and subject == issuer),
            "san": san,
        }
    except (ValueError, IndexError, TypeError):
        return {}


def _tls_legacy_supported(target: str, port: int, version) -> bool:
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except ssl.SSLError:
            pass
        ctx.minimum_version = version
        ctx.maximum_version = version
        with socket.create_connection((target, port), timeout=1.2) as raw:
            with ctx.wrap_socket(raw, server_hostname=target):
                return True
    except (OSError, ssl.SSLError, ValueError):
        return False


def probe_tls(target: str, port: int, timeout: float = 1.5, deep: bool = False) -> dict | None:
    """TLS 握手并返回协议版本、加密套件、证书信息；非 TLS 返回 None。"""
    sock = None
    try:
        sock = _open_socket(target, port, timeout)
        if sock is None:
            return None
        sock = _client_ssl_context().wrap_socket(sock, server_hostname=target)
        version = sock.version() or ""
        cipher = sock.cipher() or ("", "", 0)
        der = sock.getpeercert(binary_form=True) or b""
        cert = parse_der_certificate(der) if der else {}
        info = {
            "version": version,
            "cipher": cipher[0] if cipher else "",
            "cert": cert,
            "legacy": {},
        }
    except (OSError, ssl.SSLError, ValueError):
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    if deep:
        info["legacy"] = {
            "tls1_0": _tls_legacy_supported(target, port, ssl.TLSVersion.TLSv1),
            "tls1_1": _tls_legacy_supported(target, port, ssl.TLSVersion.TLSv1_1),
        }
    return info


# ---------------------------------------------------------------- 服务识别

def _base_info(port: int, service: str) -> dict:
    return {
        "port": int(port), "proto": "tcp", "service": service,
        "service_label": SERVICE_LABELS.get(service, service),
        "product": "", "version": "", "product_label": "",
        "banner": "", "tls": None, "http": None, "unauth": False,
        "evidence": "",
    }


def _ver_re(text: str, pattern: str) -> str:
    m = re.search(pattern, text or "", re.I)
    return (m.group(1) if m and m.groups() else "").strip().rstrip(".")


def _classify_banner(port: int, raw: bytes) -> dict | None:
    """根据服务先发横幅识别 SSH / FTP / SMTP / MySQL / VNC 等。"""
    if not raw:
        return None
    text = raw[:512].decode("latin-1", "replace")
    low = text.lower()
    if text.startswith("SSH-"):
        info = _base_info(port, "ssh")
        info["banner"] = text.splitlines()[0][:200]
        m = re.search(r"OpenSSH[_-](\d+(?:\.\d+)*(?:p\d+)?)", text, re.I)
        if m:
            info["product"], info["version"], info["product_label"] = "openssh", m.group(1), "OpenSSH"
        else:
            m = re.search(r"dropbear[_-]?(\d+(?:\.\d+)*)", text, re.I)
            if m:
                info["product"], info["version"], info["product_label"] = "dropbear", m.group(1), "Dropbear"
        info["evidence"] = f"SSH 横幅：{info['banner']}"
        return info
    if low.startswith("rfb "):
        info = _base_info(port, "vnc")
        info["banner"] = text.splitlines()[0][:120]
        info["evidence"] = f"RFB 横幅：{info['banner']}"
        return info
    if len(raw) >= 6 and raw[4] == 0x0A:
        ver = raw[5:].split(b"\x00", 1)[0].decode("latin-1", "replace")
        if re.search(r"\d+\.\d+", ver):
            if ver.startswith("5.5.5-"):
                ver = ver[6:]
            product = "mariadb" if "mariadb" in ver.lower() else "mysql"
            m = re.search(r"(\d+(?:\.\d+)+)", ver)
            info = _base_info(port, product)
            info["product"] = product
            info["product_label"] = PRODUCT_LABELS.get(product, product)
            info["version"] = m.group(1) if m else ""
            info["banner"] = ver[:120]
            info["evidence"] = f"MySQL/MariaDB 握手版本：{ver[:80]}"
            return info
    if low.startswith("220"):
        line = text.splitlines()[0][:160]
        if re.search(r"ftp|vsftpd|proftpd|pure-ftpd", low):
            info = _base_info(port, "ftp")
            info["banner"] = line
            for pat, prod, label in (
                (r"vsftpd\s*([\d.]+)?", "vsftpd", "vsftpd"),
                (r"proftpd\s*([\d.]+)?", "proftpd", "ProFTPD"),
                (r"pure-ftpd\s*([\d.]+)?", "pure-ftpd", "Pure-FTPd"),
            ):
                m = re.search(pat, low)
                if m:
                    info["product"], info["product_label"] = prod, label
                    info["version"] = (m.group(1) or "").strip()
                    break
            info["evidence"] = f"FTP 横幅：{line}"
            return info
        if re.search(r"smtp|esmtp|postfix|exim|sendmail|opensmtpd", low) or port in (25, 587):
            info = _base_info(port, "smtp")
            info["banner"] = line
            for pat, prod, label in ((r"postfix", "postfix", "Postfix"), (r"exim", "exim", "Exim"),
                                     (r"sendmail", "sendmail", "Sendmail"), (r"opensmtpd", "opensmtpd", "OpenSMTPD")):
                if re.search(pat, low):
                    info["product"], info["product_label"] = prod, label
                    break
            info["evidence"] = f"SMTP 横幅：{line}"
            return info
        if port == 21:
            info = _base_info(port, "ftp")
            info["banner"] = line
            info["evidence"] = f"FTP 横幅：{line}"
            return info
    if text.startswith("+OK"):
        info = _base_info(port, "pop3")
        info["banner"] = text.splitlines()[0][:120]
        info["evidence"] = f"POP3 横幅：{info['banner']}"
        return info
    if text.upper().startswith("* OK"):
        info = _base_info(port, "imap")
        info["banner"] = text.splitlines()[0][:120]
        info["evidence"] = f"IMAP 横幅：{info['banner']}"
        return info
    if port == 23 or "telnet" in low or "login:" in low:
        info = _base_info(port, "telnet")
        info["banner"] = text.splitlines()[0][:120]
        info["evidence"] = f"Telnet 横幅：{info['banner']}"
        return info
    return None


def _probe_redis(target: str, port: int, timeout: float) -> dict | None:
    raw = _send_recv(target, port, b"INFO server\r\n", timeout=timeout, limit=4096)
    if not raw:
        return None
    text = raw.decode("latin-1", "replace")
    if "NOAUTH" in text or "redis_version:" in text or "# Server" in text or text.startswith("-ERR unknown command"):
        info = _base_info(port, "redis")
        info["evidence"] = "向端口发送只读命令 INFO server，收到 Redis 协议响应"
        if "NOAUTH" in text or "Authentication required" in text:
            info["evidence"] += "（需要认证，未授权访问不可行）"
            info["product"] = "redis"
            return info
        info["unauth"] = True
        m = re.search(r"redis_version:([\d.]+)", text)
        if m:
            info["version"] = m.group(1)
            info["evidence"] += f"，服务端返回 redis_version={m.group(1)}（未认证）"
        info["product"] = "redis"
        return info
    return None


def _probe_memcached(target: str, port: int, timeout: float) -> dict | None:
    raw = _send_recv(target, port, b"version\r\n", timeout=timeout, limit=1024)
    text = raw.decode("latin-1", "replace")
    m = re.search(r"VERSION\s+([\w.\-]+)", text)
    if not raw or (not m and "ERROR" not in text):
        return None
    info = _base_info(port, "memcached")
    info["product"] = "memcached"
    info["product_label"] = "Memcached"
    if m:
        info["version"] = m.group(1)
        info["unauth"] = True
        info["evidence"] = f"向端口发送只读命令 version，返回 VERSION {m.group(1)}（未认证）"
    else:
        info["evidence"] = "端口返回 Memcached 协议错误响应（服务存在）"
    return info


def _apply_http(info: dict, parsed: dict, tls: bool) -> None:
    details = _http_details(parsed, tls)
    info["http"] = details
    if details["product"]:
        info["product"] = details["product"]
        info["product_label"] = details["product_label"]
        info["version"] = details["version"]
    if info["service"] in ("unknown", "tls", "http"):
        if info["product"] == "elasticsearch":
            info["service"], info["service_label"] = "elasticsearch", "Elasticsearch"
        elif info["product"] == "docker":
            info["service"], info["service_label"] = "docker", "Docker API"
        elif info["product"] == "jenkins":
            info["service"], info["service_label"] = "jenkins", "Jenkins"
        else:
            info["service"] = "https" if tls else "http"
            info["service_label"] = "HTTPS" if tls else "HTTP"
    bits = [f"HTTP {details.get('status')}"]
    if details.get("server"):
        bits.append(f"Server: {details['server']}")
    if details.get("title"):
        bits.append(f"标题「{details['title']}」")
    info["evidence"] = "；".join(bits)[:300]


def identify_service(target: str, port: int, timeout: float = 1.4, deep: bool = False) -> dict:
    """识别单个开放端口上的服务与版本（只读探测）。"""
    # 1) 专用只读协议探测
    if port == 6379:
        got = _probe_redis(target, port, timeout)
        if got:
            return got
    if port == 11211:
        got = _probe_memcached(target, port, timeout)
        if got:
            return got
    # 2) 服务先发横幅
    banner = b""
    if port in BANNER_PORTS or port == 3306:
        banner = _read_banner(target, port, min(timeout, 1.0))
        got = _classify_banner(port, banner)
        if got:
            return got
    # 3) 明文 HTTP
    if port not in TLS_PORTS:
        path = PROBE_PATHS.get(port, "/")
        parsed = _http_get(target, port, tls=False, path=path, timeout=timeout)
        if parsed:
            info = _base_info(port, "http")
            _apply_http(info, parsed, tls=False)
            return info
    # 4) TLS（含 HTTPS）
    tls_info = probe_tls(target, port, timeout=timeout, deep=deep)
    if tls_info:
        info = _base_info(port, "https" if port in HTTP_PORTS or port in (443, 8443, 9443, 4443, 7443) else "tls")
        info["tls"] = tls_info
        path = PROBE_PATHS.get(port, "/")
        parsed = _http_get(target, port, tls=True, path=path, timeout=timeout)
        if parsed:
            _apply_http(info, parsed, tls=True)
        if not info["evidence"]:
            cert = tls_info.get("cert") or {}
            info["evidence"] = (f"TLS {tls_info.get('version') or ''} 握手成功"
                                + (f"；证书主题 {cert.get('subject')}" if cert.get("subject") else ""))[:300]
        return info
    # 5) 通用横幅（非标准端口的 SSH/FTP 等）
    if not banner and port not in HTTP_PORTS:
        banner = _read_banner(target, port, min(timeout, 0.8))
        got = _classify_banner(port, banner)
        if got:
            return got
    # 6) 端口兜底指纹
    svc = PORT_FALLBACK.get(port, "unknown")
    info = _base_info(port, svc)
    if banner:
        info["banner"] = banner[:200].decode("latin-1", "replace").strip()
    info["evidence"] = (f"端口 {port}/tcp 开放；未取得可识别的服务横幅" if svc == "unknown"
                        else f"端口 {port}/tcp 开放；按常见端口推断为 {info['service_label']}（未取得版本横幅）")
    return info
