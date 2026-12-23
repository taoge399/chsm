"""清洗发行版仓库安全通告文本（dnf updateinfo 的 Description / Title）。

CTyunOS 等仓库的通告元数据里，Description 偶见被直接序列化成 Python 列表字面量的情况
（形如 ``['...', '...']``，内部含字面 ``\\n`` 转义，且常夹带上游邮件转发头）；
原样展示会像乱码。这里在不改动语义的前提下把它还原为可读文本，
并去掉邮件头、纯分隔线与变更日志等噪声，供漏洞扫描结果展示。
"""

from __future__ import annotations

import ast
import re

_EMAIL_HDR_RE = re.compile(
    r"^(?:-{2,}\s*Forwarded Message\s*-{2,}"
    r"|(?:Date|From|To|Cc|Bcc|Reply-To|Subject|Message-ID|Return-Path|MIME-Version)\s*:)",
    re.I,
)
_RULE_RE = re.compile(r"^[-=_*]{4,}$")
_STOP_HEADING = {"release announcements", "changes", "changelog"}


def _decode_escapes(text: str) -> str:
    """还原字面量里残留的 ``\\n`` / ``\\t`` 等转义（不触碰中文等非 ASCII 字符）。"""
    s = text or ""
    s = s.replace("\\r\\n", "\n").replace("\\n", "\n").replace("\\r", "\n").replace("\\t", " ")
    s = s.replace("\\'", "'").replace('\\"', '"')
    return s


def _scan_quoted(text: str) -> list[str]:
    """逐段抽取引号字符串；允许最后一段被截断（历史记录只保留了前几百字符）。"""
    items: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch not in "'\"":
            i += 1
            continue
        q = ch
        i += 1
        buf: list[str] = []
        while i < n:
            c = text[i]
            if c == "\\" and i + 1 < n:
                buf.append(c)
                buf.append(text[i + 1])
                i += 2
                continue
            if c == q:
                i += 1
                break
            buf.append(c)
            i += 1
        if buf:
            items.append(_decode_escapes("".join(buf)))
    return items


def _list_items(raw: str) -> list[str] | None:
    """若文本是 Python 列表字面量（或其被截断的前缀），提取其中的字符串元素。"""
    text = (raw or "").strip()
    if not text.startswith("["):
        return None
    try:
        val = ast.literal_eval(text)
    except (ValueError, SyntaxError, MemoryError, RecursionError):
        val = None
    if isinstance(val, (list, tuple)):
        return [x for x in val if isinstance(x, str)]
    # 截断或缺右括号时退化为逐段抽取引号字符串（含最后一段未闭合的字符串）
    items = _scan_quoted(text)
    return items or None


def _clean_lines(text: str) -> list[str]:
    out: list[str] = []
    for line in (text or "").splitlines():
        s = re.sub(r"\s+", " ", line).strip()
        if not s:
            continue
        if _EMAIL_HDR_RE.match(s) or _RULE_RE.match(s):
            continue
        if s.lower() in _STOP_HEADING:
            continue
        out.append(s)
    return out


def clean_advisory_text(raw: str, limit: int = 400) -> str:
    """把通告描述/标题整理为单段可读文本；超长时截断并加省略号。"""
    text = (raw or "").strip()
    if not text:
        return ""
    items = _list_items(text)
    pieces: list[str] = []
    if items is not None:
        for item in items:
            # 列表里的 "Changes" 段落通常是上游变更日志，截断前先停掉
            head = item.lstrip().splitlines()[0].strip().lower() if item.strip() else ""
            if head in ("changes", "changelog"):
                break
            pieces.extend(_clean_lines(item))
    else:
        pieces = _clean_lines(_decode_escapes(text))
    out = re.sub(r"\s+", " ", " ".join(pieces)).strip()
    if limit and len(out) > limit:
        out = out[: max(1, limit - 1)].rstrip() + "…"
    return out
