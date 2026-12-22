"""天翼云云主机识别与云侧基线只读检查（OpenAPI EOP 签名，仅标准库）。

边界：
- 只读：只调用 list / query 类 OpenAPI，不创建、不修改、不删除任何云资源；
- 凭据：AK/SK 经 core.vault 加密后存 settings，接口只返回掩码，不写日志与审计明文；
- 关联：按主机管理 IP / 业务 IP 匹配云主机实例的私网/公网 IP，也支持手动选择实例；
- 检查：
  1) VPC 子网规划是否可扩展：至少 2 个子网，或仅有 1 个子网但该子网是 VPC 网段的真子集
     （不是与 VPC 网段全等；真子集说明 VPC 内还有地址空间可继续划分子网）；
     仅 1 个子网且与 VPC 网段全等（或没有子网）时判不合规；
  2) 关联安全组入方向是否最小化：禁止高危端口（22/3389 等）对 0.0.0.0/0、::/0 放行，
     禁止全端口/全协议对公网放行（以及对非平台内网网段的非最小化全端口放行）。
"""

from __future__ import annotations

import base64
import concurrent.futures
import datetime as dt
import hashlib
import hmac
import ipaddress
import json
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
import uuid

from ..core import audit, db, vault
from ..core.errors import ApiError, E_CONFLICT, E_NOT_FOUND, E_PARAM

ECS_BASE = "https://ctecs-global.ctapi.ctyun.cn"
VPC_BASE = "https://ctvpc-global.ctapi.ctyun.cn"

SETTING_AK = "cloud_ctyun_ak"
SETTING_SK = "cloud_ctyun_sk"
SETTING_REGIONS = "cloud_ctyun_regions"
SETTING_LAST_SCAN = "cloud_ctyun_last_scan"

# 天翼云资源池列表（来源：天翼云文档「资源池列表与接入地址」页面，48 个资源池）。
REGIONS: list[tuple[str, str]] = [
    ("上海7", "a17034a4794111eaaa590242ac110002"),
    ("重庆2", "a10d954c70f411eab3650242ac110002"),
    ("成都4", "2cdd393e876f11ea98880242ac110002"),
    ("拉萨3", "07323cf87fa811ea977e0242ac110002"),
    ("九江", "9859b8964d5d11eaba270242ac110002"),
    ("内蒙6", "6019b5007a0b11eab5db0242ac110002"),
    ("西安5", "dc3aceb4412211ecb8e70242ac110002"),
    ("合肥2", "45d9efdad66f11ec9aab0242ac110002"),
    ("海口2", "705213b6876e11eaa5740242ac110002"),
    ("昆明2", "415089caaea711eab0790242ac110002"),
    ("广州6", "995b39bae63811ec8c4b0242ac110002"),
    ("杭州2", "21c52b2a876e11ea9f6a0242ac110002"),
    ("北京5", "b6bb383e876c11ea8a5e0242ac110002"),
    ("南京5", "52c69bbc042411ec8dac0242ac110002"),
    ("晋中", "49829300a71211ea95240242ac110002"),
    ("上海36", "200000001790"),
    ("华东1", "bb9fdb42056f11eda1610242ac110002"),
    ("武汉4", "8062c840876e11ea9d060242ac110002"),
    ("辽阳1", "200000001681"),
    ("郴州2", "9833d24065a211eaa6070242ac110002"),
    ("青岛20", "200000001703"),
    ("贵州3", "aaf589124d5d11eaa04d0242ac110002"),
    ("西宁2", "ee554404876e11eaab640242ac110002"),
    ("福州25", "200000001627"),
    ("南宁23", "200000001704"),
    ("武汉41", "200000001781"),
    ("华北2", "200000001852"),
    ("厦门3", "57548b92758811ebb16c0242ac110002"),
    ("兰州2", "dff35c48876e11eaadc90242ac110002"),
    ("乌鲁木齐27", "200000001788"),
    ("西南1", "200000002368"),
    ("长沙42", "200000002401"),
    ("石家庄20", "200000001747"),
    ("南昌5", "200000002527"),
    ("中卫5", "200000001748"),
    ("华南2", "200000002530"),
    ("香港2", "200000002374"),
    ("西安7", "200000001851"),
    ("上海15", "200000003330"),
    ("太原4", "200000002689"),
    ("沈阳8", "200000003335"),
    ("芜湖4", "200000003327"),
    ("郑州5", "200000002586"),
    ("西南2-贵州", "200000002927"),
    ("杭州7", "200000003329"),
    ("庆阳2", "200000003664"),
    ("呼和浩特3", "200000003573"),
    ("乌鲁木齐7", "200000004098"),
]
REGION_NAMES = {rid: name for name, rid in REGIONS}
REGION_IDS = {rid for _, rid in REGIONS}

# 平台内网 / 元数据保留网段：这些来源的全端口放行不作为「对公网开放」告警，
# 避免把云平台默认安全组里的内部放行规则全部误报。
_PLATFORM_INTERNAL = [
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("198.19.128.0/20"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("::1/128"),
    # 天翼云安全组中平台内网放行段的 IPv6 映射表示
    ipaddress.ip_network("100::/8"),
    ipaddress.ip_network("100:0:0:2::100.89.0.0/112"),
    ipaddress.ip_network("100::2:0:0:6459:0/112"),
    ipaddress.ip_network("100::7:0:0:c613:8000/116"),
]

_WILDCARD_CIDRS = {"0.0.0.0/0", "::/0", "0:0:0:0:0:0:0:0/0", "0:0:0:0:0:0:0:0:0/0"}

# 需要重点盯防的高危/管理端口：对公网放行即判不安全
HIGH_RISK_PORTS: dict[int, str] = {
    22: "SSH", 3389: "RDP", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis",
    11211: "Memcached", 9200: "Elasticsearch", 27017: "MongoDB", 1433: "SQL Server",
    2375: "Docker API", 5900: "VNC",
}


class CtyunError(Exception):
    """OpenAPI 调用失败（消息不含 AK/SK 与签名串）。"""


# ------------------------------------------------------------------ 签名与请求

def _hmac(secret, data) -> bytes:
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hmac.new(secret, data, hashlib.sha256).digest()


def sign_headers(ak: str, sk: str, method: str, query_params: dict | None, body: dict | None) -> dict[str, str]:
    """天翼云 EOP 签名（与官方 SDK 一致的 HMAC-SHA256 派生链）。"""
    now = dt.datetime.now(dt.timezone(dt.timedelta(hours=8)))
    eop_date = now.strftime("%Y%m%dT%H%M%SZ")
    rid = str(uuid.uuid4())
    q = {str(k): str(v) for k, v in (query_params or {}).items()}
    query_str = "&".join(sorted(f"{k}={urllib.parse.quote(v, safe='')}" for k, v in q.items()))
    body_str = json.dumps(body) if body is not None else ""
    body_digest = hashlib.sha256(body_str.encode("utf-8")).hexdigest()
    header_str = f"ctyun-eop-request-id:{rid}\neop-date:{eop_date}\n"
    sig_str = f"{header_str}\n{query_str}\n{body_digest}"
    k_time = _hmac(sk, eop_date)
    k_ak = _hmac(k_time, ak)
    k_date = _hmac(k_ak, eop_date.split("T")[0])
    sig = base64.b64encode(_hmac(k_date, sig_str)).decode("ascii")
    return {
        "Content-Type": "application/json;charset=UTF-8",
        "ctyun-eop-request-id": rid,
        "Eop-Authorization": f"{ak} Headers=ctyun-eop-request-id;eop-date Signature={sig}",
        "Eop-date": eop_date,
        "User-Agent": "Mozilla/5.0(pysdk)",
    }


def _call(ak: str, sk: str, method: str, url: str, query: dict | None = None,
          body: dict | None = None, timeout: float = 15.0) -> dict:
    headers = sign_headers(ak, sk, method, query, body)
    full = url
    q = {str(k): str(v) for k, v in (query or {}).items()}
    if q:
        full += "?" + "&".join(sorted(f"{k}={urllib.parse.quote(v, safe='')}" for k, v in q.items()))
    data = None
    if method in ("POST", "PUT", "PATCH"):
        data = json.dumps(body if body is not None else {}).encode("utf-8")
    req = urllib.request.Request(full, data=data, headers=headers, method=method)
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace") if exc.fp else ""
        message = _extract_error(raw) or f"HTTP {exc.code}"
        raise CtyunError(f"天翼云 OpenAPI 返回错误：{message}") from exc
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise CtyunError(f"无法连接天翼云 OpenAPI：{getattr(exc, 'reason', exc)}") from exc
    try:
        payload = json.loads(raw)
    except (TypeError, ValueError) as exc:
        raise CtyunError("天翼云 OpenAPI 返回了非 JSON 内容") from exc
    err_code = str(payload.get("errorCode") or "").upper()
    status = payload.get("statusCode")
    if err_code not in ("", "SUCCESS") or (status not in (200, 800, None) and "returnObj" not in payload):
        message = payload.get("message") or payload.get("description") or err_code or f"statusCode={status}"
        raise CtyunError(f"天翼云 OpenAPI 返回错误：{message}")
    return payload


def _extract_error(raw: str) -> str:
    try:
        d = json.loads(raw)
        return str(d.get("message") or d.get("description") or d.get("errorCode") or "")[:200]
    except (TypeError, ValueError):
        return ""


def _return_obj(payload: dict):
    return payload.get("returnObj")


# ------------------------------------------------------------------ 凭据与配置

def _mask_ak(ak: str) -> str:
    if not ak:
        return ""
    if len(ak) <= 8:
        return "*" * len(ak)
    return f"{ak[:4]}{'*' * (len(ak) - 8)}{ak[-4:]}"


def _stored_credentials() -> tuple[str, str]:
    ak = vault.decrypt(db.setting(SETTING_AK) or "")
    sk = vault.decrypt(db.setting(SETTING_SK) or "")
    return ak, sk


def _stored_regions() -> list[str]:
    raw = db.setting(SETTING_REGIONS) or ""
    try:
        ids = json.loads(raw) if raw else []
    except (TypeError, ValueError):
        ids = []
    out = [r for r in ids if r in REGION_IDS]
    return out or [rid for _, rid in REGIONS]


def _region_pairs(region_ids: list[str] | None = None) -> list[tuple[str, str]]:
    if not region_ids:
        ids = _stored_regions()
    else:
        ids = [r for r in region_ids if r in REGION_IDS]
    if not ids:
        ids = [rid for _, rid in REGIONS]
    return [(REGION_NAMES.get(rid, rid), rid) for rid in ids]


def save_config(payload: dict, actor: str) -> dict:
    """保存只读 AK/SK 与资源池范围；SK 只写不读（接口永不返回明文）。"""
    existing_ak, existing_sk = _stored_credentials()
    ak = str(payload.get("ak") or "").strip() or existing_ak
    sk = str(payload.get("sk") or "").strip() or existing_sk
    if not ak or not sk:
        raise ApiError(E_PARAM, "请填写天翼云只读 AK 与 SK", 422,
                       hint="AK/SK 仅加密保存在本机，平台只调用只读查询接口，不会修改云资源")
    if any(ch.isspace() for ch in ak) or any(ch.isspace() for ch in sk):
        raise ApiError(E_PARAM, "AK/SK 不能包含空白字符", 422)
    region_ids: list[str] | None = None
    if "region_ids" in payload and payload.get("region_ids") is not None:
        raw = payload.get("region_ids")
        if isinstance(raw, str):
            raw = [x.strip() for x in raw.replace("，", ",").split(",") if x.strip()]
        if not isinstance(raw, list):
            raise ApiError(E_PARAM, "region_ids 必须是资源池 ID 列表", 422)
        bad = [str(x) for x in raw if str(x) not in REGION_IDS]
        if bad:
            raise ApiError(E_PARAM, f"未知资源池 ID：{', '.join(bad[:3])}", 422,
                           hint="留空表示检查全部 48 个资源池")
        region_ids = [str(x) for x in raw]
    changed_cred = (ak != existing_ak or sk != existing_sk)
    if changed_cred:
        db.set_setting(SETTING_AK, vault.encrypt(ak))
        db.set_setting(SETTING_SK, vault.encrypt(sk))
    if region_ids is not None:
        # 空列表 = 全部资源池（存空串，读取时回落全部）
        db.set_setting(SETTING_REGIONS, json.dumps(region_ids, ensure_ascii=False) if region_ids else "")
    audit.audit(actor, "cloud.ctyun_config_saved", "settings", detail={
        "ak_masked": _mask_ak(ak),
        "credentials_changed": changed_cred,
        "region_scope": "all" if not _stored_custom_regions() else "custom",
        "region_count": len(_stored_regions()),
    })
    return public_config()


def _stored_custom_regions() -> list[str]:
    raw = db.setting(SETTING_REGIONS) or ""
    try:
        ids = json.loads(raw) if raw else []
    except (TypeError, ValueError):
        ids = []
    return [r for r in ids if r in REGION_IDS]


def public_config() -> dict:
    ak, sk = _stored_credentials()
    custom = _stored_custom_regions()
    last = db.setting(SETTING_LAST_SCAN)
    try:
        last_scan = json.loads(last) if last else None
    except (TypeError, ValueError):
        last_scan = None
    return {
        "provider": "ctyun",
        "provider_label": "天翼云",
        "configured": bool(ak and sk),
        "ak_masked": _mask_ak(ak),
        "sk_configured": bool(sk),
        "region_scope": "custom" if custom else "all",
        "region_ids": custom,
        "region_count": len(custom) if custom else len(REGIONS),
        "regions": [{"id": rid, "name": name} for name, rid in REGIONS],
        "last_scan": last_scan,
        "readonly": True,
    }


def _require_credentials(ak: str | None = None, sk: str | None = None) -> tuple[str, str]:
    if ak and sk:
        return ak.strip(), sk.strip()
    stored_ak, stored_sk = _stored_credentials()
    if not stored_ak or not stored_sk:
        raise ApiError(E_CONFLICT, "尚未配置天翼云只读 AK/SK", 409,
                       hint="请到「系统设置 → 天翼云只读凭据」填写并保存只读 AK/SK")
    return stored_ak, stored_sk


# ------------------------------------------------------------------ 拉取云资源

def _paged_get(ak: str, sk: str, url: str, base_query: dict, extract, timeout: float = 15.0) -> list:
    out: list = []
    page = 1
    while page <= 20:
        q = dict(base_query, pageNo=page, pageSize=200)
        payload = _call(ak, sk, "GET", url, query=q, timeout=timeout)
        items, total_page = extract(_return_obj(payload))
        out.extend(items or [])
        if not items or len(items) < 200 or (total_page and page >= total_page):
            break
        page += 1
    return out


def list_instances(ak: str, sk: str, region_id: str) -> list[dict]:
    url = f"{ECS_BASE}/v4/ecs/list-instances"
    out: list[dict] = []
    page = 1
    while page <= 20:
        # ECS list-instances 的 pageSize 上限为 50（部分资源池校验更严，超过会报 Illegal request parameters）
        page_size = 50
        payload = _call(ak, sk, "POST", url, body={"regionID": region_id, "pageNo": page, "pageSize": page_size})
        ro = _return_obj(payload) or {}
        items = ro.get("results") or []
        out.extend(items)
        total_page = int(ro.get("totalPage") or 0)
        total_count = int(ro.get("totalCount") or 0)
        if not items or len(items) < page_size or (total_page and page >= total_page) or (total_count and len(out) >= total_count):
            break
        page += 1
    return out


def list_vpcs(ak: str, sk: str, region_id: str) -> list[dict]:
    return _paged_get(
        ak, sk, f"{VPC_BASE}/v4/vpc/list", {"regionID": region_id},
        lambda ro: ((ro or {}).get("vpcs") if isinstance(ro, dict) else [], None),
    )


def list_subnets(ak: str, sk: str, region_id: str, vpc_id: str) -> list[dict]:
    return _paged_get(
        ak, sk, f"{VPC_BASE}/v4/vpc/list-subnet", {"regionID": region_id, "vpcID": vpc_id},
        lambda ro: ((ro or {}).get("subnets") if isinstance(ro, dict) else [], None),
    )


def list_security_groups(ak: str, sk: str, region_id: str) -> list[dict]:
    out: list = []
    page = 1
    while page <= 20:
        payload = _call(ak, sk, "GET", f"{VPC_BASE}/v4/vpc/query-security-groups",
                        query={"regionID": region_id, "pageNo": page, "pageSize": 200})
        ro = _return_obj(payload)
        items = ro if isinstance(ro, list) else (ro or {}).get("securityGroups", []) if isinstance(ro, dict) else []
        out.extend(items or [])
        if not items or len(items) < 200:
            break
        page += 1
    return out


def fetch_instances(region_ids: list[str] | None = None, ak: str | None = None, sk: str | None = None) -> dict:
    """并发拉取所选资源池的云主机实例，返回 {instances, regions, errors}。"""
    ak, sk = _require_credentials(ak, sk)
    pairs = _region_pairs(region_ids)

    def work(pair):
        name, rid = pair
        try:
            items = list_instances(ak, sk, rid)
            return name, rid, [_normalize_instance(it, name, rid) for it in items], ""
        except CtyunError as exc:
            return name, rid, [], str(exc)

    instances: list[dict] = []
    errors: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        for name, rid, items, err in ex.map(work, pairs):
            if err:
                errors.append({"region_id": rid, "region_name": name, "error": err})
            else:
                instances.extend(items)
    return {"instances": instances, "region_count": len(pairs), "errors": errors}


# ------------------------------------------------------------------ 实例解析与匹配

_IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")


def _collect_ips(value, out: set[str], depth: int = 0) -> None:
    if depth > 4:
        return
    if isinstance(value, str):
        for ip in _IP_RE.findall(value):
            out.add(ip)
    elif isinstance(value, dict):
        for k, v in value.items():
            lk = str(k).lower()
            if any(t in lk for t in ("ip", "address", "addr")) and not any(t in lk for t in ("cidr", "mask", "gateway", "dns")):
                _collect_ips(v, out, depth + 1)
    elif isinstance(value, list):
        for v in value:
            _collect_ips(v, out, depth + 1)


def _as_list(value) -> list:
    if value is None or value == "":
        return []
    return value if isinstance(value, list) else [value]


def _normalize_instance(inst: dict, region_name: str, region_id: str) -> dict:
    ips: set[str] = set()
    for key in ("privateIP", "privateIp", "fixedIPList", "fixedIpList", "floatingIP", "floatingIp",
                "floatingIPList", "publicIP", "publicIp", "eip", "networkCardList"):
        if key in inst:
            _collect_ips(inst.get(key), ips)
    sgs = []
    for sg in _as_list(inst.get("secGroupList")):
        if isinstance(sg, dict):
            sgs.append({"id": sg.get("securityGroupID") or sg.get("id") or "",
                        "name": sg.get("securityGroupName") or sg.get("name") or ""})
    subnets = [x for x in _as_list(inst.get("subnetIDList")) if isinstance(x, str) and x]
    return {
        "region_id": region_id,
        "region_name": region_name,
        "instance_id": inst.get("instanceID") or inst.get("id") or "",
        "instance_name": inst.get("displayName") or inst.get("instanceName") or inst.get("instanceID") or "",
        "display_name": inst.get("displayName") or inst.get("instanceName") or "",
        "status": inst.get("instanceStatus") or inst.get("status") or "",
        "az_name": inst.get("azName") or "",
        "private_ip": inst.get("privateIP") or (sorted(ips)[0] if ips else ""),
        "ips": sorted(ips),
        "vpc_id": inst.get("vpcID") or "",
        "vpc_name": inst.get("vpcName") or "",
        "subnet_ids": subnets,
        "security_groups": sgs,
    }


def _match_instance(asset: dict, instances: list[dict]) -> tuple[dict | None, str]:
    want = {str(asset.get("management_ip") or "").strip(), str(asset.get("business_ip") or "").strip()}
    want.discard("")
    existing_id = str(asset.get("cloud_instance_id") or "")
    if existing_id:
        for inst in instances:
            if inst["instance_id"] == existing_id:
                return inst, "实例 ID 匹配"
    for inst in instances:
        hit = want & set(inst.get("ips") or [])
        if hit:
            return inst, f"IP 匹配：{sorted(hit)[0]}"
    return None, ""


def _cloud_columns(inst: dict, match_note: str = "") -> dict:
    return {
        "cloud_provider": "ctyun",
        "cloud_region_id": inst.get("region_id") or "",
        "cloud_region_name": inst.get("region_name") or "",
        "cloud_instance_id": inst.get("instance_id") or "",
        "cloud_instance_name": inst.get("instance_name") or "",
        "cloud_vpc_id": inst.get("vpc_id") or "",
        "cloud_vpc_name": inst.get("vpc_name") or "",
        "cloud_vpc_cidr": inst.get("vpc_cidr") or "",
        "cloud_subnet_ids": json.dumps(inst.get("subnet_ids") or [], ensure_ascii=False),
        "cloud_security_groups": json.dumps(inst.get("security_groups") or [], ensure_ascii=False),
        "cloud_synced_at": db.utcnow(),
    }


def _refresh_asset_cloud_columns(asset_id: str, inst: dict, vpc_cache: dict | None = None) -> None:
    data = _cloud_columns(inst)
    if not data.get("cloud_vpc_cidr"):
        # 尝试补齐 VPC CIDR（失败不影响绑定）
        try:
            ak, sk = _stored_credentials()
            rid = data.get("cloud_region_id")
            if ak and sk and rid:
                if vpc_cache is not None and rid in vpc_cache:
                    vpcs = vpc_cache[rid]
                else:
                    vpcs = list_vpcs(ak, sk, rid)
                    if vpc_cache is not None:
                        vpc_cache[rid] = vpcs
                for vpc in vpcs:
                    if vpc.get("vpcID") == data.get("cloud_vpc_id"):
                        data["cloud_vpc_cidr"] = vpc.get("CIDR") or ""
                        data["cloud_vpc_name"] = data["cloud_vpc_name"] or vpc.get("name") or ""
                        break
        except CtyunError:
            pass
    data["updated_at"] = db.utcnow()
    db.update("assets", "id", asset_id, data)


def _pick_management_ip(inst: dict) -> str:
    """选择主机管理 IP：优先公网 IP（平台可直连），否则私网 IP。"""
    for ip in inst.get("ips") or []:
        try:
            addr = ipaddress.ip_address(str(ip).strip())
        except ValueError:
            continue
        if addr.version == 4 and not (addr.is_private or addr.is_loopback or addr.is_link_local
                                      or addr.is_reserved or addr.is_multicast or addr.is_unspecified):
            return str(addr)
    priv = str(inst.get("private_ip") or "").strip()
    if priv:
        try:
            return str(ipaddress.ip_address(priv))
        except ValueError:
            pass
    for ip in inst.get("ips") or []:
        try:
            return str(ipaddress.ip_address(str(ip).strip()))
        except ValueError:
            continue
    return ""


def _import_cloud_instance(inst: dict, actor: str = "system") -> tuple[str | None, str]:
    """把未匹配到已有资产的云主机自动导入主机列表（只读识别，不改动云上资源）。

    返回 (asset_id, 跳过原因)；IP 冲突或无可用 IP 时跳过。
    """
    mgmt = _pick_management_ip(inst)
    if not mgmt:
        return None, "云主机实例没有可用 IP，未导入"
    takeover = db.query_one("SELECT id, hostname FROM assets WHERE management_ip=? AND deleted_at IS NULL", (mgmt,))
    if takeover:
        return None, f"管理 IP {mgmt} 已被主机 {takeover['hostname']}（{takeover['id']}）占用，未自动导入"
    now = db.utcnow()
    asset_id = db.next_id("AST")
    inst_name = str(inst.get("instance_name") or inst.get("display_name") or inst.get("instance_id") or "").strip()
    priv = str(inst.get("private_ip") or "").strip()
    data = {
        "id": asset_id,
        "hostname": (inst_name or mgmt)[:120],
        "management_ip": mgmt,
        "business_ip": priv if priv and priv != mgmt else None,
        "provider": "other",
        "environment": "",
        "os_family": "other",
        "os_name": "未知",
        "os_version": "待探测",
        "arch": "",
        "access_type": "ssh",
        "credential_ref": None,
        "ssh_password": None,
        "sudo_mode": "",
        "privilege": "none",
        "ssh_port": 22,
        "status": "unknown",
        "compat": "pending",
        "lifecycle": "supported",
        "business": None,
        "owner": None,
        "sim_profile": "typical",
        "tags": ["云主机"],
        "note": "由天翼云只读 OpenAPI 自动识别导入；环境待补充、尚未录入 SSH 登录凭据，补全环境与凭据前不可体检；云侧基线检查（VPC/安全组）可在体检页「天翼云云资源只读检查」查看。",
        "created_at": now,
        "updated_at": now,
    }
    data.update(_cloud_columns(inst))
    db.insert("assets", data)
    audit.audit(actor, "cloud.ctyun_import_asset", asset_id, detail={
        "instance_id": inst.get("instance_id") or "", "region_id": inst.get("region_id") or "",
        "management_ip": mgmt, "vpc_id": inst.get("vpc_id") or "",
    })
    return asset_id, ""


def _raw_asset(asset_id: str) -> dict:
    row = db.query_one("SELECT * FROM assets WHERE id=? AND deleted_at IS NULL", (asset_id,))
    if not row:
        raise ApiError(E_NOT_FOUND, "主机不存在或已解除纳管", 404)
    return row


def sync_hosts(actor: str, payload: dict | None = None, region_ids: list[str] | None = None) -> dict:
    """识别云主机：与已有资产按实例 ID / IP 自动关联，未匹配的云主机自动导入主机列表。

    只读调用 OpenAPI，不改动云上资源。payload.import_unmatched=false 时仅匹配、不导入。
    """
    payload = payload or {}
    fetched = fetch_instances(region_ids=region_ids)
    instances = fetched["instances"]
    matched: list[dict] = []
    imported: list[dict] = []
    skipped: list[dict] = []
    unmatched = 0
    used: set[str] = set()
    vpc_cache: dict = {}
    for row in db.query("SELECT * FROM assets WHERE deleted_at IS NULL ORDER BY hostname"):
        inst, note = _match_instance(row, instances)
        if not inst or inst["instance_id"] in used:
            unmatched += 1
            continue
        used.add(inst["instance_id"])
        _refresh_asset_cloud_columns(row["id"], inst, vpc_cache)
        matched.append({
            "asset_id": row["id"], "hostname": row["hostname"], "management_ip": row["management_ip"],
            "instance_id": inst["instance_id"], "instance_name": inst["instance_name"],
            "region_id": inst["region_id"], "region_name": inst["region_name"],
            "vpc_id": inst["vpc_id"], "vpc_name": inst["vpc_name"],
            "match": note, "created": False,
        })
    want_import = payload.get("import_unmatched", True) is not False
    if want_import:
        seen: set[str] = set()
        for inst in instances:
            iid = inst.get("instance_id") or ""
            if not iid or iid in used or iid in seen:
                continue
            seen.add(iid)
            asset_id, reason = _import_cloud_instance(inst, actor)
            if not asset_id:
                skipped.append({"instance_id": iid, "instance_name": inst.get("instance_name") or "",
                                "region_name": inst.get("region_name") or "", "reason": reason})
                continue
            _refresh_asset_cloud_columns(asset_id, inst, vpc_cache)
            mgmt = _pick_management_ip(inst)
            imported.append({
                "asset_id": asset_id, "hostname": inst.get("instance_name") or inst.get("instance_id") or "",
                "management_ip": mgmt, "instance_id": iid, "instance_name": inst.get("instance_name") or "",
                "region_id": inst.get("region_id") or "", "region_name": inst.get("region_name") or "",
                "vpc_id": inst.get("vpc_id") or "", "vpc_name": inst.get("vpc_name") or "",
                "match": "新增导入主机列表", "created": True,
            })
    added = matched + imported
    if added:
        from . import assets as assets_svc  # 延迟导入避免循环依赖

        for item in added:
            item["asset"] = assets_svc.get_asset(item["asset_id"])
    audit.audit(actor, "cloud.ctyun_sync_hosts", "assets", result="success",
                detail={"regions": fetched["region_count"], "instances": len(instances), "matched": len(matched),
                        "imported": len(imported), "skipped": len(skipped), "errors": len(fetched["errors"])})
    return {
        "instance_count": len(instances),
        "region_count": fetched["region_count"],
        "matched_count": len(matched),
        "unmatched_count": unmatched,
        "imported_count": len(imported),
        "matched": matched,
        "imported": imported,
        "skipped": skipped,
        "errors": fetched["errors"][:20],
        "instances": instances,
    }


def list_instances_public(region_ids: list[str] | None = None) -> dict:
    fetched = fetch_instances(region_ids=region_ids)
    return {"instances": fetched["instances"], "region_count": fetched["region_count"],
            "errors": fetched["errors"][:20]}


def bind_asset(asset_id: str, payload: dict, actor: str) -> dict:
    """人工关联云主机：指定 region_id + instance_id；或不传实例时按 IP 自动匹配。"""
    asset = _raw_asset(asset_id)
    ak, sk = _require_credentials()
    region_id = str(payload.get("region_id") or "").strip()
    instance_id = str(payload.get("instance_id") or "").strip()
    inst = None
    if instance_id:
        if not region_id or region_id not in REGION_IDS:
            raise ApiError(E_PARAM, "请选择云主机所在资源池", 422)
        for raw in list_instances(ak, sk, region_id):
            norm = _normalize_instance(raw, REGION_NAMES[region_id], region_id)
            if norm["instance_id"] == instance_id:
                inst = norm
                break
        if not inst:
            raise ApiError(E_NOT_FOUND, "未在所选资源池找到该云主机实例", 404)
    else:
        ids = [region_id] if region_id and region_id in REGION_IDS else None
        fetched = fetch_instances(region_ids=ids)
        inst, _note = _match_instance(asset, fetched["instances"])
        if not inst:
            hint = "请确认主机管理 IP 与云主机私网/公网 IP 一致，或手动从实例列表选择"
            if not fetched["instances"] and fetched["errors"]:
                hint = "云 API 调用失败：" + fetched["errors"][0]["error"]
            raise ApiError(E_NOT_FOUND, "未找到与该主机 IP 匹配的天翼云云主机", 404, hint=hint)
    _refresh_asset_cloud_columns(asset_id, inst)
    audit.audit(actor, "cloud.ctyun_bind_asset", asset_id, detail={
        "region_id": inst["region_id"], "instance_id": inst["instance_id"], "vpc_id": inst["vpc_id"],
        "security_groups": [x["id"] for x in inst.get("security_groups") or []],
    })
    from . import assets as assets_svc

    return assets_svc.get_asset(asset_id)


def unbind_asset(asset_id: str, actor: str) -> dict:
    _raw_asset(asset_id)
    db.update("assets", "id", asset_id, {
        "cloud_provider": "", "cloud_region_id": "", "cloud_region_name": "",
        "cloud_instance_id": "", "cloud_instance_name": "", "cloud_vpc_id": "", "cloud_vpc_name": "",
        "cloud_vpc_cidr": "", "cloud_subnet_ids": "[]", "cloud_security_groups": "[]",
        "cloud_synced_at": None, "updated_at": db.utcnow(),
    })
    audit.audit(actor, "cloud.ctyun_unbind_asset", asset_id, detail={"note": "仅解除平台关联，不动云资源"})
    from . import assets as assets_svc

    return assets_svc.get_asset(asset_id)


# ------------------------------------------------------------------ 安全组 / VPC 规则分析

def _net(cidr: str):
    try:
        return ipaddress.ip_network(str(cidr).strip(), strict=False)
    except ValueError:
        return None


def _is_internal_cidr(cidr: str) -> bool:
    net = _net(cidr)
    if net is None:
        return False
    for internal in _PLATFORM_INTERNAL:
        if net.version == internal.version and net.subnet_of(internal):
            return True
    return False


def _is_wildcard(cidr: str) -> bool:
    return str(cidr or "").strip().lower() in _WILDCARD_CIDRS


def _parse_port_range(text: str) -> tuple[int, int] | None:
    raw = str(text or "").strip().lower()
    if raw in ("", "all", "any", "-1/-1", "-1"):
        return (1, 65535)
    # 兼容 "22"、"1-65535"、"22,80"（取并集范围）
    lows, highs = [], []
    for part in raw.replace("/", "-").split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, _, b = part.partition("-")
            try:
                lo, hi = int(a), int(b)
            except ValueError:
                continue
        else:
            try:
                lo = hi = int(part)
            except ValueError:
                continue
        lows.append(lo)
        highs.append(hi)
    if not lows:
        return None
    return (min(lows), max(highs))


def _port_in(port: int, rng: tuple[int, int] | None) -> bool:
    return bool(rng and rng[0] <= port <= rng[1])


def analyze_security_group(sg: dict, region_id: str = "", region_name: str = "") -> dict:
    """分析单个安全组的入方向 accept 规则，返回违规明细（只读）。"""
    violations: list[dict] = []
    rules = sg.get("securityGroupRuleList") or []
    for r in rules:
        direction = str(r.get("direction") or "").strip().lower()
        action = str(r.get("action") or "").strip().lower()
        if direction != "ingress" or action != "accept":
            continue
        proto = str(r.get("protocol") or "ANY").strip().upper() or "ANY"
        cidr = str(r.get("destCidrIp") or "").strip()
        remote_sg = str(r.get("remoteSecurityGroupID") or "").strip()
        prefix_list = str(r.get("prefixListID") or "").strip()
        rng = _parse_port_range(r.get("range"))
        port_all = proto in ("ANY", "ALL") or (
            proto in ("TCP", "UDP") and rng is not None and rng[0] <= 1 and rng[1] >= 65535
        )
        wildcard = _is_wildcard(cidr) or (not cidr and not remote_sg and not prefix_list)
        reasons: list[str] = []
        source_label = cidr or (f"安全组 {remote_sg}" if remote_sg else ("前缀列表" if prefix_list else "未指定来源"))

        if wildcard and proto in ("TCP", "ANY", "ALL"):
            hits = [p for p in sorted(HIGH_RISK_PORTS) if _port_in(p, rng)]
            if hits and not port_all:
                reasons.append("高危端口 " + "/".join(f"{p}({HIGH_RISK_PORTS[p]})" for p in hits) + f" 对公网 {source_label} 放行")
            elif hits and port_all:
                key_hits = [p for p in (22, 3389) if p in hits] or hits[:3]
                reasons.append("所有端口对公网 " + source_label + " 全部放行（包含 "
                               + "/".join(f"{p}({HIGH_RISK_PORTS[p]})" for p in key_hits) + "）")
        if port_all and wildcard and not reasons:
            reasons.append(f"所有端口/协议对公网 {source_label} 全部放行")
        elif port_all and not wildcard and cidr and not _is_internal_cidr(cidr) and not remote_sg and not prefix_list:
            reasons.append(f"所有端口/协议对来源网段 {cidr} 全部放行（未最小化）")
        elif port_all and not wildcard and not cidr and remote_sg and remote_sg != str(sg.get("id") or ""):
            reasons.append(f"所有端口/协议对安全组 {remote_sg} 全部放行（未最小化）")

        if reasons:
            violations.append({
                "rule_id": r.get("id") or "",
                "protocol": proto,
                "port_range": str(r.get("range") or "ALL"),
                "source": source_label,
                "action": action,
                "severity": "high" if wildcard else "medium",
                "reasons": reasons,
                "description": r.get("description") or "",
            })
    return {
        "security_group_id": sg.get("id") or "",
        "security_group_name": sg.get("securityGroupName") or "",
        "vpc_id": sg.get("vpcID") or "",
        "vpc_name": sg.get("vpcName") or "",
        "region_id": region_id or "",
        "region_name": region_name or "",
        "rule_count": len(rules),
        "ingress_rule_count": sum(1 for r in rules if str(r.get("direction") or "").lower() == "ingress"),
        "violations": violations,
        "compliant": not violations,
    }


def _subnet_relation(sub_cidr: str, vpc_cidr: str) -> str:
    """子网网段与所属 VPC 网段的关系：

    - "proper"：真子集（子网网段严格小于 VPC 网段且在 VPC 内），VPC 内仍有空间可继续扩展子网；
    - "equal"：与 VPC 网段全等，已占满整个 VPC，无法再扩展；
    - "outside"：子网不在 VPC 网段内；
    - "unknown"：任一网段缺失或无法解析。
    """
    if not sub_cidr or not vpc_cidr:
        return "unknown"
    try:
        sub = ipaddress.ip_network(str(sub_cidr).strip(), strict=False)
        vpc = ipaddress.ip_network(str(vpc_cidr).strip(), strict=False)
    except ValueError:
        return "unknown"
    if sub.version != vpc.version or not sub.subnet_of(vpc):
        return "outside"
    return "proper" if sub.prefixlen > vpc.prefixlen else "equal"


def _vpc_summary(vpc: dict, subnets: list[dict], region_id: str, region_name: str) -> dict:
    rows = []
    for s in subnets:
        rows.append({
            "subnet_id": s.get("subnetID") or s.get("id") or "",
            "name": s.get("name") or "",
            "cidr": s.get("CIDR") or s.get("cidr") or "",
            "az": "、".join(s.get("availabilityZones") or []) if isinstance(s.get("availabilityZones"), list) else "",
        })
    vpc_id = vpc.get("vpcID") or vpc.get("id") or ""
    vpc_name = vpc.get("name") or vpc_id or "（未命名）"
    vpc_cidr = vpc.get("CIDR") or vpc.get("cidr") or ""
    rels = [(row, _subnet_relation(row["cidr"], vpc_cidr)) for row in rows]
    proper_rows = [row for row, rel in rels if rel == "proper"]
    equal_rows = [row for row, rel in rels if rel == "equal"]
    has_subset = bool(proper_rows)
    # 合规：至少 2 个子网；或仅有 1 个子网且该子网是 VPC 网段的真子集（非全等，VPC 内仍可继续扩展子网）
    compliant = len(rows) >= 2 or has_subset
    sub_txt = "、".join(f"{r['name'] or r['subnet_id']}（{r['cidr'] or '未知网段'}）" for r in rows) or "无子网"
    base = (f"VPC {vpc_name}（{vpc_cidr or '网段未知'}{'，' + region_name if region_name else ''}）"
            f"共 {len(rows)} 个子网：{sub_txt}")
    if not rows:
        reason = "VPC 内没有任何子网，无法在该 VPC 内扩展子网，不符合要求"
    elif len(rows) >= 2:
        reason = f"共 {len(rows)} 个子网，符合至少 2 个子网要求"
    elif has_subset:
        r0 = proper_rows[0]
        reason = (f"该子网 {r0['cidr'] or '未知网段'} 是 VPC 网段 {vpc_cidr} 的真子集（非全等），"
                  f"可在该 VPC 内继续扩展子网，符合要求")
    elif equal_rows:
        r0 = equal_rows[0]
        reason = (f"该子网 {r0['cidr'] or '未知网段'} 与 VPC 网段 {vpc_cidr} 全等（已占满整个 VPC），"
                  f"无法再在该 VPC 内扩展子网，不符合要求")
    elif not vpc_cidr or rels[0][1] == "unknown":
        reason = "VPC 网段未知，无法确认该子网是否为 VPC 网段的真子集，不符合要求"
    else:
        r0 = rows[0]
        reason = (f"该子网 {r0['cidr'] or '未知网段'} 不在 VPC 网段 {vpc_cidr} 内，"
                  f"无法确认可在该 VPC 内扩展子网，不符合要求")
    return {
        "vpc_id": vpc_id,
        "name": vpc.get("name") or "",
        "cidr": vpc_cidr,
        "region_id": region_id,
        "region_name": region_name,
        "subnet_count": len(rows),
        "subnets": rows,
        "expandable": has_subset,
        "reason": reason,
        "summary": base + "，" + reason,
        "compliant": compliant,
    }


# ------------------------------------------------------------------ 主机侧云检查（供基线规则读取）

def cloud_asset_context(asset: dict) -> dict:
    """返回某台主机在云侧的只读检查上下文。

    非云主机：{"linked": False}；云主机但未配置凭据/API 失败：抛 ApiError。
    """
    if not asset.get("cloud_instance_id"):
        return {"linked": False}
    ak, sk = _require_credentials()
    region_id = asset.get("cloud_region_id") or ""
    if not region_id:
        raise ApiError(E_CONFLICT, "云主机缺少资源池信息，请重新识别关联", 409)
    region_name = asset.get("cloud_region_name") or REGION_NAMES.get(region_id, region_id)
    instance_id = asset.get("cloud_instance_id") or ""
    # 实时拉取一次实例，拿到最新的 VPC / 子网 / 安全组（快照可能过期）
    live = None
    try:
        for raw in list_instances(ak, sk, region_id):
            norm = _normalize_instance(raw, region_name, region_id)
            if norm["instance_id"] == instance_id:
                live = norm
                break
    except CtyunError as exc:
        raise ApiError(E_CONFLICT, f"读取天翼云云主机关联信息失败：{exc}", 409) from exc
    if live:
        inst = live
        # 刷新本地快照，失败不影响本次判定
        try:
            _refresh_asset_cloud_columns(asset["id"], live)
        except Exception:  # noqa: BLE001
            pass
    else:
        inst = {
            "region_id": region_id, "region_name": region_name, "instance_id": instance_id,
            "instance_name": asset.get("cloud_instance_name") or instance_id,
            "vpc_id": asset.get("cloud_vpc_id") or "",
            "vpc_name": asset.get("cloud_vpc_name") or "",
            "vpc_cidr": asset.get("cloud_vpc_cidr") or "",
            "subnet_ids": db.dec(asset.get("cloud_subnet_ids"), []) or [],
            "security_groups": db.dec(asset.get("cloud_security_groups"), []) or [],
        }
    sg_ids = [x.get("id") for x in (inst.get("security_groups") or []) if isinstance(x, dict) and x.get("id")]
    vpc_id = inst.get("vpc_id") or ""
    try:
        all_sgs = list_security_groups(ak, sk, region_id)
        vpcs = list_vpcs(ak, sk, region_id)
        subnets = list_subnets(ak, sk, region_id, vpc_id) if vpc_id else []
    except CtyunError as exc:
        raise ApiError(E_CONFLICT, f"读取天翼云 VPC/安全组失败：{exc}", 409) from exc
    vpc = next((v for v in vpcs if (v.get("vpcID") or v.get("id")) == vpc_id), None)
    if vpc is None and vpc_id:
        vpc = {"vpcID": vpc_id, "name": inst.get("vpc_name") or vpc_id, "CIDR": inst.get("vpc_cidr") or ""}
    if vpc is None:
        vpc = {"vpcID": "", "name": "未关联 VPC", "CIDR": ""}
    vpc_info = _vpc_summary(vpc, subnets, region_id, region_name)
    sg_map = {sg.get("id"): sg for sg in all_sgs}
    attached = []
    missing_sg_ids = []
    for sg_id in sg_ids:
        if sg_id in sg_map:
            attached.append(analyze_security_group(sg_map[sg_id], region_id, region_name))
        else:
            missing_sg_ids.append(sg_id)
    return {
        "linked": True,
        "region_id": region_id,
        "region_name": region_name,
        "instance_id": instance_id,
        "instance_name": inst.get("instance_name") or instance_id,
        "vpc": vpc_info,
        "security_groups": attached,
        "missing_security_group_ids": missing_sg_ids,
    }


def cloud_vpc_value(ctx: dict) -> str:
    if not ctx.get("linked"):
        return "not-cloud|未关联天翼云主机，不适用"
    vpc = ctx.get("vpc") or {}
    head = "compliant" if vpc.get("compliant") else "noncompliant"
    subs = vpc.get("subnets") or []
    sub_txt = "、".join(f"{s['name'] or s['subnet_id']}({s['cidr']})" for s in subs) or "无子网"
    detail = vpc.get("summary") or (
        f"VPC {vpc.get('name') or vpc.get('vpc_id')}（{vpc.get('cidr') or '未知网段'}，{ctx.get('region_name')}）"
        f"共 {len(subs)} 个子网：{sub_txt}")
    return f"{head}|{detail}"


def cloud_security_group_value(ctx: dict) -> str:
    if not ctx.get("linked"):
        return "not-cloud|未关联天翼云主机，不适用"
    sgs = ctx.get("security_groups") or []
    missing = ctx.get("missing_security_group_ids") or []
    if not sgs and not missing:
        return "noncompliant|云主机未关联任何安全组，入方向未受安全组保护"
    bad = [sg for sg in sgs if not sg.get("compliant")]
    if bad:
        parts = []
        for sg in bad:
            rules_txt = []
            for v in sg.get("violations") or []:
                reasons = "，".join(v.get("reasons") or [])
                rules_txt.append(f"入方向 {v.get('protocol')} {v.get('port_range')} 来源 {v.get('source')}：{reasons}")
            parts.append(f"{sg.get('security_group_name') or sg.get('security_group_id')}({sg.get('security_group_id')})：" + "；".join(rules_txt))
        if missing:
            parts.append("关联的安全组不存在：" + "、".join(missing))
        return "noncompliant|" + " ｜ ".join(parts)
    if missing:
        # 关联的安全组在云侧查不到：入方向规则无从核对，不能按合规处理
        return "noncompliant|关联的安全组在云侧不存在：" + "、".join(missing)
    names = "、".join(f"{sg.get('security_group_name') or sg.get('security_group_id')}({sg.get('security_group_id')})" for sg in sgs)
    return f"compliant|安全组 {names or '（无）'} 入方向规则符合最小化要求"


def asset_cloud_check(asset_id: str) -> dict:
    """按当前主机实时只读检查云侧 VPC 子网与安全组入方向，返回逐项判定明细。

    - 未关联天翼云主机：linked=False，不适用；
    - 已关联：实时调用天翼云只读 OpenAPI 拉取实例/VPC/子网/安全组并给出 CLOUD-001/002 结论；
    - 未配置凭据或接口失败：抛 ApiError，由前端提示原因（不伪造“合规”结论）。
    """
    from . import assets as assets_svc

    asset = assets_svc.raw_asset(asset_id)
    ctx = cloud_asset_context(dict(asset))
    if not ctx.get("linked"):
        return {
            "asset_id": asset_id,
            "hostname": asset.get("hostname") or asset_id,
            "linked": False,
            "provider": "ctyun",
            "provider_label": "天翼云",
            "readonly": True,
            "checked_at": db.utcnow(),
            "message": "当前主机未关联天翼云云主机，云侧只读检查不适用",
        }
    vpc = ctx.get("vpc") or {}
    subs = vpc.get("subnets") or []
    vpc_ok = bool(vpc.get("compliant"))
    vpc_detail = "、".join(f"{s.get('name') or s.get('subnet_id')}（{s.get('cidr') or '未知网段'}）" for s in subs) or "无子网"
    vpc_summary = vpc.get("summary") or (
        f"VPC {vpc.get('name') or vpc.get('vpc_id')}（{vpc.get('cidr') or '未知网段'}，{ctx.get('region_name')}）"
        f"共 {len(subs)} 个子网：{vpc_detail}"
    )

    sgs = ctx.get("security_groups") or []
    missing = ctx.get("missing_security_group_ids") or []
    bad = [sg for sg in sgs if not sg.get("compliant")]
    violation_count = sum(len(sg.get("violations") or []) for sg in sgs)
    if not sgs and not missing:
        sg_ok = False
        sg_summary = "云主机未关联任何安全组，入方向未受安全组保护"
    elif bad or missing:
        sg_ok = False
        bits = []
        if bad:
            bits.append(f"{len(bad)}/{len(sgs)} 个安全组入方向规则不符合最小化要求（共 {violation_count} 条违规规则）")
        if missing:
            bits.append("关联的安全组在云侧不存在：" + "、".join(missing))
        sg_summary = "；".join(bits)
    else:
        sg_ok = True
        names = "、".join(f"{sg.get('security_group_name') or sg.get('security_group_id')}({sg.get('security_group_id')})" for sg in sgs)
        sg_summary = f"已关联安全组 {names}，入方向规则均符合最小化要求"

    return {
        "asset_id": asset_id,
        "hostname": asset.get("hostname") or asset_id,
        "linked": True,
        "provider": "ctyun",
        "provider_label": "天翼云",
        "readonly": True,
        "region_id": ctx.get("region_id"),
        "region_name": ctx.get("region_name"),
        "instance_id": ctx.get("instance_id"),
        "instance_name": ctx.get("instance_name"),
        "checked_at": db.utcnow(),
        "vpc": vpc,
        "vpc_check": {
            "rule_id": "CLOUD-001",
            "compliant": vpc_ok,
            "requirement": "VPC 内至少 2 个子网；或仅有 1 个子网且其为 VPC 网段的真子集（不是全等，VPC 内仍可继续扩展子网）",
            "summary": vpc_summary,
            "value": cloud_vpc_value(ctx),
        },
        "security_groups": sgs,
        "missing_security_group_ids": missing,
        "sg_check": {
            "rule_id": "CLOUD-002",
            "compliant": sg_ok,
            "requirement": "安全组入方向最小化：禁止 22/3389 等高危端口对 0.0.0.0/0、::/0 放行，禁止全端口放行",
            "summary": sg_summary,
            "value": cloud_security_group_value(ctx),
        },
    }


# ------------------------------------------------------------------ 账号级云资源只读扫描

def _scan_region(ak: str, sk: str, name: str, rid: str) -> dict:
    out = {"region_id": rid, "region_name": name, "vpcs": [], "sgs": [], "errors": []}
    try:
        vpcs = list_vpcs(ak, sk, rid)
    except CtyunError as exc:
        return {**out, "errors": [str(exc)]}
    for vpc in vpcs:
        vpc_id = vpc.get("vpcID") or vpc.get("id") or ""
        try:
            subnets = list_subnets(ak, sk, rid, vpc_id)
        except CtyunError as exc:
            out["errors"].append(f"VPC {vpc_id} 子网读取失败：{exc}")
            subnets = []
        out["vpcs"].append(_vpc_summary(vpc, subnets, rid, name))
    try:
        for sg in list_security_groups(ak, sk, rid):
            out["sgs"].append(analyze_security_group(sg, rid, name))
    except CtyunError as exc:
        out["errors"].append(str(exc))
    return out


def scan_resources(region_ids: list[str] | None = None, save: bool = True) -> dict:
    """只读扫描所选资源池：列出不符合要求的 VPC（子网 < 2）与安全组（入方向非最小化）。"""
    ak, sk = _require_credentials()
    pairs = _region_pairs(region_ids)
    results: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        futs = [ex.submit(_scan_region, ak, sk, name, rid) for name, rid in pairs]
        for fut in futs:
            results.append(fut.result())
    vpcs_total = 0
    sgs_total = 0
    bad_vpcs: list[dict] = []
    bad_sgs: list[dict] = []
    errors: list[dict] = []
    regions_failed = 0
    for res in results:
        if res["errors"]:
            regions_failed += 1
        for err in res["errors"]:
            errors.append({"region_id": res["region_id"], "region_name": res["region_name"], "error": err})
        for vpc in res["vpcs"]:
            vpcs_total += 1
            if not vpc["compliant"]:
                bad_vpcs.append(vpc)
        for sg in res["sgs"]:
            sgs_total += 1
            if not sg["compliant"]:
                bad_sgs.append(sg)
    from . import assets as assets_svc  # noqa: F401 - 仅确保服务已初始化

    linked_assets = db.query(
        "SELECT id, hostname, management_ip, cloud_region_id, cloud_instance_id FROM assets "
        "WHERE deleted_at IS NULL AND cloud_instance_id <> '' ORDER BY hostname"
    )
    for item in bad_vpcs:
        item["linked_assets"] = [
            {"asset_id": a["id"], "hostname": a["hostname"]}
            for a in linked_assets
            if a["cloud_region_id"] == item["region_id"] and a.get("cloud_instance_id")
        ][:20]
    for item in bad_sgs:
        item["linked_assets"] = [
            {"asset_id": a["id"], "hostname": a["hostname"]}
            for a in linked_assets
            if a["cloud_region_id"] == item["region_id"]
        ][:20]
    bad_vpcs.sort(key=lambda x: (x["region_name"], x["name"], x["vpc_id"]))
    bad_sgs.sort(key=lambda x: (x["region_name"], x["vpc_name"], x["security_group_name"], x["security_group_id"]))
    result = {
        "provider": "ctyun",
        "provider_label": "天翼云",
        "readonly": True,
        "scanned_at": db.utcnow(),
        "region_count": len(pairs),
        "region_names": [name for name, _ in pairs],
        "summary": {
            "vpcs_total": vpcs_total,
            "vpcs_noncompliant": len(bad_vpcs),
            "security_groups_total": sgs_total,
            "security_groups_noncompliant": len(bad_sgs),
            "regions_failed": regions_failed,
            "errors": len(errors),
        },
        "noncompliant_vpcs": bad_vpcs,
        "noncompliant_security_groups": bad_sgs,
        "errors": errors[:50],
    }
    if save:
        db.set_setting(SETTING_LAST_SCAN, json.dumps(result, ensure_ascii=False))
    if len(pairs) and len(errors) >= len(pairs) and not vpcs_total and not sgs_total:
        raise ApiError(E_PARAM, "天翼云资源只读检查失败：" + (errors[0]["error"] if errors else "所有资源池均不可用"), 422,
                       hint="请检查 AK/SK 是否正确、是否具备只读权限，以及本机到天翼云 OpenAPI 的网络连通性")
    return result


def last_scan() -> dict | None:
    raw = db.setting(SETTING_LAST_SCAN)
    try:
        return json.loads(raw) if raw else None
    except (TypeError, ValueError):
        return None


# ------------------------------------------------------------------ 只读连通测试

def test_connection(payload: dict | None = None) -> dict:
    payload = payload or {}
    ak, sk = _require_credentials(str(payload.get("ak") or "").strip() or None,
                                  str(payload.get("sk") or "").strip() or None)
    ids = payload.get("region_ids")
    if isinstance(ids, str):
        ids = [x.strip() for x in ids.replace("，", ",").split(",") if x.strip()]
    pairs = _region_pairs(ids if isinstance(ids, list) and ids else None)
    ok_regions = 0
    errors: list[dict] = []
    instance_count = 0

    def work(pair):
        name, rid = pair
        try:
            return name, rid, len(list_instances(ak, sk, rid)), ""
        except CtyunError as exc:
            return name, rid, 0, str(exc)

    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
        for name, rid, count, err in ex.map(work, pairs):
            if err:
                errors.append({"region_id": rid, "region_name": name, "error": err})
            else:
                ok_regions += 1
                instance_count += count
    return {
        "ok": ok_regions > 0,
        "region_count": len(pairs),
        "regions_ok": ok_regions,
        "regions_failed": len(errors),
        "instance_count": instance_count,
        "errors": errors[:20],
        "message": (f"连通成功：{ok_regions}/{len(pairs)} 个资源池可访问，共发现 {instance_count} 台云主机"
                    if ok_regions else "连通失败：所有资源池均无法访问"),
    }
