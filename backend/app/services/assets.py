"""资产管理：纳管、查询、批量导入、连通性检测、状态重置。

两条硬规则：
- 解除纳管只做软删除，平台永远不删除客户的云主机/物理机；
- 资产状态（在线/离线/兼容性）不允许前端直接改，只能由探测结果或实机验证登记写入。
"""

from __future__ import annotations

import csv
import io

from ..core import db
from ..core.auth import require
from ..core.errors import ApiError, E_CONFLICT, E_NOT_FOUND, E_PARAM
from ..executors import simulate
from ..executors.base import get_executor
from ..rules import engine
from . import policy

REQUIRED_IMPORT_FIELDS = ("hostname", "management_ip", "os_family", "os_name", "os_version", "environment")
# 提权方式：平台不保存主机口令，BatchMode 下只能靠 NOPASSWD 的 sudo -n。
# 普通账号读不到 /etc/shadow、写不了 sshd_config，因此真实主机几乎都要开 sudo。
PRIVILEGE_LABEL = {"none": "不提权", "sudo": "sudo -n 提权"}

# 兼容性结论：pending=未验证（只允许只读体检）、verified=已实机验证、eol=已停止维护
COMPAT_VALUES = {"pending", "verified", "eol"}
LIFECYCLE_VALUES = {"supported", "eol"}
PRIVILEGES = set(PRIVILEGE_LABEL)

OS_FAMILIES = {"rhel", "debian", "openeuler", "kylin", "suse", "other"}


def _parse_ssh_port(value) -> int:
    if value in (None, ""):
        return 22
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        raise ApiError(E_PARAM, f"SSH 端口必须是数字：{value!r}", 422)
    if not 1 <= port <= 65535:
        raise ApiError(E_PARAM, f"SSH 端口超出范围（1-65535）：{port}", 422)
    return port


def _check_lifecycle(value: str) -> str:
    value = (value or "supported").strip().lower()
    if value not in LIFECYCLE_VALUES:
        raise ApiError(E_PARAM, f"未知生命周期取值：{value}", 422,
                       hint=f"可选：{' / '.join(sorted(LIFECYCLE_VALUES))}")
    return value


def _check_provider(value: str) -> str:
    """校验部署形态；旧版云厂商/虚拟化产品取值自动归并，兼容历史 CSV 与调用方。"""
    raw = (value or "other").strip().lower()
    value = policy.DEPLOY_ALIASES.get(raw, raw)
    if value not in policy.DEPLOY_LABEL:
        raise ApiError(E_PARAM, f"未知部署形态：{raw}", 422,
                       hint=f"可选：{' / '.join(sorted(policy.DEPLOY_LABEL))}")
    return value


def _row_to_asset(row: dict) -> dict:
    comp = db.query_one("SELECT * FROM asset_compliance WHERE asset_id=?", (row["id"],))
    total = comp["total"] if comp else 0
    compliant = comp["compliant"] if comp else 0
    return {
        "id": row["id"],
        "hostname": row["hostname"],
        "management_ip": row["management_ip"],
        "business_ip": row["business_ip"],
        "provider": row["provider"],
        "provider_label": policy.DEPLOY_LABEL.get(row["provider"], row["provider"]),
        "environment": row["environment"],
        "environment_label": policy.ENV_LABEL.get(row["environment"], row["environment"]),
        "os_family": row["os_family"],
        "os_name": row["os_name"],
        "os_version": row["os_version"],
        "os_label": f"{row['os_name']} {row['os_version']}",
        "arch": row["arch"],
        "access_type": row["access_type"],
        "credential_ref": row["credential_ref"],
        "privilege": row.get("privilege") or "none",
        "privilege_label": PRIVILEGE_LABEL.get(row.get("privilege") or "none", "不提权"),
        "ssh_port": row["ssh_port"],
        "status": row["status"],
        "compat": row["compat"],
        "lifecycle": row["lifecycle"],
        "business": row["business"],
        "owner": row["owner"],
        "tags": db.dec(row["tags"], []) if "tags" in row else [],
        "note": row.get("note"),
        "compliance": {
            "total": total,
            "compliant": compliant,
            "noncompliant": comp["noncompliant"] if comp else 0,
            "rate": round(compliant * 100 / total) if total else None,
            "updated_at": comp["updated_at"] if comp else None,
        },
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def list_assets(environment: str | None = None, provider: str | None = None,
                os_family: str | None = None, keyword: str | None = None,
                status: str | None = None, limit: int = 200) -> list[dict]:
    sql = "SELECT * FROM assets WHERE deleted_at IS NULL"
    params: list = []
    if environment:
        sql += " AND environment=?"
        params.append(environment)
    if provider:
        sql += " AND provider=?"
        params.append(provider)
    if os_family:
        sql += " AND os_family=?"
        params.append(os_family)
    if status:
        sql += " AND status=?"
        params.append(status)
    if keyword:
        sql += " AND (hostname LIKE ? OR management_ip LIKE ? OR business LIKE ?)"
        like = f"%{keyword}%"
        params.extend([like, like, like])
    sql += " ORDER BY environment DESC, hostname ASC LIMIT ?"
    params.append(max(1, min(limit, 500)))
    return [_row_to_asset(r) for r in db.query(sql, params)]


def get_asset(asset_id: str) -> dict:
    row = db.query_one("SELECT * FROM assets WHERE id=? AND deleted_at IS NULL", (asset_id,))
    if not row:
        raise ApiError(E_NOT_FOUND, "主机不存在或已解除纳管", 404, hint="请回到「主机资产」列表确认")
    return _row_to_asset(row)


def raw_asset(asset_id: str) -> dict:
    row = db.query_one("SELECT * FROM assets WHERE id=? AND deleted_at IS NULL", (asset_id,))
    if not row:
        raise ApiError(E_NOT_FOUND, "主机不存在或已解除纳管", 404)
    return row


def create_asset(payload: dict, user: dict, *, trusted: bool = False) -> dict:
    """新增主机。权限与兼容性护栏：

    - 调用者必须具备 asset.write（路由层也拦一道，服务层兜底防止 CSV 导入等旁路绕过）；
    - compat 决定"是否允许在该发行版上下发变更"，指定非 pending 值需要 system.admin；
    - CSV 导入默认落 pending，需由管理员确认后才能解锁执行。
    """
    if not trusted:
        require(user, "asset.write", "新增主机")
    for field in ("hostname", "management_ip", "os_name", "os_version", "environment"):
        if not payload.get(field):
            raise ApiError(E_PARAM, f"缺少必填字段：{field}", 422)
    env = payload["environment"]
    if env not in policy.ENV_POLICY:
        raise ApiError(E_PARAM, f"未知环境类型：{env}", 422, hint="可选：production / staging / test / delivery")
    os_family = (payload.get("os_family") or "other").lower()
    if os_family not in OS_FAMILIES:
        raise ApiError(E_PARAM, f"未知系统族：{os_family}", 422)
    if db.query_one("SELECT id FROM assets WHERE management_ip=? AND deleted_at IS NULL", (payload["management_ip"],)):
        raise ApiError(E_CONFLICT, "该管理 IP 已被其它主机占用", 409, hint="请检查是否重复录入")

    privilege = (payload.get("privilege") or "none").lower()
    if privilege not in PRIVILEGES:
        raise ApiError(E_PARAM, f"未知提权方式：{privilege}", 422,
                       hint="可选：none（不提权）/ sudo（需要目标机为该账号配置 NOPASSWD）")
    compat = (payload.get("compat") or "pending").strip().lower()
    if compat not in COMPAT_VALUES:
        raise ApiError(E_PARAM, f"未知兼容性取值：{compat}", 422,
                       hint=f"可选：{'/'.join(sorted(COMPAT_VALUES))}")
    if compat != "pending" and not trusted:
        require(user, "system.admin", "指定兼容性验证结论")
    lifecycle = _check_lifecycle(payload.get("lifecycle") or "supported")
    provider = _check_provider(payload.get("provider") or "other")

    now = db.utcnow()
    asset = {
        "id": db.next_id("AST"),
        "hostname": payload["hostname"],
        "management_ip": payload["management_ip"],
        "business_ip": payload.get("business_ip"),
        "provider": provider,
        "environment": env,
        "os_family": os_family,
        "os_name": payload["os_name"],
        "os_version": payload["os_version"],
        "arch": payload.get("arch") or "x86_64",
        "access_type": payload.get("access_type") or "ssh",
        "credential_ref": payload.get("credential_ref"),
        "privilege": privilege,
        "ssh_port": _parse_ssh_port(payload.get("ssh_port")),
        "status": "unknown",
        "compat": compat,
        "lifecycle": lifecycle,
        "business": payload.get("business"),
        "owner": payload.get("owner"),
        "sim_profile": payload.get("sim_profile") or "typical",
        "tags": payload.get("tags") or [],
        "note": payload.get("note"),
        "created_at": now,
        "updated_at": now,
    }
    db.insert("assets", asset)
    from ..core import audit

    audit.audit(user["username"], "asset.created", asset["id"],
                detail={"hostname": asset["hostname"], "env": env, "compat": compat})
    return get_asset(asset["id"])


def update_asset(asset_id: str, payload: dict, user: dict) -> dict:
    require(user, "asset.write", "修改主机")
    asset = raw_asset(asset_id)
    allowed = {"hostname", "business", "owner", "credential_ref", "ssh_port", "tags", "note",
               "business_ip", "compat", "lifecycle", "privilege"}
    data = {k: v for k, v in payload.items() if k in allowed}
    if "compat" in data and data["compat"] != asset["compat"]:
        # 兼容性标记会直接解锁"允许在该发行版上下发变更"，等于放行执行权限，
        # 必须由系统管理员改，并留审计；一线运维只能看不能改。
        require(user, "system.admin", "变更兼容性验证结论")
        if data["compat"] not in COMPAT_VALUES:
            raise ApiError(E_PARAM, f"未知兼容性取值：{data['compat']}", 422,
                           hint=f"可选：{'/'.join(sorted(COMPAT_VALUES))}；verified 表示已实机验证通过")
    if "privilege" in data:
        data["privilege"] = (data["privilege"] or "none").lower()
        if data["privilege"] not in PRIVILEGES:
            raise ApiError(E_PARAM, f"未知提权方式：{data['privilege']}", 422,
                           hint="可选：none / sudo")
    if "ssh_port" in data:
        data["ssh_port"] = _parse_ssh_port(data["ssh_port"])
    if "lifecycle" in data:
        data["lifecycle"] = _check_lifecycle(data["lifecycle"])
    if "environment" in payload and payload["environment"] != asset["environment"]:
        require(user, "system.admin", "变更主机环境属性")
        if payload["environment"] not in policy.ENV_POLICY:
            raise ApiError(E_PARAM, f"未知环境类型：{payload['environment']}", 422,
                           hint="可选：production / staging / test / delivery")
        data["environment"] = payload["environment"]
    if not data:
        return get_asset(asset_id)
    data["updated_at"] = db.utcnow()
    db.update("assets", "id", asset_id, data)
    from ..core import audit

    audit.audit(user["username"], "asset.updated", asset_id, detail={"fields": sorted(data)})
    return get_asset(asset_id)


def delete_asset(asset_id: str, user: dict) -> None:
    require(user, "asset.write", "解除纳管")
    raw_asset(asset_id)
    db.update("assets", "id", asset_id, {"deleted_at": db.utcnow(), "updated_at": db.utcnow()})
    from ..core import audit

    audit.audit(user["username"], "asset.detached", asset_id, detail={"note": "软删除，不动客户主机"})


def test_connection(asset_id: str, user: dict) -> dict:
    require(user, "asset.read", "主机连通性测试")
    row = raw_asset(asset_id)
    ex = get_executor()
    probe = ex.probe(row)
    db.update(
        "assets",
        "id",
        asset_id,
        {"status": "online" if probe.reachable else "offline", "updated_at": db.utcnow()},
    )
    from ..core import audit

    audit.audit(
        user["username"],
        "asset.connection_test",
        asset_id,
        result="success" if probe.reachable else "failure",
        detail={"detail": probe.detail, "executor": ex.name},
    )
    return {"reachable": probe.reachable, "detail": probe.detail, "fingerprint": probe.fingerprint,
            "executor": ex.name, "simulated": ex.simulated}


def trust_host(asset_id: str, user: dict, confirm: bool = False, fingerprint: str | None = None) -> dict:
    """登记主机指纹（两段式）：先扫描返回指纹，人工核对后带 fingerprint 确认写入。"""
    require(user, "asset.write", "登记主机指纹")
    row = raw_asset(asset_id)
    ex = get_executor()
    if not hasattr(ex, "trust_host"):
        raise ApiError(E_CONFLICT, "仿真模式下无需登记主机指纹", 409)
    result = ex.trust_host(row, confirm=bool(confirm), fingerprint=fingerprint)
    from ..core import audit

    action = "asset.trust_host" if confirm else "asset.trust_host_scan"
    audit.audit(user["username"], action, asset_id, result="success" if result.get("ok") else "failure",
                detail={"fingerprint": result.get("fingerprint"), "pending": result.get("pending")})
    return result


def host_detail(asset_id: str) -> dict:
    """主机详情：资产信息 + 逐规则当前值（走执行器读，仿真/真机一致）。"""
    asset = get_asset(asset_id)
    pack = engine.active_pack()
    rules = engine.rules_for(pack["pack_version"], raw_asset(asset_id))
    ex = get_executor()
    read = ex.read_states(raw_asset(asset_id), rules)
    findings = []
    for rule in rules:
        value = read.values.get(engine.state_key(rule), "unknown")
        item = engine.evaluate(rule, value)
        item["error"] = read.errors.get(rule["code"])
        findings.append(item)
    return {
        "asset": asset,
        "pack_version": pack["pack_version"],
        "executor": ex.name,
        "findings": findings,
        "summary": _summarize(findings),
    }


def _summarize(findings: list[dict]) -> dict:
    total = len(findings)
    compliant = sum(1 for f in findings if f["status"] == "compliant")
    return {
        "total": total,
        "compliant": compliant,
        "noncompliant": total - compliant,
        "rate": round(compliant * 100 / total) if total else None,
    }


def import_assets(text: str, user: dict) -> dict:
    """CSV 导入：逐行校验，成功多少报多少，错误行原样返回供下载修正。

    导入与单条新增走同一道权限/兼容性护栏：CSV 模板本身不含 compat 列，默认落 pending；
    导入行即便自带 compat=verified 也需要对应的 system.admin 权限。
    """
    require(user, "asset.write", "批量导入")
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ApiError(E_PARAM, "CSV 为空或缺少表头", 422)
    missing = [f for f in REQUIRED_IMPORT_FIELDS if f not in reader.fieldnames]
    if missing:
        raise ApiError(E_PARAM, f"缺少列：{', '.join(missing)}", 422,
                       hint="请下载模板，按表头填写后重新上传")
    created, errors = 0, []
    for lineno, row in enumerate(reader, start=2):
        clean = {k: (v or "").strip() for k, v in row.items() if k}
        if not any(clean.values()):
            continue
        try:
            create_asset(clean, user)
            created += 1
        except ApiError as exc:
            errors.append({"line": lineno, "hostname": clean.get("hostname", ""), "reason": exc.message})
    from ..core import audit

    audit.audit(user["username"], "asset.imported", None, detail={"created": created, "failed": len(errors)})
    return {"created": created, "failed": len(errors), "errors": errors[:50]}


def init_states(asset_id: str, reset: bool = False) -> None:
    """补齐缺失的状态键（仿真模式用）；reset=True 时先清空再重建。"""
    row = raw_asset(asset_id)
    pack = engine.active_pack()
    rules = engine.rules_for(pack["pack_version"], row)
    if reset:
        simulate.reset_states(row, rules)
    else:
        simulate.ensure_states(row, rules)


def refresh_compliance(asset_id: str, pack_version: str, findings: list[dict], scan_ref: str) -> None:
    total = len(findings)
    compliant = sum(1 for f in findings if f["status"] == "compliant")
    unknown = sum(1 for f in findings if f["status"] == "unknown")
    db.execute(
        "INSERT INTO asset_compliance (asset_id, pack_version, total, compliant, noncompliant, unknown, scan_ref, updated_at) "
        "VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(asset_id) DO UPDATE SET pack_version=excluded.pack_version, "
        "total=excluded.total, compliant=excluded.compliant, noncompliant=excluded.noncompliant, "
        "unknown=excluded.unknown, scan_ref=excluded.scan_ref, updated_at=excluded.updated_at",
        (asset_id, pack_version, total, compliant, total - compliant, unknown, scan_ref, db.utcnow()),
    )
