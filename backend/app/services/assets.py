"""资产管理：纳管、查询、批量导入、连通性检测、状态重置。

两条硬规则：
- 解除纳管只做软删除，平台永远不删除客户的云主机/物理机；
- 资产状态（在线/离线/兼容性）不允许前端直接改，只能由探测结果或实机验证登记写入。
"""

from __future__ import annotations

import csv
import io

from ..core import db, vault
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

# 真机验证白名单：(发行版 token, 版本, 架构)。来源限定为 docs/09-real-machine-validation.md
# 中有真机记录的 7 套系统（均为 x86_64）：
#   Ubuntu 26.04、Ubuntu 22.04、CentOS 8、CTyunOS 4 25.07、openEuler 22.03 LTS-SP3、
#   openSUSE Leap 16.0、CentOS 6.8。
# 如实标注：
#   - docs/09 §8 只记录“CentOS Linux 8”，未注明小版本，因此按主版本 8 匹配（8、8.x）；
#   - CTyunOS 25.07 真机 os-release 的 VERSION_ID 为 4，故同时接受版本 4 与 25.07；
#   - openEuler 真机是 22.03 LTS-SP3，但平台只保存 VERSION_ID（22.03），按主版本 22.03 匹配。
# 未列入白名单的发行版 / 版本 / 架构（含 Debian、Kylin、Rocky、AlmaLinux、Anolis、OpenCloudOS、
# CentOS Stream、各 aarch64 等）一律 pending，只允许只读体检蓝图（bp-check-linux）。
VERIFIED_WHITELIST = (
    ("ubuntu", "26.04", "x86_64"),
    ("ubuntu", "22.04", "x86_64"),
    ("centos", "8", "x86_64"),
    ("centos", "6.8", "x86_64"),
    ("ctyunos", "4", "x86_64"),
    ("ctyunos", "25.07", "x86_64"),
    ("openeuler", "22.03", "x86_64"),
    ("opensuse-leap", "16.0", "x86_64"),
)


def _distro_token(os_family: str, os_name: str, os_version: str = "") -> str:
    """把资产上的系统族 + os_name 归一为白名单里的发行版 token；无法识别的返回空串。"""
    name = (os_name or "").strip().lower()
    ver = (os_version or "").strip()
    if os_family == "debian" and "ubuntu" in name:
        return "ubuntu"
    if os_family == "rhel":
        if "ctyunos" in name:
            return "ctyunos"
        # CentOS Stream 与 RHEL/CentOS Linux 版本语义不同，不纳入真机白名单。
        # 仅 os-release 明确为 NAME="CentOS Linux" 时才识别为 CentOS；
        # 老系统无 os-release 时 redhat-release 回退解析为 "CentOS"（docs/09 的 6.8 真机），
        # 仅按 6.8 放行，避免 os_name 不含 "Stream" 的 CentOS Stream 8 样本被误判为 verified。
        if "centos linux" in name and "stream" not in name:
            return "centos"
        if name == "centos" and "stream" not in name and ver.startswith("6.8"):
            return "centos"
    if os_family == "openeuler" and "openeuler" in name:
        return "openeuler"
    if os_family == "suse" and "opensuse" in name and "leap" in name:
        return "opensuse-leap"
    return ""


def _norm_arch(arch: str) -> str:
    a = (arch or "").strip().lower()
    return {"amd64": "x86_64", "x64": "x86_64", "arm64": "aarch64"}.get(a, a)


def _version_matches(version: str, expected: str) -> bool:
    v = (version or "").strip()
    if not v or not expected:
        return False
    return v == expected or v.startswith(expected + ".")


def _initial_compat(os_family: str, os_name: str = "", os_version: str = "", arch: str = "") -> str:
    """快速纳管时的初始兼容性结论：仅在真机验证白名单内为 verified，其余一律 pending。"""
    token = _distro_token(os_family, os_name, os_version)
    arch_n = _norm_arch(arch)
    if not token or not arch_n:
        return "pending"
    for distro, version, whitelist_arch in VERIFIED_WHITELIST:
        if distro == token and whitelist_arch == arch_n and _version_matches(os_version, version):
            return "verified"
    return "pending"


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
    linked = bool(row.get("cloud_instance_id"))
    cloud = None
    if linked or row.get("cloud_provider"):
        cloud = {
            "provider": row.get("cloud_provider") or "ctyun",
            "provider_label": "天翼云" if (row.get("cloud_provider") or "ctyun") == "ctyun" else row.get("cloud_provider"),
            "region_id": row.get("cloud_region_id") or "",
            "region_name": row.get("cloud_region_name") or "",
            "instance_id": row.get("cloud_instance_id") or "",
            "instance_name": row.get("cloud_instance_name") or "",
            "vpc_id": row.get("cloud_vpc_id") or "",
            "vpc_name": row.get("cloud_vpc_name") or "",
            "vpc_cidr": row.get("cloud_vpc_cidr") or "",
            "subnet_ids": db.dec(row.get("cloud_subnet_ids"), []) or [],
            "security_groups": db.dec(row.get("cloud_security_groups"), []) or [],
            "synced_at": row.get("cloud_synced_at"),
        }
    return {
        "id": row["id"],
        "hostname": row["hostname"],
        "management_ip": row["management_ip"],
        "business_ip": row["business_ip"],
        "provider": row["provider"],
        "provider_label": policy.DEPLOY_LABEL.get(row["provider"], row["provider"]),
        "environment": row["environment"],
        "environment_label": policy.ENV_LABEL.get(row["environment"], row["environment"]) if row["environment"] else "待补充",
        "os_family": row["os_family"],
        "os_name": row["os_name"],
        "os_version": row["os_version"],
        "os_label": f"{row['os_name']} {row['os_version']}",
        "arch": row["arch"],
        "access_type": row["access_type"],
        "credential_ref": row["credential_ref"],
        "has_password": bool(row.get("ssh_password")),
        "privilege": row.get("privilege") or "none",
        "privilege_label": PRIVILEGE_LABEL.get(row.get("privilege") or "none", "不提权"),
        "sudo_mode": row.get("sudo_mode") or "",
        "ssh_port": row["ssh_port"],
        "status": row["status"],
        "status_detail": row.get("status_detail") or "",
        "compat": row["compat"],
        "lifecycle": row["lifecycle"],
        "business": row["business"],
        "owner": row["owner"],
        "cloud_linked": linked,
        "cloud": cloud,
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
    for field in ("hostname", "management_ip", "os_name", "os_version", "environment", "os_family",
                  "arch", "access_type", "credential_ref", "business_ip", "business", "owner", "note",
                  "privilege", "sudo_mode", "compat", "sim_profile", "provider", "lifecycle"):
        value = payload.get(field)
        if value is not None and not isinstance(value, str):
            raise ApiError(E_PARAM, f"{field} 必须是字符串", 422)
    tags = payload.get("tags")
    if tags is not None and (not isinstance(tags, list) or not all(isinstance(t, str) for t in tags)):
        raise ApiError(E_PARAM, "tags 必须是字符串数组", 422)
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
    ssh_password = payload.get("ssh_password")
    if ssh_password is not None and not isinstance(ssh_password, str):
        raise ApiError(E_PARAM, "SSH 密码必须是字符串", 422)
    if ssh_password and ("\n" in ssh_password or "\r" in ssh_password):
        raise ApiError(E_PARAM, "SSH 密码不能包含换行", 422)
    sudo_mode = (payload.get("sudo_mode") or "").strip().lower()
    if sudo_mode not in ("", "nopass", "password"):
        raise ApiError(E_PARAM, f"未知提权模式：{sudo_mode}", 422)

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
        "ssh_password": vault.encrypt(ssh_password) if ssh_password else None,
        "sudo_mode": sudo_mode,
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


def _credential_payload(payload: dict, exclude_asset_id: str | None = None) -> tuple[str, str, str, int]:
    """校验「IP + SSH 用户名 + 密码」录入方式并返回 (ip, username, password, port)。

    exclude_asset_id 用于编辑主机时排除自身，避免管理 IP 与自己冲突。
    """
    from ..core import config

    raw_ip = payload.get("management_ip")
    raw_user = payload.get("username") if payload.get("username") is not None else payload.get("credential_ref")
    if raw_ip is not None and not isinstance(raw_ip, str):
        raise ApiError(E_PARAM, "管理 IP 必须是字符串", 422)
    if raw_user is not None and not isinstance(raw_user, str):
        raise ApiError(E_PARAM, "SSH 用户名必须是字符串", 422)
    ip = (raw_ip or "").strip()
    username = (raw_user or "").strip()
    password = payload.get("password") if payload.get("password") is not None else payload.get("ssh_password")
    if not ip:
        raise ApiError(E_PARAM, "请填写管理 IP", 422)
    if not username:
        raise ApiError(E_PARAM, "请填写 SSH 用户名", 422)
    if not isinstance(password, str) or not password:
        raise ApiError(E_PARAM, "请填写 SSH 密码", 422)
    if "\n" in password or "\r" in password:
        raise ApiError(E_PARAM, "SSH 密码不能包含换行", 422)
    if config.EXECUTOR != "ssh":
        raise ApiError(E_CONFLICT, "当前为仿真执行通道，无法连接真实主机", 409,
                       hint="请以默认的 CHSM_EXECUTOR=ssh 启动平台")
    sql = "SELECT id FROM assets WHERE management_ip=? AND deleted_at IS NULL"
    params: list = [ip]
    if exclude_asset_id:
        sql += " AND id<>?"
        params.append(exclude_asset_id)
    if db.query_one(sql, params):
        raise ApiError(E_CONFLICT, "该管理 IP 已在纳管列表中", 409, hint="如需重新录入请先删除原主机")
    return ip, username, password, _parse_ssh_port(payload.get("ssh_port"))


def _discover(ip: str, port: int, username: str, password: str) -> dict:
    from ..executors import ssh as ssh_exec

    try:
        return ssh_exec.discover_host(ip, port, username, password)
    except ssh_exec.HostDiscoveryError as exc:
        raise ApiError(E_PARAM, str(exc), 422) from exc


def probe_new_host(payload: dict, user: dict) -> dict:
    """新增主机前的探测：IP + 用户名 + 密码 → 自动识别系统、架构、提权方式与主机指纹。"""
    require(user, "asset.write", "探测主机")
    ip, username, password, port = _credential_payload(payload)
    info = _discover(ip, port, username, password)
    from ..core import audit

    audit.audit(user["username"], "asset.probed", None, result="success",
                detail={"ip": ip, "os": f"{info['os_name']} {info['os_version']}", "family": info["os_family"]})
    return {
        "management_ip": ip,
        "ssh_port": port,
        "username": username,
        "hostname": info["hostname"],
        "os_name": info["os_name"],
        "os_version": info["os_version"],
        "os_family": info["os_family"],
        "arch": info["arch"],
        "privilege": info["privilege"],
        "privilege_label": PRIVILEGE_LABEL.get(info["privilege"], "不提权"),
        "sudo_mode": info["sudo_mode"],
        "compat": _initial_compat(info["os_family"], info["os_name"], info["os_version"], info["arch"]),
        "fingerprint": info["fingerprint"],
    }


def quick_add_host(payload: dict, user: dict) -> dict:
    """快速新增主机：只需 IP / SSH 用户名 / 密码 + 指纹确认，其余字段由系统探测写入。

    指纹必须与前端确认时展示的一致（两段式核对，不做静默信任）。
    主机名、操作系统、系统族、架构、提权方式全部由系统探测写入；环境为必填项、不设默认，由调用方明确指定。
    """
    require(user, "asset.write", "新增主机")
    ip, username, password, port = _credential_payload(payload)
    fingerprint = str(payload.get("fingerprint") or "").strip()
    if not fingerprint:
        raise ApiError(E_PARAM, "缺少主机指纹确认", 422, hint="请先探测主机并核对指纹后再确认添加")
    env = str(payload.get("environment") or "").strip().lower()
    if not env:
        raise ApiError(E_PARAM, "请选择主机环境（必填项）", 422,
                       hint="可选：production（生产）/ staging（预生产）/ test（测试）/ delivery（初始交付）")
    if env not in policy.ENV_POLICY:
        raise ApiError(E_PARAM, f"未知环境类型：{env}", 422,
                       hint="可选：production / staging / test / delivery")
    info = _discover(ip, port, username, password)
    if info["fingerprint"] != fingerprint:
        raise ApiError(E_CONFLICT, f"主机指纹不一致（探测到 {info['fingerprint']}），已拒绝添加", 409,
                       hint="主机密钥可能在两次连接间发生变化，请重新探测并核对")
    detected = {
        "hostname": info["hostname"] or ip,
        "management_ip": ip,
        "os_family": info["os_family"],
        "os_name": info["os_name"] or "Linux",
        "os_version": info["os_version"] or "unknown",
        "arch": info["arch"],
        "environment": env,
        "provider": "other",
        "ssh_port": port,
        "credential_ref": username,
        "ssh_password": password,
        "privilege": info["privilege"],
        "sudo_mode": info["sudo_mode"],
        "compat": _initial_compat(info["os_family"], info["os_name"], info["os_version"], info["arch"]),
    }
    asset = create_asset(detected, user)
    from ..executors import ssh as ssh_exec
    from ..core import audit

    try:
        ssh_exec.write_known_hosts(asset["id"], info["keys"])
    except OSError as exc:
        db.execute("DELETE FROM assets WHERE id=?", (asset["id"],))
        raise ApiError(E_PARAM, f"主机指纹写入失败：{exc}", 422) from exc
    db.update("assets", "id", asset["id"], {"status": "online", "status_detail": "", "updated_at": db.utcnow()})
    audit.audit(user["username"], "asset.discovered", asset["id"], result="success",
                detail={"ip": ip, "os": f"{info['os_name']} {info['os_version']}",
                        "family": info["os_family"], "privilege": info["privilege"]})
    return get_asset(asset["id"])


def probe_edit_host(asset_id: str, payload: dict, user: dict) -> dict:
    """编辑主机时的连接探测：与新增主机一致，额外允许沿用该主机已保存的 SSH 口令。"""
    require(user, "asset.write", "探测主机")
    row = raw_asset(asset_id)
    payload = dict(payload or {})
    if not payload.get("password") and not payload.get("ssh_password"):
        stored = vault.decrypt(row.get("ssh_password") or "")
        if stored:
            payload["password"] = stored
    ip, username, password, port = _credential_payload(payload, exclude_asset_id=asset_id)
    info = _discover(ip, port, username, password)
    from ..core import audit

    audit.audit(user["username"], "asset.edit_probed", asset_id, result="success",
                detail={"ip": ip, "os": f"{info['os_name']} {info['os_version']}", "family": info["os_family"]})
    return {
        "management_ip": ip,
        "ssh_port": port,
        "username": username,
        "hostname": info["hostname"],
        "os_name": info["os_name"],
        "os_version": info["os_version"],
        "os_family": info["os_family"],
        "arch": info["arch"],
        "privilege": info["privilege"],
        "privilege_label": PRIVILEGE_LABEL.get(info["privilege"], "不提权"),
        "sudo_mode": info["sudo_mode"],
        "compat": _initial_compat(info["os_family"], info["os_name"], info["os_version"], info["arch"]),
        "fingerprint": info["fingerprint"],
    }


def edit_form(asset_id: str, user: dict) -> dict:
    """编辑主机弹窗回填数据（与新增主机同一套字段）。

    SSH 口令仅在具备 asset.write 的编辑场景下解密回填；未保存口令的资产（如自动导入的云主机）返回空串。
    """
    require(user, "asset.write", "编辑主机")
    row = raw_asset(asset_id)
    password = vault.decrypt(row.get("ssh_password") or "") if row.get("ssh_password") else ""
    return {
        "asset": _row_to_asset(row),
        "management_ip": row["management_ip"],
        "ssh_port": row["ssh_port"],
        "username": row.get("credential_ref") or "root",
        "password": password,
        "has_password": bool(row.get("ssh_password")),
        "environment": row.get("environment") or "",
        "note": row.get("note") or "",
    }


def reconnect_asset(asset_id: str, payload: dict, user: dict) -> dict:
    """编辑主机时更新连接参数：与新增主机一样「探测 → 核对指纹 → 写回」。

    指纹必须与探测时展示的一致；密码留空时沿用该主机已保存的口令（未保存口令则必须填写）。
    系统族/OS/提权方式/兼容性结论均由探测结果自动判定；环境、备注按表单提交。
    """
    require(user, "asset.write", "编辑主机")
    row = raw_asset(asset_id)
    payload = dict(payload or {})
    if not payload.get("password") and not payload.get("ssh_password"):
        stored = vault.decrypt(row.get("ssh_password") or "")
        if not stored:
            raise ApiError(E_PARAM, "请填写 SSH 密码", 422, hint="该主机尚未保存 SSH 口令")
        payload["password"] = stored
    ip, username, password, port = _credential_payload(payload, exclude_asset_id=asset_id)
    fingerprint = str(payload.get("fingerprint") or "").strip()
    if not fingerprint:
        raise ApiError(E_PARAM, "缺少主机指纹确认", 422, hint="请先探测主机并核对指纹后再保存")
    env = str(payload.get("environment") or "").strip().lower()
    if not env:
        raise ApiError(E_PARAM, "请选择主机环境（必填项）", 422,
                       hint="可选：production（生产）/ staging（预生产）/ test（测试）/ delivery（初始交付）")
    if env not in policy.ENV_POLICY:
        raise ApiError(E_PARAM, f"未知环境类型：{env}", 422,
                       hint="可选：production / staging / test / delivery")
    if env != row.get("environment"):
        require(user, "system.admin", "变更主机环境属性")
    info = _discover(ip, port, username, password)
    if info["fingerprint"] != fingerprint:
        raise ApiError(E_CONFLICT, f"主机指纹不一致（探测到 {info['fingerprint']}），已拒绝保存", 409,
                       hint="主机密钥可能在两次连接间发生变化，请重新探测并核对")
    compat = _initial_compat(info["os_family"], info["os_name"], info["os_version"], info["arch"])
    data = {
        "management_ip": ip,
        "ssh_port": port,
        "credential_ref": username,
        "ssh_password": vault.encrypt(password),
        "os_family": info["os_family"],
        "os_name": info["os_name"] or row.get("os_name") or "Linux",
        "os_version": info["os_version"] or row.get("os_version") or "unknown",
        "arch": info["arch"],
        "privilege": info["privilege"],
        "sudo_mode": info["sudo_mode"],
        "environment": env,
        "compat": compat,
        "status": "online",
        "status_detail": info.get("detail") or "",
    }
    if not row.get("hostname") and info.get("hostname"):
        data["hostname"] = info["hostname"]
    if "note" in payload:
        data["note"] = payload.get("note") or None
    try:
        from ..executors import ssh as ssh_exec

        ssh_exec.write_known_hosts(asset_id, info["keys"])
    except OSError as exc:
        raise ApiError(E_PARAM, f"主机指纹写入失败：{exc}", 422) from exc
    data["updated_at"] = db.utcnow()
    db.update("assets", "id", asset_id, data)
    from ..core import audit

    audit.audit(user["username"], "asset.reconnected", asset_id, result="success",
                detail={"ip": ip, "os": f"{info['os_name']} {info['os_version']}",
                        "family": info["os_family"], "privilege": info["privilege"],
                        "env": env, "compat": compat})
    return get_asset(asset_id)


def update_asset(asset_id: str, payload: dict, user: dict) -> dict:
    require(user, "asset.write", "修改主机")
    asset = raw_asset(asset_id)
    allowed = {"hostname", "business", "owner", "credential_ref", "ssh_port", "tags", "note",
               "business_ip", "compat", "lifecycle", "privilege"}
    data = {k: v for k, v in payload.items() if k in allowed}
    for field in ("hostname", "business", "owner", "credential_ref", "business_ip", "note",
                  "compat", "lifecycle", "privilege"):
        if field in data and data[field] is not None and not isinstance(data[field], str):
            raise ApiError(E_PARAM, f"{field} 必须是字符串", 422)
    if "tags" in data and data["tags"] is not None:
        tags = data["tags"]
        if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
            raise ApiError(E_PARAM, "tags 必须是字符串数组", 422)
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
        {"status": "online" if probe.reachable else "offline",
         "status_detail": probe.detail or "",
         "updated_at": db.utcnow()},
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
