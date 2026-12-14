# 补丁介质目录

本目录存放**平台自身**的补丁包（不是主机加固内容）。`chsmctl patch` 默认扫描这里。

```
deployment/patches/
└── P-2026.001/
    ├── manifest.json        # 机器可读契约，见下表
    ├── checksums.sha256     # 逐文件 sha256，安装前必须逐一校验通过
    ├── CHANGES.md           # 给现场人看的变更说明
    ├── signature            # 发布私钥对 checksums.sha256 的签名（openssl dgst -sha256）
    └── payload/             # 载荷：路径即安装后的仓库相对路径
        └── backend/app/...
```

## manifest.json 必填字段

| 字段 | 说明 |
|---|---|
| `patch_id` | 全局唯一、不可复用；同一 id 不允许重试，重试要换新 id |
| `attempt` | 重试序号（同 id 内递增，平台目前只用于记录） |
| `kind` | `patch` / `hotfix` / `content` |
| `target_component` | `platform` / `rules-pack` / `blueprint` / `agent` / `compat-matrix` |
| `version` / `to_version` | 补丁带来的目标版本 |
| `from_versions[]` | **精确列举**可应用的平台版本，不在列表里的直接拒绝 |
| `payload_files[]` | 每项含 `path`、`sha256`，可选 `mode`、`replace_strategy`（`replace` / `delete`） |
| `requires[]` / `conflicts[]` | 前置补丁与互斥补丁 |
| `db_migrations[]` | `patch` / `hotfix` 必须为空（改 schema 必须升 MINOR 走 release） |
| `breaks_contract` | `patch` / `hotfix` 必须为 `false` |
| `rollback` | `{strategy, point_of_no_return}` |
| `built_from_tag` | 构建来源 tag，便于追溯 |

## 现场操作

```bash
python scripts/chsmctl.py patch list                      # 看有哪些补丁、哪些已装
python scripts/chsmctl.py patch inspect deployment/patches/P-2026.001
python scripts/chsmctl.py patch apply   deployment/patches/P-2026.001 --yes
# 重启服务后
python scripts/chsmctl.py doctor
python scripts/chsmctl.py patch rollback P-2026.001 --yes  # 出问题就回滚
```

## 明确不支持（不要指望）

- 三路合并 / `conflict_review` 状态机；
- SBOM、`offline-media` 组合清单校验；
- 断电续跑的分批提交日志。

带这些字段的 manifest 会被**直接拒绝**，而不是静默忽略——见 `backend/app/services/patching.py` 顶部说明。
