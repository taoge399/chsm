# ADR-0001: 独立仓库与版本对象分离

Status: accepted（仓库归属）/ proposed（版本对象分离）
Date: 2026-12-14

## Context

- 用户要求在 `D:/learn/code` 创建项目并用 git 做版本管理，且项目需具备升级、打补丁能力。
- 检查发现 `D:/learn` 已是 git 仓库根（`git rev-parse --show-toplevel` = `D:/learn`），`master` 无任何提交、无 `.gitignore`，含大量无关学习资料与脚本。
- 若在该层级复用仓库，发版 tag 与 CHANGELOG 无法只针对 CHSM；若直接嵌套 `git init` 而不排除，父仓库会把整个项目当未跟踪目录。

## Decision 1（accepted）：独立仓库 + 父级本地排除

在 `D:/learn/code/chsm` 初始化独立仓库（`main`），并在 `D:/learn/.git/info/exclude` 追加 `code/chsm/`。
用户已在选项中确认"独立仓库（推荐）"。

**后果**：项目有干净独立的提交历史；父仓库文件与既有学习资料不受影响；父仓库排除规则是本地配置（不进父仓库提交），换机器克隆父仓库时需重新配置（可通过 `core.excludesFile` 或父仓库 `.gitignore` 替代）。

## Decision 2（proposed）：六类版本对象独立版本化

`platform` / `rules-pack` / `blueprint` / `compat-matrix` / `agent` / `offline-media` 各自独立版本、独立签名、独立发布、独立灰度、独立回滚。

**理由**：交付单冻结蓝图与规则库版本，旧报告必须可复现，因此规则库必须多版本共存而不能就地覆盖；改一条基线规则不应触发平台代码发版；平台 PATCH 也不应改变规则语义。

**备选（已否决）**：单一版本号绑定全部对象——会导致"改一条规则要发一版平台"，且现场升级极易覆盖客户自定义内容。

**后果**：升级器需维护版本组合清单与兼容区间；`offline-media` manifest 成为唯一组合真相；CI 需校验组合兼容性。

## 待确认

离线验签公钥分发与私钥托管方式、支持周期/LTS 窗口、RTO/RPO。
