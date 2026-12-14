# Changelog

本文件面向使用者，按影响策展，分组使用 Added / Changed / Fixed / Deprecated / Removed / Security，最新在上。它不是 `git log` 的导出。

版本遵循 SemVer，来源为签名 tag；格式参考 Keep a Changelog。

## [Unreleased]

### Added
- 项目骨架与独立 git 仓库（`main`）。
- 需求基线：商用交付版 PRD V1.1（小白化交付向导、商用性需求、验收判据、版本切分）。
- 版本与补丁体系设计：6 类版本对象、4 类变更通道、补丁 manifest 契约、升级状态机、回滚边界、兼容契约、升级回归矩阵。
- Git 工作流与发版规范、能力地图、实施计划、质量门槛、自我批判记录。

### Changed
- 版本与补丁体系、git 规范经一轮对抗式自我批判修订至 V0.2：tag 命名空间与不可变、PONR 后前滚修复、恢复域隔离、升级自身的审批与急停、禁写/可合并路径拆分、三类冻结版本重放、组合兼容门禁、检查器契约冻结、payload 路径与原子性、密钥生命周期阻断门禁、契约基线与 MAJOR 专属契约、`degraded_readonly` 恢复出口（详见 `docs/05-adversarial-review.md`）。

### Note
- 本阶段为规划产物，无运行时行为变更，无业务实现代码；门禁均为"规划中"，未实际跑通。
