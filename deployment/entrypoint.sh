#!/bin/sh
# CHSM 容器入口。
# 原则：启动前先把"能不能跑"检查掉，而不是等第一个用户点进来才发现。
set -eu

echo "[chsm] 版本：$(cat /app/VERSION 2>/dev/null || echo unknown)"
echo "[chsm] 执行器：${CHSM_EXECUTOR:-simulate}　演示模式：${CHSM_DEMO:-1}"

mkdir -p "${CHSM_VAR_DIR:-/app/var}/backups" "${CHSM_VAR_DIR:-/app/var}/reports"

# 数据库目录必须可写，否则权限不对会以"接口不存在"这种误导性错误暴露出来
if ! touch "${CHSM_VAR_DIR:-/app/var}/.write-test" 2>/dev/null; then
    echo "[chsm] 致命：数据目录不可写：${CHSM_VAR_DIR:-/app/var}" >&2
    echo "[chsm] 处理：确认挂载卷属主为 uid 10001（chown -R 10001:10001 ./var）" >&2
    exit 1
fi
rm -f "${CHSM_VAR_DIR:-/app/var}/.write-test"

# 生产部署的护栏：演示模式、仿真执行器同时开着，却声明是生产，直接拒绝启动。
if [ "${CHSM_DEMO:-1}" = "1" ] && [ "${CHSM_ENV:-}" = "production" ]; then
    echo "[chsm] 致命：CHSM_ENV=production 却开启了演示模式（CHSM_DEMO=1）" >&2
    echo "[chsm] 处理：设置 CHSM_DEMO=0 后重启；演示账号不允许出现在生产环境" >&2
    exit 1
fi

echo "[chsm] 启动自检…"
python /app/scripts/chsmctl.py doctor || {
    code=$?
    if [ "$code" = "1" ]; then
        echo "[chsm] 自检存在硬错误，已中止启动（生产环境不允许带病上线）" >&2
        echo "[chsm] 处理：修好上面列出的项，或临时设置 CHSM_SKIP_DOCTOR=1 仅用于排障" >&2
        [ "${CHSM_SKIP_DOCTOR:-0}" = "1" ] || exit 1
    fi
}

exec python /app/run.py
