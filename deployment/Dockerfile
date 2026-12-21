# CHSM 运行时镜像
#
# 关键取舍：
# 1. 用 slim 基础镜像；主程序仅依赖 Python 标准库。只有「IP + 用户名 + 密码」口令登录
#    需要 paramiko（公钥通道仍走系统 ssh 客户端），因此镜像里额外装 paramiko。
# 2. 装 openssh-client 是给 SSHExecutor 用的——平台不自己实现 SSH 传输，优先调用系统 ssh，
#    这样指纹校验、算法策略、代理跳转都能继承现网既有配置。
# 3. 以非 root 运行，且 /app 只读挂载由 compose 控制；可写目录只有 /app/var。
FROM python:3.12-slim AS base

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    CHSM_HOST=0.0.0.0 \
    CHSM_PORT=8788 \
    CHSM_VAR_DIR=/app/var

RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-client ca-certificates tzdata \
 && rm -rf /var/lib/apt/lists/* \
 && pip install --no-cache-dir paramiko \
 && groupadd -g 10001 chsm \
 && useradd -u 10001 -g chsm -d /app -s /sbin/nologin chsm

WORKDIR /app
COPY . /app

RUN mkdir -p /app/var/backups /app/var/reports /app/var/known_hosts /app/var/ssh \
 && chown -R chsm:chsm /app/var \
 && chmod 0755 /app/deployment/entrypoint.sh

USER chsm

EXPOSE 8788

# 健康检查走平台自己的只读接口：能返回 200 才算真的活着（不只是进程在）
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import os,urllib.request,sys; \
url='http://127.0.0.1:%s/api/v1/health/version' % os.environ.get('CHSM_PORT','8788'); \
sys.exit(0 if urllib.request.urlopen(url, timeout=4).status==200 else 1)"

ENTRYPOINT ["/app/deployment/entrypoint.sh"]
