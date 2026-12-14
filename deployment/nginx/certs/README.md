把生产环境的服务器证书放到本目录：

  server.crt  —— 服务器证书（含中间证书，顺序：服务器 → 中间）
  server.key  —— 私钥，权限 0600，属主 root

自签测试（仅限验收环境）：

  openssl req -x509 -newkey rsa:2048 -nodes -days 825 \
    -keyout server.key -out server.crt \
    -subj "/C=CN/O=CHSM-Test/CN=$(hostname)"

注意：certs/ 与 pubkeys/ 下的私钥类文件已被 .gitignore 排除，不要提交到仓库。
