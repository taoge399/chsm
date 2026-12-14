补丁验签公钥放这里（*.pub）。

现场只信任本目录里的公钥指纹；没有公钥时 chsmctl patch apply 会拒绝安装，
除非显式加 --allow-unsigned（会写进审计）。
