# UniWall (MVP v0.1.1)

无 VPN 槽位占用的纯 C 零轮询底层出站连接审计与防火墙守护（`NETLINK_NETFILTER` + `NETLINK_SOCK_DIAG` + `epoll`）。

## v0.1.1 优化
- 完整支持 IPv4 / IPv6 双栈抓流，并针对 Android 双栈 Socket 自动回退查询 `::ffff:a.b.c.d` 反查真实 UID。
- `SOCK_DIAG` 增加单调递增序列号校验，杜绝超时回包串台。
- 日志改为长驻句柄 + 批次 `fflush`，消除每条连接开关文件的 I/O 开销。
- CI 开启 `-Werror`，零警告编译。
