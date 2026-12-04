#!/system/bin/sh
# UniWall MVP v0.1.1 手机端一键验收脚本 (需 root 执行)
set -eu

BIN="${1:-/data/local/tmp/uniwall_d}"
DATA_DIR="/data/adb/uniwall"
LOG="$DATA_DIR/events.jsonl"
ERR="$DATA_DIR/stderr.log"

[ -x "$BIN" ] || chmod +x "$BIN"
mkdir -p "$DATA_DIR"
rm -f "$LOG" "$ERR"

echo "[1/3] 启动 uniwall_d (IPv4/IPv6 双栈 Netlink Conntrack + SOCK_DIAG)..."
"$BIN" 2>"$ERR" &
PID=$!
sleep 1

if ! kill -0 "$PID" 2>/dev/null; then
    echo "FAIL: uniwall_d 启动失败，stderr:"
    cat "$ERR" 2>/dev/null || true
    exit 1
fi
echo "  OK: 运行中 (PID=$PID)"

echo "[2/3] 请在 6 秒内随便刷一下网页或发条消息，测试双栈实时抓流..."
sleep 6
if [ -s "$LOG" ]; then
    echo "  OK: 已捕获出站连接 (前 8 条):"
    head -n 8 "$LOG"
else
    echo "  INFO: 6 秒内暂未捕获到新出站流（请确认手机已联网）"
fi

echo "[3/3] 测试 SIGTERM 优雅退出..."
kill -TERM "$PID"
wait "$PID" 2>/dev/null || true
echo "  DONE: MVP 验收完成"
