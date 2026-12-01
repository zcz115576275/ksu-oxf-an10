#!/system/bin/sh
dmesg | grep -a -E "Crowning|install fd|auto-root" | tail -12
echo "---FD---"
ls -la /proc/<MANAGER_PID>/fd/ 2>/dev/null | grep -i "ksu" | head -3
echo "---END---"
