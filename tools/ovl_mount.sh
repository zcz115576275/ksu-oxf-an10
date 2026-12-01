mkdir -p /data/adb/ovl_upper /data/adb/ovl_work
mount -t overlay overlay -o lowerdir=/system/bin,upperdir=/data/adb/ovl_upper,workdir=/data/adb/ovl_work /system/bin
printf '#!/system/bin/sh\nexec /system/bin/sh "$@"\n' > /system/bin/su
chmod 755 /system/bin/su
chown 0:0 /system/bin/su
echo "--- overlay done ---"
ls -la /system/bin/su
echo "--- /system/bin/sh still ok? ---"
ls -la /system/bin/sh
