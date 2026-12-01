#!/usr/bin/env python3
# adb_raw_sync.py — 裸 adb sync 客户端：不做 remote stat，绕过被 hook 的 newfstatat
# 用法:
#   python adb_raw_sync.py read  <serial> <remote_path> [outfile]
#   python adb_raw_sync.py write <serial> <remote_path> <local_or_literal> [--mode 0666]
#   python adb_raw_sync.py append <serial> <remote_path> <literal_text>   (read-modify-write)
import socket, struct, sys, os

ADB_SERVER = ("127.0.0.1", 5037)

def adb_cmd(sock, cmd_str):
    data = cmd_str.encode()
    sock.send(("%04x" % len(data)).encode() + data)
    status = sock.recv(4)
    if status == b"FAIL":
        ln = int(sock.recv(4).decode(), 16)
        msg = b""
        while len(msg) < ln:
            msg += sock.recv(ln - len(msg))
        raise RuntimeError("adb fail: " + msg.decode(errors="replace"))
    if status != b"OKAY":
        raise RuntimeError("bad adb status: %r" % status)

def adb_connect(serial):
    s = socket.create_connection(ADB_SERVER, timeout=30)
    adb_cmd(s, "host:transport:%s" % serial)
    adb_cmd(s, "sync:")
    return s

def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(min(65536, n - len(buf)))
        if not chunk:
            raise RuntimeError("eof waiting %d got %d" % (n, len(buf)))
        buf += chunk
    return buf

def sync_send(s, remote, data, mode=0o666):
    path = ("%s,%o" % (remote, mode)).encode()
    s.send(b"DNES" + struct.pack("<I", len(path)) + path)
    CH = 64 * 1024
    for i in range(0, len(data), CH):
        chunk = data[i:i+CH]
        s.send(b"ATAD" + struct.pack("<I", len(chunk)) + chunk)
    s.send(b"ENOD" + struct.pack("<I", 0))
    # wait for DONE or FAIL
    r = recv_exact(s, 8)
    rid, rlen = struct.unpack("<4sI", r)
    if rid == b"ENOD":
        return True
    if rid == b"LIAM":
        msg = recv_exact(s, rlen)
        raise RuntimeError("sync send fail: " + msg.decode(errors="replace"))
    raise RuntimeError("unexpected sync resp %r" % rid)

def sync_read(s, remote):
    p = remote.encode()
    s.send(b"DAER" + struct.pack("<I", len(p)) + p)
    out = b""
    while True:
        r = recv_exact(s, 8)
        rid, rlen = struct.unpack("<4sI", r)
        if rid == b"DATA":
            out += recv_exact(s, rlen)
        elif rid == b"ENOD":
            return out
        elif rid == b"LIAM":
            msg = recv_exact(s, rlen)
            raise RuntimeError("sync read fail: " + msg.decode(errors="replace"))
        elif rid == b"TIUQ":
            raise RuntimeError("sync quit")
        else:
            raise RuntimeError("unexpected %r len %d" % (rid, rlen))

def main():
    op, serial, remote = sys.argv[1], sys.argv[2], sys.argv[3]
    s = adb_connect(serial)
    try:
        if op == "read":
            data = sync_read(s, remote)
            if len(sys.argv) > 4:
                open(sys.argv[4], "wb").write(data)
                print("saved %d bytes -> %s" % (len(data), sys.argv[4]))
            else:
                sys.stdout.buffer.write(data)
        elif op == "write":
            arg = sys.argv[4]
            if arg.startswith("file:"):
                data = open(arg[5:], "rb").read()
            else:
                data = arg.encode()
            mode = int(sys.argv[6], 8) if len(sys.argv) > 6 and sys.argv[5] == "--mode" else 0o666
            sync_send(s, remote, data, mode)
            print("wrote %d bytes -> %s" % (len(data), remote))
        elif op == "append":
            lit = sys.argv[4]
            try:
                old = sync_read(s, remote)
            except RuntimeError as e:
                if "No such file" in str(e) or "Does not exist" in str(e):
                    old = b""
                else:
                    raise
            new = old + ("" if (not old or old.endswith(b"\n")) else b"\n") + lit.encode() + b"\n"
            sync_send(s, remote, new, 0o666)
            print("appended %d bytes (file now %d bytes)" % (len(lit)+1, len(new)))
        elif op == "truncate":
            sync_send(s, remote, b"", 0o666)
            print("truncated", remote)
        else:
            print("unknown op", op)
    finally:
        try:
            s.send(b"TIUQ" + struct.pack("<I", 0))
        except Exception:
            pass
        s.close()

main()

