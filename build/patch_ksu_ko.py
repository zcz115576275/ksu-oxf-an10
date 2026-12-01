#!/usr/bin/env python3
# patch_ksu_ko.py — 把 kernelsu.ko 的 SHN_UNDEF 符号改写成 SHN_ABS + 运行时地址
# 用法: python patch_ksu_ko.py <in.ko> <out.ko> <slide_hex> [kallsyms.txt]
#   slide_hex 例: 0x3f000000    （本轮 boot 的 KASLR 偏移）
#   不给 kallsyms.txt 时，从同目录 ksu_syms.h 读偏移
import sys, os, re, struct

BASE = 0xffffffc010000000
SHN_UNDEF = 0
SHN_ABS = 0xfff1
SHT_SYMTAB = 2
SHT_PROGBITS = 1

# KSU_STUB_FIX（IonStack fops.c 同款方案）：
# CONFIG_DEBUG_LIST=n 时 __list_*_valid 不存在；_mcount 不在 kallsyms；
# __raw_spin_lock_init 在华为该构建里被内联。全部指向 dma_dummy_supported
# （0x1efdfc：不访问参数、直接 w0=0 返回，对这四个调用点都是安全桩）。
STUBS = {
    "__list_add_valid": 0x1efdfc,
    "__list_del_entry_valid": 0x1efdfc,
    "_mcount": 0x1efdfc,
    "__raw_spin_lock_init": 0x1efdfc,
}


def load_syms_from_header(path):
    out = {}
    pat = re.compile(r'\{"([^"]+)",\s*0x([0-9a-fA-F]+)ULL\}')
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = pat.search(line)
            if m:
                out[m.group(1)] = int(m.group(2), 16)
    return out


def load_syms_from_kallsyms(path):
    out = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            p = line.split()
            if len(p) < 3:
                continue
            try:
                addr = int(p[0], 16)
            except ValueError:
                continue
            if p[2] not in out:
                out[p[2]] = addr - BASE
    return out


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        return 2
    src, dst, slide_s = sys.argv[1], sys.argv[2], sys.argv[3]
    slide = int(slide_s, 16) if slide_s.lower().startswith("0x") else int(slide_s, 16)

    # 符号偏移表
    d = os.path.dirname(os.path.abspath(src))
    hdr = os.path.join(d, "ksu_syms.h")
    if len(sys.argv) >= 5 and os.path.exists(sys.argv[4]):
        syms = load_syms_from_kallsyms(sys.argv[4])
    elif os.path.exists(hdr):
        syms = load_syms_from_header(hdr)
    else:
        print("找不到 ksu_syms.h 或 kallsyms.txt")
        return 1
    print("偏移表: %d 条" % len(syms))
    print("slide : 0x%x" % slide)

    data = bytearray(open(src, "rb").read())
    if data[:4] != b"\x7fELF" or data[4] != 2:
        print("不是 ELF64")
        return 1

    e_shoff = struct.unpack_from("<Q", data, 0x28)[0]
    e_shentsize = struct.unpack_from("<H", data, 0x3A)[0]
    e_shnum = struct.unpack_from("<H", data, 0x3C)[0]

    patched = missing = 0
    missing_names = []
    emptied_versions = 0

    # 清空 __versions / .versions（lio_ksu.c 同款：MODVERSIONS CRC 表，
    # flags=0 时内核不查，双保险清零）
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_type = struct.unpack_from("<I", data, off + 4)[0]
        if sh_type != SHT_PROGBITS:
            continue
        sh_size = struct.unpack_from("<Q", data, off + 0x20)[0]
        if sh_size == 0:
            continue
        name_off = struct.unpack_from("<I", data, off)[0]
        e_shstrndx = struct.unpack_from("<H", data, 0x3E)[0]
        stroff = e_shoff + e_shstrndx * e_shentsize
        str_sh_offset = struct.unpack_from("<Q", data, stroff + 0x18)[0]
        end = data.find(b"\x00", str_sh_offset + name_off)
        snm = data[str_sh_offset + name_off:end].decode("ascii", "replace")
        if snm in (".versions", "__versions"):
            struct.pack_into("<Q", data, off + 0x20, 0)  # sh_size
            struct.pack_into("<I", data, off + 0x2C, 0)  # sh_info
            struct.pack_into("<Q", data, off + 0x38, 0)  # sh_entsize
            emptied_versions += 1
            print("  清空 %s: 0x%x -> 0" % (snm, sh_size))

    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_type = struct.unpack_from("<I", data, off + 4)[0]
        if sh_type != SHT_SYMTAB:
            continue
        sh_offset = struct.unpack_from("<Q", data, off + 0x18)[0]
        sh_size = struct.unpack_from("<Q", data, off + 0x20)[0]
        sh_link = struct.unpack_from("<I", data, off + 0x28)[0]
        sh_entsize = struct.unpack_from("<Q", data, off + 0x38)[0] or 24

        stroff = e_shoff + sh_link * e_shentsize
        str_sh_offset = struct.unpack_from("<Q", data, stroff + 0x18)[0]

        n = sh_size // sh_entsize
        print("  .symtab @0x%x  条目 %d" % (sh_offset, n))

        for k in range(n):
            so = sh_offset + k * sh_entsize
            st_name = struct.unpack_from("<I", data, so)[0]
            st_shndx = struct.unpack_from("<H", data, so + 6)[0]
            if st_shndx != SHN_UNDEF or st_name == 0:
                continue
            # 取名字
            end = data.find(b"\x00", str_sh_offset + st_name)
            nm = data[str_sh_offset + st_name:end].decode("ascii", "replace")
            if nm not in syms:
                if nm in STUBS:
                    syms[nm] = STUBS[nm]
                    print("  [stub] %s -> dma_dummy_supported(0x%x)" % (nm, STUBS[nm]))
                else:
                    missing += 1
                    missing_names.append(nm)
                    continue
            val = BASE + syms[nm] + slide
            struct.pack_into("<Q", data, so + 8, val)     # st_value
            struct.pack_into("<H", data, so + 6, SHN_ABS)  # st_shndx
            patched += 1

    open(dst, "wb").write(data)
    print("已改写: %d  缺失: %d" % (patched, missing))
    if missing_names:
        print("  缺失前 10:", missing_names[:10])
    print("输出: %s (%d 字节)" % (dst, len(data)))
    return 0 if missing == 0 else 3


if __name__ == "__main__":
    sys.exit(main())
