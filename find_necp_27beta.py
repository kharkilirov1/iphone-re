"""Locate necp_* functions in iOS 27 beta kernelcache (iPhone17,2).

Same technique as find_necp.py (os_log string -> ADRP/ADD xref -> LC_FUNCTION_STARTS)
but auto-detects the com.apple.kernel fileset entry offset instead of hardcoding 0x8000.

Input:  ios27_beta/kernelcache.release.<platform>   (IMG4/IM4P, LZFSE)
        — must first be decompressed to ios27_beta/kernelcache.macho via the same
          pyliblzfse + IMG4 strip step used for 26.5.2. See decompress_img4() below.

Output: ios27_beta/necp_funcs_27beta.json
"""
import struct, json, sys, os

# --- locate the decompressed Mach-O --------------------------------------------
CANDIDATES = [
    "ios27_beta/kernelcache.macho",
    "kernelcache.macho",   # fallback if you moved it
]
DATA = None
SRC = None
for c in CANDIDATES:
    if os.path.exists(c):
        DATA = open(c, "rb").read()
        SRC = c
        break
if DATA is None:
    print("ERROR: decompressed kernelcache.macho not found.")
    print("Run the IMG4/LZFSE decompression step first:")
    print("  python -c \"import pyliblzfse, struct; \\")
    print("    raw=open('ios27_beta/kernelcache.release.iPhone17,2','rb').read(); \\")
    print("    # strip IMG4/IM4P envelope, find 'bv41' LZFSE magic, decompress; \\")
    print("    ...\"")
    sys.exit(1)
print(f"loaded {SRC}: {len(DATA)/1e6:.1f} MB")

def parse_macho_at(off):
    magic = struct.unpack("<I", DATA[off:off+4])[0]
    assert magic == 0xfeedfacf, hex(magic)
    ncmds = struct.unpack("<I", DATA[off+16:off+20])[0]
    p = off + 32
    segs, sections, fnstarts = [], [], None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", DATA[p:p+8])
        if cmd == 0x19:  # LC_SEGMENT_64
            name = DATA[p+8:p+24].split(b"\x00")[0].decode()
            vmaddr, vmsize, foff, fsize = struct.unpack("<QQQQ", DATA[p+24:p+56])
            maxprot, initprot = struct.unpack("<ii", DATA[p+56:p+64])
            nsects = struct.unpack("<I", DATA[p+64:p+68])[0]
            segs.append((name, vmaddr, vmsize, foff, fsize, maxprot, initprot))
            sp = p + 72
            for _ in range(nsects):
                sectname = DATA[sp:sp+16].split(b"\x00")[0].decode()
                segname = DATA[sp+16:sp+32].split(b"\x00")[0].decode()
                addr, size = struct.unpack("<QQ", DATA[sp+32:sp+48])
                soff = struct.unpack("<I", DATA[sp+48:sp+52])[0]
                flags = struct.unpack("<I", DATA[sp+64:sp+68])[0]
                sections.append((segname, sectname, addr, size, soff, flags))
                sp += 80
        elif cmd == 0x26:  # LC_FUNCTION_STARTS
            fnstarts = struct.unpack("<II", DATA[p+8:p+16])
        p += cmdsize
    return segs, sections, fnstarts

# --- MH_FILESET: enumerate entries to find com.apple.kernel automatically -------
# LC_FILESET_ENTRY id has changed across iOS versions:
#   iOS <=26: cmd 0x2b, fields {vmaddr@0x08, fileoff@...}
#   iOS 27+ : cmd 0x80000035, layout {vmaddr@0x08, fileoff@0x10, name_off@0x18}
FILESET_CMDS = (0x2b, 0x80000035)
def find_fileset_entries(outer_off=0):
    ncmds = struct.unpack("<I", DATA[outer_off+16:outer_off+20])[0]
    p = outer_off + 32
    entries = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", DATA[p:p+8])
        if cmd in FILESET_CMDS:
            if cmd == 0x80000035:
                # iOS 27+ layout
                vmaddr = struct.unpack("<Q", DATA[p+8:p+16])[0]
                fileoff = struct.unpack("<Q", DATA[p+16:p+24])[0]
                name_off = struct.unpack("<I", DATA[p+0x18:p+0x1c])[0]
            else:
                # iOS <=26 layout (legacy)
                vmaddr = struct.unpack("<Q", DATA[p+8:p+16])[0]
                fileoff = vmaddr   # caller must resolve via outer segs
                name_off = struct.unpack("<I", DATA[p+0x18:p+0x1c])[0]
            name = DATA[p+name_off:].split(b"\x00")[0].decode(errors="replace")
            entries.append((name, fileoff, vmaddr))
        p += cmdsize
    return entries

entries = find_fileset_entries(0)
print(f"fileset entries: {len(entries)}")
k_off = None
for name, off, vm in entries:
    if name == "com.apple.kernel":
        k_off = off
        k_vm = vm
        break
if k_off is None:
    # fallback: largest entry is usually the kernel
    def entry_size(e):
        _, off, _ = e
        try:
            return parse_macho_at(off)[0][0][2]
        except Exception:
            return 0
    entries_by_size = sorted(entries, key=entry_size, reverse=True)
    name, off, vm = entries_by_size[0]
    print(f"com.apple.kernel not named; falling back to largest entry: {name} @ {hex(off)}")
    k_off, k_vm = off, vm
else:
    print(f"com.apple.kernel @ fileoff={hex(k_off)} vm={hex(k_vm)}")

k_segs, k_sects, k_fs = parse_macho_at(k_off)
print("kernel segments:", [(s[0], hex(s[1]), hex(s[2])) for s in k_segs if s[2]])

def off2vm(foff):
    for name, vm, vms, fo, fs, mp, ip in k_segs:
        if fo <= foff < fo + fs:
            return vm + (foff - fo)
    return None

def read_uleb(buf, i):
    r = 0; sh = 0
    while True:
        b = buf[i]; i += 1
        r |= (b & 0x7f) << sh
        if not (b & 0x80): break
        sh += 7
    return r, i

k_text_vm = min(s[1] for s in k_segs if s[2] and s[0].startswith("__TEXT"))
def func_starts(fs, base):
    if not fs: return []
    dataoff, datasize = fs
    buf = DATA[dataoff:dataoff+datasize]
    addrs = []
    cur = base
    i = 0
    while i < len(buf):
        d, i = read_uleb(buf, i)
        cur += d
        addrs.append(cur)
    return addrs

kfuncs = func_starts(k_fs, k_text_vm)
print(f"kernel function starts: {len(kfuncs)}")

exec_ranges = []
for name, vm, vms, fo, fs, mp, ip in k_segs:
    if fs and (ip & 1):
        exec_ranges.append((vm, vm + fs, fo))
print("exec ranges:", [(hex(a), hex(b)) for a, b, _ in exec_ranges])

def find_str(s):
    hits = []
    i = 0
    while True:
        j = DATA.find(s, i)
        if j < 0: break
        hits.append(j)
        i = j + 1
    return hits

def adrp_add_scan(target_vm):
    refs = []
    page = target_vm & ~0xfff
    for vstart, vend, foff in exec_ranges:
        code = DATA[foff:foff + (vend - vstart)]
        n = len(code) // 4
        for i in range(n - 1):
            w0 = struct.unpack("<I", code[i*4:i*4+4])[0]
            if (w0 & 0x9f000000) != 0x90000000:  # ADRP
                continue
            immlo = (w0 >> 29) & 3
            immhi = (w0 >> 5) & 0x7ffff
            imm = (immhi << 2) | immlo
            if imm & (1 << 20): imm -= 1 << 21
            pc = vstart + i*4
            adrp_t = ((pc & ~0xfff) + (imm << 12)) & 0xffffffffffffffff
            if adrp_t != page:
                continue
            rd = w0 & 31
            for k in (1, 2):
                w1 = struct.unpack("<I", code[(i+k)*4:(i+k)*4+4])[0]
                if (w1 & 0xffc00000) == 0x91000000 and (w1 & 31) == rd and ((w1 >> 5) & 31) == rd:
                    imm12 = (w1 >> 10) & 0xfff
                    sh = (w1 >> 22) & 3
                    val = imm12 << (12 if sh == 1 else 0)
                    if adrp_t + val == target_vm:
                        refs.append(pc)
                    break
    return refs

import bisect
def containing_func(addr):
    i = bisect.bisect_right(kfuncs, addr) - 1
    return kfuncs[i] if i >= 0 else None

# necp dispatch + the five handlers from the 26.5.2 dispatch table. The exact
# selector-to-function mapping may have shifted in 27 beta; we locate by name
# via os_log strings and report whatever functions reference them.
targets = [
    "necp_client_action",
    "necp_client_get_flow_statistics",
    "necp_client_remove_flow",
    "necp_destroy_client_flow_registration",
    "necp_client_copy_flow_stats",
    "necp_open",
    "necp_client_sign",
    "necp_client_validate",
    "necp_client_get_signed_client_id",
    "necp_client_set_signed_client_id",
]
result = {}
for t in targets:
    offs = find_str(t.encode())
    ref_funcs = set()
    for fo in offs:
        vm = off2vm(fo)
        if vm is None: continue
        for r in adrp_add_scan(vm):
            f = containing_func(r)
            if f: ref_funcs.add(f)
    result[t] = sorted(ref_funcs)
    print(f"\n== {t}: strings={len(offs)}, ref-funcs={[hex(f) for f in sorted(ref_funcs)]}")

out = os.path.join(os.path.dirname(SRC) or ".", "necp_funcs_27beta.json")
json.dump({k: [hex(x) for x in v] for k, v in result.items()}, open(out, "w"), indent=1)
print(f"\nsaved {out}")
print("\nNEXT: diff these addresses against decomp/necp_funcs.json (26.5.2).")
print("If a name resolves to 0 entries, the function was renamed/removed/inlined in 27 beta.")
