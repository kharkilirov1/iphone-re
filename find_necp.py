import struct, json

DATA = open("kernelcache.macho", "rb").read()

def parse_macho_at(off):
    """Parse Mach-O header at file offset; return segments, function_starts, text ranges."""
    magic = struct.unpack("<I", DATA[off:off+4])[0]
    assert magic == 0xfeedfacf, hex(magic)
    ncmds = struct.unpack("<I", DATA[off+16:off+20])[0]
    p = off + 32
    segs = []       # (name, vmaddr, vmsize, fileoff, filesize, maxprot, initprot)
    sections = []   # (segname, sectname, addr, size, offset, flags)
    fnstarts = None # (dataoff, datasize)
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
            dataoff, datasize = struct.unpack("<II", DATA[p+8:p+16])
            fnstarts = (dataoff, datasize)
        p += cmdsize
    return segs, sections, fnstarts

# outer header
outer_segs, outer_sects, outer_fs = parse_macho_at(0)
def off2vm(foff):
    for name, vm, vms, fo, fs, mp, ip in outer_segs:
        if fo <= foff < fo + fs:
            return vm + (foff - fo)
    return None

def vm2off(v):
    for name, vm, vms, fo, fs, mp, ip in outer_segs:
        if vm <= v < vm + vms:
            return fo + (v - vm)
    return None

# com.apple.kernel entry header
k_off = 0x8000
k_segs, k_sects, k_fs = parse_macho_at(k_off)
print("kernel segments:", [(s[0], hex(s[1]), hex(s[2])) for s in k_segs if s[2]])
print("kernel fnstarts:", k_fs)

# function starts for kernel
def read_uleb(buf, i):
    r = 0; sh = 0
    while True:
        b = buf[i]; i += 1
        r |= (b & 0x7f) << sh
        if not (b & 0x80): break
        sh += 7
    return r, i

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

# base address for function starts = first text vmaddr of kernel
k_text_vm = min(s[1] for s in k_segs if s[2] and s[0].startswith("__TEXT"))
kfuncs = func_starts(k_fs, k_text_vm)
print(f"kernel function starts: {len(kfuncs)}, first={hex(kfuncs[0]) if kfuncs else '-'}")

# executable ranges of kernel (file offsets)
exec_ranges = []
for name, vm, vms, fo, fs, mp, ip in k_segs:
    if fs and (ip & 1):  # VM_PROT_EXECUTE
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
    """scan kernel exec code for adrp+add computing target_vm; return ref instr addrs"""
    refs = []
    page = target_vm & ~0xfff
    pageoff = target_vm & 0xfff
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
            # look at next 2 instrs for add Xd, Xd, #imm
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

targets = ["necp_client_get_flow_statistics", "necp_client_remove_flow",
           "necp_client_action", "necp_destroy_client_flow_registration",
           "necp_client_copy_flow_stats", "necp_open"]
result = {}
for t in targets:
    offs = find_str(t.encode())
    ref_funcs = set()
    details = []
    for fo in offs:
        vm = off2vm(fo)
        if vm is None: continue
        refs = adrp_add_scan(vm)
        for r in refs:
            f = containing_func(r)
            ref_funcs.add(f)
            details.append((vm, r, f))
    result[t] = sorted(ref_funcs)
    print(f"\n== {t}: strings={len(offs)}, ref-funcs={[hex(f) for f in sorted(ref_funcs)]}")

json.dump({k: [hex(x) for x in v] for k, v in result.items()}, open("necp_funcs.json", "w"), indent=1)
print("\nsaved necp_funcs.json")
