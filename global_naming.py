"""Global function naming: single pass over all exec code, find ADRP+ADD string refs
where the string looks like a C/C++ identifier -> map function -> candidate name."""
import struct, json, pickle, bisect, re

DATA = open("kernelcache.macho", "rb").read()
db = pickle.load(open("kext_db.pkl", "rb"))

# global vm<->off map from PER-ENTRY segments (outer segments are inaccurate)
VMMAP = []  # (vm_start, vm_end, foff)
for e in db:
    for s in e["segs"]:
        if s[4]:
            VMMAP.append((s[1], s[1] + s[4], s[3]))
VMMAP.sort()

def vm2off(v):
    lo, hi = 0, len(VMMAP)
    # binary search for range containing v
    import bisect as _b
    starts = None
    for a, b, fo in VMMAP:
        if a <= v < b: return fo + (v - a)
    return None

# string regions: __TEXT.__cstring / __oslogstring etc — approximate: all non-exec segments
# We'll accept a target as string if bytes at vm2off look like identifier.
IDENT = re.compile(rb"[A-Za-z_][A-Za-z0-9_]{2,64}\x00")
def string_at_vm(v):
    fo = vm2off(v)
    if fo is None: return None
    m = IDENT.match(DATA, fo)
    return m.group(0)[:-1].decode() if m else None

# Build global function-start list with kext ownership
all_funcs = []  # (addr, kext_idx)
for idx, e in enumerate(db):
    fs = e.get("fnstarts")
    if not fs: continue
    # base = min exec vmaddr of this entry
    segs = e["segs"]
    execs = [(s[1], s[1]+s[4], s[3]) for s in segs if s[4] and (s[5] & 1)]
    if not execs: continue
    base = min(x[0] for x in execs)
    dataoff, datasize = fs
    buf = DATA[dataoff:dataoff+datasize]
    cur = base; i = 0
    while i < len(buf):
        r = 0; sh = 0
        while True:
            b = buf[i]; i += 1
            r |= (b & 0x7f) << sh
            if not (b & 0x80): break
            sh += 7
        cur += r
        all_funcs.append((cur, idx))
all_funcs.sort()
addrs = [a for a, _ in all_funcs]
print(f"total function starts: {len(all_funcs)}")

# collect exec ranges globally (from outer segs not available -> use per-entry exec)
EXEC = []
for e in db:
    for s in e["segs"]:
        if s[4] and (s[5] & 1):
            EXEC.append((s[1], s[1]+s[4], s[3]))

def scan_exec_for_string_refs():
    """yield (ref_addr, string) for every ADRP+ADD that points at identifier-looking string"""
    for vstart, vend, foff in EXEC:
        code = DATA[foff:foff + (vend - vstart)]
        n = len(code) // 4
        for i in range(n - 1):
            w0 = struct.unpack_from("<I", code, i*4)[0]
            if (w0 & 0x9f000000) != 0x90000000: continue
            immlo = (w0 >> 29) & 3
            immhi = (w0 >> 5) & 0x7ffff
            imm = (immhi << 2) | immlo
            if imm & (1 << 20): imm -= 1 << 21
            pc = vstart + i*4
            page = ((pc & ~0xfff) + (imm << 12)) & 0xffffffffffffffff
            rd = w0 & 31
            for k in (1, 2):
                w1 = struct.unpack_from("<I", code, (i+k)*4)[0]
                if (w1 & 0xffc00000) == 0x91000000 and (w1 & 31) == rd and ((w1 >> 5) & 31) == rd:
                    imm12 = (w1 >> 10) & 0xfff
                    sh = (w1 >> 22) & 3
                    val = imm12 << (12 if sh == 1 else 0)
                    tgt = page + val
                    s = string_at_vm(tgt)
                    if s: yield pc, s
                    break

named = {}
count = 0
for pc, s in scan_exec_for_string_refs():
    j = bisect.bisect_right(addrs, pc) - 1
    if j < 0: continue
    faddr = addrs[j]
    named.setdefault(faddr, set()).add(s)
    count += 1
print(f"string refs: {count}, named functions: {len(named)}")

# heuristic: pick best name = most common string that == some func name pattern
out = {}
for faddr, strs in named.items():
    kext = db[all_funcs[bisect.bisect_right(addrs, faddr)-1][1]]["name"]
    best = sorted(strs, key=lambda s: (-len(s), s))[0]
    # prefer the string that appears as "funcname" exactly in its own refs; just take any
    out[hex(faddr)] = {"kext": kext, "names": sorted(strs)}
json.dump(out, open("func_names.json", "w"))
print("saved func_names.json")
# stats per kext
from collections import Counter
c = Counter(v["kext"] for v in out.values())
for k, n in c.most_common(15):
    print(f"  {k}: {n} named")
