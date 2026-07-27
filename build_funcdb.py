"""Global function database for iPhone kernelcache: per-kext function starts,
exec sizes, os_log name coverage, PAC/bounds-safety string stats."""
import struct, json, bisect, re, sys

DATA = open("kernelcache.macho", "rb").read()

def parse_macho_at(off):
    ncmds = struct.unpack("<I", DATA[off+16:off+20])[0]
    p = off + 32
    segs, fnstarts = [], None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", DATA[p:p+8])
        if cmd == 0x19:
            name = DATA[p+8:p+24].split(b"\x00")[0].decode()
            vmaddr, vmsize, foff, fsize = struct.unpack("<QQQQ", DATA[p+24:p+56])
            maxprot, initprot = struct.unpack("<ii", DATA[p+56:p+64])
            segs.append((name, vmaddr, vmsize, foff, fsize, initprot))
        elif cmd == 0x26:
            fnstarts = struct.unpack("<II", DATA[p+8:p+16])
        p += cmdsize
    return segs, fnstarts

# outer header: collect fileset entries
ncmds = struct.unpack("<I", DATA[16:20])[0]
p = 32
entries = []
for _ in range(ncmds):
    cmd, cmdsize = struct.unpack("<II", DATA[p:p+8])
    if cmd == 0x80000035:
        vmaddr, fileoff, eid = struct.unpack("<QQI", DATA[p+8:p+28])
        name = DATA[p+32:p+cmdsize].split(b"\x00")[0].decode()
        entries.append({"name": name, "vm": vmaddr, "off": fileoff})
    p += cmdsize

def read_uleb(buf, i):
    r = 0; sh = 0
    while True:
        b = buf[i]; i += 1
        r |= (b & 0x7f) << sh
        if not (b & 0x80): break
        sh += 7
    return r, i

def count_fnstarts(fs):
    if not fs: return 0
    dataoff, datasize = fs
    buf = DATA[dataoff:dataoff+datasize]
    n = 0; i = 0
    while i < len(buf):
        _, i = read_uleb(buf, i)
        n += 1
    return n

def fnstarts_list(fs, base):
    if not fs: return []
    dataoff, datasize = fs
    buf = DATA[dataoff:dataoff+datasize]
    out = []; cur = base; i = 0
    while i < len(buf):
        d, i = read_uleb(buf, i)
        cur += d
        out.append(cur)
    return out

db = []
for e in entries:
    try:
        segs, fs = parse_macho_at(e["off"])
    except Exception as ex:
        print("FAIL", e["name"], ex); continue
    text_exec = sum(s[4] for s in segs if s[0].startswith("__TEXT_EXEC"))
    text_all = sum(s[4] for s in segs if s[0].startswith("__TEXT"))
    data_all = sum(s[4] for s in segs if s[0].startswith("__DATA"))
    nfuncs = count_fnstarts(fs)
    e.update({"exec_bytes": text_exec, "text_bytes": text_all,
              "data_bytes": data_all, "nfuncs": nfuncs, "fnstarts": fs,
              "segs": segs})
    db.append(e)

db.sort(key=lambda x: -x["exec_bytes"])
print(f"{'kext':64s} {'execKB':>8s} {'funcs':>6s}")
for e in db[:40]:
    print(f"{e['name']:64s} {e['exec_bytes']/1024:8.0f} {e['nfuncs']:6d}")
print(f"\ntotal funcs: {sum(e['nfuncs'] for e in db)}, total exec: {sum(e['exec_bytes'] for e in db)/1e6:.1f} MB")

json.dump([{k: v for k, v in e.items() if k != "segs"} for e in db],
          open("kext_stats.json", "w"), indent=1)
# save full with segs for later use
import pickle
pickle.dump(db, open("kext_db.pkl", "wb"))
print("saved kext_stats.json / kext_db.pkl")
