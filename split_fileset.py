"""Split MH_FILESET entries from kernelcache.macho into standalone Mach-O files.
Keeps original vmaddrs; rebases file offsets; appends FUNCTION_STARTS blob."""
import struct, sys, os, pickle

DATA = open("kernelcache.macho", "rb").read()
OUTDIR = "split"
os.makedirs(OUTDIR, exist_ok=True)

def split_entry(off, name):
    ncmds = struct.unpack("<I", DATA[off+16:off+20])[0]
    sizeofcmds = struct.unpack("<I", DATA[off+20:off+24])[0]
    hdr = DATA[off:off+32+sizeofcmds]
    p = off + 32
    cmds = []
    segs = []
    fnstarts = None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", DATA[p:p+8])
        if cmd == 0x19:
            segname = DATA[p+8:p+24].split(b"\x00")[0].decode()
            vmaddr, vmsize, foff, fsize = struct.unpack("<QQQQ", DATA[p+24:p+56])
            maxprot, initprot = struct.unpack("<ii", DATA[p+56:p+64])
            flags = struct.unpack("<I", DATA[p+68:p+72])[0]
            nsects = struct.unpack("<I", DATA[p+64:p+68])[0]
            sects = []
            sp = p + 72
            for _ in range(nsects):
                raw = DATA[sp:sp+80]
                sname = raw[:16].split(b"\x00")[0].decode()
                saddr, ssize = struct.unpack("<QQ", raw[32:48])
                soff = struct.unpack("<I", raw[48:52])[0]
                sects.append({"raw": raw, "name": sname, "addr": saddr, "size": ssize, "off": soff})
                sp += 80
            segs.append({"name": segname, "vmaddr": vmaddr, "vmsize": vmsize,
                         "foff": foff, "fsize": fsize, "maxprot": maxprot,
                         "initprot": initprot, "flags": flags, "sects": sects})
        elif cmd == 0x26:
            fnstarts = struct.unpack("<II", DATA[p+8:p+16])
        # all other load commands are dropped
        p += cmdsize

    # layout: header | segments (page-aligned) | fnstarts blob
    new_segs = [s for s in segs if s["fsize"] > 0]
    new_ncmds = len(new_segs) + (1 if fnstarts else 0)
    # recompute sizeofcmds
    sz = sum(72 + 80 * len(s["sects"]) for s in new_segs) + (16 if fnstarts else 0)
    cur = 32 + sz
    cur = (cur + 0xfff) & ~0xfff

    out_cmds = b""
    file_map = []  # (new_off, old_off, size)
    for s in new_segs:
        new_foff = cur
        file_map.append((new_foff, s["foff"], s["fsize"]))
        cur += (s["fsize"] + 0xfff) & ~0xfff
        nsects = len(s["sects"])
        cmdsize = 72 + 80 * nsects
        out_cmds += struct.pack("<II16sQQQQiiII",
            0x19, cmdsize, s["name"].encode().ljust(16, b"\x00"),
            s["vmaddr"], s["vmsize"], new_foff, s["fsize"],
            s["maxprot"], s["initprot"], nsects, s["flags"])
        delta = new_foff - s["foff"]
        for sc in s["sects"]:
            raw = bytearray(sc["raw"])
            if sc["off"] and sc["size"]:
                struct.pack_into("<I", raw, 48, sc["off"] + delta)
            else:
                struct.pack_into("<I", raw, 48, 0)
            # reloff at 56: rebase if nonzero
            reloff = struct.unpack("<I", raw[56:60])[0]
            if reloff:
                struct.pack_into("<I", raw, 56, reloff + delta)
            out_cmds += bytes(raw)
    fs_blob = b""
    fs_new_off = 0
    if fnstarts:
        fs_new_off = cur
        dataoff, datasize = fnstarts
        fs_blob = DATA[dataoff:dataoff+datasize]
        out_cmds += struct.pack("<IIII", 0x26, 16, fs_new_off, len(fs_blob))

    header = struct.pack("<IIIIIIII", 0xfeedfacf, 0x100000c, 0xc0000002, 2,
                         new_ncmds, sz, 0, 0)  # MH_KEXT_BUNDLE? use MH_EXECUTE=2
    total = fs_new_off + len(fs_blob) if fnstarts else cur
    buf = bytearray(total)
    buf[:32] = header
    buf[32:32+sz] = out_cmds
    for new_off, old_off, size in file_map:
        buf[new_off:new_off+size] = DATA[old_off:old_off+size]
    if fnstarts:
        buf[fs_new_off:fs_new_off+len(fs_blob)] = fs_blob
    outpath = os.path.join(OUTDIR, name + ".macho")
    open(outpath, "wb").write(bytes(buf))
    return outpath, len(buf)

TARGETS = sys.argv[1:]
db = pickle.load(open("kext_db.pkl", "rb"))
byname = {e["name"]: e for e in db}
for t in TARGETS:
    e = byname.get(t)
    if not e:
        print("NOT FOUND:", t); continue
    path, size = split_entry(e["off"], t)
    print(f"{t}: {path} ({size/1e6:.2f} MB)")
