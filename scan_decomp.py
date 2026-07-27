"""Heuristic bug-pattern scanner over Ghidra-decompiled kernel/kext C files."""
import os, re, json
from collections import defaultdict

ROOT = "decomp_bulk"
KEXT_PRIO = {
    "com.apple.driver.AppleAVE2": 10, "com.apple.iokit.IOUSBHostFamily": 9,
    "com.apple.iokit.IOSkywalkFamily": 8, "com.apple.AGXG18P": 8,
    "com.apple.kernel": 7, "com.apple.iokit.IOSurface": 7,
    "com.apple.driver.AppleBasebandPCI": 7, "com.apple.security.sandbox": 6,
}

MEMCPY = re.compile(r"\b(func_0x[0-9a-f]+|memcpy|memmove|bcopy|__memmove|__memcpy)\s*\(([^;]*)\)")
CMP_OF = lambda lines, var: any(re.search(r"(if|while)\s*\([^)]*\b" + re.escape(var) + r"\b[^)]*(<|>|<=|>=|==|!=)", l) or
                                re.search(r"\b" + re.escape(var) + r"\b\s*(<|>|<=|>=)\s*", l) for l in lines)

findings = []
stats = defaultdict(int)

for dirpath, _, files in os.walk(ROOT):
    for fn in files:
        if not fn.endswith(".c"): continue
        path = os.path.join(dirpath, fn)
        kext = os.path.basename(dirpath)
        text = open(path, errors="replace").read()
        lines = text.splitlines()
        header = lines[0] if lines else fn
        stats["functions"] += 1

        # P1: copy into stack buffer with variable size lacking visible check
        for i, l in enumerate(lines):
            m = MEMCPY.search(l)
            if not m: continue
            args = m.group(2)
            parts = [a.strip() for a in args.split(",")]
            if len(parts) < 3: continue
            dst, size = parts[0], parts[2]
            # only flag when dst is a stack buffer (&uStack...) and size is not a literal/sizeof
            if "uStack" not in dst: continue
            if re.match(r"^(0x[0-9a-f]+|\d+|sizeof)", size): continue
            szvar = re.sub(r"[^A-Za-z0-9_].*", "", size.replace("(", "").replace(")", ""))
            ctx = lines[max(0, i-20):i]
            if CMP_OF(ctx, szvar): continue
            findings.append({
                "kind": "P1 stack-copy var-size no-check",
                "kext": kext, "func": header, "file": path, "line": i+1,
                "code": l.strip()[:160],
                "score": KEXT_PRIO.get(kext, 3) + 3,
            })

        # P2: user-boundary sites
        n_copyin = len(re.findall(r"copyin|CopyIn", text))
        n_copyout = len(re.findall(r"copyout|CopyOut", text))
        if n_copyin or n_copyout:
            findings.append({
                "kind": "P2 user-boundary copyin/copyout",
                "kext": kext, "func": header, "file": path, "line": 0,
                "code": f"copyin x{n_copyin}, copyout x{n_copyout}",
                "score": KEXT_PRIO.get(kext, 3) + 1,
            })

        # P3: lock/unlock imbalance
        locks = len(re.findall(r"[Ll]ock(?:_impl|Impl)?\s*\(|lck_mtx_lock|IOLockLock|mutex_lock", text))
        unlocks = len(re.findall(r"[Uu]nlock(?:_impl|Impl)?\s*\(|lck_mtx_unlock|IOLockUnlock|mutex_unlock", text))
        if locks >= 2 and locks - unlocks >= 2:
            findings.append({
                "kind": "P3 lock/unlock imbalance",
                "kext": kext, "func": header, "file": path, "line": 0,
                "code": f"locks={locks} unlocks={unlocks}",
                "score": KEXT_PRIO.get(kext, 3) + 2,
            })

        # P4: integer multiply feeding size arg without overflow check
        for i, l in enumerate(lines):
            if re.search(r"\(\s*[A-Za-z_][\w]*\s*\*\s*[A-Za-z_][\w]*\s*\)", l) and \
               ("alloc" in l or "Alloc" in l or "malloc" in l or "func_" in l):
                ctx = lines[max(0, i-10):i]
                if not any("overflow" in c or "os_add" in c for c in ctx):
                    findings.append({
                        "kind": "P4 mul->alloc no-overflow-check",
                        "kext": kext, "func": header, "file": path, "line": i+1,
                        "code": l.strip()[:160],
                        "score": KEXT_PRIO.get(kext, 3),
                    })

findings.sort(key=lambda f: -f["score"])
print(f"scanned functions: {stats['functions']}, findings: {len(findings)}")
by_kind = defaultdict(int)
for f in findings: by_kind[f["kind"]] += 1
for k, n in by_kind.items(): print(f"  {k}: {n}")
print("\n=== TOP 40 CANDIDATES ===")
for f in findings[:40]:
    print(f"[{f['score']:2d}] {f['kind']} | {f['kext']}")
    print(f"     {f['func'][:110]}")
    print(f"     {f['file']}:{f['line']}  {f['code'][:130]}")
json.dump(findings, open("scan_findings.json", "w"), indent=1)
print("\nsaved scan_findings.json")
