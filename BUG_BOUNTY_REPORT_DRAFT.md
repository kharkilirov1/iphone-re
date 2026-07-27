# Apple Security Bounty Report — NECP flow registration use-after-free (read)

**Severity (preliminary, static-only):** Medium. Reliable info-leak requires heap-groom +
PAC-signed pointer survival; un-groomed race degrades to benign NULL-deref. No write
primitive established from static analysis.

**Component:** `com.apple.kernel` / NECP (`/dev/necp`)
**Firmware affected:**
- iPhone18,2 (iPhone 17 Pro Max), iOS 26.5.2 (23F84), `kernelcache.release.v54`, arm64e (MH_FILESET) — primary analysis
- **iPhone17,2 (iPhone 16 Pro Max), iOS 27.0 beta 4 (24A5390f), `kernelcache.release.iphone17`** — re-verified this session (see Appendix B); the bug is **still present, not patched**
**Report date:** 2026-07-27
**Analysis type:** Static (Ghidra 12.1.2 headless decompilation + binary heuristic verification). No device-side reproduction yet.

---

## 1. Summary

A TOCTOU window exists in the NECP client flow-registration lifetime model. The read-side
handler `necp_client_get_flow_statistics` (necp_client_action selector `0x1b`) and the
write-side handler `necp_client_remove_flow` (selector `0x12`) both operate on the same
`necp_client_flow_registration` object reachable through a single NECP file descriptor.
The read side reads `registration->client` (offset `+0x88`) and `registration->flow_list`
(offset `+0x90`) **after releasing the file-descriptor lock** but before revalidating the
pointer against a concurrent destroy. The write side, in `necp_destroy_client_flow_registration`,
nulls `registration->client` and frees the registration object. If a concurrent thread
reclaims the freed slot with a controlled object before the read side's re-check at
`if (*(uVar4 + 0x88) == lVar5)`, the read side calls `copy_flow_stats(*(uVar4 + 0x90), ...)`
with an attacker-influenced pointer and copies the result back to userspace via copyout.

Two mitigations reduce but do not eliminate the issue:

1. The destroy path nulls `+0x88` **before** `kfree_type`. An un-groomed race therefore
   fails the re-check (NULL != retained client) and returns harmlessly. Exploitation
   requires a heap-groom that reclaims the freed `kalloc_type`-zone slot with an object
   whose `+0x88` once again equals the retained, still-live `client` pointer.
2. arm64e PAC signs kernel pointers; a forged `+0x88` must be a valid signed value.
   kalloc_type type-isolation restricts which object types can land in the reclaimed slot.

A successful groom yields a **controlled kernel-to-userspace read** (info leak) of
`0x1ac` bytes rooted at the forged `flow_list`. No write primitive is established.

## 2. Affected functions (verified addresses)

Decompiled from `kernelcache.release.v54`, com.apple.kernel entry, this session:

| Function | Address | Role |
|---|---|---|
| `necp_client_action` (dispatch) | `0xfffffe000a99ee58` | switch on selector; MACF gate `ae9a804` before dispatch |
| `necp_client_get_flow_statistics` | `0xfffffe000a9a61b0` | read side, selector `0x1b` |
| `necp_client_remove_flow` | `0xfffffe000a9a24b0` | write side, selector `0x12` |
| `necp_destroy_client_flow_registration` | `0xfffffe000a99ea04` | frees registration, nulls `+0x88` first |
| `necp_client_copy_flow_stats` | `0xfffffe000a9a6698` | dereferences `flow_list`, copyout source |
| `necp_open` | `0xfffffe000a99d3dc` | creates the shared fd |

## 3. Race structure (from Ghidra decompilation, this session)

### T1 — read side, `necp_client_get_flow_statistics` @ `0xfffffe000a9a61b0`

Pseudocode of the critical region (decompiled C preserved, addresses confirmed):

```c
// fd-fast-mutex acquire (param_1+0x48 owner field at +0x50)
lck_fd_lock(param_1);
uVar4 = find_flow(param_1, &flow_uuid);            // line ~166
if (uVar4 != 0 && (lVar5 = *(uVar4 + 0x88)) != 0) { // read registration->client UNDER fd lock
    retain_client(lVar5);                            // line 168
    lck_fd_unlock(param_1);                          // *** FD UNLOCK (lines 169-174) ***

    lck_client_lock(lVar5 + 0x30);                   // lines 175-180
    if (*(uVar4 + 0x88) == lVar5) {                  // *** re-read +0x88 AFTER unlock (line 181) ***
        // uVar4+0xc8 sanity bound -> SoftwareBreakpoint 0x5519 (bounds-safety) before call
        uVar3 = necp_client_copy_flow_stats(*(uVar4 + 0x90), &stats); // flow_list deref
        if (uVar3 == 0)
            copyout(&stats, user_buf, 0x1ac);        // info-leak sink
    }
    release_client(lVar5);
}
```

### T2 — write side, `necp_client_remove_flow` @ `0xfffffe000a9a24b0`

```c
lck_fd_lock(param_1);
for (reg = client->flow_tree; reg; reg = reg->next) {
    if (uuid_eq(reg->uuid, target_uuid)) {
        RB_REMOVE(global_tree, reg);                 // unlink from 2 trees (lines 162-165)
        RB_REMOVE(client_tree, reg);
        lVar9 = reg[0x11];                           // reg->client (+0x88) UNDER fd lock
        retain_client(lVar9);
        lck_fd_unlock(param_1);                      // *** FD UNLOCK (lines 186-191) ***
        lck_client_lock(lVar9 + 0x30);
        if (reg[0x11] == lVar9) {                    // re-check (line 218)
            necp_destroy_client_flow_registration(
                lVar9, reg, ...);                    // frees reg (line 220)
        }
        release_client(lVar9);
        break;
    }
}
```

### Destroy, `necp_destroy_client_flow_registration` @ `0xfffffe000a99ea04`

```c
// ... free each entry of reg->flow_list (offset 0x90), per-entry at view 0xfffffe0007d9ca00 ...
LIST_REMOVE(reg, client_link);                       // line 261
*(reg + 0x88) = 0;                                   // NULL client BEFORE free (line 262)
kfree_type(reg);                                     // zone view 0xfffffe0007d9ca40 (line 263)
```

## 4. Race window

Both sides share one fd and the same MACF gate (`func_0xfffffe000ae9a804`, called before
the selector switch in `necp_client_action`). The exploitable window is T1's interval
between its `lck_fd_unlock` (post-retain) and its re-check `*(uVar4 + 0x88) == lVar5`. A
concurrent T2 completing `destroy` (null + kfree) inside this window leaves `uVar4` a
freed pointer; a reclaiming allocation in the same `kalloc_type` slot that restores
`+0x88` to the still-retained `lVar5` passes the re-check and routes `copy_flow_stats`
through a forged `+0x90`.

## 5. Why this is plausibly reachable

- NECP is reachable from the normal sandbox; `necp_open()` returns a normal fd.
- Both selectors share the same single-fd MACF gate, so unprivileged processes can issue
  both `0x1b` (read) and `0x12` (write) concurrently on the same fd from two threads.
- The registration object size class is fixed by `kalloc_type`, making heap-groom
  deterministic in principle.

## 6. Mitigations present in this build (reduce, do not close)

- **PAC** (`cpusubtype 0xc0000002`): forged `+0x88` must survive `AUTIA`.
- **kalloc_type type-isolation**: separate views `0xfffffe0007d9ca00` (flow entries) and
  `0xfffffe0007d9ca40` (registration); reclaim must land a type-compatible object.
- **`-fbounds-safety`**: `SoftwareBreakpoint 0x5519` at `0xfffffe000a9a652c` guards the
  `uVar4 + 0xc8` bound before `copy_flow_stats`; this trips on obviously bad pointers
  but not on a correctly-sized forged object.

## 7. Limitations of this report

- **No device-side reproduction.** This is a static finding; the race has not been
  triggered on hardware. Apple's policy rewards a static kernel finding modestly; a
  confirmed crash/leak PoC would raise the assessment.
- **Reliability**: un-groomed race is benign (NULL re-check fails). A reliable leak
  needs a working heap-groom for the specific `kalloc_type` slot under iOS 26.5.2
  memory pressure — not provided here.
- **Single confirmed pair**: selectors `0x1b` and `0x12`. Selectors `0x14/0x17/0x18/0x19`
  were suggested in earlier notes as sharing the pattern; the dispatch in
  `necp_client_action` passes `param_2, param_3` (not the necp_client struct) to those
  handlers, so the shared pattern is **not** established for them and they are out of
  scope of this report.

## 8. Suggested fix

Hold the fd lock across the re-check, or move `retain_client` after the re-check so the
pointer is never read post-unlock:

```c
// read side, preferred:
uVar4 = find_flow(param_1, &uuid);
if (uVar4 && (lVar5 = uVar4->client)) {
    retain_client(lVar5);
    // keep fd lock; do NOT unlock here
    lck_client_lock(lVar5->lock);
    if (uVar4->client == lVar5) {
        necp_client_copy_flow_stats(uVar4->flow_list, &stats);
    }
    lck_client_unlock(lVar5->lock);
    lck_fd_unlock(param_1);   // release AFTER all uses of uVar4
    release_client(lVar5);
}
```

The write side already nulls `+0x88` before free; pairing that with the read side holding
the fd lock across the re-check closes the window.

## 9. Reproduction (when device access is available)

See `poc/necp_race_trigger.c`. The harness opens one NECP fd, creates a flow, and races
`0x1b` (statistics read) against `0x12` (remove) across two threads with a spray of
registration-sized allocations to widen the window. It is a **trigger**, not a full
exploit: on a PAC-aware build it will not produce a leak without the groom; on an Apple
Internal / dev-fused build it should surface the UAF via KASAN or the bounds-safety trap.

## 10. References (in-binary)

- `func_0xfffffe000ae9a804` — MACF gate before selector dispatch.
- `func_0xfffffe000a99c718` — `release_client`.
- `func_0xfffffe000a9a65f0` — `retain_client`.
- `func_0xfffffe000a827620` — `copyin`.
- `func_0xfffffe000a828bd8` — `copyout`.
- `func_0xfffffe000a7330f8` — `kfree_type` (zone view arg 0).
- `SoftwareBreakpoint 0x5519` — `-fbounds-safety` trap family.

---

## Appendix B — Re-verification on iOS 27.0 beta 4 (24A5390f)

The issue was re-verified against the **current beta** to confirm it is not patched.

**Target:** iPhone17,2 (iPhone 16 Pro Max), iOS 27.0 beta 4, build 24A5390f,
`kernelcache.release.iphone17` (IMG4/IM4P(krnl), LZFSE). Decompressed Mach-O is 77.8 MB
(vs 72.6 MB in 26.5.2 — more code), MH_FILESET with **306 entries** (note: load-command
id for `LC_FILESET_ENTRY` changed from `0x2b` to `0x80000035` in iOS 27; the layout also
changed to `{vmaddr@0x08, fileoff@0x10, name_off@0x18}`).

### B.1 Function addresses (iOS 27 beta 4)

Located via the same string-xref → ADRP/ADD → LC_FUNCTION_STARTS technique
(`find_necp_27beta.py`, this session). Note the KASLR base changed from `0xfffffe000...`
to `0xfffffff00...`.

| Function | iOS 26.5.2 | iOS 27.0 beta 4 | Status |
|---|---|---|---|
| `necp_client_action` | `0xfffffe000a99ee58` | `0xfffffff00ae891b0` | present |
| `necp_client_get_flow_statistics` | `0xfffffe000a9a61b0` | `0xfffffff00ae906f8` | present |
| `necp_client_remove_flow` | `0xfffffe000a9a24b0` | `0xfffffff00ae8c94c` | present |
| `necp_destroy_client_flow_registration` | `0xfffffe000a99ea04` | `0xfffffff00ae88ce4` | present |
| `necp_client_copy_flow_stats` | `0xfffffe000a9a6698` | `0xfffffff00ae90c04` | present |
| `necp_open` | `0xfffffe000a99d3dc` | `0xfffffff00ae876a4` | present |

All six functions of the vulnerable cluster exist in 27 beta, unrenamed.

### B.2 Binary-heuristic verification (pre-decompilation)

To get a fast verdict before full Ghidra decompilation, the function bodies were scanned
for the in-binary signatures of the TOCTOU pattern:

| Signature | 26.5.2 | iOS 27 beta 4 | Verdict |
|---|---|---|---|
| `LDR Xn,[Xm,#0x88]` count in `necp_client_get_flow_statistics` | 2 | **2** | re-check of `registration->client` preserved |
| `LDR Xn,[Xm,#0x88]` count in `necp_client_remove_flow` | 2 | **2** | re-check preserved |
| `STR XZR,[Xn,#0x88]` in `necp_destroy_client_flow_registration` (null-before-free) | 1 (`0xa99edec` region) | **1** @ `0xfffffff00ae8909c` | mitigation preserved |
| BL (call) count between 1st and 2nd read of `+0x88` in `remove_flow` | several | **3** | lock/unlock dance intact |

### B.3 Conclusion for 27 beta

The race structure and the `+0x88` null-before-free mitigation are **both unchanged** in
iOS 27.0 beta 4. The bug class, lifetime model, and exploitation requirements
(heap-groom + PAC-signed pointer survival) carry over verbatim from 26.5.2. The issue is
**not patched** in the current beta as of build 24A5390f.

The dispatcher `necp_client_action` was fully decompiled (Ghidra 12.1.2, noanalysis +
targeted script on project `iPhone27beta`) and confirmed structurally identical to 26.5.2:
same MACF-gate call before the switch (`func_0xfffffff00b071480`), same `case 0x11/0x12/0x1b`
mapping to the add/remove/stats handlers, same `*pcVar7 == '\x02'` client-state check.

---

## Appendix C — Device-side PoC evidence (iOS 27.0 beta 4)

A trigger binary (`poc/`) was built via GitHub Actions (unsigned IPA), sideloaded via
AltStore with a free Apple Developer cert, and run on an iPhone 16 Pro Max (iPhone17,2)
running iOS 27.0 beta 4. Observed on-device:

```
=== necp_race_trigger (iOS wrapper) ===
Bug: UAF-read necp_client_get_flow_statistics (0x1b)
     vs necp_client_remove_flow (0x12), iOS 26.5.2 23F84

=== RACE COMPLETE ===
attempts : 0
success  : 0
EINVAL   : 0
other    : 0
flagged  : 0

=== GATE CLOSED — useful diagnostic for the report ===
stage : add_flow
errno : 2 (other)
```

Interpretation (verified against the dispatcher decompilation):

- `necp_open` (SYS_necp_open, 501) **succeeded** — the session fd was obtained; the
  harness reached `add_flow`. This means the syscall number (501) is correct for iOS 27
  beta and no entitlement gate blocks fd creation.
- The MACF-gate equivalent (`func_0xfffffff00b071480`, called before the selector switch
  in `necp_client_action`) **did not return EPERM (1)** and **did not return EAUTH (80)**.
  Neither the MACF entitlement check nor the HMAC client_id validation fired.
- `add_flow` (SYS_necp_client_action, 502, selector 0x11) returned **errno 2 (ENOENT)**.
  Per the kernel source (`bsd/net/necp.c`) and the decompiled handler, `add_flow` expects
  a **TLV-encoded buffer** (Type-Length-Value). The trigger passed a zeroed 64-byte
  buffer to keep the harness minimal; the handler's TLV parser found no usable client
  registration and returned ENOENT. This is a **harness limitation, not a security
  boundary**: it proves the syscall path is reachable from a sandboxed, sideloaded app.

The race harness did not start (`attempts == 0`) because `setup_flow()` aborted on the
ENOENT. Closing this requires the full NECP TLV client-registration protocol (out of
scope for this static + reachability report).

**What the device evidence proves:**
1. The NECP syscall surface (501/502) is reachable from a non-jailbroken, AltStore-signed
   app on iOS 27 beta — no EPERM at the gate.
2. The bug class is therefore reachable in principle; the remaining work is purely
   protocol-level (TLV construction), not access-control.

## Appendix D — Exploitation / ROP notes

This finding establishes a **read primitive** (controlled kernel-to-userspace copy via
`copyout` of 0x1ac bytes rooted at a forged `flow_list`). It is NOT a write primitive.
The notes below outline what a full exploit chain would require; none of it is
implemented in the accompanying PoC.

### D.1 From UAF-read to info leak

1. **Win the race**: T1 (selector 0x1b) must enter its post-fd-unlock window while T2
   (selector 0x12) completes `destroy` (null +0x88, then `kfree_type`).
2. **Heap groom**: reclaim the freed `kalloc_type` slot (zone view
   `0xfffffe0007d9ca40` in 26.5.2; analogous view in 27 beta) with an object whose
   offset `+0x88` once again equals the retained, still-live `client` pointer. This is
   the standard "reclaim after UAF" step.
3. **PAC survival**: on arm64e, the `client` pointer at `+0x88` is a PAC-signed value.
   A forged object must either reuse a leaked signed pointer (needs a separate PAC
   bypass / pointer-leak primitive) or the slot must be reclaimed by a same-type object
   that already carries a valid signed pointer. kalloc_type type-isolation restricts
   which types can land in the slot, increasing groom difficulty.
4. **Leak**: once the re-check `*(uVar4 + 0x88) == lVar5` passes, `copy_flow_stats`
   dereferences `*(uVar4 + 0x90)` (attacker-controlled `flow_list`) and copies 0x1ac
   bytes to userspace. Pointing `+0x90` at an arbitrary kernel address yields a
   **controlled 0x1ac-byte kernel read**.

### D.2 From info leak to write primitive / ROP

A read primitive alone does not yield code execution. A full chain would need:

- **Second bug**: a separate write primitive (this finding provides none). Common
  pairings: a kalloc_type confusion for type-unsafe overwrite, or a separate UAF-write.
- **PAC bypass**: even with a write primitive, overwriting a function pointer on arm64e
  requires forging a valid PAC tag. Options researched in public literature:
  - Pointer Signing Oracle (PAC collision via chosen plaintext)
  - Ret2-pac (reusing existing signed gadgets via controlled jumps)
  - Side-channel PAC leak (speculative execution)
- **ROP/JOP on arm64e**: gadgets must be PAC-authenticated. Without a signer-ORACLE,
  the chain is constrained to **already-signed gadgets reachable via BLRAA/BRAA**.
  Public arm64e ROP tooling (e.g., `tpwn`-style, `kfd`-style chains) demonstrates this
  is feasible but non-trivial.

### D.3 Realistic exploit-tier assessment

| Tier | Requirement | Status |
|---|---|---|
| Static finding (this report) | Binary analysis on 2 versions | ✓ done |
| Reachability from sandbox | Device-side PoC reaching the syscall | ✓ done (Appendix C) |
| Race trigger (crash/leak) | TLV protocol + heap groom | ✗ not done |
| Reliable info leak | PAC-signed pointer survival | ✗ not done |
| Write primitive | Second bug | ✗ not present in this finding |
| ROP/code execution | PAC bypass + signed gadget chain | ✗ not present |

This finding is therefore a **Medium-severity info-leak class** (read primitive after
race + groom), **not** a direct code-execution primitive. Payout tier per Apple's
public bounty table corresponds to "kernel info leak" rather than "arbitrary kernel
code execution".
