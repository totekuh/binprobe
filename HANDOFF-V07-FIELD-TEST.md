# binprobe v0.7.0 Field Test — Fritz!Box 7590

## Test Setup

Same target as v0.6.0 feedback: Fritz!Box 7590 FW 08.25, MIPS32 BE, kernel 4.9.337.
6 binaries rescanned with `--force-decomp`: umac.ko, capi_codec.ko, isdn_fbox_fon5.ko, avm_dect.ko, krtp.ko, nqcs (userspace).

## Results

### store-extent fix: WORKING

| Target | v0.6.0 | v0.7.0 | Reduction |
|--------|--------|--------|-----------|
| umac | 119 | 33 | -72% |
| capi_codec | 26 | 11 | -58% |
| isdn_fbox_fon5 | 19 | 11 | -42% |
| krtp | 18 | 5 | -72% |
| nqcs | 23 | 5 | -78% |
| avm_dect | 6 | 3 | -50% |
| **TOTAL** | **211** | **68** | **-68%** |

Cross-pointer false positives (guard on param A, writes through param B) largely eliminated. The dominant FP class from v0.6.0 is gone.

### umac.ko target: MISSED

Feedback said umac should drop from 774 to <100. Actual: 774 -> 697 (-10%). store-extent dropped 86 but unguarded-copy went from 629 to 635 (+6). unguarded-copy is now the dominant noise source.

### New checker findings: ALL DEAD

v0.7.0 added/expanded guard-capacity-mismatch (+18 new findings across modules) and read-oob (+5). Every new finding triaged:

- `ald_nl_receive` (umac): root-only netlink (CAP_NET_ADMIN)
- `ieee80211_ioctl_p2p_big_param` (umac, 2x): ioctl path, heap not stack, canary, P2P disabled
- `ieee80211_vap_iter_get_chan` (umac): kernel-internal strings, canary
- `wlan_wnm_set_tclass` (umac): alloc == copy (not overflow), WNM gated
- `ieee80211_add_tfs_req` (umac): alloc == copy, TFS dead code
- `caseD_21` (krtp): snprintf bounded, canary, fax debug logger
- `D3N_HandleGlobalCallReference` (isdn): both memcpy within 0x460 struct, unsigned wrap artifact
- `D3N_CF_Req` (isdn): `alloc_d3msgdata()` is parameterless fixed alloc, no multiplication
- `iLBC_decode` (capi_codec, 3x): signed guard comparison, unsigned wrap artifacts
- `i_refiner` (capi_codec): same unsigned wrap pattern
- `KsockPacketPoolInit` (avm_dect, 2x): init-time alloc with hardcoded params

0 new exploitable findings from new checkers.

### Known bugs preserved

nqcs NTLMSSP Type 3 stack overflow (FUN_0006b4f4) survived the update. Good — real bugs not filtered.

## Remaining FP Classes for v0.8.0

### 1. alloc-sized-to-copy (HIGH PRIORITY)

**Pattern:** `ptr = amalloc(n); memcpy(ptr, src, n);` — binprobe flags the memcpy as unguarded-copy because there's no explicit bounds check on `n` before the copy. But the destination was just allocated with size `n`, so the copy fits exactly.

**Impact:** This is the dominant remaining FP in umac.ko. Hundreds of findings. The QCA WiFi driver uses `amalloc_private(0, __n, 0)` for variable-size allocations, then immediately copies `__n` bytes. Every one is flagged.

**Fix:** When the memcpy destination was returned by a malloc/alloc call in the same function, and the alloc size argument matches (or exceeds) the memcpy size argument (same SSA variable or provably equal), suppress the finding or downgrade to "alloc-bounded" with a note.

**Test case:** Rescan umac.ko. With this fix, unguarded-copy should drop from 635 to ~100-200. Combined with the store-extent fix already shipped, total umac findings should approach the <100 target.

### 2. guard-capacity-mismatch unsigned wrap (MEDIUM)

**Pattern:** `overflow` field is near UINT32_MAX (e.g., 4294966758, 4294967291, 2147483487). These come from signed/unsigned comparison mismatches in the Z3 model, not real overflows.

**Examples from this test:**
- D3N_HandleGlobalCallReference: overflow=4294966758
- D3N_CF_Req: data_size=1073741824 (from multiplication wrap that can't happen with actual callers)
- iLBC_decode: overflow=2147483487 (3x)
- i_refiner: overflow=2147483303

**Fix:** If `overflow_bytes > 0x80000000`, flag as "likely unsigned wrap artifact" and reduce confidence to LOW. Or verify that the guard comparison is signed vs unsigned and handle accordingly in the Z3 model.

**Test case:** Rescan isdn_fbox_fon5.ko and capi_codec.ko. The 4 new guard-capacity-mismatch findings in capi_codec and 1 in isdn should be suppressed or downgraded.
