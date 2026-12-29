# Temporary Root (Staroot) CVE-2026-99235-vivo-5.15.197

- Research Date: 2026-12-16
- Positioning: Full port of CVE-2026-99235

> For research documentation only. This repository is a local privilege escalation implementation with a real kernel write primitive; running it modifies kernel credentials, temporarily sets SELinux to permissive, and loads kernel modules. Wrong offsets will cause a panic/reboot.

## 1. Executive Summary

This repository is a deep, single-device adaptation of the public 99235 harness (`Subtle-profound/CVE-2026-99235` ExtractKit), and goes well beyond simply swapping offsets:

1. **Preserves the full 99235 8-byte write primitive** (tracefs hist field-var UAF → `class->reg` → `tracepoint_probe_unregister` → `__static_call_update`).
2. **Develops a custom `kmalloc-2048` "per-CPU hold + capture (spin-capture)" reclaim strategy**, addressing the issue where the vivo kernel cmdline `rcu_nocbs=0-7` delays `kfree(htd)` by several seconds and drops freed objects onto arbitrary cross-CPU freelists / partial slabs.
3. **Bypasses vivo's vendor anti-root modules `vr.ko` / `hooks_defend`**: instead of writing uid directly to 0, it uses a fake cred with `uid=euid=fsuid=0x000e0005` and `caps=0xe00050005`, then neutralizes the guards using two local patch modules (`vrpatch.ko`, `hdpatch-5.15.ko`).
4. **Ships a usable frontend APK**: runs the bundled `ek99235-spin` and 3 `.ko` modules via Shizuku as `shell` (uid 2000), supporting 7-step progress/timing, logging, kernel profiles, and `boot.img` import.
5. **Author-reported real-device benchmarks**: full chain starting from `shell` after reboot (6 UAF writes) completes in as fast as **6.33 s** (load 6.79) and 8.92 s (load 3.38); `rbench` 30/30, 40/40, 15/15; QEMU 8-core + noise 20/20.

## 2. Target Device Facts (Measured on This Device)

*Root-context measurements collected 2026-12-29 as `uid=0(root)` through KernelSU (`u:r:ksu:s0`). The unprivileged app context (`uid=10366(u0_a366)`, `u:r:untrusted_app_27:s0`) still gets permission denied on tracefs, kallsyms, BTF, and `/proc/config.gz`.*

| Item | Value |
|---|---|
| Device | vivo V2361A (iQOO Z9, `PD2361`, hardware `PD2361MA`, SoC QTI `SM7550` / platform `crow`, `qcom`; region CN-ZH) |
| OS | Android 16 / sdk 36 / `aarch64` with `armeabi-v7a` compat; OriginOS 6 (`PD2361_A_16.2.12.7.W10`, build `BP2A.250605.031.A3` / `compiler261118190012`, security patch `2026-09-01`, vendor patch `2026-09-05`, `user/release-keys`); fingerprint `vivo/PD2361/PD2361:16/BP2A.250605.031.A3/compiler261118190012:user/release-keys` |
| Boot / AVB | Bootloader locked, verified boot `green`, verity `enforcing`, AVB 1.2; A/B updates with dynamic partitions; active slot **`_b`**; FBE-encrypted f2fs `/data`; page size `4096` (16K-page mode disabled) |
| Kernel | `5.15.197-g00fefc828120-dirty` (`#1 SMP PREEMPT Wed Nov 18 09:40:04 UTC 2026`), built with `Android clang 14.0.7 (r450784e)` / LLD 14.0.7 |
| CPU | 8 cores (online/possible `0–7`), ARMv8: 4× `0xD46` @1.80 GHz + 3× `0xD4D` @2.40 GHz + 1× `0xD4D` @2.63 GHz; features include PAC, BTI, i8mm, BF16; usable CPU set in this app/shell context `0–5` (affinity mask `0x3f`, `nproc=6`) |
| Memory / storage | 7,440,592 kB RAM (~7.1 GiB), 8,388,604 kB zram swap (`/dev/block/zram0`); 224 GiB `/data`, ~130 GiB free |
| SELinux | **Enforcing**, policy version 33; root context `u:r:ksu:s0`; app context `u:r:untrusted_app_27:s0`; `CONFIG_SECURITY_SELINUX=y`, `SECURITY_SELINUX_DEVELOP=y` |
| CFI / kernel hardening | `CONFIG_CFI_CLANG=y` + `CFI_CLANG_SHADOW=y` (kCFI; `CFI_PERMISSIVE` not set), `LTO_CLANG_FULL=y`, `ARM64_BTI_KERNEL=y`, `ARM64_PTR_AUTH_KERNEL=y`, `SHADOW_CALL_STACK=y`, `HARDENED_USERCOPY=y`, `STRICT_KERNEL_RWX=y`, `STRICT_MODULE_RWX=y`; SLUB with `SLAB_FREELIST_HARDENED=y`, `SLAB_FREELIST_RANDOM=y`, `SLUB_MIRROR_ON=y`; `CONFIG_KASAN=y` (`KASAN_HW_TAGS`) but cmdline sets `kasan=off`; cmdline also `page_poison=on` |
| tracefs | Mounted at `/sys/kernel/tracing` (`tracefs rw,seclabel,relatime,gid=3012`), 154 event groups / 1,783 events; root-readable/writable (`u:r:ksu:s0`), denied under `untrusted_app_27` |
| Symbol visibility | `/proc/kallsyms` has 602,301 symbols; names readable, but all addresses are `0` due to `kernel.kptr_restrict=2` even as root; `/sys/kernel/btf/vmlinux` readable (5,973,579 B); `/proc/config.gz` readable (48,147 B); `kernel.dmesg_restrict=0`, `kernel.perf_event_paranoid=-1`, `kernel.unprivileged_bpf_disabled=0` |
| RCU | `rcu_nocbs=0-7`, `rcupdate.rcu_expedited=1`, `CONFIG_RCU_NOCB_CPU=y`, `PREEMPT_RCU=y`; `panic_on_rcu_stall=0` (sysctl, though cmdline carries `kernel.panic_on_rcu_stall=1`), `panic_on_oops=1`, `panic_on_warn=0` |
| Vendor protections | `vr` module loaded: version `0.01`, 45,056 B, `[permanent]`, refcnt 0, srcversion `7CEA601A6A68046FFA95367`; `vivo_bsp_security`, `kmem_hooks`, `mem_hooks`, `vivo_tshell` also loaded; no `hooks_defend` module/symbol visible in `/proc/modules` or `/proc/kallsyms`; `CONFIG_MODULE_SIG=y` (`MODULE_SIG_FORCE` not set) |
| KASLR | `CONFIG_RANDOMIZE_BASE=y`, `CONFIG_KALLSYMS_ALL=y`, `CONFIG_KALLSYMS_BASE_RELATIVE=y`; KASLR re-randomises every boot (profile must stay bound to the current `boot_id`) |
| Other | `net.unix.max_dgram_qlen=2400`; `init_on_alloc=1` (`INIT_ON_ALLOC_DEFAULT_ON=y`), `init_on_free=0` (`INIT_ON_FREE_DEFAULT_ON` not set, no cmdline override); `vm.overcommit_memory=1`; boot ID at measurement `6722595c-0193-41f2-9976-439cbfeb4f28`; uptime ~2.2 days |
| Current root state | KernelSU active (`kernelsu` module loaded: 565,248 B, 5 refs, `OE`); `u:r:ksu:s0` root shell; SELinux Enforcing |

## 3. Exploit Chain: From UAF to 8-Byte Write

### 3.1 Objects and Stabilization Chain (Same as Upstream)

```
H1: power/suspend_resume  hist:name=h1x:keys=common_pid     (compatible hist with no vars)
H2: kmem/rss_stat         hist:name=<tag>:keys=common_pid:onmatch(power.suspend_resume).cc_99235(val)
Delete H1 → kfree(hist_trigger_data, 2024B) → kmalloc-2048
Reclaim slot with AF_UNIX SOCK_DGRAM 1600B skb, forging htd→event_file→call→class(reg=trace_event_reg.cfi_jt)→tracepoint
Delete H2 → unregister_field_var_hists → event_hist_trigger_func("!hist", fake_file, cmd)
  → hist_unregister_trigger → trace_event_trigger_enable_disable(file,0)
  → class->reg(call, TRACE_REG_UNREGISTER, file) → tracepoint_probe_unregister
  → tracepoint_update_call → *T = V   (the sole 8-byte write primitive)
```

### 3.2 Write Sequence (`mode_ksu` Full Chain, Source `src/ek99235.c:4840`)

| Order | tag | Target | Value / Effect |
|---|---|---|---|
| 0 | h2a | Low byte of `ok_to_free_tracepoints` | `0`, disables `call_rcu` freeing of the skb by `release_probes()` (must be done first) |
| 1 | kb | `task->real_cred` | `pay + CRED_OFF` (the fake cred lives inside the payload skb) |
| 2 | kc | `task->cred` | `pay + CRED_OFF` |
| 3 | ke | Low byte of `selinux_state` | Set to `0` (permissive), allowing subsequent writes to `dynamic_events` to enable fast kprobe reads |
| 4 | notif | `module_notify_list.head` | `0` (clears the notifier veto layer first) |
| 5–6 | gate/gatep | `pre_handler/post_handler` of kprobe nodes matching `load_module` | `0` (bypasses vendor `load_module` interception) |
| 7+ | Module loading | `kernelsu-332.ko`, `vrpatch.ko`, `hdpatch-5.15.0.ko` | `init_module()` (relocated in kernel space; userspace only rewrites vermagic / possibly relinks) |
| Wrap-up | kef | `selinux_state` | Restored to `1` (Enforcing) |

Notes:

- The fake cred sets `uid/euid/fsuid=0x000e0005`, `gid/egid/fsgid=0`, and `caps=0xe00050005`, and copies `security/user/user_ns/ucounts/group` from the shell cred.
- `mode_ksu` also changes the fake cred's `real_uid` semantics to 0: it points `cred->user` to `init_task`'s `root_user` (for KernelSU's `prepare_creds()` copy and the `cred->user+0x50==uid` rule), while keeping `euid` at `0xE0005` to avoid being killed by `vr`.
- After module loading, it also fixes `ksu_cred->uid/gid` to 0 as needed (with fallback logic by default), and can optionally write `allow_shell` / `manager_appid` via `EK_ALLOW_WRITE` / `EK_MGR_WRITE`.
- The older neutralization write to `__tracepoint_sys_exit+0x40` is skipped by default (only enabled with `EK_VRWOFF`), because on this device's `vr.ko` that slot is already NULL.

### 3.3 Key `5.15.197-g00fefc828120-dirty` Struct Offsets (`src/ek99235.c:131-217`, BTF-measured)

- `hist_trigger_data`: size `2024 (0x7e8)`, `event_file +0xE0`, `field_var_hists +0x3D8`, `n_vals/n_keys/n_fields/n_vars +0xB0..0xBC`, `fields[22] +0x0`
- `field_var_hist`: `hist_data +0x00`, `cmd +0x08` (unpatched layout)
- `trace_event_file`: `event_call +0x10`, `tr +0x28`, `triggers +0x38`, `flags +0x48`, `sm_ref/tm_ref +0x50/+0x54`
- `trace_event_call`: `class +0x10`, `tp +0x18`, `flags +0x70`
- `trace_event_class`: `system +0x00`, `probe +0x08`, `reg +0x18`, `fields +0x30`
- `tracepoint`: `name +0x00`, `static_call_key +0x18`, `iterator +0x28`, `funcs +0x40`
- `cred`: `uid +0x04`, `caps +0x28..+0x48`, `security +0x78`, `user +0x80`, `user_ns +0x88`, `ucounts +0x90`, `group +0x98`
- `task_struct`: `tasks +0x4D0`, `pid +0x5D8`, `real_cred +0x790`, `cred +0x798`

Four groups of offsets that must be changed relative to upstream 6.6: `tracepoint.funcs 0x48→0x40`, `sm/tm_ref →0x50/0x54`, `call.flags 0x60→0x70`, and the `cred` / `task_struct` offsets.

### 3.4 5.15 Semantic Pitfalls Not Covered Upstream (Fixed in This Repo)

1. **`release_probes()` ordering**: `tracepoint_update_call()` runs before `release_probes(old)`. If `ok_to_free_tracepoints != 0`, the kernel frees `container_of(old, tp_probes, probes[0])` as an object; with `old=pay+0x620`, that base address lands right at the start of the payload → heap corruption. Therefore, the first write must be `ok_to_free_tracepoints=0`.
2. **`update_cond_flag(file)` traverses `file->triggers` after `hist_unregister_trigger()`**: attaching a real H3 node directly causes deletion to follow the leftover `next` pointer into the real linked list. The repo constructs a self-referential fake `event_trigger_data` (`TRIG_OFF=0x290`), stitching in the real H3's `trigger_hist_cmd` type and `ops->free=NULL`, ensuring it only unlinks without self-destructing.
3. **The payload requires a complete `hist_trigger_data` mirror**: `find_var()` walks `fields[]` and `n_vals/n_keys/n_fields/n_vars`. `htd_complete()` reads back and copies `fields[]`, counts, and `sort_keys[]` from a live H3, zeroes all array pointer counts, and sets `remove=1`; the payload stays at 1600 B to land in `kmalloc-2048` instead of expanding to the full object size and switching slabs.
4. **kCFI and boot slot mismatch**: `trace_event_reg.cfi_jt` differs by `0x48` between `boot_a` and `boot_b`; kallsyms from active slot `_b` must be used, and kallsyms parsing must skip same-named symbols with a `[module]` suffix (modules such as `msm_drm` also define `.cfi_jt` symbols with the same name).
5. **Layout separation for `funcs[]` and `ops`**: `funcs[]` is moved from `0x10` to `0x620` (otherwise it overwrites `fields[2..]`), and the fake `event_trigger_ops` is placed at `0x3E0` to prevent `release_probes` from corrupting fields.

## 4. Read Primitives and KASLR Leak

- **Rootless slide leak** (`leak_slide()`, `src/ek99235.c:1083`): attaches a `stacktrace` trigger on `kmem/rss_stat`, triggers the `munmap` path, and parses the ring buffer (`type==4` `TRACE_STACK`) from shell-readable `per_cpu/cpuN/trace_pipe_raw`. It regresses and votes over each caller using 14 anchor symbols (`add_mm_rss_vec`, `zap_pte_range`, `__arm64_sys_munmap`, `el0_svc`, etc.), requiring ≥4 agreeing votes and a 2 MB-aligned slide. Measured votes = 230–351.
- **Profile / per-boot binding** (`preflight()`, `build_profile()`): `mkprofile auto` writes `release/boot_id` and the runtime addresses of 8 symbols; any `boot_id` mismatch is rejected immediately (KASLR changes on every boot).
- **Slow read** (before permissive): tracefs hist + `onmatch` synthetic event `char[]`; 1 pointer reads 1 byte, up to 16 bytes at a time (source includes `kr_batch_once` / `kr_wide_once` and v1.16's `hbw` 16B wide read). All pointer/struct traversals in the chain happen on the slow path.
- **`kfast` fast read** (after permissive; `kfast_init()` requires root to write `dynamic_events`): attaches a kprobe on `__arm64_sys_gettid` with `v=+0(+8(%x0)):x64`, filtered on `common_pid == <tid>`. A single `gettid(arg=addr)` returns 8 bytes, supporting `kfast_read_many()` (n syscalls + 1 trace read). The source registers child-process tid filters so forked children in the single-write flow can still read.
- **`pfast` resident poll** (`pfast_setup`, `src/ek99235.c:1471`): creates a hist once for the fixed address `pay+0xE0` (9 `char[]` fields `s0..s8`). Each subsequent poll only runs `tracing_on/fire/tracing_off/read trace_pipe` without allocating a new `hist_trigger_data`, taking ~3.5 ms per poll; it uses the trigger pair `enable_event:synthetic:hbv` → hist → `disable_event:synthetic:hbv` (ordering is strict; `hbv`'s enable file is root-only).

## 5. Core Highlight: "Per-CPU Hold + Capture" for `kmalloc-2048` Reclaim

This is the repository's biggest engineering contribution relative to upstream (README §kmalloc-2048 reclaim, HANDOFF §"per-CPU hold + capture").

### Problem

On `del_h1`, `event_hist_trigger_free()` first calls `tracepoint_synchronize_unregister()` and then `kfree(htd)`. On this device, `rcu_nocbs` pushes the asynchronous free onto an arbitrary `rcuo` thread/CPU, delaying it by hundreds of ms to 2 s+. The freed object may land on any CPU's `kmalloc-2k` freelist or partial slab, so fixed delays + one-shot spraying lose the race to normal system allocations.

### Solution (`sprayers_start` / `sprayer_child` / `pfast_read8` / `do_prep`, `src/ek99235.c:427-600, 2260-2890`)

1. Forks one `nice(19)` child process per core, pinned to its corresponding CPU. The children share a `MAP_SHARED` payload page and use a large set of AF_UNIX `SOCK_DGRAM` socketpairs to **continuously grow/shrink** (`recv 8 / send 16` net probing, keeping the queue around 400–2300), catching freshly freed objects via SLUB LIFO and retaining them in their own queues.
2. The parent polls `pay+0xE0` via `pfast_read8()` (expecting the forged `pay+0x100`). On hit, it sends `SIGUSR1` to freeze all child processes; default capture window is `EK_CAP_MS=1500`.
3. Once frozen, the parent tops up 64 additional 1600 B skbs per core across the actually usable CPU set to confirm the slot is solidly held, then runs `verify_quick` (13 checks covering `htd` fields, linked lists, forged pointers, etc.).
4. Only after verification passes does `do_fire()` issue the trigger write. After firing, **the slot-holding child processes must stay resident** (`sprayers_park`, ~41 children / ~40 MB) because the fake cred lives inside their skb. If freed, `task->real_cred` dangles and the next `sched_setaffinity()` triggers an Oops inside `selinux_task_setscheduler()` (reproduced in QEMU).
5. If no hit occurs within the capture window, the children resume looping and execution falls back to the old fixed-delay + per-CPU spray path; `pfast` is purely an accelerator with fallback coverage.

### Measured Results (Author-Reported)

| Environment | Old Path | New Capture Path |
|---|---|---|
| QEMU 8-core + `rcu_nocbs` + 1600B noise | 1/20 | **20/20** |
| QEMU 8-core no noise | 20/20 | 20/20 |
| Real device (root `rbench` 30×2) | ~91% per write, 15–60 s | **60/60**, 2–36 polls per write (24–112 ms), ~1 s/write |
| Real device rootless `rbench` | — | 30/30, 40/40, 15/15 (after fixing H3 hint) |
| Real device full chain (from shell after reboot) | 3–5 min (early) | 16.60 s → **6.33 s** (load 6.79) / 8.92 s (load 3.38) |

Other key fixes: the `g_shm` shared page previously only ran `memcpy` on the refuse branch, causing children to spray an all-zero page; cross-cycle reuse of `g_h3t_hint` needed checks for `prev != LIST_POISON2` and `priv->event_file == fp`; wrong `pfast` trigger ordering caused `hit=0`.

## 6. Repository Structure and Engineering Implementation

```
src/ek99235.c        5718 lines, single-file C engine (modes, read primitives, payload, reclaim, ksu/late-load)
src/ksymtab.h        278 lines: symbol link address table needed by KernelSU GKI module but not exported by this kernel (ksym relink)
src/btf_offsets.py   BTF parsing script (Minimal BTF parser) for verifying offsets
src/helpers/         10 helper test/benchmark sources (bootsym, acct, slabtest, trysu, etc.)
src/kernel-src/      5.15.197-g00fefc828120-dirty kernel snippets (trace_events_hist/trigger/tracepoint/jump_label, etc.)
vm/                  QEMU harness: run.sh (Image_b + initramfs + noise.c + old.c), does not touch phone
docs/                HANDOFF.md (906-line handoff log), PORT-5.15.197.md (753-line port log), CHANGELOG, BRIEF-FOR-REVIEW
evidence/            Real-device/port logs: ek99235-stage.log, ksu-spin*.log, spin*-rbench.log, mk*.log
app/                 OrangeRoot APK project (pure Java + aapt2/javac/d8/apksigner, no Gradle)
  java/com/wmdhs/juzi/MainActivity.java  1348 lines, KernelSU-style UI, profile/boot.img import, step timing
  java/com/wmdhs/juzi/Runner.java        Shizuku newProcess pushing assets/executing scripts as shell
  assets/            ek99235-spin (927KB), bootsym (603KB), kernelsu-332.ko (481KB), vrpatch.ko (247KB), hdpatch-5.15.ko (262KB)
```

APK execution flow (`MainActivity.doRun()`): Shizuku launches `start.sh` as shell and pushes assets over stdin to `/data/local/tmp/x99235/`. It first runs `./ek99235-spin mkprofile auto`, then launches `EK_FAST=1 EK_TIMING=1 ... ./ek99235-spin ksu` in the background. The UI updates the 7-step status and timings by matching keywords in `run.log` (prep/profile+slide → arm → creds → permissive+kfast → gate → modules → verify su/Enforcing). Importing a custom profile (including `boot.img` → `bootsym` generating a link profile + anchors) can replace the built-in `5.15.197-g00fefc828120-dirty` constants, though the engine's `L2_*` symbols and struct offsets remain specific to this kernel (the UI notes this as well).

Engine modes: `mkprofile auto`, `profile`, `probe`, `walkdbg`, `selftest`, `chain`, `chainswap`/`chain_fields`, `w8 T V`, `dump A L`, `rbench N`, `pbench N`, `ksu`, `spray`, etc.

## 7. Risks, Limitations, and Auditability Issues

1. **Tight kernel coupling**: `LINK[]`, `ANCH[]`, `L2_*` (`kptr_restrict`, `kprobe_table`, `load_module`, `module_notify_list`, `modules`), and all struct offsets are hardcoded for this kernel. Importing `boot.img` only replaces 8 symbols and anchors; moving to another kernel still requires re-porting constants.
2. **Reclaim is probabilistic**: even the new strategy can still miss. A miss leaves a dangling H2 in `rss_stat`; the docs instruct **rebooting immediately**, as further trigger operations may panic. The `rbench` and QEMU noise results are author self-tests and have not been reproduced on an independent device.
3. **Vendor guard and hash-bucket collisions**: `gate_clear()` clears all kprobe nodes in the hash bucket matching `load_module`'s address (up to 3 levels, clearing `pre_handler/post_handler` on each node). `PORT-5.15.197.md` §27.3 acknowledges that this clears unrelated probes such as USB gadget / tracefs — a real side effect.
4. **Resident fake-cred child processes**: `sprayers_park()` leaves ~41 child processes holding the payload (~40 MB). If a user or script kills them, the next scheduling event may Oops. The docs explicitly warn not to kill them; a reboot clears them.
5. **Persistent runtime side effects**: `ok_to_free_tracepoints=0`, the SELinux permissive window, zeroing `kprobe_table`/`module_notify_list`, and loading unsigned patch modules all alter running kernel state. The repo states it does not modify partitions and does not provide persistent root.
6. **Documentation/asset inconsistencies (noteworthy)**:
   - The README claim "does not include the three `.ko` files" contradicts `app/assets/` actually containing `kernelsu-332.ko`, `vr
