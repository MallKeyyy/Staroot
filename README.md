# MallKeyyy/Temporary Root (Staroot) CVE-2026-99235-vivo-5.15.197-g00fefc828120-dirty

- Research Date: 2026-12-16
- License: MPL-2.0 (APK assets include GPL-2.0 KernelSU and third-party patch modules; see `NOTICE`)
- Positioning: Full port of CVE-2026-99235

> For research documentation only. This repository is a local privilege escalation implementation with a real kernel write primitive; running it modifies kernel credentials, temporarily sets SELinux to permissive, and loads kernel modules. Wrong offsets will cause a panic/reboot.

## 1. Executive Summary

This repository is a deep, single-device adaptation of the public 99235 harness (`Subtle-profound/CVE-2026-99235` ExtractKit), and goes well beyond simply swapping offsets:

1. **Preserves the full 99235 8-byte write primitive** (tracefs hist field-var UAF → `class->reg` → `tracepoint_probe_unregister` → `__static_call_update`).
2. **Develops a custom `kmalloc-2048` "per-CPU hold + capture (spin-capture)" reclaim strategy**, addressing the issue where the vivo kernel cmdline `rcu_nocbs=0-7` delays `kfree(htd)` by several seconds and drops freed objects onto arbitrary cross-CPU freelists / partial slabs.
3. **Bypasses vivo's vendor anti-root modules `vr.ko` / `hooks_defend`**: instead of writing uid directly to 0, it uses a fake cred with `uid=euid=fsuid=0x000e0005` and `caps=0xe00050005`, then neutralizes the guards using two local patch modules (`vrpatch.ko`, `hdpatch-5.15.ko`).
4. **Ships a usable frontend APK**: runs the bundled `ek99235-spin` and 3 `.ko` modules via Shizuku as `shell` (uid 2000), supporting 7-step progress/timing, logging, kernel profiles, and `boot.img` import.
5. **Author-reported real-device benchmarks**: full chain starting from `shell` after reboot (6 UAF writes) completes in as fast as **6.33 s** (load 6.79) and 8.92 s (load 3.38); `rbench` 30/30, 40/40, 15/15; QEMU 8-core + noise 20/20.

## 2. Target Device Facts (Measured on This Device, Unprivileged Context)

| Item | Value |
|---|---|
| Device | vivo V2361A (iQOO Z9, `PD2361`, SoC QTI `SM7550` / platform `crow`, `qcom`) |
| OS | Android 16 / sdk 36 / `aarch64` (`arm64`), OriginOS 6 (`PD2361_A_16.2.12.7.W10`, security patch `2026-09-01`, `user/release-keys`), verified boot `green`, active slot **`_b`** |
| Kernel | `5.15.197-g00fefc828120-dirty` (`#1 SMP PREEMPT Wed Nov 18 09:40:04 UTC 2026`; `/proc/version` permission denied) |
| SELinux | Unknown from unprivileged app context (`getenforce` and `/sys/fs/selinux/enforce` permission denied; `/proc/sys/kernel/panic_on_warn` and `panic_on_oops` permission denied) |
| CFI | Unknown from unprivileged app context (`/proc/config.gz` permission denied) |
| tracefs | Unknown from unprivileged app context (`/sys/kernel/tracing/*` permission denied under `uid=10366` / `untrusted_app_27`) |
| Symbol visibility | Denied under `untrusted_app_27` (`/proc/kallsyms`, `/sys/kernel/btf/vmlinux`, and `/proc/sys/kernel/kptr_restrict` permission denied) |
| RCU | Unknown from unprivileged app context (`/proc/cmdline` permission denied) |
| Vendor protections | Unknown from unprivileged app context (`/proc/modules` and `/proc/sys/kernel/kptr_restrict` permission denied) |
| Other | Online/possible CPUs `0–7`; usable CPU set in this app context `0–5` (affinity mask `0x3f`, `nproc=6`); `max_dgram_qlen` and `init_on_free` unreadable without higher privilege |

*Note: Fields marked "permission denied" could not be read from the current unprivileged app context (`uid=10366(u0_a366)`, `u:r:untrusted_app_27:s0`). Do not assume the V2338A values apply to this V2361A build (`5.15.197-g00fefc828120-dirty`).*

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
   - The README claim "does not include the three `.ko` files" contradicts `app/assets/` actually containing `kernelsu-332.ko`, `vrpatch.ko`, and `hdpatch-5.15.ko`; `NOTICE` also notes these are distributed with the APK (GPL-2.0 KernelSU redistribution requires compliance attention).
   - `NOTICE` records the `ek99235-spin` sha256 prefix as `b97eb104…`, whereas the actual asset is `7316afaf…`; `BUILD_TAG` in `src/ek99235.c` is still `2026-12-14T13:08-v9-fullhtd`, while README/CHANGELOG are already at v1.16.
   - `vrpatch.ko`/`hdpatch-5.15.ko` have no source code (the repo states "local guard neutralization, source not in this repository"), and `kernelsu-332.ko` is an external GKI build; auditability covers only `ek99235.c`.
   - `app/build.sh` hardcodes `--version-code 1 --version-name 1.0`, inconsistent with `AndroidManifest.xml`'s `17`/`1.16` (rebuilding may output version 1.0), and depends on local Shizuku AAR and `android.jar` paths.
7. **Runtime prerequisites**: Shizuku must run as shell (uid 2000). Running the engine as root causes `sprayers_start` to skip launching child processes due to `getuid()==0`, so reclaim may fail. `su` compatibility is affected by SELinux domains and KernelSU's `allow_shell` state; the docs record unresolved issues such as `cached_su_sid=0`.

## 8. Reference Value for the Current `cve-2026-99235` Workspace

- **If targeting the same device/kernel** (vivo V2361A / iQOO Z9, `5.15.197-g00fefc828120-dirty`, `boot_b`): this repo already provides the complete engine, APK, and real-device evidence, and can serve directly as the primary reference — provided the probabilistic reclaim and vendor-guard neutralization side effects above are accepted and `.ko` modules are sourced legitimately.
- **If targeting a different kernel**: its methodology can be reused:
  1. Build an exact profile from BTF and `boot.img` kallsyms (`bootsym` + `btf_offsets.py`);
  2. Keep the mandatory `arm(ok_to_free=0)` step and the self-referential fake `event_trigger_data` stabilization;
  3. Replace fixed waits/sprays with `pfast` resident hist polling + per-CPU hold-and-capture, especially when dealing with `rcu_nocbs`;
  4. When handling vendor guards, separate "credential-shape-only changes (uid=`0xE0005`, caps mask)" from "module-level neutralization (`vrpatch`/`hdpatch`)", and prepare post-permissive kprobe fast reads;
  5. Adopt its Shizuku frontend and `boot.img` import experience, which closely matches the existing Timer app form factor in `cve-2026-98260`.

## 9. Key File Index (Within Local Clone)

- `README.md`: latest status, device facts, exploit chain, reclaim mechanism, run commands
- `docs/HANDOFF.md`: full handoff notes (including failure-mode table, real-device rootless chain logs, fake cred dangling root cause)
- `docs/PORT-5.15.197.md`: offset tables, real-device success logs, `vr.ko` rules, timing optimizations
- `docs/CHANGELOG.md`: v1.9 → v1.16 changes and timing data
- `src/ek99235.c`: `131-217` offsets/constants, `903-998` profile/preflight, `999-1140` KASLR slide, `1358-1456` kfast, `1458-1567` pfast, `1691-1795` htd_complete, `1797-1920` build_payload, `2260-2890` do_prep, `2928-2978` do_fire, `3299-3360` gate_clear, `3399-3472` try_module, `4840-5109` mode_ksu
- `app/java/com/wmdhs/juzi/MainActivity.java`: `1060-1145` asset push and startup script
- `evidence/ksu-spin6.log`: real-device `ksu: creds uid=0` / `ksu: done uid=0 enforce=1`
- `vm/run.sh`: QEMU 8-core + `nokaslr` + `cgroup.memory=nokmem` reproduction entry point
