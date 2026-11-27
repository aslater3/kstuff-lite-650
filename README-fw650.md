# kstuff-lite-650

PS5 firmware **6.50** port work on top of [EchoStretch/kstuff-lite](https://github.com/EchoStretch/kstuff-lite) (`1.11-opt`, includes PR #99 for 13.60).

This branch (`fw650-port`) is a working tree of the 6.50 bring-up: offsets, kernel structure dump, on-device logging, and the crash instrumentation used to chase a per-CPU loop panic.

**Status: not working yet.** The payload loads and the pre-loop path (r0gdb init, offsets, kmalloc, comparison table, shared area) is verified stable on hardware. The per-CPU loop crashes the console partway through. Details below.

## Load order (required)

1. Console up with the exploit chain + elfloader on port 9021
2. **Load `ftpsrv.elf` first** — FTP daemon comes up on 2121
3. Then send `kstuff.elf`
4. Fetch artifacts (`/data/kstuff.log`, `/data/kdumplite_out.bin`) over FTP

Loading ftpsrv *after* a payload has been loaded does not work — the loader is single-slot.

## What is verified on hardware (6.50)

| Item | Value | How confirmed |
|---|---|---|
| `pcpu` struct stride | **0x900** | `cpu_index` at `+0x34` reads 0..15 cleanly at 0x900; garbage at 0x980 |
| `tss` stride | **0x68** | 16 busy TSS descriptors in the GDT, 0x68 apart, limit 0x4068 |
| CPU count | **16** | 16 distinct live pcpu entries + 16 TSS descriptors |
| offsets file gaps | exact match | dumped header vs `6_50.h` |
| IDT | real gates | handlers decode into kernel text |

Evidence is in `dumps/kdumplite_out_v2.bin` (77888 bytes: 64B header + pcpu 0x10000 + tss 0x1000 + gdt 0x1000 + idt 0x1000).

Note: the upstream `fwver >= 0x700 ? 0x980 : 0x900` conditional is **correct as written** for 6.50 — 0x650 takes the 0x900 branch. Forcing 0x980 was tried and is wrong.

## The open bug

Per-CPU loop dies with no message, no toast, no `die()` line. Console takes 100% packet loss (hard panic, not a userspace exit).

Last observed run (0x900 stride, cpu markers):

```
cpu6: S4c -> S4d      ok
cpu7: S4a -> b -> c -> d   ok
cpu8: S4a -> S4b -> S4c -> DEATH (never reached S4d)
```

Marker mapping in `main.c`:

- `S4a` before `load_kelf(uek, ...)`
- `S4b` after that load + `kmalloc(24576)` + page-table round
- `S4c` **before** `load_kelf(kek, ...)`
- `S4d` after it

So the death is in `virt2phys_or_die(uelf_cr3)` or inside `load_kelf(kek)`.

Failure point drifts across runs (seen at cpu 6, 8, 9) while every computed address stays constant — consistent with a **resource/count** problem, not an addressing problem.

### Two distinct kernel primitives

These are separate mechanisms and must not be conflated:

| Primitive | Used by | Mechanism |
|---|---|---|
| `copyout` / `copyin` | `virt2phys`, `build_uelf_cr3`, `kread8` | `kwrite20` via `IPV6_PKTINFO` on `master_fd`/`victim_fd`, then read/write `rpipe` |
| `kmemcpy` / `kpoke64` | `load_kelf` | `int 179` into kernel mode (`r0run.asm`) |

`copyout` cannot fail quietly — a `kwrite20` failure is a deliberate null deref.

### Ruled out

- `find_empty_pml4_index` exhaustion — called twice, pre-loop, cannot be iteration-dependent
- `kmalloc(24576)` sizing — `build_uelf_cr3` touches 5 pages (0x5000) of 0x6000; worst-case rounded base still lands 16 bytes inside
- `die()` branches in `load_kelf` — a static `.incbin` image means they would fire at cpu 0, and `die()` toasts
- `kmalloc_add_block` infinite spin on `M_NOWAIT` — that is a hang, not a panic (still worth capping)

## Instrumentation in this branch

- `klog()` — every `notify()` also appends a line to `/data/kstuff.log` (append-mode, unbuffered, survives crashes)
- `die()` logs `die line=N` to disk before `r0gdb_cleanup()` / `ud2`
- every `copyout` in `virt2phys` is return-checked and logs `v2p copyout fail lvl=N addr=0x...`
- `P cpu=N cr3=... phys=... base=... end=...` between `virt2phys_or_die` and `load_kelf(kek)`

Bisection: no `P cpu=8` line means death is in `virt2phys_or_die`; a `P cpu=8` line followed by silence means death is in `load_kelf(kek)`.

## `load_kelf` batching (int 179 reduction)

`load_kelf` now builds and relocates the image in a **userspace staging buffer**, then flushes it with a **single** `kmemcpy`. Previously it issued one kernel trap per PT_LOAD plus one per zero-fill chunk, plus one `kpoke64` per relocation.

Measured: per CPU 8 int-179 calls → 2; across 16 CPUs 128 → 32.

Both ELFs ship with **zero relocations** (UELF 4 PT_LOAD, KELF 4 PT_LOAD), so the old trap volume was almost entirely segment copies and zero-fill, not relocations.

## Layout

```
ps5-kstuff/       kernel payload — uelf/kekcall, shellcore patches, main.c patch sequence
ps5-kstuff-ldr/   userspace loader wrapper (automount, payload packaging)
prosper0gdb/      r0gdb primitives (copyout/copyin/kwrite20/r0run.asm)
dumps/            captured kernel structure dumps + built payload snapshots
```

## Building

Requires the PS5 payload SDK and LLVM 18. Vendored toolchain packages are in-tree (`nasm`, `yasm`, `llvm-18`).

```sh
cd ps5-kstuff && make payload.bin
cd ../ps5-kstuff-ldr && make kstuff.elf
```

`EXTRA_CFLAGS` must be passed on the **command line** to the ldr make, not the environment — the sub-make does not inherit it.

## Credits

Upstream [EchoStretch/kstuff-lite](https://github.com/EchoStretch/kstuff-lite) and contributors. This branch is the 6.50 bring-up work only.
