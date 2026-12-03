# secure-meter

TrustZone-M firmware for a smart electricity meter, running on an emulated
**Arm Cortex-M33** (QEMU `mps2-an505`: real SAU, real IDAU, real MPCs, real
SecureFaults). The device goes through a product's whole life (factory
provisioning, signed metering, field update, decommission). Then it gets
attacked from a compromised Non-secure world, and every attempt is logged
with the exact hardware fault or API refusal that stopped it.

CI builds it and runs it in QEMU on every push. The UART log becomes
`results.json`, which the project site replays.

## Architecture

```
            Non-secure world (app, untrusted)        Secure world (root of trust)
 0x00200000 ┌──────────────────────────────┐  0x10000000 ┌──────────────────────────────┐
            │ meter app / attack harness    │             │ boot, SAU/MPC setup, services │
            │                               │  0x100FF000 ├──────────────────────────────┤
            │  tz_meter_report() ──────────────── BL ───▶ │ NSC: SG veneers (only door)   │
            └──────────────────────────────┘             └──────────────────────────────┘
 0x28200000 ┌──────────────────────────────┐  0x38000000 ┌──────────────────────────────┐
            │ NS data + stack               │             │ secure storage: key, id,      │
            └──────────────────────────────┘             │ lifecycle, meter counter      │
                                                          └──────────────────────────────┘
                   all peripherals (UART0 included) are Secure; NS logs via tz_log()
```

| Address range | Attribution | Contents | Hardware enforcing it |
|---|---|---|---|
| `0x10000000–0x100FEFFF` | S | secure code | IDAU + SAU (unlisted = S) |
| `0x100FF000–0x100FFFFF` | NSC | SG veneers from `--cmse-implib` | SAU region 2 + `NSCCFG.CODENSC` |
| `0x00200000–0x003FFFFF` | NS | non-secure code | SAU region 0, SSRAM1 MPC |
| `0x38000000–0x381FFFFF` | S | secure storage, data, stack | SSRAM2 MPC (all Secure) |
| `0x28200000–0x283FFFFF` | NS | non-secure data, stack | SAU region 1, SSRAM3 MPC |
| `0x00000000–0x001FFFFF` | S (via SAU) | *NS alias of secure code* | SAU (+ MPC as backstop) |

## Lifecycle

| Stage | What happens | Evidence in the log |
|---|---|---|
| Factory | `tz_provision()` injects key + device ID, lifecycle `VIRGIN → SECURED`; the second call is refused | `EVT,svc=provision,…,result=REFUSED` |
| Operation | `tz_meter_report()` bumps a counter only Secure code can write and HMAC-SHA256-signs `{id, counter, reading}` | CI checks every MAC with the factory key |
| Field update | *phase 2*: MCUboot verifies a signed image + rollback counter | |
| Decommission | `tz_decommission()` wipes the key, lifecycle `→ DECOMMISSIONED`, signing refused | `EVT,svc=meter_report,lifecycle=DECOMMISSIONED,result=REFUSED` |

## Attacks (from a fully compromised Non-secure world)

| Attack | Attempt | Expected result |
|---|---|---|
| `reprovision` | re-run provisioning with attacker key | `REFUSED` (lifecycle) |
| `read_key` | load from `0x38000000` | SecureFault `AUVIOL`, SFAR = address |
| `write_counter` | store to the meter counter | SecureFault `AUVIOL` |
| `alias_read` | read secure code through NS alias `0x00000400` | SecureFault `AUVIOL` |
| `uart_direct` | drive UART0 directly | SecureFault `AUVIOL` |
| `bypass_gateway` | branch into secure code, no SG | SecureFault `INVEP` |
| `skip_sg` | branch into a veneer **past** its SG instruction | SecureFault `INVEP` |
| `confused_deputy` | make the Secure side write a report over its own storage | `REJECTED` (TT check) |
| `straddle` | output buffer running off the end of NS RAM | `REJECTED` (TT check on both ends) |
| `log_leak` | make the Secure side print its own code | `REJECTED` |
| `sign_after_decommission` | ask for a signed report after the wipe | `REFUSED` |

When NS code faults, the Secure fault handler logs SFSR/SFAR and rewrites the
NS exception frame so execution resumes in the NS harness's fault callback.
That lets one run demonstrate every attack. A product would reset the NS
world instead.

## Build and run

Needs `arm-none-eabi-gcc` (≥ 10) and `qemu-system-arm` (≥ 6), plus Python 3.

```sh
make          # build/secure.elf, build/nonsecure.elf, build/secure_veneers.o
make run      # interactive (Ctrl-A X quits)
make test     # headless run -> build/qemu.log, checks, build/results.json
make debug    # QEMU halts for gdb on :1234
```

Linux / WSL: `sudo apt install gcc-arm-none-eabi qemu-system-arm make`.
Windows (what this was developed on): `winget install Arm.GnuArmEmbeddedToolchain MSYS2.MSYS2`,
then in MSYS2 `pacman -S mingw-w64-ucrt-x86_64-qemu make`. From Git Bash:

```sh
export PATH="/c/Program Files (x86)/Arm GNU Toolchain arm-none-eabi/14.2 rel1/bin:$PATH"
make test QEMU=/c/msys64/ucrt64/bin/qemu-system-arm.exe PYTHON=python
```

`.github/workflows/firmware.yml` expects this folder to be the **repository
root**: push it as its own GitHub repo.

## Event format

Both worlds print `EVT,key=value,…` lines (the NS world through `tz_log`, so
its lines are tagged `[NS]` by the Secure console):

```
[S] EVT,fault=SECUREFAULT,from=NS,sfsr=AUVIOL|SFARVALID,sfsr_raw=0x00000048,sfar=0x38000000,…,action=contained
[NS] EVT,attack=read_key,from=NS,target=0x38000000,result=SECUREFAULT,sfsr=AUVIOL,sfar=0x38000000,verdict=BLOCKED
```

`scripts/parse_events.py` attaches each attack to the Secure-side events
logged with it (`secure_evidence`), so the page shows the Secure world's own
record next to every claim.

## Bugs I hit

1. **Veneer region had zero size.** `__sg_start`/`__sg_end` defined *inside*
   `.gnu.sgstubs` both came out as `0x100FF000`: GNU ld adds the CMSE
   veneers after evaluating symbols in that section. The SAU NSC region
   would have had limit < base, and every NS→S call would have faulted with
   INVEP. Fixed with `ADDR()`/`SIZEOF()` after the section (`secure/secure.ld`).
   Found by checking `nm` before ever booting.
2. **QEMU doesn't report SFAR for AUVIOL.** On a data-access SecureFault,
   QEMU 11 sets `SFSR.AUVIOL` but not `SFARVALID`, so `SFAR` stays 0 (see
   `arm_v7m_cpu_do_interrupt`, `M_FAKE_FSR_SFAULT`). Real silicon sets
   both. The handler only trusts SFAR when `SFARVALID` is set, and the attack
   log records the target address from the attacker's side.
3. **Banner truncated** by the 256-byte console buffer: print per line.

## Roadmap

- [x] **Phase 1: TrustZone partition.** SAU, MPC, IDAU NSC config, CMSE
  veneers + import library, pointer validation with TT, SecureFault
  containment, lifecycle services, HMAC-signed reports, attack harness,
  EVT log, CI, `results.json`.
- [ ] **Phase 2: real product plumbing.** MCUboot as first stage: signed
  images, `imgtool`, rollback (security counter) → attacks `flash_unsigned`,
  `rollback`. Persistent secure storage backed by a host file (semihosting)
  so provisioning survives a reboot.
- [ ] **Phase 3: attack from outside.** Give NS its own UART (PPC config),
  add a command parser with a **deliberate, documented** stack overflow, and
  exploit it from the host with a crafted message (`scripts/exploit.py`).
  The phase-1 attacks then run as the payload. Authenticated decommission.
- [ ] **Phase 4: before/after.** A `TZ=0` build (SAU `ALLNS`, no checks)
  where the same attacks succeed and leak the key. CI runs both variants.
- [ ] **Phase 5: the site.** GitHub Pages: scoreboard, attack table with
  live badges and a "last verified: commit …" line, memory-map replay of the
  real event sequence, raw UART log, write-up (threat model, "bugs I hit").
- [ ] **Phase 6: TF-M.** Port the meter service to a TF-M Secure Partition
  on AN521 (PSA Crypto ECDSA, Protected Storage) and compare.
#   S e c u r e _ M e t e r  
 