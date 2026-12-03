# Experiment Plan: wolfSSL in Place of Mbed TLS on the BEES Boards

**Based on:** [`Project-BEES-PQC-GAP.md`](Project-BEES-PQC-GAP.md) gap A5-2, [`pqc_plan.md`](pqc_plan.md) decision P-5, and BEES's spike S12 (`development-plan/spikes/S12-tls-engine.md` in project-bees, commit `cfbade3`).

**Date:** 2026-12-03

**Status:** proposed. Nothing has been built or measured.

---

## 1. The question

Can wolfSSL (with its crypto layer, wolfCrypt) replace Mbed TLS as the TLS engine on the NUCLEO-L476RG and the ESP32-S3? It must leave room for BEES, meet BEES's license rule, and give the boards what Mbed TLS cannot:

- **ML-KEM key exchange**, so the D41 relaxation (classical X25519 on the boards) and the D44 classical opt-in can be retired;
- **Ed25519 or ML-DSA signatures**, so the boards can become TEMPUS nodes;
- **LMS/XMSS verification**, if signed releases or firmware are checked on the device.

**Why this follows BEES's own rules.** Spike S12's decision rule (§7) says: "If the ESP32-S3's Mbed TLS fails R3 (no X25519MLKEM768), the spike moves down the list in §4 and D6 names the library that passes." Mbed TLS fails R3, and S12 records that "wolfSSL supports the group but was not adopted (memory fit unmeasured)". This experiment makes that measurement.

**Out of scope:**
- The hosted platforms. macOS and Linux stay on OpenSSL (D40). Hosted builds of wolfSSL are used only as a fast test bench (E1).
- Changing BEES's native TLS interface. The experiment swaps the engine behind it.
- Choosing a default TLS profile. That is decision P-1 in `pqc_plan.md`.

---

## 2. Fixed points

These do not change during the experiment, so the results compare like with like and an adoption needs no rework elsewhere.

| Fixed point | Source |
|---|---|
| **The engine interface** in `native/dangerous_exposure_source/tls/silica_bees_tls_wrapper.h`: `bees_tls_set_args`, `_version`, `_open`, `_feed`, `_write`, `_pull`, `_read`, `_facts`, `_peer_fp`, `_peer_key`, `_discard`, `_close`, `_free`, `_take`. The engine owns no transport: memory buffers only, no callbacks into Silica. | S12 R9 to R11; `native/tls/silica_bees_tls.c` |
| **The requirements S12 sets for an engine**, R1 to R16. For wolfSSL, R3 is tested **without** the D41 relaxation. | S12 §2 |
| **The facts the link judges after a handshake:** ALPN, peer certificate present, verify result, cipher suite, negotiated group, SHA-512 of the peer certificate's DER, and (TEMPUS) the peer's raw public key. | `bees_tls_facts`, `bees_tls_peer_fp`, `bees_tls_peer_key` |
| **Random sources:** STM32L476RG hardware RNG; ESP32-S3 hardware RNG with its physical entropy source enabled. | `native/nucleo/README.md`, `native/esp32s3/README.md` |
| **BEAM mode's MD5** (cookie digest) must still come from the board's library. | `bees_platform_md5.c` on each board |

---

## 3. Gate 0: License (do this before any engineering)

S12 **R15** requires an Apache-2.0-compatible license. OpenSSL, Mbed TLS and ESP-IDF meet it. wolfSSL is dual-licensed, GPL or commercial, so **as R15 stands, wolfSSL fails it.** Measuring memory is wasted effort if this cannot be resolved, so it comes first.

| Option | What it means | Who decides |
|---|---|---|
| **G0-a: Commercial license** | Get a quote and terms from wolfSSL Inc. for BEES users or for the project. | Project owner |
| **G0-b: Rely on the "programmer installs it" model** | BEES ships no TLS library (D40). The GPL obligation would fall on whoever distributes firmware linking wolfSSL: BEES users, not BEES itself. R15 would then be amended to say so, and the board documentation would carry a clear notice. | Project owner, with legal advice |
| **G0-c: Stop** | Keep Mbed TLS and wait for upstream ML-KEM (the vendor inquiry in A5-2). | Project owner |

This plan does not give legal advice. Gate 0 needs a decision from the owner, informed by a lawyer if G0-b is chosen.

**Exit:** G0-a or G0-b chosen and recorded (an amended R15 if G0-b), or the experiment stops at G0-c.

---

## 4. Phases

| Phase | Name | Where | Rough effort |
|---|---|---|---|
| E0 | Preparation and pass/fail thresholds | Desk | 2 to 3 days |
| E1 | Hosted test bench: interoperation and interface conformance | macOS, Linux | 1 week |
| E2 | Bare-metal footprint matrix | Both boards | 1 to 2 weeks |
| E3 | BEES-shaped load | Both boards | 1 week |
| E4 | Conformance and interoperation on the boards | Boards ↔ hosted node | 1 week |
| E5 | Optional: TEMPUS primitives on the boards | Both boards | 3 to 5 days |
| E6 | Decision and write-up | Desk | 2 days |

E1 can start once E0 is done. E2 needs only the board builds from E0, so it can overlap E1.

### E0: Preparation and pass/fail thresholds

1. **Pin versions.** Record the latest wolfSSL release, Mbed TLS 4.2.0 (BEES's stated board minimum), and the Mbed TLS version that ESP-IDF actually bundles (S12 and `contract/what-is-required-to-use.md` §4, item 3, say this has not been checked).
2. **Check wolfSSL's feature list for that release.** Do not assume these; read them from its release notes and build options:
   - the TLS 1.3 groups `X25519MLKEM768`, `SecP384r1MLKEM1024` and `MLKEM1024`, and their codepoints;
   - ML-DSA-87 as a TLS 1.3 signature algorithm and in certificates;
   - Ed25519 and ECDSA P-384;
   - LMS/HSS and XMSS verification;
   - MD5 (BEAM mode);
   - the ESP32-S3 and STM32 ports, and any small-memory or small-stack build options.
3. **Record the hardware.** NUCLEO-L476RG: 1 MB flash, 128 KB SRAM (96 KB + 32 KB SRAM2). ESP32-S3: 512 KB internal SRAM. Record the exact module, its flash size and **whether it has PSRAM, and how much**. Results with and without PSRAM are reported separately.
4. **Fix the pass thresholds before measuring**, so the results are not read to fit a preferred answer. S12 asks that "the ESP32-S3 has room left for BEES". Turn that into numbers for each board:
   - the flash and SRAM BEES itself needs: runtime, actors, frame cap, `term_tokens_max` buffers (SD-59: stack grows with term length, and actor stacks are small on devices);
   - the minimum number of TLS calls in flight that the board must handle (TRUST opens one connection per request).

   The owner signs these off.
5. **Set up identical harnesses.** One test program per board that drives the BEES engine interface through memory buffers, as `native/tls/selftest` does on the hosted platforms. The same program is linked against the Mbed TLS engine and the wolfSSL engine.

**Exit:** versions pinned, feature list checked, thresholds signed off, harnesses build for both boards.

### E1: Hosted test bench

Cheap checks on macOS and Linux before touching the boards.

1. **Interoperation with OpenSSL 4.1.0.** A wolfSSL client and server built on the hosted platforms complete TLS 1.3 handshakes with `openssl s_server`/`s_client` for each combination below. Record the negotiated group, suite and signature algorithm, in both directions, with mutual TLS.
   - `X25519MLKEM768` + Ed25519 (today's TRUST and TEMPUS profile);
   - `MLKEM1024` + ML-DSA-87 (`cnsa2`);
   - `SecP384r1MLKEM1024` + ML-DSA-87 (`cnsa2_hybrid`);
   - `secp384r1` + ECDSA P-384 (`cnsa1`).
2. **A wolfSSL implementation of the engine interface** on the hosted platforms (an experimental `silica_bees_tls` variant, not merged). It must produce every fact the link needs (the packed `bees_tls_facts`, the SHA-512 of the peer's DER, the peer's raw public key) and pass the existing `native/tls/selftest` requirements: R1 to R11 and R15 as amended at Gate 0. This proves the interface can be kept unchanged before any board work.

**Exit:** every combination interoperates with OpenSSL 4.1.0. The wolfSSL engine passes the hosted self-test with unchanged goldens, apart from lines that name the library.

### E2: Bare-metal footprint matrix

The same features are built with each library, on both boards. Each configuration is TLS 1.3, client and server, mutual TLS, AES-256-GCM-SHA384, SHA-384/512.

| Config | Key exchange | Certificate / signature | Mbed TLS 4.2.0 | wolfSSL | What it shows |
|---|---|---|---|---|---|
| **C1** | X25519 | ECDSA P-256 (Mbed TLS has no Ed25519) | ✔ | ✔ | Library against library, today's board profile |
| **C1e** | X25519 | Ed25519 | — | ✔ | Cost of Ed25519 (TRUST and TEMPUS profile) |
| **C2** | P-384 | ECDSA P-384 | ✔ | ✔ | Library against library, `cnsa1` |
| **C3** | X25519MLKEM768 | ECDSA P-384 | — | ✔ | Cost of today's hybrid group |
| **C4** | MLKEM1024 or SecP384r1MLKEM1024 | ECDSA P-384 | — | ✔ | The "middle path": post-quantum key exchange, classical signature |
| **C5** | MLKEM1024 | ML-DSA-87 | — | ✔ | Full `cnsa2` on the device, including ML-DSA **signing** (mutual TLS) |
| **C6** | C5 plus LMS verification | | — | ✔ | Cost of verifying signed releases or firmware |

C1 and C2 compare the libraries directly. C3 to C6 show what each post-quantum step costs. Each wolfSSL configuration is built twice: default options, and its small-memory options (trading speed for memory).

**Metrics, for each configuration, board and role:**

| Metric | How |
|---|---|
| Flash: code and read-only data | Linker map, `size` of the linked test program, minus an empty baseline |
| Static RAM | `.data` + `.bss` from the linker map |
| Peak heap during a handshake and a 1 MiB transfer | Allocator hook recording the high-water mark |
| Stack high-water mark | Stack filled with a pattern before the run, scanned after, for the thread or actor that runs the engine |
| Steady memory per open connection | Heap after handshake, minus before |
| Handshake time; bytes on the wire | Timer; byte counts at the memory buffers |
| 1 MiB throughput in each direction | S12 §6 |

**ESP-IDF note.** ESP-IDF uses Mbed TLS for some of its own components, such as Wi-Fi security, and possibly `esp_tls`. On the ESP32-S3, measure both **"wolfSSL added"** (Mbed TLS still linked for ESP-IDF) and, if the build allows, **"wolfSSL replacing"**. The figure that matters is what a real BEES firmware image carries.

**Exit:** the full table filled in for both boards, compared with the E0 thresholds.

### E3: BEES-shaped load

A footprint measured on its own can mislead. These runs use the access pattern BEES actually has:

1. **One request per connection.** Repeated TRUST-style calls, each a full handshake. Use C1, C2, C4 and C5.
2. **Calls in flight.** Raise the number of simultaneous handshakes until memory runs out. Record the maximum for each configuration, against the E0 threshold.
3. **Running beside BEES's own memory.** Reserve the BEES budget from E0 (actors, frame buffers, term decoding) and repeat steps 1 and 2 in what is left.
4. **Endurance.** 10,000 sequential handshakes with no growth in heap (no leaks) and a stable high-water mark.

**Exit:** for each board, the strongest configuration that meets the in-flight threshold inside the remaining budget.

### E4: Conformance and interoperation on the boards

1. **S12 requirements on the board builds:** R1 to R14. R3 is tested un-relaxed (a hybrid or ML-KEM group negotiated; a classical-only peer refused). R13 on the ESP32-S3. R14 covers the random source and the clock: certificate validity needs wall-clock time, so record what happens before SNTP or a set-time call.
2. **Board ↔ hosted node.** A board running the wolfSSL engine talks to a hosted BEES node (OpenSSL 4.1.0) over TRUST: ALPN `trust/1`, SHA-512 pins and the whitelist, **with no `classical_allowed_certs` entry**. This is the test that shows D44 is no longer needed for that board.
3. **BEAM-mode MD5** from wolfCrypt gives the same digest as the hosted platforms' MD5 for the existing cookie test vectors.

**Exit:** R1 to R14 pass on each board that passed E3, and the board-to-hosted trial passes without the classical opt-in.

### E5 (optional): TEMPUS primitives on the boards

Mbed TLS has no Ed25519, so the boards cannot be TEMPUS nodes today (`tempus-design.md`). With wolfCrypt, measure the TEMPUS native-edge operations: Ed25519 sign, verify and public-key derivation, SHA-512, and ML-DSA-87 sign and verify (for the algorithm-agile TEMPUS format, `pqc_plan.md` step 1.1). Use the existing vectors in `native/tempus/selftest/vectors.h`.

**Exit:** a yes or no for "this board can be a TEMPUS edge node", with Ed25519 and with ML-DSA-87.

---

## 5. Decision rules (agreed before E2)

| Outcome | Condition | What happens |
|---|---|---|
| **A: wolfSSL on both boards** | Gate 0 resolved. E3 and E4 pass on both boards with at least C4 (post-quantum key exchange). | D40 is revised for the boards. D41 and D44 are retired for both. `pqc_plan.md` step 3.2 is built on wolfSSL. |
| **B: wolfSSL on the ESP32-S3 only** | Passes on the ESP32-S3; the NUCLEO-L476RG fails the thresholds even with C4 and small-memory options. | ESP32-S3 on wolfSSL, with D41 and D44 retired for it. The NUCLEO stays on Mbed TLS and classical, kept in the POA&M (`pqc_plan.md` step 3.3) with D44 still in force. |
| **B′: post-quantum key exchange, classical signatures on the NUCLEO** | The NUCLEO passes C4 but not C5. | wolfSSL with ML-KEM and a P-384 certificate on the NUCLEO. ML-DSA certificates wait. The POA&M row covers signatures only. |
| **C: stay on Mbed TLS** | Gate 0 fails, or neither board meets the thresholds. | No change. Continue the Mbed TLS vendor inquiry (A5-2). D41 stays, with a review date. |

The library-to-library comparison (C1 and C2) is reported whatever the outcome. If wolfSSL is markedly larger even at C1, that is a cost of adopting it, not a reason to stop, when the PQ configurations fit.

---

## 6. If wolfSSL is adopted: what changes in BEES

The interface is fixed, so the change stays inside a few places:

| Area | Change |
|---|---|
| `native/nucleo/`, `native/esp32s3/` | The engine file over wolfSSL, its build configuration in `platform.mk`, and `bees_platform_md5.c` over wolfCrypt |
| `contract/what-is-required-to-use.md` | Board table: wolfSSL and its minimum version. Remove the "X25519MLKEM768 is not supported" notes for each board that passed. License notice (Gate 0). |
| `development-plan/roadmap.md` | A new decision revising D40 for the boards, retiring D41 (and D44's use for those boards), and amending R15 if G0-b was chosen |
| S12 spike note | Results recorded against §6 and §7 |
| `pqc_plan.md` | P-5 closed. Step 3.2 proceeds. Step 5.1 (retire D44) can be scheduled. |
| Gap analysis | Inventory row I-11 and gap A5-2 updated at the next re-run |

---

## 7. Deliverables

1. A spike note in project-bees, for example `development-plan/spikes/W1-wolfssl-boards.md`, with versions, build options, the E2 table, the E3 results and the E4 conformance record.
2. The E2 and E3 raw data and linker maps, so the numbers can be checked again.
3. The decision record (a D-number) with the outcome from section 5.
4. If the outcome is A, B or B′: the experimental engine code, ready to become `pqc_plan.md` step 3.2.

---

## 8. Risks

| Risk | Effect | Mitigation |
|---|---|---|
| The license cannot be resolved | The experiment's results cannot be used | Gate 0 comes first |
| ESP-IDF keeps Mbed TLS linked | wolfSSL's cost on the ESP32-S3 is added on top, not swapped | Measure "added" and "replacing" (E2) |
| ML-DSA-87 signing needs too much stack for a BEES actor on the NUCLEO | C5 fails there | Outcome B′; small-stack options; check actor stack size (SD-59) |
| wolfSSL's feature set differs from what is assumed here | Some configurations cannot be built | E0 step 2 checks the real feature list before E2 |
| The thresholds are set after seeing results | A biased decision | E0 step 4: the owner signs off the thresholds first |
| Versions drift during the experiment | Results go stale | Pin the versions in E0, and record them in the spike note |
| No wall-clock time before SNTP on the boards | Certificate validity cannot be checked at boot | Same for both libraries. Record the behaviour (R14). |
