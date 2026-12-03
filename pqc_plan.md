# Project BEES: PQC Remediation Plan

**Based on:** [`Project-BEES-PQC-GAP.md`](Project-BEES-PQC-GAP.md) (BEES commit `cfbade3`) and the NSA advisory *Immediate Actions to Push Toward Post-Quantum* (PP-26-4956).

**Date:** 2026-12-03

**Goal:** close every gap in the gap analysis in an order that keeps later work from undoing or redoing earlier work.

---

## 1. How the plan is ordered

The gap analysis ranks its gaps by severity. This plan reorders them by **how expensive each one becomes to change later**. The plan follows six rules:

1. **Decide before building.** Some choices shape everything after them: the target policy, the profile model, the board library and the signing-key custody. They are made first, as recorded D-numbered decisions, even where building waits.
2. **Make one-way changes while BEES has no users.** A wire format, a configuration option, an audit-line format or a published signing key is cheap to change before the first release. After it, it is a breaking change for every deployment. These go before release 1.0, and before the external security review so the review sees their final form.
3. **Build the final shape once, and fill it in later.** Formats and option sets are designed for the algorithms that will eventually be needed (ML-KEM-1024, ML-DSA-87, P-384), even while the defaults stay as they are. Adding an algorithm then becomes a new value, not a new format.
4. **Add before switching.** New algorithms arrive as extra, selectable profiles with their own trials. The default changes once, in one step, after peers and clients can follow it.
5. **Build the migration path before migrating.** Dual pins come before any certificate changes algorithm, because a new key means a new SHA-512 fingerprint in every whitelist and pin file.
6. **Change the goldens as few times as possible.** Every audit-line or default-profile change rewrites goldens on three platforms (`*.macos_applesilicon.scout`, `*.linux_aarch64.scout`, `*.linux_x86_64.scout`). The plan groups such changes so the existing goldens change **twice**: once for the final audit-line format (Phase 1) and once for the default switch (Phase 4).

---

## 2. Phases at a glance

| Phase | Name | Changes behaviour? | Golden churn | Must finish before |
|---|---|---|---|---|
| 0 | Decisions and inventory | No | None | Anything else |
| 1 | One-way changes: formats, schema, logs, trust rollover, signing | No change to defaults (but see the tightened rules in 1.5 and 1.6) | **Once** (audit line) | Phase 2; release 1.0; the security review |
| 2 | Algorithm enablement (additive) | New profiles only | New goldens only | Phase 4 |
| 3 | Ecosystem readiness | Clients, boards | New goldens only | Phase 4 |
| 4 | Default switch | Yes, once | **Once** (default profile) | The security review; release 1.0 (if decision P-1 says so) |
| 5 | After release | Retirement of exceptions | Small | — |

Each gap ID from the gap analysis appears in exactly one step. Section 8 maps them.

---

## 3. Phase 0: Decisions and inventory

Nothing here changes code. Each decision is recorded in `development-plan/roadmap.md` as a D-number, with the gap IDs it settles. The order inside the phase matters: P-1 changes what P-2 to P-6 need to say.

| Step | Decision | Why it comes first | What depends on it | Gaps |
|---|---|---|---|---|
| **P-1** | **Target policy.** Pick one: (a) CNSA 2.0 required (National Security Systems), or (b) "post-quantum by default, with CNSA 2.0 available as a profile". Also decide whether the **1.0 default** is a CNSA profile. | It sets the severity of G-1 and G-2, whether LMS from an HSM is needed, whether ChaCha20 stays in the default, and whether Phase 4 must come before 1.0. | Everything | Section 11, item 3 of the gap analysis |
| **P-2** | **TLS profile model.** Fix the option name (`tls_profile`), its closed set of values and its rules in `bees.config`, for TRUST, TEMPUS and BEAM mode. **BEAM mode's profile follows what stock Erlang/OTP can negotiate: PQC waits until the BEAM supports it** (owner's ruling, 2026-12-03; see step 5.5). Proposed values: `semp_default` (today's behaviour), `cnsa2` (ML-KEM-1024, ML-DSA-87, AES-256-GCM only), `cnsa2_hybrid` (SecP384r1MLKEM1024, ML-DSA-87), `cnsa1` (P-384, ECDSA P-384, RSA ≥ 3072). Also decide how `classical_allowed_certs` (D44) works inside each profile. | The schema is a one-way change (rule 2), and every later algorithm step plugs into it. Designing the full set now avoids adding options one at a time. | 1.2, 2.1, 2.2, 3.3 | A2-1 (design) |
| **P-3** | **TEMPUS algorithm-agility scheme.** Specify the `alg` field in the token map and in the identity descriptor, and how `peer_id` is derived from the encoded public key of any length. Also set the size budgets: ML-DSA-87 public keys are 2592 bytes and signatures 4627 bytes, against today's 32 and 64 bytes. The native edge's `MSG_MAX` of 4096 is already smaller than one ML-DSA-87 signature. Check the frame, gossip-descriptor and view limits too. | TEMPUS is not yet released. After release this is a breaking wire change for every edge node and producer. | 1.1, 2.3 | A4-3 (design), A3-2 (design) |
| **P-4** | **Release signing: algorithm and key custody.** ML-DSA-87, or LMS in an HSM if P-1 is (a). Decide where the key lives (not on GitHub Actions runners), who holds it, and the verification procedure users follow. | Users pin the first published verification key. Changing algorithm or key after the first signed release forces every user to re-trust. | 1.7 | A4-4 (decision) |
| **P-5** | **Board crypto library.** Run the measurement spike first: wolfSSL's memory use on the NUCLEO-L476RG and the ESP32-S3, and its license (GPL or commercial) against BEES's Apache 2.0. Send the Mbed TLS vendor inquiry at the same time. Then decide: Mbed TLS (stays classical, D41 and D44 stay), wolfSSL (ML-KEM and LMS verification, D41 can be retired), or a split. | The board TLS port is not yet built. Building it on Mbed TLS and then switching would mean porting it twice. The answer also decides whether boards can ever be TEMPUS nodes, and whether the classical fallback (A2-3) needs work for boards at all. | 3.2, 2.2 (board part of A2-3), 5.1 | A5-2 |
| **P-6** | **Record that BEES owns all cryptography.** All encryption, post-quantum included, is BEES's, not Silica's. Update `inter-nodal-modes.md` §3.2 (the profile "adopted from Silica's `tls_quantum_safe_future.md`") and `gap-ledger.md` S-13 (Silica TLS intrinsics replacing the native edge) to say so. | P-2's profile model is then defined in BEES alone, with no outside party able to freeze it, and no step of this plan waits on Silica. | P-2, P-8 | A5-5 |
| **P-7** | **BEAM-mode breaking defaults.** Decide now, while there are no users: refuse `transport tcp` off loopback unless explicitly acknowledged; offer per-peer classical opt-in (N2T Q2 option (b)) as a stricter setting. | These tighten existing behaviour. They are free before 1.0 and breaking after it. | 1.6 | A6-2, A6-3 (decision), A5-3 |
| **P-8** | **Commit the cryptographic inventory.** Section 3.3 of the gap analysis, as `contract/cbom.cdx.json` (CycloneDX 1.6 CBOM, facts only) with its readable view `contract/cryptography.md` in project-bees, linked from its README. **Drafted 2026-12-03, not yet committed.** Still to do: name an owner for each surface, add exposure and data-lifetime flags, and add a `tools/` check that compares the CBOM with the TLS and TEMPUS native code. Every later step updates both files. | It is where Phases 1 to 5 record each decision. It is cheap and blocks nothing. | All | A1-1, A1-2, A1-3 |

**Exit criteria:** P-1 to P-4 and P-6 to P-8 decided and recorded. P-5's spike is under way: it may finish during Phase 1, but before step 3.2.

---

## 4. Phase 1: One-way changes (before release 1.0)

The defaults do not change, so existing deployments and trials behave as before. Steps 1.5 and 1.6 tighten rules, and their effect on existing trials is noted with each. The only change to existing goldens is the audit line in step 1.3, done once.

| Step | Work | Notes on rework avoided | Gaps |
|---|---|---|---|
| **1.1** | **TEMPUS formats made algorithm-agile** (from P-3). Add the `alg` field to tokens and identity descriptors, length-independent `peer_id`, and native-edge size limits raised to the P-3 budgets. **Ed25519 stays the only implemented value.** Producer-key configuration carries the algorithm with the key and `kid`, so a future algorithm change is an ordinary `key_rotated` rotation. | Later moving to ML-DSA-87 (step 2.3) adds a value and a native function, with no format change. Note: an ML-DSA identity can still be stored as a 32-byte seed (FIPS 204 key generation), so the application's key storage need not change. | A4-3 (format), A3-2 (format) |
| **1.2** | **`tls_profile` option and engine plumbing** (from P-2). The option is read and checked at boot, and the engine takes its group, suite and signature-algorithm lists from a profile table, not from literals in `make_ctx`. **Only `semp_default` is accepted for now**, identical to today. The BEAM profile (16) is moved into the same table. | Phase 2 fills in table rows. No further changes to the engine's structure or the configuration schema. | A2-1 (build) |
| **1.3** | **Audit line in its final shape (golden change 1 of 2).** `tls_established` reports the profile name, group, suite, **peer signature algorithm and certificate key type**. Name tables cover every value the P-2 profiles can produce (`MLKEM1024`, `SecP384r1MLKEM1024`, `secp384r1`, `mldsa87`, `ecdsa_secp384r1_sha384`, and so on), so no later step touches the format. Add a `link_plaintext` line for BEAM `tcp` links, and a per-fingerprint `classical_connections` count in the suspicion and metrics records. | All three platforms' goldens are regenerated once, here. Adding algorithms in Phase 2 produces lines that already have names. | A6-4 |
| **1.4** | **Dual pins for each whitelist entry and server pin.** Old and new fingerprint accepted during a migration, with a documented procedure. | Must come before any certificate changes algorithm, in Phases 2 to 4. Without it, every key change is a flag day across all peers. | A3-4 |
| **1.5** | **Certificate dates in pins-only mode.** Check `notAfter`, or at least warn and log it, when there is no `cacertfile`. Record expiry in the boot summary. | Turning on expiry after release would suddenly break deployments that run long-expired self-signed certificates. Before 1.0 there are none. Trials with deliberately expired certificates (the `x` leaf in `tools/bees_test_certs.sh`) get new expected outcomes here, so their goldens change in this step. | A3-3 |
| **1.6** | **BEAM-mode tightening** (from P-7). Refuse `transport tcp` off loopback without explicit acknowledgement. Add the per-peer classical opt-in setting. | Free before 1.0, breaking after it. Trials that use `tcp` off loopback must state the acknowledgement. | A6-2, A6-3 |
| **1.7** | **Release signing pipeline** (from P-4). Sign releases, publish SHA-384/512 digests, publish the verification key and procedure. **The first signed release uses the final algorithm and custody.** | Avoids a re-trust event. A temporary key in CI followed by an HSM key later is exactly the churn this avoids. | A4-4 (build) |

**Exit criteria:** formats, schema, audit line and trust-rollover machinery are final. The external security review could start on these parts (it still needs Phase 4 for the defaults).

---

## 5. Phase 2: Algorithm enablement (additive)

Each step adds a profile row, a native capability or a test asset. Existing trials keep their goldens. New trials get new goldens.

| Step | Work | Gaps |
|---|---|---|
| **2.1** | **New profiles in the engine table, for TRUST and TEMPUS** (BEAM mode gets PQC only through step 5.5). `cnsa2` (group `MLKEM1024`; suite `TLS_AES_256_GCM_SHA384` only; sigalg `mldsa87`), `cnsa2_hybrid` (`SecP384r1MLKEM1024`, `mldsa87`), `cnsa1` (`secp384r1`, `ecdsa_secp384r1_sha384`, security level 3 for RSA ≥ 3072). Each offers a single group, so a server never sees a classical key share. The OpenSSL names were confirmed on 2026-12-03 (gap analysis §11, item 2). | A2-2, A2-4, A2-5, A4-1 (TLS), A4-2 |
| **2.2** | **Classical fallback hardening.** Where classical must be allowed, it is P-384, not X25519, under the CNSA profiles. This covers BEAM mode against stock OTP and the D44 board peers. **The board part depends on P-5:** if wolfSSL is chosen, board peers need no classical fallback and only BEAM mode is done here. | A2-3 |
| **2.3** | **ML-DSA-87 in the TEMPUS native edge.** Sign and verify beside Ed25519, using the `alg` field from step 1.1, for producer tokens, proof of possession and self-signed TEMPUS certificates. | A4-3 (algorithm), A3-2 (algorithm) |
| **2.4** | **Boot capability checks.** A node refuses to start when its chosen profile's groups or signature algorithms are missing from the loaded OpenSSL. It never falls back silently. | A5-1 |
| **2.5** | **Test PKI for the new profiles.** ML-DSA-87 and P-384 CAs and leaves in `tools/bees_test_certs.sh` and the `tools/bees_*_certs.py` scripts. Trials for each profile on all three platforms. Note: the OpenSSL 4.1.0 on the Linux test machine lacks `openssl.cnf` (gap analysis, platform test); tools that call `openssl req` must set `OPENSSL_CONF` or the file must be installed. | Supports 2.1 to 2.3 |
| **2.6** | **Deployment guidance.** CA root algorithm and size (RSA-3072 or P-384 now, ML-DSA-87 with `cnsa2`). Certificate and signing ownership: who issues, rotates and revokes each kind (TRUST node, TEMPUS identity, producer key, BEAM CA, release key). Written now because the algorithms it names now exist. | A3-1, A4-5 |

**Exit criteria:** every profile in P-2 works between BEES nodes on all three hosted platforms, with trials. The default is still `semp_default`.

---

## 6. Phase 3: Ecosystem readiness

These steps depend on parties outside the BEES core: client platforms and board vendors. They can run alongside Phase 2 once Phase 1 is done.

| Step | Work | Gaps |
|---|---|---|
| **3.1** | **Example clients.** Bring the Python, Kotlin, Swift, Silica, C# and Rust clients to the new profiles, or record clearly which platform cannot (Swift's Network framework lacks Ed25519; .NET's `MLKem.IsSupported` is false on the test host; JDKs before 27 lack the hybrid group). Re-check after each platform release. | A5-4 |
| **3.2** | **Board TLS port on the P-5 library.** Built once, on the library P-5 chose. With wolfSSL: ML-KEM on the boards, and LMS verification if needed. With Mbed TLS: classical, still under D41 and D44, and boards stay out of TEMPUS unless the library gains Ed25519 or ML-DSA. | A5-2 (build) |
| **3.3** | **Mitigation plan (POA&M).** A POA&M section in this file (`pqc_plan.md`) with product, affected algorithm, criticality, owner, milestone and exit criteria for each remaining classical path: the boards (if still classical after P-5), BEAM mode against stock OTP, EPMD, and client platforms. Linked from the release-1.0 definition of done. Optionally, classical-allowed peers get a narrower default permission spec. | A6-1, A6-5 |

**Exit criteria:** the clients that matter can use the target default profile, and every path that cannot has a POA&M row.

---

## 7. Phase 4 and Phase 5

### Phase 4: Default switch (golden change 2 of 2)

| Step | Work | Gaps |
|---|---|---|
| **4.1** | **Change the default profile** to the one P-1 chose (`cnsa2` or `cnsa2_hybrid` under policy (a); possibly `semp_default` with ML-DSA under policy (b)). Regenerate the goldens once. Re-issue the test certificates under the new profile, moving pins with the dual-pin support from step 1.4. | A5-3 (SEMP part), G-1 and G-2 closed for the default. BEAM mode is not switched: its PQC waits for OTP (step 5.5) |
| **4.2** | **External security review** (release-1.0 definition of done, item 6), now covering the final formats, schema, profiles and defaults, so no re-review is needed. | — |

If P-1 says the 1.0 default stays `semp_default`, Phase 4 moves after 1.0. Users must then be told at 1.0 which version will change the default. The `tls_profile` option lets them opt in early.

### Phase 5: After release

| Step | Work |
|---|---|
| **5.1** | Retire `classical_allowed_certs` (D44) and the D41 relaxation once the boards do ML-KEM (from P-5 and step 3.2). |
| **5.2** | Under policy (a): move release signing to LMS in the HSM, if P-4 chose ML-DSA-87 as an interim. Announce it with the same procedure as a key rotation. |
| **5.3** | Retire ChaCha20 and Ed25519 from `semp_default` when no supported client needs them. |
| **5.4** | Re-run the gap analysis against the BEES commit of each release, and update the inventory and POA&M. |
| **5.5** | **BEAM-mode PQC, when the BEAM supports it.** PQC in BEAM mode waits for Erlang/OTP (owner's ruling, 2026-12-03). Check each OTP release. When every OTP release BEES supports offers a PQ group (OTP 29 offers `x25519mlkem768`; OTP 27 and 28 do not), BEAM mode offers it and then becomes hybrid-only. When OTP's `ssl` offers ML-KEM-1024 and ML-DSA-87, add them to BEAM mode. Each trigger is a row in the POA&M (step 3.3). The profile table (1.2) and audit line (1.3) already handle these values, so each step is small. |

---

## 8. Changes that would cause rework if done early

| Do not | Until | Because |
|---|---|---|
| Move any TRUST or TEMPUS certificate to a new algorithm | Dual pins (1.4) exist | Every fingerprint changes. Without dual pins, every key change is a flag day across all peers. |
| Add groups or signature algorithms one at a time to `make_ctx` | The profile table (1.2) exists | Each addition would be reworked into the table later, with golden churn each time. |
| Extend the audit line one field at a time | Step 1.3 does it once | Each change rewrites goldens on three platforms. |
| Add ML-DSA to TEMPUS | The `alg` field and size budgets (1.1) exist | ML-DSA keys and signatures do not fit today's fixed 32/64-byte formats or the 4096-byte `MSG_MAX`. |
| Build the board TLS port | P-5 is decided | A port to the wrong library is done twice. |
| Sign a release with a key in CI or a stopgap algorithm | P-4 is decided | Users pin the first key. Changing it means re-trust. |
| Change the default profile | Phases 2 and 3 are done | Clients and peers that cannot follow would be cut off. The switch would be reverted or repeated. |
| Start the external security review | Phase 4 is done (or Phase 1, if the default switch is after 1.0) | A review before the formats are final must be repeated. |

---

## 9. Gap-to-step map

| Gap | Step | | Gap | Step |
|---|---|---|---|---|
| A1-1 | P-8 | | A4-1 | 2.1 |
| A1-2 | P-8 | | A4-2 | 2.1 |
| A1-3 | P-8 | | A4-3 | P-3 → 1.1 → 2.3 |
| A2-1 | P-2 → 1.2 | | A4-4 | P-4 → 1.7 (→ 5.2) |
| A2-2 | 2.1 | | A4-5 | 2.6 |
| A2-3 | 2.2 (board part depends on P-5) | | A5-1 | 2.4 |
| A2-4 | 2.1 | | A5-2 | P-5 → 3.2 (→ 5.1) |
| A2-5 | 2.1 | | A5-3 | P-7 → 1.6, 4.1, 5.5 (BEAM part) |
| A3-1 | 2.6 | | A5-4 | 3.1 |
| A3-2 | P-3 → 1.1 → 2.3 | | A5-5 | P-6 |
| A3-3 | 1.5 | | A6-1 | 3.3 |
| A3-4 | 1.4 | | A6-2 | P-7 → 1.6 |
| | | | A6-3 | P-7 → 1.6 |
| | | | A6-4 | 1.3 |
| | | | A6-5 | 3.3 |

---

## 10. Critical path

The longest chain, and the one to start first, is:

**P-1 → P-2 / P-3 → 1.1, 1.2, 1.3, 1.4 → 2.1, 2.3 → 3.1 → 4.1 → 4.2 → release 1.0**

Running beside it:

- **P-5's measurement spike**, which gates step 3.2 and part of step 2.2.
- **P-4 and step 1.7** (release signing). These have no code dependency on the rest and can be finished early.

The schedule risk is outside BEES: the client platforms in step 3.1 and the board library in P-5 and step 3.2. Starting those conversations in Phase 0 keeps them off the critical path.
