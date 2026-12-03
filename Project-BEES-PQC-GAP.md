# Project BEES: Post-Quantum Cryptography Gap Analysis

**Measured against:** NSA Cybersecurity Advisory *Immediate Actions to Push Toward Post-Quantum*, PP-26-4956, Ver 1.0, December 2026 (`CSA_Immediate_Actions_Push_Toward_PQC.PDF`), including its Appendix (CNSA 2.0 and CNSA 1.0 algorithm tables from CNSS Policy 15).

**Subject:** [Silica-Language-and-Compiler/project-bees](https://github.com/Silica-Language-and-Compiler/project-bees), `main` at commit `cfbade3` (2026-12-02).

**Date of analysis:** 2026-12-03

---

## 1. Scope and method

The advisory lists six actions in priority order:

1. Inventory where cryptography is used.
2. Move TLS to TLS 1.3 with approved crypto profiles.
3. Stand up PQC certificate authorities and roots of trust.
4. Replace or reconfigure certificates, PKI and code signing.
5. Update and upgrade software and firmware to enable PQC.
6. Triage systems that cannot be upgraded, and add live detection of residual weak cryptography.

Its target algorithms are CNSA 2.0: AES-256, ML-KEM-1024, ML-DSA-87, SHA-384/512, and LMS/XMSS for firmware and software signing. Its interim fallback is CNSA 1.0: P-384 ECDH/ECDSA, RSA and DH of at least 3072 bits, and SHA-384. It names DSA, curves other than P-384/P-521, EdDSA and deprecated DH groups as algorithms to flag.

BEES is software, not an organization, so each action is read as a question about what BEES does: what it lets an operator configure, what it enforces, and what it ships. The analysis covers:

- the native TLS engine and edges (`native/tls`, `native/tempus`, `native/trust`, `native/src`, `native/<platform>`);
- the Silica TLS links (`src/trust`, `src/tempus`, `src/inter_nodal`);
- the configuration design (`development-plan/bees-config-file.md`), the TLS profile (`development-plan/inter-nodal-modes.md` §3.2), the TEMPUS design (`development-plan/tempus-design.md`), the platform requirements (`contract/what-is-required-to-use.md`), the decision log (`development-plan/roadmap.md`);
- certificate tooling (`tools/bees_test_certs.sh`, `tools/bees_*_certs.py`), the release workflow (`.github/workflows/release.yml`) and the example TEMPUS clients.

**About the CNSA 2.0 lens.** CNSA 2.0 is mandatory only for National Security Systems. BEES does not say it targets them. This analysis uses the advisory's own yardstick (CNSA 2.0, with CNSA 1.0 as the interim) because that is what the advisory asks for. Where BEES is post-quantum but not CNSA-compliant, the table says so separately. Each gap can then be judged against whichever profile the project adopts.

---

## 2. Executive summary

BEES is ahead of most projects on the advisory's quick wins. Its secure default mode (SEMP: TRUST and TEMPUS) already uses:

- TLS 1.3 only;
- a hybrid post-quantum key exchange (X25519MLKEM768);
- AES-256-GCM;
- SHA-512 identities;
- no resumption, 0-RTT, renegotiation or compression;
- a minimum OpenSSL version (4.1.0) enforced at compile, build and run time;
- an audit line on every connection naming the negotiated group and cipher suite.

The remaining gaps fall into five themes:

| # | Theme | Summary | Severity |
|---|---|---|---|
| G-1 | **Key exchange parameters are not CNSA 2.0** | X25519MLKEM768 is post-quantum (ML-KEM-768 inside a hybrid), but CNSA 2.0 requires ML-KEM-1024, and the classical half (X25519) is not a CNSA curve. Classical X25519 is still accepted from peers marked classical-allowed (D44) and from any verified peer in BEAM mode (deferred until OTP supports PQC; see the BEAM-mode rule below). | High |
| G-2 | **Every signature is classical, and two kinds are on the advisory's "flag" list** | Certificates and handshake signatures use Ed25519 (EdDSA) or ECDSA P-256, plus RSA-PSS 2048 in BEAM mode. TEMPUS identities, producer tokens and proof of possession are Ed25519 and fixed into the wire format. No ML-DSA anywhere. | High |
| G-3 | **No PQC root of trust or certificate lifecycle** | Pins-only trust is the default (D43). With no `cacertfile`, certificate dates are not checked. BEES gives no guidance on CA root algorithms or sizes, nor on reissuing or rotating certificates or tracking their owners. | Medium |
| G-4 | **BEES releases are not signed** | The release workflow publishes a SHA-256 checksum only. There is no code signature (ML-DSA-87 or LMS), and no SHA-384/512 digest. | Medium |
| G-5 | **Downgrade paths have no formal mitigation plan** | Classical paths exist: boards on Mbed TLS (no ML-KEM, no Ed25519), BEAM mode (plaintext `tcp` allowed, an MD5 cookie digest, plaintext EPMD, RSA-2048, classical X25519), and example clients whose platforms lack ML-KEM or Ed25519. Each is documented and decided, but none has a mitigation-plan (POA&M) entry with an owner, milestone or exit criteria. Detection logs the group but not the signature algorithm. | Medium |

**BEAM-mode interoperability rule (owner's ruling, 2026-12-03).** BEAM mode exists to interoperate with stock Erlang/OTP nodes, so **post-quantum cryptography in BEAM mode waits until the BEAM supports it.** BEAM mode offers a PQ group, ML-KEM-1024 or ML-DSA-87 only once the Erlang/OTP releases BEES supports can negotiate it. Until then, BEAM mode's classical key exchange and signatures are **deferred, not open gaps**. Each is tracked as a mitigation-plan entry whose trigger is an OTP release. For context, BEES records that OTP 28's `ssl` has no hybrid group and that OTP 29 offers `x25519mlkem768`. Classical hardening that stock OTP already supports (P-384, RSA ≥ 3072, isolating classical peers, refusing plaintext transport off loopback) is not affected by this rule.

The most valuable next step is a **crypto-agility change**: make the key-exchange group list, cipher suites and signature algorithms configurable profiles, so a CNSA 2.0 profile can be set without rebuilding. Then add a profile for ML-KEM-1024 and ML-DSA-87. The TEMPUS token and identity formats need a versioned algorithm identifier before they can move off Ed25519.

---

## 3. Action 1: Cryptographic inventory

### 3.1 What the advisory asks for

The advisory asks for:

- every system that uses cryptography;
- the algorithms each one uses for key establishment, signatures and certificates, flagging any not in CNSA 1.0 or 2.0;
- systems with long-lived data, internet-facing systems, and systems many others depend on;
- a list of products (make, model, patch level) with owners.

### 3.2 State in BEES

BEES documents its cryptography well, but the facts are spread across about a dozen design notes and source comments. There is no single cryptographic inventory or CBOM. The table below is that inventory, compiled from the repository.

### 3.3 Cryptographic inventory of Project BEES (`cfbade3`)

| # | Component / path | Purpose | Key establishment | Signature / authentication | Hash / MAC / cipher | CNSA status | Evidence |
|---|---|---|---|---|---|---|---|
| I-1 | **TRUST TLS profile** (profile 0, ALPN `trust/1`), hosted, OpenSSL ≥ 4.1.0 | Stable node to node RPC (SEMP default) | X25519MLKEM768 only; `X25519MLKEM768:X25519` when any whitelist entry is `classical_allowed_certs` (D44) | Ed25519 or ECDSA P-256 (`ecdsa_secp256r1_sha256`), mutual | TLS_AES_256_GCM_SHA384 or TLS_CHACHA20_POLY1305_SHA256 | KEX: PQ hybrid, **not CNSA 2.0** (needs ML-KEM-1024). Sig: **flagged** (EdDSA, P-256). ChaCha20: **not CNSA** | `native/tls/silica_bees_tls.c:140-146` |
| I-2 | **TEMPUS TLS profile** (profile 1, ALPN `tempus/1`) | Transient node membership and calls | X25519MLKEM768 only (ruled NQ-8: no classical opt-in) | Self-signed Ed25519 certificate over the node's identity key | Same suites as I-1 | As I-1, with no classical KEX | `tempus-design.md` OQ-2, NQ-8; same `make_ctx` |
| I-3 | **BEAM-mode TLS profile** (profile 16, no ALPN), compatible with `inet_tls_dist` | Interoperation with stock Erlang/OTP | `X25519MLKEM768:X25519`, classical accepted from **any** verified peer | Ed25519, ECDSA P-256, RSA-PSS (SHA-256/384/512), RSA ≥ 2048 (security level 2) | Same suites | KEX classical fallback; RSA-2048 **below CNSA 1.0's 3072**; EdDSA and P-256 flagged | `silica_bees_tls.c:68-73, 133-146` |
| I-4 | **BEAM mode `transport tcp`** | Plaintext BEAM parity | None | Erlang cookie: **MD5** over cookie and a 32-bit random challenge | None | **No cryptographic protection**; MD5 is broken | `native/src/silica_bees_beam.c`, `native/*/bees_platform_md5.c`, `bees-config-file.md` (transport row) |
| I-5 | **EPMD** (BEAM mode) | Node name to port lookup | None | None | None | Plaintext even when the transport is `tls` | `bees-config-file.md` ("EPMD stays plaintext") |
| I-6 | **TRUST peer identity** | Whitelist and pin key | n/a | SHA-512 of the certificate DER (D11) | SHA-512 | Compliant | `silica_bees_tls.c:365` |
| I-7 | **TRUST session tokens** | Fast path after admission | n/a | 32 to 64 random bytes, constant-time compare, 10 to 3600 s TTL, memory only | Platform CSPRNG | Symmetric secret at ≥ 256 bits is quantum-resistant | `native/trust/silica_bees_trust.c`, `inter-nodal-modes.md` §3.5 |
| I-8 | **TEMPUS node identity** | Per-install identity, `peer_id` | n/a | **Ed25519** key pair made on first run; `peer_id` = SHA-512 of the 32-byte public key | SHA-512 | Sig **flagged** (EdDSA); formats fix 32-byte keys | `tempus-design.md` §16, OQ-8; `native/tempus/silica_bees_tempus.c` |
| I-9 | **TEMPUS producer tokens** | Admission credential | n/a | ETF map signed with **Ed25519**; `kid` pinning; rotation by configuration (`key_rotated`) | n/a | Sig **flagged**; no algorithm field | `tempus-design.md` OQ-7, OQ-10 |
| I-10 | **TEMPUS proof of possession** | Challenge and response at admission | n/a | **Ed25519** signature over `nonce ‖ token`, 32-byte nonces | n/a | Sig **flagged** | `tempus-design.md` OQ-9 |
| I-11 | **Board platforms** (NUCLEO-L476RG, ESP32-S3), Mbed TLS 4.2.0, **not yet built** | TRUST on microcontrollers | **Classical X25519** (D41: no ML-KEM in any Mbed TLS) | Ed25519 / P-256 per the profile; Mbed TLS has **no Ed25519**, so boards cannot be TEMPUS nodes | AES-256-GCM | KEX **not PQC**; vendor dependency | `contract/what-is-required-to-use.md` §1, §3, §4 |
| I-12 | **Example TEMPUS clients** (Python, Kotlin, Swift, Silica; C# and Rust in progress) | Testing and illustration only | X25519MLKEM768 (needs OpenSSL ≥ 3.5, JDK ≥ 27) | Ed25519 | As the node | Swift's Network framework has no Ed25519 sigalg; C# `MLKem.IsSupported` is false on the test host | `example_tempus_clients/*/README.md`, `writing-a-tempus-client.md` |
| I-13 | **Test PKI** | Trials only | n/a | Ed25519 CA and leaves; P-256 and RSA-2048/1024 leaves as negative cases | n/a | Test only; models the non-CNSA profile | `tools/bees_test_certs.sh`, `tools/bees_tempus_certs.py`, `tools/bees_beam_tls_certs.py` |
| I-14 | **Release artifact integrity** | Distribution of BEES | n/a | **None** (no code signature) | SHA-256 checksum file | Not signed; SHA-256 is below CNSA 2.0's SHA-384/512 | `.github/workflows/release.yml:69` |
| I-15 | **Random sources** | Keys, nonces, tokens, challenges | n/a | n/a | macOS system CSPRNG, Linux kernel CSPRNG, hardware RNGs on the boards | Acceptable | `native/*/bees_platform_random.c` |

**Product and dependency list.** The advisory asks for make, model and patch level:

| Dependency | Minimum version | Enforced | PQC capability relevant here |
|---|---|---|---|
| OpenSSL (macOS, Linux) | 4.1.0 | Compile time (`#error`), build time (`native/Makefile`), run time (link refuses) | ML-KEM, ML-DSA, SLH-DSA (since 3.5) |
| Mbed TLS (boards) | 4.2.0 | Documented only; boards not built | No ML-KEM, no hybrid groups, no Ed25519 |
| Silica compiler | Pinned per platform in `tools/silica.generation` | `make check-compiler` | None: Silica provides no cryptography to BEES. All encryption, PQC included, is BEES's own, through its native edge over OpenSSL or Mbed TLS (see A5-5) |
| Stock Erlang/OTP (BEAM-mode peers) | 27/28 (29 seen) | n/a | OTP 28 `ssl` has no hybrid group; OTP 29 offers x25519mlkem768 |

### 3.4 Gaps

| ID | Gap | Severity |
|---|---|---|
| A1-1 | No maintained cryptographic inventory or CBOM file in the repository. The table above should be adopted as one and kept up to date with each D-numbered decision. **In progress (2026-12-03):** drafted in project-bees as `contract/cbom.cdx.json` (CycloneDX 1.6, facts only) and its readable view `contract/cryptography.md`, linked from the project-bees README; not yet committed. Compliance judgments stay in this repository. | Medium |
| A1-2 | No owner is named for each cryptographic surface: TLS profile, test PKI, TEMPUS token format, release signing. | Low |
| A1-3 | The inventory is not flagged by exposure or data lifetime. TRUST and BEAM-mode links carry RPC arguments and results that may need long-term secrecy, so they are exposed to harvest-now-decrypt-later where a classical group is negotiated. | Low |

---

## 4. Action 2: TLS 1.3 with approved crypto profiles

### 4.1 Requirement by requirement

| Requirement | BEES state | Status |
|---|---|---|
| TLS 1.3 everywhere possible | All three profiles set min = max = TLS 1.3 (`silica_bees_tls.c:140-141`). BEAM mode requires stock nodes to set `{versions, ['tlsv1.3']}`. | **Met** |
| Enable PQC settings where available | Hybrid X25519MLKEM768 required on TRUST and TEMPUS (hosted). | **Partly met.** PQ is on, but at ML-KEM-768, not the CNSA 2.0 ML-KEM-1024 (G-1) |
| Hybrid key exchange per RFC 10024 | X25519MLKEM768 is the widely deployed IETF hybrid group (codepoint 0x11EC). The CNSA-aligned hybrid is **SecP384r1MLKEM1024**. The CNSA 2.0 TLS profile ([4] in the advisory, draft-becker-cnsa2-tls-profile) points to pure **ML-KEM-1024**. | **Gap.** Check the exact group names against RFC 10024 and [4] |
| Otherwise, the strongest approved classical options (CNSA 1.0) | The classical fallback is **X25519**, which is not a CNSA 1.0 curve (CNSA 1.0 is P-384 ECDH). | **Gap** |
| Remove weaker EC and deprecated DH options | No finite-field DH. Group list is closed. ChaCha20-Poly1305 is offered; it is not a CNSA cipher. Signature list includes `ecdsa_secp256r1_sha256` and `ed25519`, both flagged. | **Partly met** |
| Validate and document the configuration | Strong. Self-tests show classical-only peers refused (`native/tls/selftest`, `trials/t5_tempus_tls`, `trials/n4_trust_tls`). Profiles are recorded in `inter-nodal-modes.md` §3.2 and `spikes/N2T-beam-tls.md`. | **Met** |
| Record endpoints that cannot reach TLS 1.3 or 1.2 | BEAM `transport tcp` (no TLS) and EPMD (no TLS) are documented as parity choices, but not recorded as mitigation-plan items. | **Gap** (see Action 6) |

### 4.2 Gaps

| ID | Gap | Recommendation | Severity |
|---|---|---|---|
| A2-1 | The group, suite and sigalg lists are compiled into `make_ctx`. Changing algorithms needs a code change and a rebuild. There is no crypto agility. | Add a `tls_profile` option to `bees.config` with closed sets (for example `semp_default`, `cnsa2`, `cnsa2_hybrid`), checked at boot like the other options. Keep the default fixed and safe. | High |
| A2-2 | ML-KEM-768 inside the hybrid, not ML-KEM-1024. | Add **`SecP384r1MLKEM1024`** (CNSA-curve hybrid, matching RFC 10024) and **`MLKEM1024`** (pure, per the CNSA 2.0 TLS profile [4]) as groups in a CNSA profile. OpenSSL 3.5+ has both. Confirm with `openssl list -tls-groups` on 4.1.0. Extend `group_text`/`group_allowed` in `src/trust/dangerous_bees_tls.silica` and `src/tempus/dangerous_bees_tempus_tls.silica`, which today recognise only NIDs 0x10011EC and 1034. | High |
| A2-3 | The classical fallback is X25519, not P-384. | Where a classical group must be allowed (D44 board peers, BEAM mode), offer **P-384** (`secp384r1`) under a CNSA profile and drop X25519 from it. | Medium |
| A2-4 | `TLS_CHACHA20_POLY1305_SHA256` is offered. | Under a CNSA profile, offer `TLS_AES_256_GCM_SHA384` only. Keep ChaCha20 in the default profile only if boards without AES hardware need it. | Low |
| A2-5 | The hybrid group is "preferred" only through `SSL_OP_CIPHER_SERVER_PREFERENCE`. A client still sends whatever key shares its library chooses. | A CNSA profile should offer one group, so a server never sees a classical key share. This is already true of TEMPUS. | Low |

---

## 5. Action 3: PQC certificate authorities and roots of trust

### 5.1 State in BEES

- **D43 (built):** peer trust is the SHA-512 pin plus the whitelist. `cacertfile` is optional. With no CA, "a self-signed or any-issuer certificate is accepted by the handshake, **its dates are not checked**" (`inter-nodal-modes.md` §3.2; `accept_any_chain_cb` in `silica_bees_tls.c`).
- **TEMPUS:** every certificate is self-signed over the node's Ed25519 identity key. The root of trust is the **producer's Ed25519 token-signing key**, pinned by `kid` and taken from configuration.
- **BEAM mode:** `cacertfile` is required and is the only anchor (no system store).
- BEES ships no CA, no CA tooling for production and no guidance on root algorithms. The only PKI is the test PKI (Ed25519 CA).

### 5.2 Gaps

| ID | Gap | Recommendation | Severity |
|---|---|---|---|
| A3-1 | No guidance on what a deployment's CA root should be. | In `contract/what-is-required-to-use.md`, state that a `cacertfile` root should be **RSA-3072 or P-384** now (as the advisory requires), moving to **ML-DSA-87** when the profile in A4-1 exists. | Medium |
| A3-2 | The TEMPUS producer key is the root of trust for every edge node, and it is Ed25519. | Plan a move of the producer key to **ML-DSA-87**. This needs the format change in A4-3. Document the producer's key-protection expectations (HSM, rotation period). | High |
| A3-3 | Pins-only mode ignores certificate validity dates, so no certificate is ever forced to expire. That makes an algorithm migration open-ended. | Check `notAfter` in pins-only mode too, or log a warning when a pinned certificate is past its dates. Record certificate expiry in the boot summary. | Medium |
| A3-4 | There is no trust-anchor rollover path for pins. A pin moves to a new key only by editing `whitelist_file` and `server_pins_file` on every peer. | Allow two pins for each whitelist entry during a migration (old classical, new PQC). Document the procedure. | Medium |

---

## 6. Action 4: Certificates, PKI and code signing

### 6.1 State in BEES

| Item | State |
|---|---|
| Certificate algorithms accepted | Ed25519 and ECDSA P-256 (TRUST, TEMPUS). Those plus RSA-PSS ≥ 2048 (BEAM). Enforced through `SSL_CTX_set1_sigalgs_list`, which limits both handshake signatures and certificate-chain signatures. |
| ML-DSA | Not accepted anywhere. |
| Software signing | **None.** `release.yml` builds `project-bees.zip` and publishes `project-bees.zip.sha256`. |
| Ownership tracking | Not addressed. Certificates, keys, whitelist and pins are "files you provide". |
| Old trust anchors | Not applicable yet (no production chains). Old pins are removed by hand. |

### 6.2 Gaps

| ID | Gap | Recommendation | Severity |
|---|---|---|---|
| A4-1 | Every accepted certificate and handshake signature is classical. Ed25519 (EdDSA) and P-256 are exactly what the advisory says to flag. | Under a CNSA profile, sigalgs **`mldsa87`** (CNSA 2.0), with **`ecdsa_secp384r1_sha384`** as the CNSA 1.0 interim. Drop `ed25519`, `ecdsa_secp256r1_sha256` and the `*_sha256` RSA-PSS variants. Extend `bees_tls_facts` and the `established_text` audit line to report the peer's signature algorithm and key type. Confirm OpenSSL 4.1.0's TLS 1.3 sigalg name for ML-DSA-87. | High |
| A4-2 | BEAM mode accepts RSA ≥ 2048, which is below CNSA 1.0's 3072 bits. | Raise to `SSL_CTX_set_security_level(c, 3)` (RSA ≥ 3072) in a CNSA profile. Keep 2048 only as a documented interop exception for stock-Erlang clusters, in the mitigation plan. | Medium |
| A4-3 | TEMPUS's Ed25519 is fixed into the protocol, not just TLS. The token is "an ETF map of the five fields with an Ed25519 signature". `peer_id` is the SHA-512 of a **32-byte** key. Proof of possession signs with Ed25519. Native edges check exact lengths (`len == 32`, a 64-byte signature) in `native/tempus/silica_bees_tempus.c`. There is no algorithm field, so ML-DSA (2592-byte key, 4627-byte signature at level 87) cannot be added without breaking the wire. | Version the token and identity formats now, while TEMPUS is pre-release: add an `alg` field to the token map and to the identity descriptor, and derive `peer_id` from the encoded public key whatever its length. Then add **ML-DSA-87** verify and sign beside Ed25519 in the native edge. Check `MSG_MAX` (4096) against ML-DSA-87 signature and token sizes. | High |
| A4-4 | BEES releases are unsigned, and their integrity digest is SHA-256. | Sign release artifacts with **ML-DSA-87** now, using the OpenSSL ≥ 4.1.0 BEES already requires, and publish SHA-384 or SHA-512 digests, the verification key and the procedure. Use **LMS** only if CNSA compliance is required, and then only with the key in a hardware security module (see §6.3). | Medium |
| A4-5 | No guidance on ownership of certificates or signing processes. | Add an "operating BEES certificates" section: who issues, rotates and revokes each kind (TRUST node, TEMPUS identity, producer key, BEAM CA, release key). | Low |

### 6.3 Choosing a release-signing algorithm (A4-4)

*Added 2026-12-03.*

CNSA 2.0 allows two kinds of signature for software: **ML-DSA-87**, approved "in any use case, including signing firmware and software", and **LMS/XMSS**, the hash-based schemes of NIST SP 800-208 (advisory Table I).

**ML-DSA-87 is the recommended choice for BEES releases now.**

- It is CNSA 2.0 and has no signing state to manage.
- It is in the OpenSSL BEES already requires: ML-DSA-87 signing and a TLS 1.3 handshake with `mldsa87` were tested on macOS (OpenSSL 4.1.0) and on Ubuntu 25.10 (OpenSSL 3.5.3 and 4.1.0) on 2026-12-03.
- It adds no dependency.

**LMS/XMSS only if CNSA compliance is required, and then only in a hardware security module.**

- No OpenSSL build tested (4.1.0 on macOS and Linux, 3.5.3 on Linux) offers LMS or XMSS.
- SP 800-208 requires LMS/XMSS keys to be generated and used for signing inside a hardware cryptographic module that never exports the private key. A software signer (wolfCrypt, Bouncy Castle, Botan, liboqs or reference code) is therefore not compliant, whichever library is used.
- LMS and XMSS are stateful: if a one-time key is used twice, the signing key is broken. `release.yml` runs on short-lived GitHub Actions runners, where a re-run job, a cached state file or two runs at once could reuse state. An LMS key must not live in CI. It belongs in an HSM or a cloud HSM service on a dedicated release machine.
- Verifying LMS/XMSS signatures is stateless and cheap, so users who check a signed release need only a verifier.

| Use | Choice |
|---|---|
| Hosted platforms (macOS, Linux) | OpenSSL only, ML-DSA-87 for signatures. No second cryptographic library, which keeps the single-engine design of D40. |
| Release signing, no CNSA mandate | ML-DSA-87, signed outside CI or with a protected key. |
| Release signing, CNSA mandate | LMS (SHA-256/192 recommended) from an HSM, on a dedicated release machine. |
| Verifying signatures on the boards | Decided with the board TLS library (A5-2). |

---

## 7. Action 5: Update software and firmware to enable PQC

### 7.1 State in BEES

This is BEES's strongest area. The OpenSSL minimum is "the latest release that supports X25519MLKEM768", enforced three ways, with no exception (user ruling 2026-11-12). Distribution packages that are too old (for example Ubuntu 25.10's 3.5.3) are refused, and the build steps say how to install OpenSSL 4.1.0.

### 7.2 Gaps

| ID | Gap | Recommendation | Severity |
|---|---|---|---|
| A5-1 | The minimum OpenSSL version is tied to X25519MLKEM768 support. ML-KEM-1024 and ML-DSA-87 were not part of the rule. | When adopting a CNSA profile, extend the rule: the engine also checks at boot that the groups and sigalgs of the chosen profile are available, and refuses to start otherwise. Do not fall back to a weaker profile. | Medium |
| A5-2 | **Vendor dependency, Mbed TLS (boards):** no ML-KEM, no hybrid groups, no Ed25519 in any release up to 4.2.0. The mailing-list question has had no reply. wolfSSL was considered and not adopted because its memory footprint was not measured. | Following the advisory's vendor sub-bullet ([6], "Post-quantum questions to ask your vendors"): raise a formal request with the Mbed TLS / TF-PSA-Crypto maintainers for ML-KEM and ML-DSA roadmap dates, and record the answer. Evaluate **wolfSSL** (wolfCrypt) as the alternative: one library would cover ML-KEM for TLS on the boards (closing D41's relaxation) and LMS/XMSS signing and verification. Decide on two points: (1) **memory**: measure its footprint on the NUCLEO-L476RG and the ESP32-S3, the measurement whose absence kept it out under D40; (2) **license**: wolfSSL is dual-licensed (GPL or commercial) while BEES is Apache 2.0. BEES has the programmer install the TLS library, which softens this, but anyone shipping firmware that links it must comply. If only LMS verification is needed on the boards, Cisco's `hash-sigs` (permissive license) has a small verifier. Set a decision date. | High |
| A5-3 | "Do not leave non-PQC defaults in place." The SEMP default is PQ. BEAM mode's profile accepts classical X25519 from any verified peer, and `transport tcp` is allowed outside loopback. **Under the BEAM-mode rule (§2), the classical key exchange is deferred until OTP supports PQC**; the plaintext `tcp` transport is not, because it is a separate weakness. | Plaintext transport: see A6-3. Classical X25519: isolate it with A6-2, and enable PQC in BEAM mode when OTP supports it (mitigation plan). | Medium |
| A5-4 | **Example-client platforms:** Swift Network framework (no Ed25519 sigalg), .NET (`MLKem.IsSupported` false on the test host), JDK < 27 (no hybrid group), Python's `ssl` (cannot set groups). | These clients are examples, not production. Record each platform gap and its vendor dependency in `writing-a-tempus-client.md`, which already lists most of them, and recheck when the profile in A2-2 / A4-1 lands. | Low |
| A5-5 | **Ownership of cryptography is stated inconsistently.** All encryption in BEES, post-quantum included, is BEES's responsibility, not Silica's (owner's statement, 2026-12-03). BEES's design documents still say otherwise: `inter-nodal-modes.md` §3.2 says TRUST "adopts the locked profile from Silica's `tls_quantum_safe_future.md` §4", and `gap-ledger.md` S-13 plans for Silica TLS intrinsics to replace the native TLS edge one day. A reader could take Silica to be where the PQC profile is defined, or wait on Silica for PQC changes. | Update those documents to say that BEES defines, implements and maintains its TLS profiles and every cryptographic algorithm it uses, and that the CNSA profile work (A2, A4) is done in BEES with no dependency on Silica. Name BEES's owner for the cryptographic surfaces in the inventory (A1-2). | Low |

---

## 8. Action 6: Triage, isolation and live detection

### 8.1 Systems that cannot currently meet the profile

| Path | Affected algorithm | Today's containment | Proposed path forward |
|---|---|---|---|
| Boards (NUCLEO-L476RG, ESP32-S3) on Mbed TLS | Classical X25519 KEX. No Ed25519, so no TEMPUS. | D44: a hosted node accepts classical only from whitelist entries marked `classical_allowed_certs`, refused after the handshake with `tls_group_refused`. A downgrade is bound to the transcript. | A5-2 vendor decision. Interim: P-384 ECDH (CNSA 1.0) in place of X25519 on boards that have it. POA&M with a date. |
| BEAM mode, `transport tls` with stock OTP ≤ 28 | Classical X25519, RSA-2048, EdDSA/P-256. MD5 cookie inside TLS. | Explicit downgrade mode, chosen in `bees.config`, logged in the banner. | **PQC deferred until OTP supports it (§2 rule).** Trigger: when every OTP release BEES supports offers a PQ group, BEAM mode offers it too and then becomes hybrid-only (OTP 29 already offers `x25519mlkem768`; OTP 27 and 28 do not). ML-KEM-1024 and ML-DSA-87 follow when OTP's `ssl` offers them. Not deferred: move RSA to ≥ 3072. |
| BEAM mode, `transport tcp` | **No encryption.** MD5 cookie digest with a 32-bit challenge. | None beyond the mode being explicit. | Refuse `tcp` on non-loopback addresses unless an explicit `{insecure_transport_acknowledged, true}`-style option is set. Log a warning on every link. Put it in the mitigation plan. |
| EPMD | Plaintext name lookup. | None. | Document it. Prefer explicit ports (as SEMP already does). Bind EPMD to loopback where possible. |
| Example clients on platforms without ML-KEM or Ed25519 | KEX, signatures | Not production. | Track as in A5-4. |

### 8.2 Gaps

| ID | Gap | Recommendation | Severity |
|---|---|---|---|
| A6-1 | The items above are recorded as decisions (D41, D44, N2T Q2/Q4/Q8) but not as a mitigation plan with product, algorithm, criticality, owner and milestone, as the advisory specifies. D41 says only "revisit when Mbed TLS adds the group". | Record the mitigation plan (POA&M) in [`pqc_plan.md`](pqc_plan.md), using the table in §8.1, with an owner and a target date for each row. Link it from the release definition (`roadmap.md` §"Release 1.0 — definition of done", item 6, the external security review). | Medium |
| A6-2 | BEAM mode accepts classical X25519 from **any** verified peer, not per peer as D44 does for TRUST. N2T Q2 option (b), per-peer opt-in, was not chosen. | Offer option (b) as a stricter setting, so an operator can isolate the classical peers in a BEAM cluster while PQC in BEAM mode waits for OTP (§2). | Medium |
| A6-3 | Plaintext `transport tcp` is allowed on any address (the `auth none` test setting is loopback-only, but `tcp` with a cookie is not). | As in §8.1. | Medium |
| A6-4 | **Detection.** The `tls_established` audit line records the negotiated group and suite (`src/trust/dangerous_bees_tls.silica:400`; same in TEMPUS and BEAM TLS), which is a good base for live detection. Missing: (a) the peer's signature algorithm and certificate key type; (b) a counter or periodic summary of classical-group connections per peer, so remediation can be measured; (c) a log for plaintext BEAM `tcp` links equivalent to `tls_established`. Also, a group not in BEES's own name table appears as `other-group`. | Add the signature algorithm and key type to `bees_tls_facts`. Add a `classical_connections` count per fingerprint to the suspicion and metrics records. Log `link_plaintext` for `tcp` links. Map ML-KEM-1024 and SecP384r1MLKEM1024 NIDs to names. | Medium |
| A6-5 | Isolation is already strong in SEMP: one request per connection, whitelist and forbidden guard, silent refusal, suspicion and quarantine. These limit the damage a classical peer can do. They are not linked to the downgrade paths. | Optionally let `classical_allowed_certs` peers carry a narrower permission spec by default. This reuses the existing whitelist spec. | Low |

---

## 9. Algorithm compliance matrix

| Algorithm in BEES | Where | CNSA 2.0 | CNSA 1.0 | Advisory flag? | Action |
|---|---|---|---|---|---|
| X25519MLKEM768 | TRUST, TEMPUS, BEAM KEX | No (ML-KEM-1024 required) | No | Not named; PQ but below the CNSA level | Add ML-KEM-1024 / SecP384r1MLKEM1024 |
| X25519 (classical) | D44 peers, BEAM, boards | No | No (P-384 only) | **Yes** ("curves other than P-384 or P-521") | Replace with P-384 or remove. In BEAM mode, it is kept for interoperation until OTP supports PQC (§2) |
| AES-256-GCM | All TLS | **Yes** | Yes | — | Keep |
| ChaCha20-Poly1305 | All TLS | No | No | — | Remove from CNSA profile |
| SHA-384 (suite PRF) | All TLS | **Yes** | Yes | — | Keep |
| SHA-256 (ChaCha suite, `ecdsa_secp256r1_sha256`, RSA-PSS-SHA256, release checksum) | Various | No | No | — | Replace with SHA-384/512 |
| SHA-512 | Identities, `peer_id`, fingerprints | **Yes** | Yes | — | Keep |
| Ed25519 | Certificates, TEMPUS identity, tokens, proof of possession | No | No | **Yes** ("EdDSA") | Move to ML-DSA-87 (interim P-384 ECDSA for TLS) |
| ECDSA P-256 | Certificates | No | No | **Yes** | Move to P-384 / ML-DSA-87 |
| RSA-PSS ≥ 2048 | BEAM certificates | No | No (≥ 3072) | Below the minimum | ≥ 3072, then ML-DSA-87 |
| MD5 | BEAM cookie digest | No | No | Broken hash | Plaintext BEAM `tcp`: mitigation plan; inside TLS: tolerated as Erlang-compatible authentication only |
| ML-DSA, LMS/XMSS | — | Required | — | — | Absent: add (TLS, TEMPUS, releases) |

---

## 10. Prioritised remediation plan

The advisory orders its actions by breadth of reach. The same order is used here.

| Priority | Item | Gap IDs | Effort | Notes |
|---|---|---|---|---|
| **P1** | Commit the cryptographic inventory (§3.3) to the repository and keep it current with each decision | A1-1, A1-2 | S | Documentation only |
| **P1** | Version TEMPUS token and identity formats with an algorithm field **before TEMPUS's first release** | A4-3, A3-2 | M | Cheapest now; a breaking change once nodes are deployed |
| **P1** | Configurable TLS profiles in `bees.config`, plus a `cnsa2` profile: ML-KEM-1024 (or SecP384r1MLKEM1024 hybrid), AES-256-GCM only, ML-DSA-87 with an ECDSA P-384 interim | A2-1 to A2-4, A4-1, A5-1 | M | The engine already has a per-profile context table; add boot checks that the groups and sigalgs exist |
| **P2** | Log the signature algorithm and key type, count classical connections, log plaintext links | A6-4 | S | Builds on the `tls_established` audit line |
| **P2** | Write the PQC mitigation plan (POA&M) for boards, BEAM mode, EPMD and clients | A6-1, A6-2, A6-3 | S | Link it to the release definition and the external security review |
| **P2** | Sign releases with ML-DSA-87 (LMS from an HSM only under a CNSA mandate); SHA-512 digests | A4-4 | S–M | `release.yml`; no stateful key in CI (§6.3) |
| **P2** | Mbed TLS vendor inquiry; measure wolfSSL's memory on both boards and decide its license; set a decision date | A5-2 | M | Before the ESP32-S3 TLS port is built; one decision covers ML-KEM and LMS verification |
| **P3** | CA-root and certificate-lifecycle guidance; date checks or warnings in pins-only mode; dual pins for rollover | A3-1, A3-3, A3-4, A4-5 | S–M | |
| **P3** | BEAM-mode hardening: RSA ≥ 3072, per-peer classical opt-in, refuse plaintext `tcp` off loopback by default | A4-2, A6-2, A6-3 | S | Keep Erlang interop as an explicit, logged exception |
| **Deferred** | BEAM-mode PQC: offer each PQ group or signature in BEAM mode once the supported OTP releases offer it | A5-3 (BEAM part) | S per step | Waits on Erlang/OTP (§2 rule); track OTP releases in the mitigation plan |
| **P3** | State in BEES's design documents that BEES owns all encryption, PQC included, and remove the implied dependency on Silica's profile and TLS intrinsics | A5-5 | S | Documentation only |

Effort: S = days, M = one to three weeks (rough estimates).

---

## 11. Assumptions and items to verify

1. **RFC 10024's exact contents** were not available. This analysis assumes it standardises the ECDHE-MLKEM hybrids (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024), as the IETF draft that preceded it did. Check the group names and codepoints before implementing A2-2.
2. **OpenSSL names: confirmed 2026-12-03.** On macOS (OpenSSL 4.1.0) and on Ubuntu 25.10 (OpenSSL 3.5.3 and 4.1.0), the groups are `MLKEM1024` and `SecP384r1MLKEM1024`, and the TLS 1.3 signature algorithm is `mldsa87`. TLS 1.3 handshakes with AES-256-GCM succeeded on all three for ML-KEM-1024 + ML-DSA-87, SecP384r1MLKEM1024 + ML-DSA-87, and P-384 + ECDSA P-384 (CNSA 1.0). None of the three builds offers LMS or XMSS.
3. **Whether BEES deployments fall under CNSA 2.0** (National Security Systems) is a project decision. If not, the High items under G-1 and G-2 become strong recommendations, not compliance requirements. The TEMPUS format change (A4-3) is still worth doing early either way.
4. The repository was read at `cfbade3`. Board platforms, the C# and Rust clients, and parts of TEMPUS T9 are described as unbuilt or unrun there. Their entries reflect the design documents, not running code.
