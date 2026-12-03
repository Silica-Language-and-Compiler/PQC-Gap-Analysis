# PQC-Gap-Analysis

This repository finds, plans and tracks the work needed to bring Project BEES in line with the post-quantum cryptography (PQC) guidance in the NSA Cybersecurity Advisory *Immediate Actions to Push Toward Post-Quantum* (PP-26-4956, Ver 1.0, December 2026).

## Goal

The goal is for [Project BEES](https://github.com/Silica-Language-and-Compiler/project-bees) to become PQC compliant, as the advisory defines it. In the end, every cryptographic use in BEES should use the CNSA 2.0 algorithms listed in the advisory's Appendix:

- **Key establishment:** ML-KEM-1024
- **Digital signatures:** ML-DSA-87, with LMS or XMSS also allowed for signing software and firmware
- **Symmetric encryption:** AES-256
- **Hashing:** SHA-384 or SHA-512

Until then, any path that cannot yet meet CNSA 2.0 should use the CNSA 1.0 algorithms as an interim step. Each such path should be isolated, logged, and recorded in the mitigation plan with an owner and a target date.

Two rules shape how the goal is reached:

- **BEES owns all of its cryptography.** Every encryption algorithm in BEES, post-quantum included, is BEES's own work, not Silica's. No step of the plan waits on Silica.
- **BEAM-mode PQC waits for the BEAM.** BEAM mode exists to work with stock Erlang/OTP nodes. It adopts each post-quantum algorithm only once the Erlang/OTP releases BEES supports can negotiate it. Until then, its classical cryptography is a deferred item in the mitigation plan, not an open gap.

## Purpose of this repository

BEES is developed in its own repository. This repository holds no BEES code. It holds the work that measures BEES against the advisory, plans how to close the gaps, and tracks progress as BEES changes. Specifically, it:

1. **Keeps the source guidance**, so every finding can be checked against the original text.
2. **Records where BEES uses cryptography** and which algorithms it uses (advisory action 1).
3. **Lists the gaps** between BEES and each of the advisory's six actions:
   1. inventory where cryptography is used;
   2. move TLS to TLS 1.3 with approved crypto profiles;
   3. stand up PQC certificate authorities and roots of trust;
   4. replace or reconfigure certificates, PKI and code signing;
   5. update and upgrade software and firmware to enable PQC;
   6. triage systems that cannot be upgraded, and add live detection of residual weak cryptography.
4. **Plans the remediation** in an order that keeps later work from undoing earlier work, and holds the mitigation plan (POA&M) for paths that cannot yet be fixed.
5. **Designs experiments** where a decision needs evidence first, such as whether a different TLS library can bring PQC to the boards BEES supports.

Each gap analysis names the BEES commit it was made against. When BEES changes, the analysis is redone against a newer commit. The plan and the mitigation plan are then updated, and the change in findings shows progress toward the goal.

## Contents

| File | What it is |
|---|---|
| [`CSA_Immediate_Actions_Push_Toward_PQC.PDF`](CSA_Immediate_Actions_Push_Toward_PQC.PDF) | The NSA advisory everything here is measured against |
| [`Project-BEES-PQC-GAP.md`](Project-BEES-PQC-GAP.md) | The current gap analysis (BEES commit `cfbade3`, 2026-12-02): a cryptographic inventory, gaps for each of the advisory's actions, an algorithm compliance matrix, a ranked remediation list, and the results of OpenSSL tests on macOS and Ubuntu (§11) |
| [`pqc_plan.md`](pqc_plan.md) | The remediation plan. It orders the work so that decisions and one-way changes (formats, configuration, audit lines, signing keys) come before release 1.0, algorithms are added before defaults switch, and goldens change as few times as possible. It maps every gap to a step, and is where the mitigation plan (POA&M) lives. |
| [`wolfssl_experiment_plan.md`](wolfssl_experiment_plan.md) | An experiment plan for replacing Mbed TLS with wolfSSL on the NUCLEO-L476RG and ESP32-S3, to bring ML-KEM, Ed25519/ML-DSA and LMS verification to the boards. It starts with a license gate, then measures memory against thresholds set beforehand, with decision rules agreed in advance. |

## How the documents fit together

1. The **advisory** sets the target.
2. The **gap analysis** measures BEES against it at a named commit.
3. The **plan** turns the gaps into an ordered set of decisions and steps, and tracks what cannot be fixed yet.
4. **Experiment plans** gather the evidence a plan decision needs. For example, `wolfssl_experiment_plan.md` feeds decision P-5 in `pqc_plan.md`.

## License

Apache License, Version 2.0. See [LICENSE](LICENSE).
