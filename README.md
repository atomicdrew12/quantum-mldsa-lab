# Quantum ML-DSA Lab: Post-Quantum Digital Signatures in Python

Project #8 in my quantum computing series. Project #6 built [ML-KEM-768](https://github.com/atomicdrew12/quantum-mlkem-lab), the post-quantum replacement for RSA and ECDH **key exchange**. Project #7 built a [TLS crypto inventory (CBOM) scanner](https://github.com/atomicdrew12/quantum-cbom-lab) that found quantum-vulnerable ECDSA certificates. This project covers the other half of the problem: **ML-DSA-65**, the post-quantum **digital signature** algorithm standardized by NIST as [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (published August 13, 2024).

## What a digital signature does
Encryption keeps data **confidential**. A digital signature proves two other things:
- **Authentication:** the data really came from the holder of the signing key.
- **Integrity:** the data has not been changed since it was signed.

Signatures are everywhere in security work: TLS certificates (a certificate authority signs each one), software and code signing, firmware and operating system updates, signed logs and reports, and email. A large enough quantum computer running Shor's algorithm would break the ECDSA, RSA, and EdDSA signatures used today, which would let an attacker forge certificates or push fake "updates." ML-DSA is built on lattice math that Shor's algorithm does not break.

## What it does
1. Generates an **ML-DSA-65** key pair: a public key (to verify) and a secret key (to sign).
2. Signs a realistic payload: the summary line of my Project #7 CBOM report.
3. Verifies the signature with the public key.
4. **Tamper test 1:** changes `quantum_vulnerable` from `3` to `0` in the message. Verification fails.
5. **Tamper test 2:** flips one bit inside the signature. Verification fails.
6. **Wrong-key test:** checks the signature with a different public key. Verification fails.
7. Checks all four results and the key and signature sizes against FIPS 204.
8. Compares sizes with ECDSA P-256.

ML-DSA-65 is NIST security category 3, the same category as ML-KEM-768 from Project #6, so the two pair naturally.

## Results
```text
=== Project #8: ML-DSA-65 Post-Quantum Digital Signatures ===

[1] Generate an ML-DSA-65 key pair
    Public key:   1952 bytes   (verify signatures)
    Secret key:   4032 bytes   (create signatures, keep private)
    Key generation time: 10.64 ms

[2] Sign the CBOM report summary
    Message:    {"report":"quantum-cbom-lab","targets":3,"quantum_vulnerable":3,"status":"signed"}
    Signature:  3309 bytes  (3a91203343b92ea755537dfb83c6ab43...)
    Signing time: 22.61 ms

[3] Verify the signature with the public key
    VALID SIGNATURE: True
    Verification time: 10.06 ms

[4] Tamper test 1: change quantum_vulnerable from 3 to 0
    Tampered:   {"report":"quantum-cbom-lab","targets":3,"quantum_vulnerable":0,"status":"signed"}
    TAMPERED MESSAGE: False

[5] Tamper test 2: flip 1 bit in the signature
    TAMPERED SIGNATURE: False

[6] Wrong-key test: verify with a different public key
    WRONG PUBLIC KEY: False

[7] Checks
    VALID SIGNATURE      True   (expected True)  PASS
    TAMPERED MESSAGE     False  (expected False)  PASS
    TAMPERED SIGNATURE   False  (expected False)  PASS
    WRONG PUBLIC KEY     False  (expected False)  PASS
    Public key bytes     1952   (expected 1952)  PASS
    Secret key bytes     4032   (expected 4032)  PASS
    Signature bytes      3309   (expected 3309)  PASS

[8] Size comparison: ECDSA P-256 vs ML-DSA-65
                    Public key   Signature
    ECDSA P-256        64/65 B        64 B
    ML-DSA-65           1952 B      3309 B
    Post-quantum signatures are much bigger, so TLS handshakes,
    certificates, and signed updates grow by a few KB.

RESULT: All checks passed. Sizes match FIPS 204 (ML-DSA-65).
```

Keys and signatures are random each run, so the hex value and timings differ by machine; ML-DSA signing time also varies from run to run because of rejection sampling. On my Intel MacBook Air, key generation took 25.80 ms, signing took 319.94 ms, and verification took 27.50 ms, with every check passing.

| Check | Expected | Result |
|---|---|---|
| Valid signature | True | True |
| Tampered message | False | False |
| Tampered signature | False | False |
| Wrong public key | False | False |
| ML-DSA-65 public key | 1,952 bytes | 1,952 bytes |
| ML-DSA-65 secret key | 4,032 bytes | 4,032 bytes |
| ML-DSA-65 signature | 3,309 bytes | 3,309 bytes |

The sizes match [FIPS 204, Table 2](https://doi.org/10.6028/NIST.FIPS.204).

## The size tradeoff
| Algorithm | Public key | Signature |
|---|---|---|
| ECDSA P-256 | 64 bytes (x, y) or 65 with a prefix byte | 64 bytes (r, s) |
| ML-DSA-65 | 1,952 bytes | 3,309 bytes |

ECDSA sizes above are the raw values; encodings inside certificates and protocols add a little overhead. Even so, an ML-DSA-65 public key is about 30 times bigger than an ECDSA P-256 key, and its signature is about 50 times bigger. A TLS handshake usually carries a certificate chain with several signatures, so post-quantum certificates and signed updates add a few kilobytes. That is manageable for most systems, but it matters for small devices, bandwidth-limited links, and anything with fixed-size buffers. Planning for those size changes is part of a migration.

## Why it matters for cybersecurity and GRC
- **Not just "harvest now, decrypt later":** that threat is about confidentiality. Forged signatures are a different risk: fake certificates, trojanized software, or malicious firmware updates. Signatures on long-lived roots of trust (code-signing keys, firmware signing keys, root CAs) need early attention because they are hard to replace.
- **Pairs with ML-KEM:** ML-KEM (FIPS 203) replaces RSA and ECDH key establishment. ML-DSA (FIPS 204) and SLH-DSA ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)) replace digital signatures. A full migration needs both.
- **Follows the inventory:** the CBOM scanner in Project #7 flags ECDSA and RSA certificate keys as quantum-vulnerable. Those findings become the list of signatures to migrate.
- **NSA CNSA 2.0:** CNSA 2.0 includes ML-DSA, using the strongest parameter set, **ML-DSA-87** (not ML-DSA-65). Under CNSSP 15, CNSA 2.0 quantum-resistant algorithms are required for **new National Security System acquisitions starting January 1, 2027**.
- **NIST transition timeline:** the final [NIST IR 8547, *Transition to Post-Quantum Cryptography Standards*](https://www.nist.gov/publications/transition-post-quantum-cryptography-standards) (published October 27, 2026) says NIST intends to **deprecate quantum-vulnerable public-key cryptography after 2030 and disallow it after 2035**, including RSA, ECDSA, and EdDSA signatures.
- **GRC use:** track signature algorithms in the crypto inventory, record forged-signature risk for code signing and firmware in the risk register, ask vendors when their signing and update pipelines will support ML-DSA, and plan for larger certificates and updates in testing.

## Caveat
This is a learning demo. [`dilithium-py`](https://github.com/GiacomoPope/dilithium-py) is a pure-Python implementation written for education. Its authors say it is **not constant-time**, has not been designed to resist side-channel attacks, and must not be used for real cryptographic applications. Real systems should use vetted, audited libraries. The timings reflect pure Python, not production performance.

## Run it
`dilithium-py` is pure Python with no required dependencies, so there is nothing to compile on an Intel Mac.
```bash
python3 -m venv .venv && source .venv/bin/activate
pip install dilithium-py
python3 mldsa.py
```
The script exits with an error if any check fails.

## Built with
Python 3.14.5 (`time`) and `dilithium-py` 1.5.1 (ML-DSA-65) on an Intel MacBook Air.

## Series
1. [Bell states](https://github.com/atomicdrew12/quantum-bell-lab): entanglement
2. [Grover's search](https://github.com/atomicdrew12/quantum-grover-lab): the threat to symmetric keys
3. [Shor's algorithm](https://github.com/atomicdrew12/quantum-shor-lab): the threat to RSA
4. [BB84 QKD](https://github.com/atomicdrew12/quantum-bb84-lab): eavesdropper detection
5. [CHSH Bell test](https://github.com/atomicdrew12/quantum-chsh-lab): proving entanglement is real
6. [ML-KEM post-quantum key exchange](https://github.com/atomicdrew12/quantum-mlkem-lab): the defense against Shor
7. [TLS crypto inventory (CBOM) scanner](https://github.com/atomicdrew12/quantum-cbom-lab): finding the quantum-vulnerable crypto
8. **ML-DSA-65 post-quantum digital signatures**: proving authenticity and integrity after Shor ([quantum-mldsa-lab](https://github.com/atomicdrew12/quantum-mldsa-lab))
