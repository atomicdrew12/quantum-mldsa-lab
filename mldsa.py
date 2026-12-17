"""Project #8: ML-DSA-65 post-quantum digital signatures (NIST FIPS 204).

ML-KEM (Project #6) protects *confidentiality*: it swaps out the key
exchange that Shor's algorithm would break. ML-DSA protects
*authenticity and integrity*: it proves a message, certificate, or
software update really came from its owner and was not changed.
Shor's algorithm also breaks today's ECDSA, RSA, and EdDSA signatures.

Learning demo only: dilithium-py is pure Python, written for education,
and not hardened against side-channel attacks.
"""
import time

from dilithium_py.ml_dsa import ML_DSA_65

# FIPS 204 Table 2 sizes (in bytes) for ML-DSA-65, security category 3.
FIPS_PK, FIPS_SK, FIPS_SIG = 1952, 4032, 3309

# A realistic payload: the summary line of a CBOM report (Project #7).
MESSAGE = b'{"report":"quantum-cbom-lab","targets":3,"quantum_vulnerable":3,"status":"signed"}'


def ms_since(start):
    """Milliseconds elapsed since a time.perf_counter() reading."""
    return (time.perf_counter() - start) * 1000


def flip_byte(data, index):
    """Return a copy of data with one bit of byte 'index' flipped."""
    changed = bytearray(data)
    changed[index] ^= 0x01
    return bytes(changed)


def check(label, value, expected, failures):
    """Print a check result in a fixed column and record any failure."""
    status = "PASS" if value == expected else "FAIL"
    if status == "FAIL":
        failures.append(label)
    print(f"    {label:<20} {str(value):<6} (expected {expected})  {status}")


def main():
    failures = []
    print("=== Project #8: ML-DSA-65 Post-Quantum Digital Signatures ===\n")

    # 1. The signer (for example, a report owner or software vendor) makes keys.
    t0 = time.perf_counter()
    pk, sk = ML_DSA_65.keygen()
    t_keygen = ms_since(t0)
    print("[1] Generate an ML-DSA-65 key pair")
    print(f"    Public key:  {len(pk):>5} bytes   (verify signatures)")
    print(f"    Secret key:  {len(sk):>5} bytes   (create signatures, keep private)")
    print(f"    Key generation time: {t_keygen:.2f} ms\n")

    # 2. Sign the CBOM summary with the secret key.
    t0 = time.perf_counter()
    sig = ML_DSA_65.sign(sk, MESSAGE)
    t_sign = ms_since(t0)
    print("[2] Sign the CBOM report summary")
    print(f"    Message:    {MESSAGE.decode()}")
    print(f"    Signature:  {len(sig)} bytes  ({sig[:16].hex()}...)")
    print(f"    Signing time: {t_sign:.2f} ms\n")

    # 3. Anyone with the public key can check the signature.
    t0 = time.perf_counter()
    valid = ML_DSA_65.verify(pk, MESSAGE, sig)
    t_verify = ms_since(t0)
    print("[3] Verify the signature with the public key")
    print(f"    VALID SIGNATURE: {valid}")
    print(f"    Verification time: {t_verify:.2f} ms\n")

    # 4. Tamper test 1: change the report so it claims 0 vulnerable targets.
    tampered_msg = MESSAGE.replace(b'"quantum_vulnerable":3', b'"quantum_vulnerable":0')
    print("[4] Tamper test 1: change quantum_vulnerable from 3 to 0")
    print(f"    Tampered:   {tampered_msg.decode()}")
    msg_ok = ML_DSA_65.verify(pk, tampered_msg, sig)
    print(f"    TAMPERED MESSAGE: {msg_ok}\n")

    # 5. Tamper test 2: flip one bit inside the signature itself.
    bad_sig = flip_byte(sig, 100)
    print("[5] Tamper test 2: flip 1 bit in the signature")
    sig_ok = ML_DSA_65.verify(pk, MESSAGE, bad_sig)
    print(f"    TAMPERED SIGNATURE: {sig_ok}\n")

    # 6. Wrong-key test: someone else's public key must not validate it.
    pk2, _ = ML_DSA_65.keygen()
    print("[6] Wrong-key test: verify with a different public key")
    wrong_ok = ML_DSA_65.verify(pk2, MESSAGE, sig)
    print(f"    WRONG PUBLIC KEY: {wrong_ok}\n")

    # 7. Check everything against the expected results and FIPS 204 sizes.
    print("[7] Checks")
    check("VALID SIGNATURE", valid, True, failures)
    check("TAMPERED MESSAGE", msg_ok, False, failures)
    check("TAMPERED SIGNATURE", sig_ok, False, failures)
    check("WRONG PUBLIC KEY", wrong_ok, False, failures)
    check("Public key bytes", len(pk), FIPS_PK, failures)
    check("Secret key bytes", len(sk), FIPS_SK, failures)
    check("Signature bytes", len(sig), FIPS_SIG, failures)
    print()

    # 8. Size tradeoff. ECDSA P-256 raw sizes: public key is 64 bytes as
    #    (x, y) or 65 with a prefix byte; signature is 64 bytes (r, s).
    print("[8] Size comparison: ECDSA P-256 vs ML-DSA-65")
    print(f"    {'':<14}{'Public key':>12}{'Signature':>12}")
    print(f"    {'ECDSA P-256':<14}{'64/65 B':>12}{'64 B':>12}")
    print(f"    {'ML-DSA-65':<14}{str(len(pk)) + ' B':>12}{str(len(sig)) + ' B':>12}")
    print("    Post-quantum signatures are much bigger, so TLS handshakes,")
    print("    certificates, and signed updates grow by a few KB.\n")

    if failures:
        print(f"RESULT: {len(failures)} check(s) FAILED: {', '.join(failures)}")
        raise SystemExit(1)
    print("RESULT: All checks passed. Sizes match FIPS 204 (ML-DSA-65).")


if __name__ == "__main__":
    main()
