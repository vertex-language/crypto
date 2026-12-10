# crypto

Official cryptography package for [Vertex](https://github.com/vertex-language/vertex): hashes, XOFs, MACs, key derivation, AEADs, key agreement, signatures, post-quantum KEMs and signatures, HPKE, and password hashing — written in pure Vertex with no C dependencies.

- **The algorithm is the type.** `Sha256`, `Hmac<Sha256>`, `Hkdf<Sha384>`, `Aes256Gcm`, `ecdsa.PrivateKey<P256>`, `mlkem.PrivateKey<MlKem768>`. No string lookups and no runtime algorithm typos.
- **Safe by construction.** Digests, tags, and secrets compare in constant time with `==`. Private keys, `SymmetricKey`, `SharedSecret`, and `SecretBytes`/`SecretVec`/`SecretString` zero themselves on drop and never print secret bytes. `verify` and `open` return `Result` with a single `VerificationFailed` error kind.
- **Checked against standards and oracles.** Verified in `vertex test` against FIPS 180-4, 197, 202, 203, 204, NIST SP 800-38D, RFC 4231, 5869, 6070, 6979, 7748, 7914, 8017, 8032 (with ZIP 215), 8439, 8452, 9106, 9180, plus Go 1.27 and OpenSSL 4.1.1 cross-checks.

---

## Packages

| Package | Contents |
| --- | --- |
| `crypto` | `Sha256`, `Sha384`, `Sha512`, `Sha512_256`, `Sha3_224/256/384/512`, `Shake128`, `Shake256`, `Blake3`, `HashFunction`, `ExtendableOutput`, `Digest<H>`, `Hmac<H>`, `Tag<H>`, `Hkdf<H>`, `Aead`, `Aes128Gcm`, `Aes256Gcm`, `Aes256GcmSiv`, `ChaCha20Poly1305`, `XChaCha20Poly1305`, `sealBox`/`unbox`, `SymmetricKey`, `SharedSecret`, `SecretBytes`/`SecretVec`/`SecretString`, `Kem`, `Signer`, `Verifier`, `SignatureAlgorithm`, `AnyPrivateKey`, `P256`/`P384`/`P521`, `MlKem768`/`MlKem1024`, `X25519MlKem768`, `constantTimeEquals`, `zeroize`, `Error`/`Result` |
| `crypto/x25519` | X25519 key agreement (`PrivateKey`, `PublicKey`, PKCS#8/SPKI DER & PEM) |
| `crypto/ed25519` | Ed25519 signing and ZIP 215 verification (`PrivateKey`, `PublicKey`, `Signature`, `Signer`/`Verifier`, DER & PEM) |
| `crypto/ecdh` | NIST ECDH (`PrivateKey<C>`, `PublicKey<C>` for `P256`, `P384`, `P521`, DER & PEM) |
| `crypto/ecdsa` | NIST ECDSA (`PrivateKey<C>`, `PublicKey<C>`, `Signature<C>` for `P256`, `P384`, `P521`; hedged RFC 6979, DER & fixed, `Signer`/`Verifier`, DER & PEM) |
| `crypto/rsa` | RSA (`PrivateKey`, `PublicKey`, `Pss<H>`, `Pkcs1v15<H>`, `Oaep<H>`, `withPadding` `Signer`/`Verifier`, >= 2048-bit enforcement, PKCS#8/PKCS#1/SPKI DER & PEM) |
| `crypto/mlkem` | FIPS 203 ML-KEM (`PrivateKey<P>`, `PublicKey<P>`, `Ciphertext<P>` for `MlKem768`, `MlKem1024`; implements `Kem`) |
| `crypto/hybrid` | TLS group `X25519MLKEM768` (`PrivateKey<X25519MlKem768>`, `PublicKey<X25519MlKem768>`; implements `Kem`) |
| `crypto/mldsa` | FIPS 204 ML-DSA (`PrivateKey<P>`, `PublicKey<P>`, `Signature<P>` for `MlDsa44`, `MlDsa65`, `MlDsa87`) |
| `crypto/hpke` | RFC 9180 HPKE Base mode (`Suite`, `Sender`, `Recipient` over X25519/P-256, HKDF-SHA256/384/512, AES-128/256-GCM & ChaCha20-Poly1305) |
| `crypto/password` | Argon2id (OWASP defaults, PHC format, async `hash`/`verify` + blocking forms, `needsRehash`), `Pbkdf2<H>`, `Scrypt`, and bcrypt (`$2a$`/`$2b$`/`$2y$`) verification |
| `crypto/insecure` | Broken legacy hashes (`Sha1`, `Md5`) for protocol compatibility only |
| `crypto/hazmat` | Unauthenticated low-level building blocks (`Aes128`, `Aes256`, `ChaCha20`, `Poly1305`, `Ghash`, `aeadSealDetached`/`aeadOpenDetached`) |

---

## Testing

```bash
vertex test --release
```
