# crypto

Pure-[Vertex](https://github.com/vertex-language/vertex) cryptography library with zero C dependencies, covering hashing, MACs, KDFs, AEADs, passwords, signatures, X.509 certificates, key agreement, HPKE, and post-quantum primitives.

## Installation

Install [Vertex](https://github.com/vertex-language/vertex) if you haven't yet:

```bash
# Linux and macOS
curl -fsSL https://vertex-language.github.io/install.sh | sh
```

```powershell
# Windows (PowerShell)
irm https://vertex-language.github.io/install.ps1 | iex
```

Then add `crypto` to your module:

```bash
vertex add crypto
```

## Usage

```vertex
import { Sha256, Blake3, SymmetricKey, sealBox, unbox } from "crypto"

func main() -> Result<(), crypto.Error> {
    let digest = Sha256.hash(b"hello")
    let b3 = Blake3.hash(b"hello")
    println("sha256={digest} blake3={b3}")

    let key = SymmetricKey.generate(32)?
    let sealed = sealBox(&key, b"top secret payload")?
    let plaintext = unbox(&key, sealed.asSlice())?
    assertEq(plaintext.asSlice(), b"top secret payload")
    Ok(())
}
```

Or add `crypto` manually in `vs.mod`:

```pkl
deps {
    crypto = "*"
}
```

### Signatures and Key Agreement

Algorithms are typed, secrets zeroize on drop and redact in `Debug`, and key generation draws directly from `std/random`:

```vertex
import { Sha256 } from "crypto"
import ed25519 from "crypto/ed25519"
import x25519 from "crypto/x25519"

func main() -> Result<(), crypto.Error> {
    let signingKey = ed25519.PrivateKey.generate()
    let sig = signingKey.sign(b"sign this message")
    signingKey.publicKey().verify(b"sign this message", &sig)?

    let alice = x25519.PrivateKey.generate()
    let bob = x25519.PrivateKey.generate()
    let shared = alice.sharedSecret(&bob.publicKey())?
    let sessionKey = shared.deriveKey<Sha256>(b"salt", b"session key", 32)?
    Ok(())
}
```

### Password Hashing and Post-Quantum KEMs

Hash passwords with Argon2id (OWASP PHC strings) and establish post-quantum hybrid keys with `X25519MLKEM768`:

```vertex
import { X25519MlKem768 } from "crypto"
import hybrid from "crypto/hybrid"
import password from "crypto/password"

async func main() -> Result<(), crypto.Error> {
    let encoded = password.hash(b"correct horse battery staple").await
    password.verify(b"correct horse battery staple", encoded.asStr()).await?

    let priv = hybrid.PrivateKey<X25519MlKem768>.generate()
    let (senderSecret, ct) = priv.publicKey().encapsulate()
    let receiverSecret = priv.decapsulate(ct.asSlice())?
    assert(senderSecret == receiverSecret)
    Ok(())
}
```

## Packages

| Package | Purpose |
| --- | --- |
| `crypto` | SHA-2, SHA-3, SHAKE, BLAKE3, HMAC, HKDF, AEADs (`Aes128Gcm`, `Aes256Gcm`, `Aes256GcmSiv`, `ChaCha20Poly1305`, `XChaCha20Poly1305`, `sealBox`/`unbox`), keys, secret buffers, `Signer`, `Verifier` |
| `crypto/ed25519` | Ed25519 signing and ZIP 215 verification |
| `crypto/x25519` | X25519 Diffie–Hellman key agreement |
| `crypto/ecdsa` | ECDSA over `P256`, `P384`, `P521` |
| `crypto/ecdh` | ECDH over `P256`, `P384`, `P521` |
| `crypto/rsa` | RSA-PSS, RSA-PKCS#1 v1.5, RSA-OAEP (≥ 2048 bits) |
| `crypto/mlkem` | FIPS 203 ML-KEM-768 and ML-KEM-1024 |
| `crypto/hybrid` | TLS `X25519MLKEM768` hybrid KEM |
| `crypto/mldsa` | FIPS 204 ML-DSA-44, ML-DSA-65, ML-DSA-87 |
| `crypto/x509` | X.509 certificate parsing, chain verification, name matching, and issuing |
| `crypto/hpke` | RFC 9180 HPKE Base mode |
| `crypto/password` | Argon2id (OWASP PHC), PBKDF2, scrypt, and bcrypt verification |
| `crypto/insecure` | Legacy hashes (`Sha1`, `Md5`) for protocol compatibility only |
| `crypto/hazmat` | Low-level unauthenticated primitives (`Aes128`, `Aes256`, `ChaCha20`, `Poly1305`, `Ghash`) |

## Examples

```bash
vertex run ./examples/hash -- "some text"
vertex run ./examples/seal
vertex run ./examples/sign
vertex run ./examples/exchange
vertex run --release ./examples/password -- "correct horse battery staple"
```

## Testing

```bash
vertex test --release
```
