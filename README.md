# crypto

Pure-Vertex cryptography library with zero C dependencies.

- **Algorithms are types** — `Sha256`, `Hmac<Sha256>`, `Aes256Gcm`, `ecdsa.PrivateKey<P256>`, `mlkem.PrivateKey<MlKem768>`. No string lookups or runtime algorithm typos.
- **Safe by default** — keys and secrets zeroize on drop and redact in `Debug`; digest/tag/secret `==` runs in constant time; every failed check returns `Err(ErrorKind.VerificationFailed)` without leaking why.
- **No RNG plumbing** — key generation and nonces draw directly from the OS CSPRNG (`std/random`).

## Installation

Install Vertex, if you haven't yet:

```bash
curl -fsSL https://vertex-language.github.io/install.sh | sh
```

On Windows, run it in [WSL](https://learn.microsoft.com/windows/wsl/install) for now: Vertex can't link programs on Windows yet.

Then add `crypto` to your module:

```bash
vertex add crypto --git https://github.com/vertex-language/crypto
```

That writes this line to your `vs.mod`:

```
require crypto git https://github.com/vertex-language/crypto
```

## Run the examples

The programs in [`examples/`](examples) build against this checkout. From the repo root:

```bash
vertex run ./examples/hash -- "some text"
vertex run ./examples/seal
vertex run ./examples/sign
vertex run ./examples/exchange
vertex run --release ./examples/password -- "correct horse battery staple"
```

| Example | Shows |
| --- | --- |
| `hash` | SHA-256, SHA3-256 and BLAKE3 digests, one-shot and streaming |
| `seal` | `sealBox`/`unbox`, AES-256-GCM with associated data, a tampered ciphertext failing |
| `sign` | Ed25519, and ECDSA P-256 with DER encoding |
| `exchange` | X25519 key agreement into a session key, and the hybrid `X25519MLKEM768` KEM |
| `password` | Argon2id hashing and verification (`--release`: Argon2id is slow unoptimized) |

---

## Hashing

SHA-2 (`Sha256`, `Sha384`, `Sha512`, `Sha512_256`), SHA-3 (`Sha3_224/256/384/512`), `Shake128`/`Shake256`, and `Blake3`. Every hasher also implements `io.BlockingWriter` and `io.Writer`.

```vertex
import { Sha256, Sha3_256, Blake3, Digest } from "crypto"

// One-shot
let digest = Sha256.hash(b"hello")
println("{digest}")                                   // 2cf24dba5fb0a30e…

// Streaming
var hasher = Sha256.new()
hasher.update(b"hel")
hasher.update(b"lo")
assert(hasher.finalize() == digest)                   // constant-time ==

// Parse and verify a hex digest
let expected = Digest<Sha256>.fromHex("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")?
assert(digest == expected)

// SHA-3 and BLAKE3 (including XOF output)
let sha3 = Sha3_256.hash(b"hello")
let b3 = Blake3.hash(b"hello")
let xof = Blake3.digest(b"hello", 64)
```

---

## Message Authentication (HMAC)

```vertex
import { Hmac, Sha256 } from "crypto"

let key = b"super-secret-signing-key"
let tag = Hmac<Sha256>.sign(key, b"session=42")

// Constant-time verification (returns Err(VerificationFailed) on mismatch)
Hmac<Sha256>.verify(key, b"session=42", tag.asBytes())?

// Streaming
var mac = Hmac<Sha256>.new(key)
mac.update(b"session=")
mac.update(b"42")
mac.finalizeAndVerify(tag.asBytes())?
```

---

## Key Derivation (HKDF)

Use HKDF for high-entropy secrets (ECDH/KEM outputs, master keys). For user passwords, use `crypto/password`.

```vertex
import { Hkdf, Sha256 } from "crypto"

// One-shot SymmetricKey derivation
let key = Hkdf<Sha256>.deriveKey(sharedSecret, salt, b"app v1 encryption", 32)?

// Two-step extract + expand (e.g. TLS 1.3 key schedule)
let hkdf = Hkdf<Sha256>.extract(salt, sharedSecret)
var trafficKey: [uint8; 16] = [0; 16]
hkdf.expand(b"traffic key", &mut trafficKey)?
```

---

## Authenticated Encryption (AEAD)

### Simple encryption with random nonces (`sealBox` / `unbox`)

Handles nonce generation for you using `XChaCha20Poly1305` (24-byte random nonces):

```vertex
import { SymmetricKey, sealBox, unbox } from "crypto"

let key = SymmetricKey.generate(32)?
let sealed = sealBox(&key, b"top secret payload")?
let plaintext = unbox(&key, sealed.asSlice())?
```

### AES-GCM, ChaCha20-Poly1305, and AES-256-GCM-SIV

Never reuse a `(key, nonce)` pair with AES-GCM or ChaCha20-Poly1305. Use `Aes256GcmSiv` if you need nonce-misuse resistance.

```vertex
import { Aes256Gcm, ChaCha20Poly1305, SymmetricKey } from "crypto"
import random from "random"

let key = SymmetricKey.generate(32)?
let aead = Aes256Gcm.fromKey(&key)?

var nonce: [uint8; 12] = [0; 12]
random.fill(&mut nonce)

let sealed = aead.seal(&nonce, b"secret message", b"associated header")
let opened = aead.open(&nonce, sealed.asSlice(), b"associated header")?
```

For zero-allocation record layers, use `sealInPlace(&nonce, aad, &mut buffer)` and `openInPlace(&nonce, aad, slice)` (zeroes the buffer on authentication failure).

---

## Password Hashing

Defaults to **Argon2id** with OWASP parameters (`19 MiB`, 2 iterations, 1 lane) stored as standard PHC strings. `verify` also reads legacy **bcrypt** (`$2a$`/`$2b$`/`$2y$`) and **scrypt** (`$scrypt$`) hashes.

```vertex
import password from "crypto/password"

// Async (offloaded to the blocking thread pool)
let encoded = password.hash(b"correct horse battery staple").await
password.verify(b"correct horse battery staple", encoded.asStr()).await?

// Upgrade older bcrypt/scrypt or lower-cost hashes on login
if password.needsRehash(encoded.asStr()) {
    let upgraded = password.hash(b"correct horse battery staple").await
}
```

Synchronous forms (`hashBlocking`, `verifyBlocking`) and low-level KDFs (`Pbkdf2<H>`, `Scrypt`, `Argon2id.owasp().withMemory(…)`) are in the same package.

---

## Signatures

### Ed25519 (recommended default)

```vertex
import ed25519 from "crypto/ed25519"

let privateKey = ed25519.PrivateKey.generate()
let publicKey = privateKey.publicKey()

let sig = privateKey.sign(b"sign this message")
publicKey.verify(b"sign this message", &sig)?
```

### ECDSA (P-256, P-384, P-521)

Uses hedged RFC 6979 nonces and encodes signatures to ASN.1 DER (`toDer`, for TLS/X.509) or fixed width (`toFixed`, for JOSE/JWT):

```vertex
import { P256 } from "crypto"
import ecdsa from "crypto/ecdsa"

let privateKey = ecdsa.PrivateKey<P256>.generate()
let publicKey = privateKey.publicKey()

let sig = privateKey.sign(b"hello ecdsa")
publicKey.verify(b"hello ecdsa", &sig)?

let derBytes = sig.toDer()
let parsed = ecdsa.Signature<P256>.fromDer(derBytes.asSlice())?
```

### RSA (PSS, PKCS #1 v1.5, and OAEP)

Keys smaller than 2048 bits are rejected. Padding is always passed explicitly:

```vertex
import { Sha256 } from "crypto"
import rsa from "crypto/rsa"

let privateKey = rsa.PrivateKey.generate(2048)?
let publicKey = privateKey.publicKey()

// Signing & verification (PSS or Pkcs1v15)
let sig = privateKey.sign(b"document", rsa.Pss<Sha256>.new())?
publicKey.verify(b"document", sig.asSlice(), rsa.Pss<Sha256>.new())?

// RSA-OAEP encryption
let ct = publicKey.encrypt(b"short secret", rsa.Oaep<Sha256>.new(), b"")?
let pt = privateKey.decrypt(ct.asSlice(), rsa.Oaep<Sha256>.new(), b"")?
```

### Loading Any PEM Key (`Signer` / `AnyPrivateKey`)

`AnyPrivateKey.fromPem` reads PKCS #8 (`PRIVATE KEY`) as well as legacy `EC PRIVATE KEY` and `RSA PRIVATE KEY` PEMs and implements `Signer`:

```vertex
import { AnyPrivateKey, Signer } from "crypto"

let key = AnyPrivateKey.fromPem(pemText)?
let signer: Box<dyn Signer> = Box.new(key)
let sig = signer.sign(b"tls handshake transcript")?
```

`AnyPublicKey` is the other side: it reads any `PUBLIC KEY` (SubjectPublicKeyInfo) and checks a signature by its TLS scheme. ECDSA signatures are DER, as in TLS and X.509.

```vertex
import { AnyPublicKey, SignatureAlgorithm } from "crypto"

let key = AnyPublicKey.fromPem(publicPem)?
key.verify(SignatureAlgorithm.EcdsaP256Sha256, message, signature)?
```

## Certificates (X.509)

`crypto/x509` reads certificates, verifies chains, and issues them. It's what [`tls`](https://github.com/vertex-language/tls) uses, and it can be used without TLS.

```vertex
import x509 from "crypto/x509"

let leaf = x509.Certificate.fromPem(leafPem)?
let roots = x509.Certificate.parsePem(bundlePem)?
let options = x509.VerifyOptions.new(nowSecs).withName("example.com")
let chain = x509.verifyChain(&leaf, &intermediates, &roots, &options)?
println("{} issued by {}", leaf.subject(), chain[chain.len() - 1].subject())
```

- `verifyChain` builds a path to one of the roots and checks validity dates, CA and path-length constraints, key usage and extended key usage (`Purpose.ServerAuth`, `ClientAuth`, `Any`), DNS and IP name constraints, and every signature. A failure says why with `x509.ErrorKind`: `UnknownIssuer`, `Expired`, `NameMismatch`, `BadSignature` and so on.
- `matchesName` follows RFC 6125: subject alternative names only (never the Common Name), wildcards in the leftmost label, and IP addresses compared as addresses.
- Signatures may be RSA (PKCS #1 v1.5 and PSS), ECDSA or Ed25519.
- `CertificateBuilder` issues certificates for tests and private CAs:

```vertex
let caKey = ecdsa.PrivateKey<P256>.generate()
let ca = x509.CertificateBuilder.new("My CA").asCa(Some(0)).selfSigned(&caKey)?
let leafKey = ecdsa.PrivateKey<P256>.generate()
let leaf = x509.CertificateBuilder.new("server").addDnsName("localhost")
    .signedBy(&leafKey.publicKeyDer(), &ca, &caKey)?
```

---

## Key Agreement (X25519 & ECDH)

`SharedSecret` is not used directly as a cipher key — derive one with `deriveKey<H>`:

```vertex
import { Sha256 } from "crypto"
import x25519 from "crypto/x25519"

let alice = x25519.PrivateKey.generate()
let bob = x25519.PrivateKey.generate()

let aliceSecret = alice.sharedSecret(&bob.publicKey())?
let bobSecret = bob.sharedSecret(&alice.publicKey())?

let sessionKey = aliceSecret.deriveKey<Sha256>(b"salt", b"session key", 32)?
```

NIST ECDH follows the exact same API with `ecdh.PrivateKey<P256>` (`P384`, `P521`).

---

## Post-Quantum Cryptography

### ML-KEM (FIPS 203) & Hybrid `X25519MLKEM768`

```vertex
import { MlKem768, X25519MlKem768 } from "crypto"
import mlkem from "crypto/mlkem"
import hybrid from "crypto/hybrid"

// Pure ML-KEM-768 (or MlKem1024)
let dk = mlkem.PrivateKey<MlKem768>.generate()
let ek = dk.publicKey()
let (senderSecret, ct) = ek.encapsulate()
let receiverSecret = dk.decapsulate(ct.asBytes())?

// TLS hybrid group X25519MLKEM768 (1216-byte pk, 1120-byte ct, 64-byte secret)
let hPriv = hybrid.PrivateKey<X25519MlKem768>.generate()
let (hSender, hCt) = hPriv.publicKey().encapsulate()
let hReceiver = hPriv.decapsulate(hCt.asSlice())?
```

### ML-DSA (FIPS 204)

```vertex
import mldsa from "crypto/mldsa"

let privateKey = mldsa.PrivateKey<mldsa.MlDsa65>.generate()
let publicKey = privateKey.publicKey()

let sig = privateKey.sign(b"post-quantum payload", b"app-context")?
publicKey.verify(b"post-quantum payload", b"app-context", &sig)?
```

---

## HPKE (RFC 9180)

```vertex
import hpke from "crypto/hpke"
import x25519 from "crypto/x25519"

let suite = hpke.Suite.x25519Aes128Gcm()
let recipientKey = x25519.PrivateKey.generate()
let recipientPub = recipientKey.publicKey().toBytes()

let (enc, var sender) = hpke.Sender.new(suite, &recipientPub, b"app-info")?
let ciphertext = sender.seal(b"aad", b"hello recipient")?

let privBytes = recipientKey.toBytes()
var recipient = hpke.Recipient.new(suite, privBytes.exposeSecret(), enc.asSlice(), b"app-info")?
let plaintext = recipient.open(b"aad", ciphertext.asSlice())?
```

---

## Key Encodings (PEM & DER)

All key-pair packages (`ed25519`, `x25519`, `ecdsa`, `ecdh`, `rsa`) share the same encoding methods:

| Format | Methods | Notes |
| --- | --- | --- |
| Raw bytes | `fromBytes` / `toBytes` | 32-byte keys, uncompressed EC points, ML-KEM/ML-DSA seeds |
| DER | `fromDer` / `toDer` | PKCS #8 for private keys, SubjectPublicKeyInfo for public keys |
| PEM | `fromPem` / `toPem` | Writes PKCS #8 / SPKI; `fromPem` also reads legacy `RSA PRIVATE KEY` and `EC PRIVATE KEY` |

Private key exports return `SecretBytes<N>`, `SecretVec`, or `SecretString` (zeroed on drop; bytes accessed via `.exposeSecret()`).

---

## Package Map

| Package | Purpose |
| --- | --- |
| `crypto` | Hashes (SHA-2, SHA-3, SHAKE, BLAKE3), HMAC, HKDF, AEADs (`Aes128Gcm`, `Aes256Gcm`, `Aes256GcmSiv`, `ChaCha20Poly1305`, `XChaCha20Poly1305`, `sealBox`/`unbox`), `SymmetricKey`, `SharedSecret`, secret buffers, `Kem`, `Signer`, `Verifier`, `AnyPrivateKey`, `AnyPublicKey`, curve/KEM markers |
| `crypto/ed25519` | Ed25519 signing and ZIP 215 verification |
| `crypto/x25519` | X25519 Diffie–Hellman key agreement |
| `crypto/ecdsa` | ECDSA over `P256`, `P384`, `P521` |
| `crypto/ecdh` | ECDH over `P256`, `P384`, `P521` |
| `crypto/rsa` | RSA-PSS, RSA-PKCS#1 v1.5, RSA-OAEP (≥ 2048 bits) |
| `crypto/mlkem` | FIPS 203 ML-KEM-768 and ML-KEM-1024 |
| `crypto/hybrid` | TLS `X25519MLKEM768` hybrid KEM |
| `crypto/mldsa` | FIPS 204 ML-DSA-44, ML-DSA-65, ML-DSA-87 |
| `crypto/x509` | X.509 certificates: parsing, chain verification, name matching, issuing |
| `crypto/hpke` | RFC 9180 HPKE Base mode |
| `crypto/password` | Argon2id (OWASP PHC), PBKDF2, scrypt, bcrypt verification |
| `crypto/insecure` | Legacy broken hashes (`Sha1`, `Md5`) for protocol compatibility only |
| `crypto/hazmat` | Unauthenticated low-level primitives (`Aes128`, `Aes256`, `ChaCha20`, `Poly1305`, `Ghash`, detached AEAD) |

---

## Testing

```bash
vertex test --release
```
