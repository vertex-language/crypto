# crypto

Official cryptography package for [Vertex](https://github.com/vertex-language/vertex): hashes, MACs, key derivation and authenticated encryption, written in Vertex with no C dependencies.

The design, names and roadmap are in `proposed_crypto.md`. This is phase 1 in progress: the primitives `tls` 1.3 needs.

- **The algorithm is the type.** `Sha256`, `Hmac<Sha256>`, `Hkdf<Sha384>`, `ChaCha20Poly1305`. No string lookups and no "unsupported algorithm" errors at run time.
- **Safe by construction.** Digests, tags and keys compare in constant time with `==`. `SymmetricKey` and AEAD keys zero themselves on drop and never print. `verify` and `open` return `Result`, and every verification failure is the same `VerificationFailed`.
- **Checked against the standards.** Every primitive runs the FIPS 180-4 and RFC 4231, 5869 and 8439 test vectors in `vertex test`.

---

## Installation

```bash
vertex add crypto --git https://github.com/vertex-language/crypto
```

---

## Examples

### Hashing

```vertex
import { Sha256, Digest } from "crypto"

let digest = Sha256.hash(b"hello")
println("{digest}")                                       // 2cf24dba5fb0a30e…

var hasher = Sha256.new()
hasher.update(b"hel")
hasher.update(b"lo")
assert(hasher.finalize() == digest)                       // == is constant time

let expected = Digest<Sha256>.fromHex("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")?
assert(digest == expected)
```

### MACs

```vertex
import { Hmac, Sha256 } from "crypto"

let tag = Hmac<Sha256>.sign(key, b"session=42")
Hmac<Sha256>.verify(key, b"session=42", tag.asBytes())?   // Err(VerificationFailed) on mismatch

var mac = Hmac<Sha256>.new(key)                           // streaming
mac.update(b"session=")
mac.update(b"42")
mac.finalizeAndVerify(tag.asBytes())?
```

### Key derivation

```vertex
import { Hkdf, Sha256 } from "crypto"

// One call:
let key = Hkdf<Sha256>.deriveKey(sharedSecret, salt, b"app v1 encryption", 32)?

// Extract, then expand (TLS 1.3's key schedule):
let hkdf = Hkdf<Sha256>.extract(salt, sharedSecret)
var trafficKey: [uint8; 32] = [0; 32]
hkdf.expand(b"traffic key", &mut trafficKey)?
```

### Authenticated encryption

```vertex
import { ChaCha20Poly1305, SymmetricKey } from "crypto"

let aead = ChaCha20Poly1305.fromKey(&key)?
let sealed = aead.seal(&nonce, b"secret", b"header")      // ciphertext + 16-byte tag
let opened = aead.open(&nonce, &sealed, b"header")?

// In place, for record layers: no allocation per message.
aead.sealInPlace(&nonce, b"header", &mut buffer)
let plaintext = aead.openInPlace(&nonce, b"header", buffer.asMutSlice())?
```

Never seal two messages with the same key and nonce.

---

## API

| Item | Contents |
| --- | --- |
| `HashFunction` | `OUTPUT_LENGTH`, `BLOCK_LENGTH`, `new`, `update`, `finalizeInto`; provided `finalize`, `hash` |
| `Sha256`, `Sha384`, `Sha512`, `Sha512_256` | `new`, `update`, `finalize`, `hash`; implement `HashFunction` |
| `Digest<H>` | `fromBytes`, `fromHex`, `asBytes`, `toVec`, `toHex`, `len`; hex `Display`/`Debug`; constant-time `==` |
| `Hmac<H>` | `new(key)`, `update`, `finalize`, `finalizeAndVerify`; one call: `sign`, `verify`, `verifyTruncated` |
| `Tag<H>` | `asBytes`, `toVec`, `toHex`, `len`; hex `Display`/`Debug`; constant-time `==` |
| `Hkdf<H>` | `extract`, `fromPseudorandomKey`, `expand`, `deriveKey` |
| `Aead` | `KEY_LENGTH`, `NONCE_LENGTH`, `TAG_LENGTH`, `Nonce`, `fromKey`, `seal`, `open`, `sealInPlace`, `openInPlace` |
| `ChaCha20Poly1305` | `fromKey`, `fromBytes`, and the `Aead` methods |
| `SymmetricKey` | `fromBytes`, `len`, `exposeSecret`; zeroed on drop; `Debug` prints only the length |
| `constantTimeEquals`, `zeroize` | Comparing and wiping secrets |
| `Error`, `ErrorKind`, `Result<T>` | `InvalidKey`, `InvalidLength`, `InvalidEncoding`, `VerificationFailed`, `Unsupported` |

### Next

AES-GCM, X25519, Ed25519, ECDSA and ECDH on P-256/P-384, ML-KEM-768 and the X25519MLKEM768 hybrid, RSA verification, `SymmetricKey.generate` (needs std `random`), SHA-1 in `crypto/insecure`, and `crypto/hazmat` for QUIC (`proposed_crypto.md` section 9).

---

## Testing

```bash
vertex test
```
