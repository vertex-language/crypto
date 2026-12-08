//! Official cryptography package for Vertex (`crypto`).
//!
//! Hashes, MACs, key derivation and authenticated encryption, written in
//! Vertex with no C dependencies. The design is `proposed_crypto.md`:
//!
//! - The algorithm is the type: `Sha256`, `Hmac<Sha256>`, `ChaCha20Poly1305`.
//! - The verbs are the ones every modern library shares: `hash`,
//!   `update`/`finalize`, `sign`/`verify`, `seal`/`open`, `extract`/`expand`.
//! - Secrets zero themselves on drop and never print; digest and tag
//!   comparison is constant time; `verify` and `open` return `Result`.
//!
//! ```vertex
//! import { Sha256, Hmac } from "crypto"
//!
//! let digest = Sha256.hash(b"hello")
//! println("{digest}")                                   // 2cf24dba…
//!
//! let tag = Hmac<Sha256>.sign(b"key", b"message")
//! Hmac<Sha256>.verify(b"key", b"message", tag.asBytes())?
//! ```

package crypto
