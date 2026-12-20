// The `Aead` trait: authenticated encryption with associated data.

package crypto

import { ByteBuffer } from "bytes"

/// Authenticated encryption with associated data (RFC 5116):
/// `Aes128Gcm`, `Aes256Gcm`, `Aes256GcmSiv`, `ChaCha20Poly1305` and
/// `XChaCha20Poly1305`.
///
/// `seal` encrypts and authenticates; `open` checks and decrypts, and on any
/// failure returns `VerificationFailed` and no plaintext. Nonces are the
/// caller's job: never seal two messages with the same key and nonce.
public trait Aead: Sized {
    /// The key size in bytes.
    const KEY_LENGTH: uint
    /// The nonce size in bytes.
    const NONCE_LENGTH: uint
    /// The tag size in bytes, appended to every sealed message.
    const TAG_LENGTH: uint
    /// The nonce type, sized by the algorithm: `[uint8; 12]` for most.
    type Nonce

    /// Keys the AEAD. A key of the wrong length is `InvalidLength`.
    func fromKey(key: &SymmetricKey) raises Error -> Self

    /// Encrypts `plaintext` and returns ciphertext with the tag appended.
    func seal(&self, nonce: &Self.Nonce, plaintext: &[uint8], associatedData: &[uint8]) -> Vec<uint8>

    /// Checks and decrypts what `seal` returned.
    func open(&self, nonce: &Self.Nonce, sealed: &[uint8], associatedData: &[uint8]) raises Error -> Vec<uint8>

    /// Encrypts `buffer` in place and appends the tag. No allocation beyond
    /// the tag's room in `buffer`.
    func sealInPlace(&self, nonce: &Self.Nonce, associatedData: &[uint8], buffer: &mut ByteBuffer)

    /// Checks and decrypts `buffer` (ciphertext then tag) in place, and
    /// returns the plaintext part. On failure the buffer is zeroed.
    func openInPlace<a>(&self, nonce: &Self.Nonce, associatedData: &[uint8], buffer: &a mut [uint8]) raises Error -> &a mut [uint8]
}
