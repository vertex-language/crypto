// XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha) and the `sealBox`/`unbox`
// convenience helpers with random 24-byte nonces.

package crypto

import { ByteBuffer } from "bytes"
import { Debug, Formatter, Error as FmtError } from "fmt"
import random from "random"

/// XChaCha20-Poly1305: a 32-byte key, a 24-byte nonce and a 16-byte tag.
///
/// The 192-bit nonce is large enough to pick at random for every message
/// without running into birthday collisions.
public struct XChaCha20Poly1305 {
    key: [uint8; 32]
}

implement XChaCha20Poly1305 {
    public const KEY_LENGTH: uint = 32
    public const NONCE_LENGTH: uint = 24
    public const TAG_LENGTH: uint = 16

    /// Keys the AEAD. The key must be 32 bytes.
    public func fromKey(key: &SymmetricKey) raises Error -> XChaCha20Poly1305 {
        XChaCha20Poly1305.fromBytes(key.exposeSecret())?
    }

    /// Keys the AEAD from raw bytes.
    public func fromBytes(key: &[uint8]) raises Error -> XChaCha20Poly1305 {
        if key.len() != 32 {
            raise Error.new(ErrorKind.InvalidLength, "crypto: XChaCha20-Poly1305 keys are 32 bytes")
        }
        var bytes: [uint8; 32] = [0; 32]
        copyInto(&mut bytes, key)
        XChaCha20Poly1305 { key: bytes }
    }

    func derive(&self, nonce: &[uint8; 24]) -> (ChaCha20Poly1305, [uint8; 12]) {
        var subkey = hChaCha20(&self.key, &nonce[0..16])
        let inner = ChaCha20Poly1305.fromBytes(&subkey).unwrap()
        zeroize(&mut subkey)
        var innerNonce: [uint8; 12] = [0; 12]
        copyInto(&mut innerNonce[4..12], &nonce[16..24])
        (inner, innerNonce)
    }

    public func seal(&self, nonce: &[uint8; 24], plaintext: &[uint8], associatedData: &[uint8]) -> Vec<uint8> {
        let (inner, innerNonce) = self.derive(nonce)
        inner.seal(&innerNonce, plaintext, associatedData)
    }

    public func open(&self, nonce: &[uint8; 24], sealed: &[uint8], associatedData: &[uint8]) raises Error -> Vec<uint8> {
        let (inner, innerNonce) = self.derive(nonce)
        inner.open(&innerNonce, sealed, associatedData)?
    }

    public func sealInPlace(&self, nonce: &[uint8; 24], associatedData: &[uint8], buffer: &mut ByteBuffer) {
        let (inner, innerNonce) = self.derive(nonce)
        inner.sealInPlace(&innerNonce, associatedData, buffer)
    }

    public func openInPlace<a>(&self, nonce: &[uint8; 24], associatedData: &[uint8], buffer: &a mut [uint8]) raises Error -> &a mut [uint8] {
        let (inner, innerNonce) = self.derive(nonce)
        inner.openInPlace(&innerNonce, associatedData, buffer)?
    }
}

implement Aead for XChaCha20Poly1305 {
    const KEY_LENGTH: uint = 32
    const NONCE_LENGTH: uint = 24
    const TAG_LENGTH: uint = 16
    type Nonce = [uint8; 24]

    func fromKey(key: &SymmetricKey) raises Error -> XChaCha20Poly1305 {
        XChaCha20Poly1305.fromBytes(key.exposeSecret())?
    }

    func seal(&self, nonce: &[uint8; 24], plaintext: &[uint8], associatedData: &[uint8]) -> Vec<uint8> {
        XChaCha20Poly1305.seal(self, nonce, plaintext, associatedData)
    }

    func open(&self, nonce: &[uint8; 24], sealed: &[uint8], associatedData: &[uint8]) raises Error -> Vec<uint8> {
        XChaCha20Poly1305.open(self, nonce, sealed, associatedData)?
    }

    func sealInPlace(&self, nonce: &[uint8; 24], associatedData: &[uint8], buffer: &mut ByteBuffer) {
        XChaCha20Poly1305.sealInPlace(self, nonce, associatedData, buffer)
    }

    func openInPlace<a>(&self, nonce: &[uint8; 24], associatedData: &[uint8], buffer: &a mut [uint8]) raises Error -> &a mut [uint8] {
        XChaCha20Poly1305.openInPlace(self, nonce, associatedData, buffer)?
    }
}

implement Debug for XChaCha20Poly1305 {
    func fmt(&self, f: &mut Formatter) raises FmtError { f.writeStr("XChaCha20Poly1305(..)")? }
}

implement Drop for XChaCha20Poly1305 {
    func drop(&mut self) {
        zeroize(&mut self.key)
    }
}

const BOX_VERSION: uint8 = 1

/// Encrypts `plaintext` with a random 24-byte nonce under XChaCha20-Poly1305.
///
/// Format: `0x01 || nonce[24] || ciphertext || tag[16]`, with the version
/// byte bound as associated data. Returns `InvalidLength` unless `key` is
/// 32 bytes.
public func sealBox(key: &SymmetricKey, plaintext: &[uint8]) raises Error -> Vec<uint8> {
    let aead = XChaCha20Poly1305.fromKey(key)?
    var nonce: [uint8; 24] = [0; 24]
    random.fill(&mut nonce)
    let version = [BOX_VERSION]
    let sealed = aead.seal(&nonce, plaintext, &version)
    var out = Vec.withCapacity(1 + 24 + sealed.len())
    out.push(BOX_VERSION)
    out.extendFromSlice(&nonce)
    out.extendFromSlice(sealed.asSlice())
    out
}

/// Decrypts what `sealBox` returned. Returns `InvalidLength` unless `key` is
/// 32 bytes, `Unsupported` on an unknown version byte, and
/// `VerificationFailed` if the message is truncated or tampered with.
public func unbox(key: &SymmetricKey, sealed: &[uint8]) raises Error -> Vec<uint8> {
    let aead = XChaCha20Poly1305.fromKey(key)?
    if sealed.len() < 1 + 24 + 16 {
        raise Error.verificationFailed()
    }
    if sealed[0] != BOX_VERSION {
        raise Error.new(ErrorKind.Unsupported, "crypto: unsupported box version")
    }
    var nonce: [uint8; 24] = [0; 24]
    copyInto(&mut nonce, &sealed[1..25])
    let version = [BOX_VERSION]
    aead.open(&nonce, &sealed[25..sealed.len()], &version)?
}
