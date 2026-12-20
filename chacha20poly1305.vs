// ChaCha20-Poly1305 (RFC 8439 section 2.8).

package crypto

import { ByteBuffer } from "bytes"
import { Debug, Formatter, Error as FmtError } from "fmt"

/// ChaCha20-Poly1305: a 32-byte key, a 12-byte nonce and a 16-byte tag.
/// Fast everywhere in software; TLS's `TLS_CHACHA20_POLY1305_SHA256`.
///
/// ```vertex
/// let aead = ChaCha20Poly1305.fromKey(&key)?
/// let sealed = aead.seal(&nonce, b"secret", b"header")
/// let opened = aead.open(&nonce, &sealed, b"header")?
/// ```
public struct ChaCha20Poly1305 {
    key: [uint8; 32]
}

implement ChaCha20Poly1305 {
    public const KEY_LENGTH: uint = 32
    public const NONCE_LENGTH: uint = 12
    public const TAG_LENGTH: uint = 16

    /// Keys the AEAD. The key must be 32 bytes.
    public func fromKey(key: &SymmetricKey) raises Error -> ChaCha20Poly1305 {
        ChaCha20Poly1305.fromBytes(key.exposeSecret())?
    }

    /// Keys the AEAD from raw bytes, as `tls` does with its traffic keys.
    public func fromBytes(key: &[uint8]) raises Error -> ChaCha20Poly1305 {
        if key.len() != 32 {
            raise Error.new(ErrorKind.InvalidLength, "crypto: ChaCha20-Poly1305 keys are 32 bytes")
        }
        var bytes: [uint8; 32] = [0; 32]
        copyInto(&mut bytes, key)
        ChaCha20Poly1305 { key: bytes }
    }

    /// Encrypts `plaintext` and returns ciphertext with the 16-byte tag
    /// appended.
    public func seal(&self, nonce: &[uint8; 12], plaintext: &[uint8], associatedData: &[uint8]) -> Vec<uint8> {
        var out = Vec.withCapacity(plaintext.len() + 16)
        out.extendFromSlice(plaintext)
        let cipher = ChaCha20.new(&self.key, nonce)
        cipher.applyKeystream(1, out.asMutSlice())
        let tag = self.tag(&cipher, associatedData, out.asSlice())
        out.extendFromSlice(&tag)
        out
    }

    /// Checks and decrypts what `seal` returned.
    public func open(&self, nonce: &[uint8; 12], sealed: &[uint8], associatedData: &[uint8]) raises Error -> Vec<uint8> {
        if sealed.len() < 16 {
            raise Error.verificationFailed()
        }
        let split = sealed.len() - 16
        let cipher = ChaCha20.new(&self.key, nonce)
        let expected = self.tag(&cipher, associatedData, &sealed[0..split])
        if !constantTimeEquals(&expected, &sealed[split..sealed.len()]) {
            raise Error.verificationFailed()
        }
        var out = sliceToVec(&sealed[0..split])
        cipher.applyKeystream(1, out.asMutSlice())
        out
    }

    /// Encrypts `buffer` in place and appends the tag.
    public func sealInPlace(&self, nonce: &[uint8; 12], associatedData: &[uint8], buffer: &mut ByteBuffer) {
        let cipher = ChaCha20.new(&self.key, nonce)
        cipher.applyKeystream(1, buffer.asMutSlice())
        let tag = self.tag(&cipher, associatedData, buffer.asSlice())
        buffer.extendFromSlice(&tag)
    }

    /// Encrypts `buffer` in place and returns the tag, for callers that
    /// place it themselves (such as a TLS record being built in its output
    /// buffer).
    public func sealInPlaceDetached(&self, nonce: &[uint8; 12], associatedData: &[uint8], buffer: &mut [uint8]) -> [uint8; 16] {
        let cipher = ChaCha20.new(&self.key, nonce)
        cipher.applyKeystream(1, buffer)
        self.tag(&cipher, associatedData, buffer)
    }

    /// Checks and decrypts `buffer` (ciphertext then tag) in place and
    /// returns the plaintext part. On failure the buffer is zeroed.
    public func openInPlace<a>(&self, nonce: &[uint8; 12], associatedData: &[uint8], buffer: &a mut [uint8]) raises Error -> &a mut [uint8] {
        if buffer.len() < 16 {
            zeroize(buffer)
            raise Error.verificationFailed()
        }
        let split = buffer.len() - 16
        let cipher = ChaCha20.new(&self.key, nonce)
        let expected = self.tag(&cipher, associatedData, &buffer[0..split])
        if !constantTimeEquals(&expected, &buffer[split..buffer.len()]) {
            zeroize(buffer)
            raise Error.verificationFailed()
        }
        let plaintext = &mut buffer[0..split]
        cipher.applyKeystream(1, plaintext)
        plaintext
    }

    /// Poly1305 over `associatedData`, padding, `ciphertext`, padding and
    /// both lengths, keyed with block 0 of the keystream.
    func tag(&self, cipher: &ChaCha20, associatedData: &[uint8], ciphertext: &[uint8]) -> [uint8; 16] {
        var block: [uint8; 64] = [0; 64]
        cipher.block(0, &mut block)
        var oneTimeKey: [uint8; 32] = [0; 32]
        copyInto(&mut oneTimeKey, &block[0..32])
        zeroize(&mut block)

        var mac = Poly1305.new(&oneTimeKey)
        zeroize(&mut oneTimeKey)
        mac.update(associatedData)
        mac.padToBlock()
        mac.update(ciphertext)
        mac.padToBlock()
        var lengths: [uint8; 16] = [0; 16]
        storeLe64(&mut lengths, 0, associatedData.len() as uint64)
        storeLe64(&mut lengths, 8, ciphertext.len() as uint64)
        mac.update(&lengths)
        mac.finalize()
    }
}

implement Aead for ChaCha20Poly1305 {
    const KEY_LENGTH: uint = 32
    const NONCE_LENGTH: uint = 12
    const TAG_LENGTH: uint = 16
    type Nonce = [uint8; 12]

    func fromKey(key: &SymmetricKey) raises Error -> ChaCha20Poly1305 {
        ChaCha20Poly1305.fromBytes(key.exposeSecret())?
    }

    func seal(&self, nonce: &[uint8; 12], plaintext: &[uint8], associatedData: &[uint8]) -> Vec<uint8> {
        ChaCha20Poly1305.seal(self, nonce, plaintext, associatedData)
    }

    func open(&self, nonce: &[uint8; 12], sealed: &[uint8], associatedData: &[uint8]) raises Error -> Vec<uint8> {
        ChaCha20Poly1305.open(self, nonce, sealed, associatedData)?
    }

    func sealInPlace(&self, nonce: &[uint8; 12], associatedData: &[uint8], buffer: &mut ByteBuffer) {
        ChaCha20Poly1305.sealInPlace(self, nonce, associatedData, buffer)
    }

    func openInPlace<a>(&self, nonce: &[uint8; 12], associatedData: &[uint8], buffer: &a mut [uint8]) raises Error -> &a mut [uint8] {
        ChaCha20Poly1305.openInPlace(self, nonce, associatedData, buffer)?
    }
}

implement Debug for ChaCha20Poly1305 {
    func fmt(&self, f: &mut Formatter) raises FmtError { f.writeStr("ChaCha20Poly1305(..)")? }
}

implement Drop for ChaCha20Poly1305 {
    func drop(&mut self) {
        zeroize(&mut self.key)
    }
}
