// Hazardous low-level primitives (`crypto/hazmat`).
//
// Nothing here provides authentication on its own. Use the AEADs in `crypto`
// unless a protocol specifically requires a raw building block (for example,
// QUIC header protection uses AES-ECB on a single sample block or ChaCha20
// with an explicit counter).

package hazmat

import {
    Aead, AesCore, ChaCha20 as RawChaCha20, Ghash as RawGhash, Poly1305 as RawPoly1305,
    Error, ErrorKind, Result, SymmetricKey, hChaCha20, zeroize, copyInto,
} from "crypto"
import { ByteBuffer } from "bytes"
import { Debug, Formatter, Result as FmtResult } from "fmt"

/// Raw AES-128 block encryption (one 16-byte block). For QUIC header
/// protection and custom constructions only — never use directly as ECB.
public struct Aes128 {
    core: AesCore
}

implement Aes128 {
    public const KEY_LENGTH: uint = 16
    public const BLOCK_LENGTH: uint = 16

    public func fromKey(key: &SymmetricKey) -> Result<Aes128> {
        Aes128.fromBytes(key.exposeSecret())
    }

    public func fromBytes(key: &[uint8]) -> Result<Aes128> {
        if key.len() != 16 {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/hazmat: AES-128 keys are 16 bytes"))
        }
        Ok(Aes128 { core: AesCore.new(key) })
    }

    /// Encrypts one 16-byte block in place.
    public func encryptBlock(&self, block: &mut [uint8; 16]) {
        self.core.encryptBlock(block)
    }

    /// Encrypts four consecutive 16-byte blocks in place.
    public func encrypt4Blocks(&self, blocks: &mut [uint8; 64]) {
        self.core.encrypt4(blocks)
    }
}

implement Debug for Aes128 {
    func fmt(&self, f: &mut Formatter) -> FmtResult { f.writeStr("hazmat.Aes128(..)") }
}

/// Raw AES-256 block encryption (one 16-byte block).
public struct Aes256 {
    core: AesCore
}

implement Aes256 {
    public const KEY_LENGTH: uint = 32
    public const BLOCK_LENGTH: uint = 16

    public func fromKey(key: &SymmetricKey) -> Result<Aes256> {
        Aes256.fromBytes(key.exposeSecret())
    }

    public func fromBytes(key: &[uint8]) -> Result<Aes256> {
        if key.len() != 32 {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/hazmat: AES-256 keys are 32 bytes"))
        }
        Ok(Aes256 { core: AesCore.new(key) })
    }

    /// Encrypts one 16-byte block in place.
    public func encryptBlock(&self, block: &mut [uint8; 16]) {
        self.core.encryptBlock(block)
    }

    /// Encrypts four consecutive 16-byte blocks in place.
    public func encrypt4Blocks(&self, blocks: &mut [uint8; 64]) {
        self.core.encrypt4(blocks)
    }
}

implement Debug for Aes256 {
    func fmt(&self, f: &mut Formatter) -> FmtResult { f.writeStr("hazmat.Aes256(..)") }
}

/// Raw ChaCha20 stream cipher (RFC 8439 section 2.4), unauthenticated.
public struct ChaCha20 {
    inner: RawChaCha20
    counter: uint32
    offset: uint
    block: [uint8; 64]
}

implement ChaCha20 {
    /// Keys ChaCha20 with a 32-byte key, 12-byte nonce and initial 32-bit
    /// block counter.
    public func new(key: &[uint8; 32], nonce: &[uint8; 12], counter: uint32) -> ChaCha20 {
        ChaCha20 {
            inner: RawChaCha20.new(key, nonce),
            counter,
            offset: 64,
            block: [0; 64],
        }
    }

    /// XORs `data` with the keystream, advancing the stream position.
    public func applyKeystream(&mut self, data: &mut [uint8]) {
        var i: uint = 0
        while i < data.len() {
            if self.offset == 64 {
                self.inner.block(self.counter, &mut self.block)
                self.counter = self.counter.wrappingAdd(1)
                self.offset = 0
            }
            data[i] ^= self.block[self.offset]
            self.offset += 1
            i += 1
        }
    }

    /// HChaCha20 subkey derivation (draft-irtf-cfrg-xchacha section 2.2).
    public func hchacha20(key: &[uint8; 32], nonce: &[uint8; 16]) -> [uint8; 32] {
        hChaCha20(key, nonce)
    }
}

implement Debug for ChaCha20 {
    func fmt(&self, f: &mut Formatter) -> FmtResult { f.writeStr("hazmat.ChaCha20(..)") }
}

implement Drop for ChaCha20 {
    func drop(&mut self) {
        zeroize(&mut self.block)
    }
}

/// Raw Poly1305 one-time authenticator (RFC 8439 section 2.5). Never reuse
/// a key across two messages.
public struct Poly1305 {
    inner: RawPoly1305
}

implement Poly1305 {
    public func new(key: &[uint8; 32]) -> Poly1305 {
        Poly1305 { inner: RawPoly1305.new(key) }
    }

    public func update(&mut self, data: &[uint8]) {
        self.inner.update(data)
    }

    public func padToBlock(&mut self) {
        self.inner.padToBlock()
    }

    public func finalize(self) -> [uint8; 16] {
        self.inner.finalize()
    }
}

implement Debug for Poly1305 {
    func fmt(&self, f: &mut Formatter) -> FmtResult { f.writeStr("hazmat.Poly1305(..)") }
}

/// Raw GHASH universal hash over GF(2^128) (NIST SP 800-38D section 6.4).
public struct Ghash {
    inner: RawGhash
}

implement Ghash {
    public func new(hashKey: &[uint8; 16]) -> Ghash {
        Ghash { inner: RawGhash.new(hashKey) }
    }

    public func update(&mut self, data: &[uint8]) {
        self.inner.update(data)
    }

    public func padToBlock(&mut self) {
        self.inner.padToBlock()
    }

    public func finalize(self) -> [uint8; 16] {
        self.inner.finalize()
    }
}

implement Debug for Ghash {
    func fmt(&self, f: &mut Formatter) -> FmtResult { f.writeStr("hazmat.Ghash(..)") }
}

/// Encrypts `buffer` in place using `aead` and returns the detached tag.
public func aeadSealDetached<A: Aead>(
    aead: &A,
    nonce: &A.Nonce,
    associatedData: &[uint8],
    buffer: &mut [uint8],
) -> Vec<uint8> {
    var tmp = ByteBuffer.withCapacity(buffer.len() + A.TAG_LENGTH)
    tmp.extendFromSlice(buffer)
    aead.sealInPlace(nonce, associatedData, &mut tmp)
    let split = buffer.len()
    let slice = tmp.asSlice()
    copyInto(buffer, &slice[0..split])
    var tag = Vec.withCapacity(A.TAG_LENGTH)
    tag.extendFromSlice(&slice[split..slice.len()])
    tag
}

/// Checks a detached `tag` and decrypts `buffer` in place. On failure
/// `buffer` is zeroed.
public func aeadOpenDetached<A: Aead>(
    aead: &A,
    nonce: &A.Nonce,
    associatedData: &[uint8],
    buffer: &mut [uint8],
    tag: &[uint8],
) -> Result<()> {
    if tag.len() != A.TAG_LENGTH {
        zeroize(buffer)
        return Err(Error.verificationFailed())
    }
    var combined: Vec<uint8> = Vec.withCapacity(buffer.len() + tag.len())
    combined.extendFromSlice(buffer)
    combined.extendFromSlice(tag)
    match aead.openInPlace(nonce, associatedData, combined.asMutSlice()) {
        Ok(pt) => {
            copyInto(buffer, pt)
            zeroize(combined.asMutSlice())
            Ok(())
        }
        Err(e) => {
            zeroize(buffer)
            zeroize(combined.asMutSlice())
            Err(e)
        }
    }
}
