// AES-GCM (NIST SP 800-38D): `Aes128Gcm` and `Aes256Gcm`.
//
// Both wrap the constant-time bitsliced AES and GHASH primitives. Nonces
// are fixed at 96 bits (12 bytes) and tags at 128 bits (16 bytes), matching
// RFC 5116 and TLS 1.3.

package crypto

import { ByteBuffer } from "bytes"
import { Debug, Formatter, Error as FmtError } from "fmt"

/// Shared AES-GCM core parameterized only by the expanded key.
struct AesGcmCore {
    aes: AesCore
    hashKey: [uint8; 16]
    /// The AES/PMULL instruction path, where the CPU has it.
    hw: Option<HwAesGcm>
}

implement AesGcmCore {
    func new(key: &[uint8]) -> AesGcmCore {
        let aes = AesCore.new(key)
        var hashKey: [uint8; 16] = [0; 16]
        aes.encryptBlock(&mut hashKey)
        AesGcmCore { aes, hashKey, hw: HwAesGcm.new(key) }
    }

    /// XORs `data` with AES-CTR starting at 32-bit big-endian counter `2`
    /// (`inc32(J0)`), encrypting four blocks per bitsliced call.
    func ctr(&self, nonce: &[uint8; 12], data: &mut [uint8]) {
        // NIST SP 800-38D: at most 2^32 - 2 blocks (~64 GiB) per (key, nonce).
        assert((data.len() as uint64) <= (((1 as uint64) << 36) - 32),
            "AES-GCM: message too long for one nonce")
        if let Some(hw) = &self.hw {
            hw.ctr(nonce, data)
            return
        }
        var counter: uint32 = 2
        var pos: uint = 0
        var blocks: [uint8; 64] = [0; 64]

        while pos + 64 <= data.len() {
            var slot: uint = 0
            while slot < 4 {
                let off = slot * 16
                copyInto(&mut blocks[off..off + 12], nonce)
                storeBe32(&mut blocks, off + 12, counter)
                counter = counter.wrappingAdd(1)
                slot += 1
            }
            self.aes.encrypt4(&mut blocks)
            var i: uint = 0
            while i < 64 {
                data[pos + i] ^= blocks[i]
                i += 1
            }
            pos += 64
        }

        if pos < data.len() {
            let rem = data.len() - pos
            let numBlocks = (rem + 15) / 16
            var slot: uint = 0
            while slot < numBlocks {
                let off = slot * 16
                copyInto(&mut blocks[off..off + 12], nonce)
                storeBe32(&mut blocks, off + 12, counter)
                counter = counter.wrappingAdd(1)
                slot += 1
            }
            self.aes.encrypt4(&mut blocks)
            var i: uint = 0
            while i < rem {
                data[pos + i] ^= blocks[i]
                i += 1
            }
        }
        zeroize(&mut blocks)
    }

    /// Computes the 16-byte GCM authentication tag over `associatedData` and
    /// `ciphertext`.
    func tag(&self, nonce: &[uint8; 12], associatedData: &[uint8], ciphertext: &[uint8]) -> [uint8; 16] {
        if let Some(hw) = &self.hw {
            return hw.tag(nonce, associatedData, ciphertext)
        }
        var gh = Ghash.new(&self.hashKey)
        gh.update(associatedData)
        gh.padToBlock()
        gh.update(ciphertext)
        gh.padToBlock()
        var lengths: [uint8; 16] = [0; 16]
        storeBe64(&mut lengths, 0, (associatedData.len() as uint64) << 3)
        storeBe64(&mut lengths, 8, (ciphertext.len() as uint64) << 3)
        gh.update(&lengths)
        var s = gh.finalize()

        // J0 = nonce || 0x00000001; T = AES_K(J0) ^ S.
        var j0: [uint8; 16] = [0; 16]
        copyInto(&mut j0[0..12], nonce)
        j0[15] = 1
        self.aes.encryptBlock(&mut j0)
        var i: uint = 0
        while i < 16 {
            s[i] ^= j0[i]
            i += 1
        }
        zeroize(&mut j0)
        s
    }

    func seal(&self, nonce: &[uint8; 12], plaintext: &[uint8], associatedData: &[uint8]) -> Vec<uint8> {
        var out = Vec.withCapacity(plaintext.len() + 16)
        out.extendFromSlice(plaintext)
        self.ctr(nonce, out.asMutSlice())
        let t = self.tag(nonce, associatedData, out.asSlice())
        out.extendFromSlice(&t)
        out
    }

    func open(&self, nonce: &[uint8; 12], sealed: &[uint8], associatedData: &[uint8]) raises Error -> Vec<uint8> {
        if sealed.len() < 16 {
            raise Error.verificationFailed()
        }
        let split = sealed.len() - 16
        let expected = self.tag(nonce, associatedData, &sealed[0..split])
        if !constantTimeEquals(&expected, &sealed[split..sealed.len()]) {
            raise Error.verificationFailed()
        }
        var out = sliceToVec(&sealed[0..split])
        self.ctr(nonce, out.asMutSlice())
        out
    }

    func sealInPlace(&self, nonce: &[uint8; 12], associatedData: &[uint8], buffer: &mut ByteBuffer) {
        self.ctr(nonce, buffer.asMutSlice())
        let t = self.tag(nonce, associatedData, buffer.asSlice())
        buffer.extendFromSlice(&t)
    }

    func sealInPlaceDetached(&self, nonce: &[uint8; 12], associatedData: &[uint8], buffer: &mut [uint8]) -> [uint8; 16] {
        self.ctr(nonce, buffer)
        self.tag(nonce, associatedData, buffer)
    }

    func openInPlace<a>(&self, nonce: &[uint8; 12], associatedData: &[uint8], buffer: &a mut [uint8]) raises Error -> &a mut [uint8] {
        if buffer.len() < 16 {
            zeroize(buffer)
            raise Error.verificationFailed()
        }
        let split = buffer.len() - 16
        let expected = self.tag(nonce, associatedData, &buffer[0..split])
        if !constantTimeEquals(&expected, &buffer[split..buffer.len()]) {
            zeroize(buffer)
            raise Error.verificationFailed()
        }
        let plaintext = &mut buffer[0..split]
        self.ctr(nonce, plaintext)
        plaintext
    }
}

implement Drop for AesGcmCore {
    func drop(&mut self) {
        zeroize(&mut self.hashKey)
    }
}

/// AES-128-GCM: a 16-byte key, a 12-byte nonce and a 16-byte tag.
/// TLS 1.3's mandatory cipher suite (`TLS_AES_128_GCM_SHA256`).
public struct Aes128Gcm {
    core: AesGcmCore
}

implement Aes128Gcm {
    public const KEY_LENGTH: uint = 16
    public const NONCE_LENGTH: uint = 12
    public const TAG_LENGTH: uint = 16

    /// Keys the AEAD. The key must be 16 bytes.
    public func fromKey(key: &SymmetricKey) raises Error -> Aes128Gcm {
        Aes128Gcm.fromBytes(key.exposeSecret())?
    }

    /// Keys the AEAD from raw bytes.
    public func fromBytes(key: &[uint8]) raises Error -> Aes128Gcm {
        if key.len() != 16 {
            raise Error.new(ErrorKind.InvalidLength, "crypto: AES-128-GCM keys are 16 bytes")
        }
        Aes128Gcm { core: AesGcmCore.new(key) }
    }

    public func seal(&self, nonce: &[uint8; 12], plaintext: &[uint8], associatedData: &[uint8]) -> Vec<uint8> {
        self.core.seal(nonce, plaintext, associatedData)
    }

    public func open(&self, nonce: &[uint8; 12], sealed: &[uint8], associatedData: &[uint8]) raises Error -> Vec<uint8> {
        self.core.open(nonce, sealed, associatedData)?
    }

    public func sealInPlace(&self, nonce: &[uint8; 12], associatedData: &[uint8], buffer: &mut ByteBuffer) {
        self.core.sealInPlace(nonce, associatedData, buffer)
    }

    public func openInPlace<a>(&self, nonce: &[uint8; 12], associatedData: &[uint8], buffer: &a mut [uint8]) raises Error -> &a mut [uint8] {
        self.core.openInPlace(nonce, associatedData, buffer)?
    }

    /// Encrypts `buffer` in place and returns the 16-byte tag, for callers
    /// that place it themselves.
    public func sealInPlaceDetached(&self, nonce: &[uint8; 12], associatedData: &[uint8], buffer: &mut [uint8]) -> [uint8; 16] {
        self.core.sealInPlaceDetached(nonce, associatedData, buffer)
    }
}

implement Aead for Aes128Gcm {
    const KEY_LENGTH: uint = 16
    const NONCE_LENGTH: uint = 12
    const TAG_LENGTH: uint = 16
    type Nonce = [uint8; 12]

    func fromKey(key: &SymmetricKey) raises Error -> Aes128Gcm {
        Aes128Gcm.fromBytes(key.exposeSecret())?
    }

    func seal(&self, nonce: &[uint8; 12], plaintext: &[uint8], associatedData: &[uint8]) -> Vec<uint8> {
        self.core.seal(nonce, plaintext, associatedData)
    }

    func open(&self, nonce: &[uint8; 12], sealed: &[uint8], associatedData: &[uint8]) raises Error -> Vec<uint8> {
        self.core.open(nonce, sealed, associatedData)?
    }

    func sealInPlace(&self, nonce: &[uint8; 12], associatedData: &[uint8], buffer: &mut ByteBuffer) {
        self.core.sealInPlace(nonce, associatedData, buffer)
    }

    func openInPlace<a>(&self, nonce: &[uint8; 12], associatedData: &[uint8], buffer: &a mut [uint8]) raises Error -> &a mut [uint8] {
        self.core.openInPlace(nonce, associatedData, buffer)?
    }
}

implement Debug for Aes128Gcm {
    func fmt(&self, f: &mut Formatter) raises FmtError { f.writeStr("Aes128Gcm(..)")? }
}

/// AES-256-GCM: a 32-byte key, a 12-byte nonce and a 16-byte tag.
/// TLS 1.3's `TLS_AES_256_GCM_SHA384`.
public struct Aes256Gcm {
    core: AesGcmCore
}

implement Aes256Gcm {
    public const KEY_LENGTH: uint = 32
    public const NONCE_LENGTH: uint = 12
    public const TAG_LENGTH: uint = 16

    /// Keys the AEAD. The key must be 32 bytes.
    public func fromKey(key: &SymmetricKey) raises Error -> Aes256Gcm {
        Aes256Gcm.fromBytes(key.exposeSecret())?
    }

    /// Keys the AEAD from raw bytes.
    public func fromBytes(key: &[uint8]) raises Error -> Aes256Gcm {
        if key.len() != 32 {
            raise Error.new(ErrorKind.InvalidLength, "crypto: AES-256-GCM keys are 32 bytes")
        }
        Aes256Gcm { core: AesGcmCore.new(key) }
    }

    public func seal(&self, nonce: &[uint8; 12], plaintext: &[uint8], associatedData: &[uint8]) -> Vec<uint8> {
        self.core.seal(nonce, plaintext, associatedData)
    }

    public func open(&self, nonce: &[uint8; 12], sealed: &[uint8], associatedData: &[uint8]) raises Error -> Vec<uint8> {
        self.core.open(nonce, sealed, associatedData)?
    }

    public func sealInPlace(&self, nonce: &[uint8; 12], associatedData: &[uint8], buffer: &mut ByteBuffer) {
        self.core.sealInPlace(nonce, associatedData, buffer)
    }

    public func openInPlace<a>(&self, nonce: &[uint8; 12], associatedData: &[uint8], buffer: &a mut [uint8]) raises Error -> &a mut [uint8] {
        self.core.openInPlace(nonce, associatedData, buffer)?
    }

    /// Encrypts `buffer` in place and returns the 16-byte tag, for callers
    /// that place it themselves.
    public func sealInPlaceDetached(&self, nonce: &[uint8; 12], associatedData: &[uint8], buffer: &mut [uint8]) -> [uint8; 16] {
        self.core.sealInPlaceDetached(nonce, associatedData, buffer)
    }
}

implement Aead for Aes256Gcm {
    const KEY_LENGTH: uint = 32
    const NONCE_LENGTH: uint = 12
    const TAG_LENGTH: uint = 16
    type Nonce = [uint8; 12]

    func fromKey(key: &SymmetricKey) raises Error -> Aes256Gcm {
        Aes256Gcm.fromBytes(key.exposeSecret())?
    }

    func seal(&self, nonce: &[uint8; 12], plaintext: &[uint8], associatedData: &[uint8]) -> Vec<uint8> {
        self.core.seal(nonce, plaintext, associatedData)
    }

    func open(&self, nonce: &[uint8; 12], sealed: &[uint8], associatedData: &[uint8]) raises Error -> Vec<uint8> {
        self.core.open(nonce, sealed, associatedData)?
    }

    func sealInPlace(&self, nonce: &[uint8; 12], associatedData: &[uint8], buffer: &mut ByteBuffer) {
        self.core.sealInPlace(nonce, associatedData, buffer)
    }

    func openInPlace<a>(&self, nonce: &[uint8; 12], associatedData: &[uint8], buffer: &a mut [uint8]) raises Error -> &a mut [uint8] {
        self.core.openInPlace(nonce, associatedData, buffer)?
    }
}

implement Debug for Aes256Gcm {
    func fmt(&self, f: &mut Formatter) raises FmtError { f.writeStr("Aes256Gcm(..)")? }
}
