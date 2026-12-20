// AES-256-GCM-SIV (RFC 8452): nonce-misuse-resistant authenticated encryption.
//
// Reuses the constant-time bitsliced `AesCore` and constant-time `Ghash`
// (via RFC 8452 Appendix A's byte-reversal + `mulX_GHASH` identity for
// POLYVAL). Reusing a nonce reveals only whether two messages are identical.

package crypto

import { ByteBuffer } from "bytes"
import { Debug, Formatter, Error as FmtError } from "fmt"
import { blackBox } from "hint"

func reverse16(src: &[uint8]) -> [uint8; 16] {
    var out: [uint8; 16] = [0; 16]
    var i: uint = 0
    while i < 16 {
        out[i] = src[15 - i]
        i += 1
    }
    out
}

/// Multiplies a 128-bit GHASH field element by x (RFC 8452 Appendix A).
func mulXGhash(v: &[uint8; 16]) -> [uint8; 16] {
    var out: [uint8; 16] = [0; 16]
    var carry: uint8 = 0
    var i: uint = 0
    while i < 16 {
        let nextCarry = v[i] & 1
        out[i] = (v[i] >> 1) | (carry << 7)
        carry = nextCarry
        i += 1
    }
    let mask = blackBox(0 as uint8).wrappingSub(carry)
    out[0] ^= 0xe1 & mask
    out
}

/// POLYVAL universal hash (RFC 8452 §3) implemented via constant-time `Ghash`.
struct Polyval {
    ghash: Ghash
}

implement Polyval {
    func new(h: &[uint8; 16]) -> Polyval {
        let hRev = reverse16(h)
        let hScaled = mulXGhash(&hRev)
        Polyval { ghash: Ghash.new(&hScaled) }
    }

    func updateBlock(&mut self, block: &[uint8; 16]) {
        let rev = reverse16(block)
        self.ghash.update(&rev)
    }

    /// Updates POLYVAL with `data`, zero-padding any trailing partial 16-byte block.
    func updatePadded(&mut self, data: &[uint8]) {
        var pos: uint = 0
        var block: [uint8; 16] = [0; 16]
        while pos + 16 <= data.len() {
            copyInto(&mut block, &data[pos..pos + 16])
            self.updateBlock(&block)
            pos += 16
        }
        if pos < data.len() {
            block = [0; 16]
            let rem = data.len() - pos
            copyInto(&mut block[0..rem], &data[pos..data.len()])
            self.updateBlock(&block)
        }
    }

    func finalize(self) -> [uint8; 16] {
        let g = self.ghash.finalize()
        reverse16(&g)
    }
}

/// AES-256-GCM-SIV (RFC 8452): a 32-byte key, 12-byte nonce, and 16-byte tag.
public struct Aes256GcmSiv {
    keyGenAes: AesCore
}

implement Aes256GcmSiv {
    public const KEY_LENGTH: uint = 32
    public const NONCE_LENGTH: uint = 12
    public const TAG_LENGTH: uint = 16

    public func fromKey(key: &SymmetricKey) raises Error -> Aes256GcmSiv {
        Aes256GcmSiv.fromBytes(key.exposeSecret())?
    }

    public func fromBytes(key: &[uint8]) raises Error -> Aes256GcmSiv {
        if key.len() != 32 {
            raise Error.new(ErrorKind.InvalidLength, "crypto: AES-256-GCM-SIV keys are 32 bytes")
        }
        Aes256GcmSiv { keyGenAes: AesCore.new(key) }
    }

    /// Derives `(msgAuthKey[16], msgEncKey[32])` per RFC 8452 §4.
    func deriveKeys(&self, nonce: &[uint8; 12]) -> ([uint8; 16], [uint8; 32]) {
        var blocks: [uint8; 64] = [0; 64]
        // Counters 0, 1, 2, 3 in little-endian followed by 12-byte nonce.
        var slot: uint = 0
        while slot < 4 {
            let off = slot * 16
            storeLe32(&mut blocks, off, slot as uint32)
            copyInto(&mut blocks[off + 4..off + 16], nonce)
            slot += 1
        }
        self.keyGenAes.encrypt4(&mut blocks)

        var authKey: [uint8; 16] = [0; 16]
        copyInto(&mut authKey[0..8], &blocks[0..8])
        copyInto(&mut authKey[8..16], &blocks[16..24])

        var encKey: [uint8; 32] = [0; 32]
        copyInto(&mut encKey[0..8], &blocks[32..40])
        copyInto(&mut encKey[8..16], &blocks[48..56])

        // Counters 4 and 5 for the second half of AES-256 encryption key.
        var blocks2: [uint8; 64] = [0; 64]
        storeLe32(&mut blocks2, 0, 4)
        copyInto(&mut blocks2[4..16], nonce)
        storeLe32(&mut blocks2, 16, 5)
        copyInto(&mut blocks2[20..32], nonce)
        self.keyGenAes.encrypt4(&mut blocks2)
        copyInto(&mut encKey[16..24], &blocks2[0..8])
        copyInto(&mut encKey[24..32], &blocks2[16..24])

        zeroize(&mut blocks)
        zeroize(&mut blocks2)
        (authKey, encKey)
    }

    func computeTag(encAes: &AesCore, authKey: &[uint8; 16], nonce: &[uint8; 12], aad: &[uint8], plaintext: &[uint8]) -> [uint8; 16] {
        var pv = Polyval.new(authKey)
        pv.updatePadded(aad)
        pv.updatePadded(plaintext)
        var lengths: [uint8; 16] = [0; 16]
        storeLe64(&mut lengths, 0, (aad.len() as uint64) << 3)
        storeLe64(&mut lengths, 8, (plaintext.len() as uint64) << 3)
        pv.updateBlock(&lengths)
        var s = pv.finalize()
        var i: uint = 0
        while i < 12 {
            s[i] ^= nonce[i]
            i += 1
        }
        s[15] &= 0x7f
        encAes.encryptBlock(&mut s)
        s
    }

    /// AES-CTR mode with little-endian 32-bit counter in bytes 0..4 and bit 31
    /// of byte 15 set (RFC 8452 §4).
    func ctrXor(encAes: &AesCore, tag: &[uint8; 16], data: &mut [uint8]) {
        var counterBlock = *tag
        counterBlock[15] |= 0x80
        var counter = loadLe32(&counterBlock, 0)
        var pos: uint = 0
        var blocks: [uint8; 64] = [0; 64]

        while pos + 64 <= data.len() {
            var slot: uint = 0
            while slot < 4 {
                let off = slot * 16
                copyInto(&mut blocks[off..off + 16], &counterBlock)
                storeLe32(&mut blocks, off, counter)
                counter = counter.wrappingAdd(1)
                slot += 1
            }
            encAes.encrypt4(&mut blocks)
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
                copyInto(&mut blocks[off..off + 16], &counterBlock)
                storeLe32(&mut blocks, off, counter)
                counter = counter.wrappingAdd(1)
                slot += 1
            }
            encAes.encrypt4(&mut blocks)
            var i: uint = 0
            while i < rem {
                data[pos + i] ^= blocks[i]
                i += 1
            }
        }
        zeroize(&mut blocks)
    }

    public func seal(&self, nonce: &[uint8; 12], plaintext: &[uint8], associatedData: &[uint8]) -> Vec<uint8> {
        let (var authKey, var encKey) = self.deriveKeys(nonce)
        let encAes = AesCore.new(&encKey)
        let tag = Aes256GcmSiv.computeTag(&encAes, &authKey, nonce, associatedData, plaintext)
        var out = Vec.withCapacity(plaintext.len() + 16)
        out.extendFromSlice(plaintext)
        Aes256GcmSiv.ctrXor(&encAes, &tag, out.asMutSlice())
        out.extendFromSlice(&tag)
        zeroize(&mut authKey)
        zeroize(&mut encKey)
        out
    }

    public func open(&self, nonce: &[uint8; 12], sealed: &[uint8], associatedData: &[uint8]) raises Error -> Vec<uint8> {
        if sealed.len() < 16 {
            raise Error.verificationFailed()
        }
        let split = sealed.len() - 16
        var tag: [uint8; 16] = [0; 16]
        copyInto(&mut tag, &sealed[split..sealed.len()])

        let (var authKey, var encKey) = self.deriveKeys(nonce)
        let encAes = AesCore.new(&encKey)
        var pt = sliceToVec(&sealed[0..split])
        Aes256GcmSiv.ctrXor(&encAes, &tag, pt.asMutSlice())
        let expected = Aes256GcmSiv.computeTag(&encAes, &authKey, nonce, associatedData, pt.asSlice())
        zeroize(&mut authKey)
        zeroize(&mut encKey)

        if constantTimeEquals(&expected, &tag) {
            pt
        } else {
            zeroize(pt.asMutSlice())
            raise Error.verificationFailed()
        }
    }

    public func sealInPlace(&self, nonce: &[uint8; 12], associatedData: &[uint8], buffer: &mut ByteBuffer) {
        let (var authKey, var encKey) = self.deriveKeys(nonce)
        let encAes = AesCore.new(&encKey)
        let tag = Aes256GcmSiv.computeTag(&encAes, &authKey, nonce, associatedData, buffer.asSlice())
        Aes256GcmSiv.ctrXor(&encAes, &tag, buffer.asMutSlice())
        buffer.extendFromSlice(&tag)
        zeroize(&mut authKey)
        zeroize(&mut encKey)
    }

    public func openInPlace<a>(&self, nonce: &[uint8; 12], associatedData: &[uint8], buffer: &a mut [uint8]) raises Error -> &a mut [uint8] {
        if buffer.len() < 16 {
            zeroize(buffer)
            raise Error.verificationFailed()
        }
        let split = buffer.len() - 16
        var tag: [uint8; 16] = [0; 16]
        copyInto(&mut tag, &buffer[split..buffer.len()])

        let (var authKey, var encKey) = self.deriveKeys(nonce)
        let encAes = AesCore.new(&encKey)
        Aes256GcmSiv.ctrXor(&encAes, &tag, &mut buffer[0..split])
        let expected = Aes256GcmSiv.computeTag(&encAes, &authKey, nonce, associatedData, &buffer[0..split])
        zeroize(&mut authKey)
        zeroize(&mut encKey)

        if constantTimeEquals(&expected, &tag) {
            &mut buffer[0..split]
        } else {
            zeroize(buffer)
            raise Error.verificationFailed()
        }
    }
}

implement Aead for Aes256GcmSiv {
    const KEY_LENGTH: uint = 32
    const NONCE_LENGTH: uint = 12
    const TAG_LENGTH: uint = 16
    type Nonce = [uint8; 12]

    func fromKey(key: &SymmetricKey) raises Error -> Aes256GcmSiv {
        Aes256GcmSiv.fromBytes(key.exposeSecret())?
    }

    func seal(&self, nonce: &[uint8; 12], plaintext: &[uint8], associatedData: &[uint8]) -> Vec<uint8> {
        Aes256GcmSiv.seal(self, nonce, plaintext, associatedData)
    }

    func open(&self, nonce: &[uint8; 12], sealed: &[uint8], associatedData: &[uint8]) raises Error -> Vec<uint8> {
        Aes256GcmSiv.open(self, nonce, sealed, associatedData)?
    }

    func sealInPlace(&self, nonce: &[uint8; 12], associatedData: &[uint8], buffer: &mut ByteBuffer) {
        Aes256GcmSiv.sealInPlace(self, nonce, associatedData, buffer)
    }

    func openInPlace<a>(&self, nonce: &[uint8; 12], associatedData: &[uint8], buffer: &a mut [uint8]) raises Error -> &a mut [uint8] {
        Aes256GcmSiv.openInPlace(self, nonce, associatedData, buffer)?
    }
}

implement Debug for Aes256GcmSiv {
    func fmt(&self, f: &mut Formatter) raises FmtError { f.writeStr("Aes256GcmSiv(..)")? }
}
