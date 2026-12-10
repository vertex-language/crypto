// scrypt key derivation (RFC 7914).

package password

import {
    Error, ErrorKind, Result, Sha256, SymmetricKey,
    copyInto, loadLe32, rotl32, storeLe32, zeroize, zeroizeWords,
} from "crypto"

/// scrypt parameters (`N = 2^logN`, block size `r`, parallelization `p`).
@derive(Clone, Copy, PartialEq, Eq, Debug)
public struct Scrypt {
    logN: uint8
    r: uint32
    p: uint32
}

func salsa20_8(b: &mut [uint32; 16]) {
    var x = *b
    var i = 0
    while i < 8 {
        x[4] ^= rotl32(x[0].wrappingAdd(x[12]), 7)
        x[8] ^= rotl32(x[4].wrappingAdd(x[0]), 9)
        x[12] ^= rotl32(x[8].wrappingAdd(x[4]), 13)
        x[0] ^= rotl32(x[12].wrappingAdd(x[8]), 18)

        x[9] ^= rotl32(x[5].wrappingAdd(x[1]), 7)
        x[13] ^= rotl32(x[9].wrappingAdd(x[5]), 9)
        x[1] ^= rotl32(x[13].wrappingAdd(x[9]), 13)
        x[5] ^= rotl32(x[1].wrappingAdd(x[13]), 18)

        x[14] ^= rotl32(x[10].wrappingAdd(x[6]), 7)
        x[2] ^= rotl32(x[14].wrappingAdd(x[10]), 9)
        x[6] ^= rotl32(x[2].wrappingAdd(x[14]), 13)
        x[10] ^= rotl32(x[6].wrappingAdd(x[2]), 18)

        x[3] ^= rotl32(x[15].wrappingAdd(x[11]), 7)
        x[7] ^= rotl32(x[3].wrappingAdd(x[15]), 9)
        x[11] ^= rotl32(x[7].wrappingAdd(x[3]), 13)
        x[15] ^= rotl32(x[11].wrappingAdd(x[7]), 18)

        x[1] ^= rotl32(x[0].wrappingAdd(x[3]), 7)
        x[2] ^= rotl32(x[1].wrappingAdd(x[0]), 9)
        x[3] ^= rotl32(x[2].wrappingAdd(x[1]), 13)
        x[0] ^= rotl32(x[3].wrappingAdd(x[2]), 18)

        x[6] ^= rotl32(x[5].wrappingAdd(x[4]), 7)
        x[7] ^= rotl32(x[6].wrappingAdd(x[5]), 9)
        x[4] ^= rotl32(x[7].wrappingAdd(x[6]), 13)
        x[5] ^= rotl32(x[4].wrappingAdd(x[7]), 18)

        x[11] ^= rotl32(x[10].wrappingAdd(x[9]), 7)
        x[8] ^= rotl32(x[11].wrappingAdd(x[10]), 9)
        x[9] ^= rotl32(x[8].wrappingAdd(x[11]), 13)
        x[10] ^= rotl32(x[9].wrappingAdd(x[8]), 18)

        x[12] ^= rotl32(x[15].wrappingAdd(x[14]), 7)
        x[13] ^= rotl32(x[12].wrappingAdd(x[15]), 9)
        x[14] ^= rotl32(x[13].wrappingAdd(x[12]), 13)
        x[15] ^= rotl32(x[14].wrappingAdd(x[13]), 18)
        i += 2
    }
    var k: uint = 0
    while k < 16 {
        b[k] = b[k].wrappingAdd(x[k])
        k += 1
    }
}

func blockMix(src: &[uint32], dst: &mut [uint32], r: uint) {
    let words = 32 * r
    var x: [uint32; 16] = [0; 16]
    var i: uint = 0
    while i < 16 {
        x[i] = src[words - 16 + i]
        i += 1
    }
    var block: uint = 0
    while block < 2 * r {
        let base = block * 16
        i = 0
        while i < 16 {
            x[i] ^= src[base + i]
            i += 1
        }
        salsa20_8(&mut x)
        let outBase = if (block & 1) == 0 {
            (block / 2) * 16
        } else {
            (r + block / 2) * 16
        }
        i = 0
        while i < 16 {
            dst[outBase + i] = x[i]
            i += 1
        }
        block += 1
    }
}

func roMix(bBytes: &mut [uint8], n: uint, r: uint) {
    let words = 32 * r
    var x: Vec<uint32> = vec[0; words]
    var y: Vec<uint32> = vec[0; words]
    var v: Vec<uint32> = vec[0; n * words]

    var i: uint = 0
    while i < words {
        x[i] = loadLe32(bBytes, 4 * i)
        i += 1
    }

    var step: uint = 0
    while step < n {
        let off = step * words
        i = 0
        while i < words {
            v[off + i] = x[i]
            i += 1
        }
        blockMix(x.asSlice(), y.asMutSlice(), r)
        i = 0
        while i < words {
            x[i] = y[i]
            i += 1
        }
        step += 1
    }

    let mask = n - 1
    step = 0
    while step < n {
        let j = (x[words - 16] as uint) & mask
        let off = j * words
        i = 0
        while i < words {
            x[i] ^= v[off + i]
            i += 1
        }
        blockMix(x.asSlice(), y.asMutSlice(), r)
        i = 0
        while i < words {
            x[i] = y[i]
            i += 1
        }
        step += 1
    }

    i = 0
    while i < words {
        storeLe32(bBytes, 4 * i, x[i])
        i += 1
    }
    zeroizeWords(x.asMutSlice())
    zeroizeWords(y.asMutSlice())
    zeroizeWords(v.asMutSlice())
}

implement Scrypt {
    /// Creates validated scrypt parameters (`N = 2^logN`, `1 <= logN <= 22`,
    /// `r >= 1`, `p >= 1`).
    public func new(logN: uint8, r: uint32, p: uint32) -> Result<Scrypt> {
        if logN < 1 || logN > 22 || r == 0 || p == 0 {
            return Err(Error.new(ErrorKind.InvalidKey, "crypto/password: invalid scrypt parameters"))
        }
        if (r as uint64) * (p as uint64) >= (1 as uint64) << 30 {
            return Err(Error.new(ErrorKind.InvalidKey, "crypto/password: scrypt r * p too large"))
        }
        Ok(Scrypt { logN, r, p })
    }

    /// Standard interactive parameters (`logN = 15`, `r = 8`, `p = 1`).
    public func standard() -> Scrypt {
        Scrypt { logN: 15, r: 8, p: 1 }
    }

    /// Derives `length` raw bytes.
    public func deriveRaw(&self, password: &[uint8], salt: &[uint8], length: uint) -> Result<Vec<uint8>> {
        if length == 0 {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/password: empty output length"))
        }
        let n = (1 as uint) << (self.logN as uint32)
        let r = self.r as uint
        let p = self.p as uint
        let blockBytes = 128 * r
        var b: Vec<uint8> = vec[0; p * blockBytes]
        Pbkdf2<Sha256>.deriveInto(password, salt, 1, b.asMutSlice())?

        var lane: uint = 0
        while lane < p {
            roMix(&mut b[lane * blockBytes..(lane + 1) * blockBytes], n, r)
            lane += 1
        }

        var out: Vec<uint8> = vec[0; length]
        Pbkdf2<Sha256>.deriveInto(password, b.asSlice(), 1, out.asMutSlice())?
        zeroize(b.asMutSlice())
        Ok(out)
    }

    /// Derives a `length`-byte `SymmetricKey`.
    public func deriveKey(&self, password: &[uint8], salt: &[uint8], length: uint) -> Result<SymmetricKey> {
        var raw = self.deriveRaw(password, salt, length)?
        let key = SymmetricKey.fromBytes(raw.asSlice())
        zeroize(raw.asMutSlice())
        key
    }
}
