// Argon2id password hashing (RFC 9106) and internal BLAKE2b (RFC 7693).

package password

import base64 from "encoding/base64"
import random from "random"
import {
    Error, ErrorKind, Result, SymmetricKey,
    copyInto, loadLe64, rotr64, storeLe32, storeLe64, zeroize, zeroizeWords,
} from "crypto"

// ============================================================================
// Internal BLAKE2b (RFC 7693, variable digest length 1..=64) for Argon2
// ============================================================================

const B2B_IV: [uint64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
]

const B2B_SIGMA: [[uint; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
]

func b2bG(v: &mut [uint64; 16], a: uint, b: uint, c: uint, d: uint, x: uint64, y: uint64) {
    v[a] = v[a].wrappingAdd(v[b]).wrappingAdd(x)
    v[d] = rotr64(v[d] ^ v[a], 32)
    v[c] = v[c].wrappingAdd(v[d])
    v[b] = rotr64(v[b] ^ v[c], 24)
    v[a] = v[a].wrappingAdd(v[b]).wrappingAdd(y)
    v[d] = rotr64(v[d] ^ v[a], 16)
    v[c] = v[c].wrappingAdd(v[d])
    v[b] = rotr64(v[b] ^ v[c], 63)
}

func b2bCompress(h: &mut [uint64; 8], block: &[uint8; 128], t: uint64, last: bool) {
    var m: [uint64; 16] = [0; 16]
    var i: uint = 0
    while i < 16 {
        m[i] = loadLe64(block, 8 * i)
        i += 1
    }
    var v: [uint64; 16] = [
        h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7],
        B2B_IV[0], B2B_IV[1], B2B_IV[2], B2B_IV[3],
        B2B_IV[4] ^ t, B2B_IV[5],
        if last { !B2B_IV[6] } else { B2B_IV[6] },
        B2B_IV[7],
    ]
    var r: uint = 0
    while r < 12 {
        let s = &B2B_SIGMA[r % 10]
        b2bG(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]])
        b2bG(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]])
        b2bG(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]])
        b2bG(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]])
        b2bG(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]])
        b2bG(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]])
        b2bG(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]])
        b2bG(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]])
        r += 1
    }
    i = 0
    while i < 8 {
        h[i] ^= v[i] ^ v[i + 8]
        i += 1
    }
}

func blake2b(data: &[uint8], outLen: uint) -> Vec<uint8> {
    var h = B2B_IV
    h[0] ^= 0x01010000 ^ (outLen as uint64)
    var pos: uint = 0
    var block: [uint8; 128] = [0; 128]
    while pos + 128 < data.len() {
        copyInto(&mut block, &data[pos..pos + 128])
        pos += 128
        b2bCompress(&mut h, &block, pos as uint64, false)
    }
    block = [0; 128]
    let rem = data.len() - pos
    if rem > 0 {
        copyInto(&mut block[0..rem], &data[pos..data.len()])
    }
    b2bCompress(&mut h, &block, data.len() as uint64, true)
    var full: [uint8; 64] = [0; 64]
    var i: uint = 0
    while i < 8 {
        storeLe64(&mut full, 8 * i, h[i])
        i += 1
    }
    var out = Vec.withCapacity(outLen)
    out.extendFromSlice(&full[0..outLen])
    zeroize(&mut block)
    zeroize(&mut full)
    out
}

/// RFC 9106 section 3.3: variable-length hash H'(X, tau).
func argon2HPrime(input: &[uint8], tau: uint) -> Vec<uint8> {
    var pre = Vec.withCapacity(4 + input.len())
    var lenBuf: [uint8; 4] = [0; 4]
    storeLe32(&mut lenBuf, 0, tau as uint32)
    pre.extendFromSlice(&lenBuf)
    pre.extendFromSlice(input)

    if tau <= 64 {
        return blake2b(pre.asSlice(), tau)
    }
    var out = Vec.withCapacity(tau)
    var v = blake2b(pre.asSlice(), 64)
    out.extendFromSlice(&v[0..32])
    var rem = tau - 32
    while rem > 64 {
        v = blake2b(v.asSlice(), 64)
        out.extendFromSlice(&v[0..32])
        rem -= 32
    }
    let last = blake2b(v.asSlice(), rem)
    out.extendFromSlice(last.asSlice())
    out
}

// ============================================================================
// Argon2id (RFC 9106)
// ============================================================================

const ARGON2_VERSION: uint32 = 0x13
const ARGON2_TYPE_ID: uint32 = 2
const SYNC_POINTS: uint = 4
const BLOCK_WORDS: uint = 128

func fBlaMka(x: uint64, y: uint64) -> uint64 {
    let m = ((x & 0xffffffff) * (y & 0xffffffff)) << 1
    x.wrappingAdd(y).wrappingAdd(m)
}

func argon2G(b: &mut [uint64; 128], a: uint, bb: uint, c: uint, d: uint) {
    b[a] = fBlaMka(b[a], b[bb])
    b[d] = rotr64(b[d] ^ b[a], 32)
    b[c] = fBlaMka(b[c], b[d])
    b[bb] = rotr64(b[bb] ^ b[c], 24)
    b[a] = fBlaMka(b[a], b[bb])
    b[d] = rotr64(b[d] ^ b[a], 16)
    b[c] = fBlaMka(b[c], b[d])
    b[bb] = rotr64(b[bb] ^ b[c], 63)
}

func permuteP(v: &mut [uint64; 128], i0: uint, i1: uint, i2: uint, i3: uint,
              i4: uint, i5: uint, i6: uint, i7: uint,
              i8: uint, i9: uint, i10: uint, i11: uint,
              i12: uint, i13: uint, i14: uint, i15: uint) {
    argon2G(v, i0, i4, i8, i12)
    argon2G(v, i1, i5, i9, i13)
    argon2G(v, i2, i6, i10, i14)
    argon2G(v, i3, i7, i11, i15)
    argon2G(v, i0, i5, i10, i15)
    argon2G(v, i1, i6, i11, i12)
    argon2G(v, i2, i7, i8, i13)
    argon2G(v, i3, i4, i9, i14)
}

func compressBlock(x: &[uint64; 128], y: &[uint64; 128]) -> [uint64; 128] {
    var r: [uint64; 128] = [0; 128]
    var i: uint = 0
    while i < 128 {
        r[i] = x[i] ^ y[i]
        i += 1
    }
    var z = r
    // Rowwise P (8 groups of 16 consecutive words)
    var row: uint = 0
    while row < 8 {
        let o = row * 16
        permuteP(&mut z, o, o+1, o+2, o+3, o+4, o+5, o+6, o+7,
                 o+8, o+9, o+10, o+11, o+12, o+13, o+14, o+15)
        row += 1
    }
    // Columnwise P (8 groups of 16 strided words: pairs (2c, 2c+1) across 8 rows)
    var col: uint = 0
    while col < 8 {
        let c = col * 2
        permuteP(&mut z, c, c+1, c+16, c+17, c+32, c+33, c+48, c+49,
                 c+64, c+65, c+80, c+81, c+96, c+97, c+112, c+113)
        col += 1
    }
    i = 0
    while i < 128 {
        z[i] ^= r[i]
        i += 1
    }
    z
}

func indexAlpha(
    pass: uint,
    slice: uint,
    index: uint,
    sameLane: bool,
    segmentLength: uint,
    laneLength: uint,
    j1: uint32,
) -> uint {
    let refAreaSize: uint = if pass == 0 {
        if slice == 0 {
            index - 1
        } else if sameLane {
            slice * segmentLength + index - 1
        } else {
            slice * segmentLength - if index == 0 { 1 } else { 0 }
        }
    } else {
        if sameLane {
            laneLength - segmentLength + index - 1
        } else {
            laneLength - segmentLength - if index == 0 { 1 } else { 0 }
        }
    }
    let j1u = j1 as uint64
    var relPos = (j1u * j1u) >> 32
    relPos = (refAreaSize as uint64) - 1 - (((refAreaSize as uint64) * relPos) >> 32)
    let startPos: uint = if pass != 0 && slice != SYNC_POINTS - 1 {
        (slice + 1) * segmentLength
    } else {
        0
    }
    (startPos + (relPos as uint)) % laneLength
}

func pushLe32(v: &mut Vec<uint8>, x: uint32) {
    var b: [uint8; 4] = [0; 4]
    storeLe32(&mut b, 0, x)
    v.extendFromSlice(&b)
}

/// Argon2id configuration (RFC 9106). Defaults to OWASP's recommended
/// parameters: 19 MiB memory (`19456` KiB), 2 iterations, parallelism 1,
/// 32-byte tag.
@derive(Clone, Copy, PartialEq, Eq, Debug)
public struct Argon2id {
    memoryKiB: uint32
    iterations: uint32
    parallelism: uint32
    outputLength: uint
}

/// OWASP recommended minimums for Argon2id.
internal const OWASP_MEMORY_KIB: uint32 = 19456
internal const OWASP_ITERATIONS: uint32 = 2
internal const OWASP_PARALLELISM: uint32 = 1

implement Argon2id {
    /// OWASP recommended defaults (19 MiB, 2 iterations, 1 lane, 32-byte output).
    public func owasp() -> Argon2id {
        Argon2id {
            memoryKiB: OWASP_MEMORY_KIB,
            iterations: OWASP_ITERATIONS,
            parallelism: OWASP_PARALLELISM,
            outputLength: 32,
        }
    }

    public func withMemory(var self, memoryKiB: uint32) -> Argon2id {
        self.memoryKiB = memoryKiB
        self
    }

    public func withIterations(var self, iterations: uint32) -> Argon2id {
        self.iterations = iterations
        self
    }

    public func withParallelism(var self, parallelism: uint32) -> Argon2id {
        self.parallelism = parallelism
        self
    }

    public func withOutputLength(var self, outputLength: uint) -> Argon2id {
        self.outputLength = outputLength
        self
    }

    /// Computes raw Argon2id output bytes for `password` and `salt`.
    public func deriveRaw(&self, password: &[uint8], salt: &[uint8]) -> Result<Vec<uint8>> {
        if self.parallelism == 0 || self.iterations == 0 || self.outputLength < 4 {
            return Err(Error.new(ErrorKind.InvalidKey, "crypto/password: invalid Argon2id parameters"))
        }
        let minMem = 8 * self.parallelism
        if self.memoryKiB < minMem {
            return Err(Error.new(ErrorKind.InvalidKey, "crypto/password: Argon2id memory too small"))
        }
        if salt.len() < 8 {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/password: Argon2id salt must be >= 8 bytes"))
        }

        let lanes = self.parallelism as uint
        let passes = self.iterations as uint
        let mPrime = ((self.memoryKiB as uint) / (4 * lanes)) * (4 * lanes)
        let laneLength = mPrime / lanes
        let segmentLength = laneLength / SYNC_POINTS

        // H0 = BLAKE2b-64(p || tagLen || m || t || v || y || len(P) || P || len(S) || S || 0 || 0)
        var h0Input = Vec.withCapacity(44 + password.len() + salt.len())
        pushLe32(&mut h0Input, self.parallelism)
        pushLe32(&mut h0Input, self.outputLength as uint32)
        pushLe32(&mut h0Input, self.memoryKiB)
        pushLe32(&mut h0Input, self.iterations)
        pushLe32(&mut h0Input, ARGON2_VERSION)
        pushLe32(&mut h0Input, ARGON2_TYPE_ID)
        pushLe32(&mut h0Input, password.len() as uint32)
        h0Input.extendFromSlice(password)
        pushLe32(&mut h0Input, salt.len() as uint32)
        h0Input.extendFromSlice(salt)
        pushLe32(&mut h0Input, 0) // secret length
        pushLe32(&mut h0Input, 0) // associated data length
        let h0 = blake2b(h0Input.asSlice(), 64)
        zeroize(h0Input.asMutSlice())

        // Allocate memory matrix: mPrime blocks of 128 uint64 words.
        var mem: Vec<[uint64; 128]> = vec[[0; 128]; mPrime]

        // Initialize first two blocks of each lane: B[i][0] and B[i][1].
        var lane: uint = 0
        while lane < lanes {
            var blockIdx: uint = 0
            while blockIdx < 2 {
                var seed = Vec.withCapacity(72)
                seed.extendFromSlice(h0.asSlice())
                pushLe32(&mut seed, blockIdx as uint32)
                pushLe32(&mut seed, lane as uint32)
                let blockBytes = argon2HPrime(seed.asSlice(), 1024)
                var w: uint = 0
                while w < BLOCK_WORDS {
                    mem[lane * laneLength + blockIdx][w] = loadLe64(blockBytes.asSlice(), 8 * w)
                    w += 1
                }
                blockIdx += 1
            }
            lane += 1
        }

        let zeroBlock: [uint64; 128] = [0; 128]
        var pass: uint = 0
        while pass < passes {
            var slice: uint = 0
            while slice < SYNC_POINTS {
                let dataIndependent = (pass == 0) && (slice < 2)
                lane = 0
                while lane < lanes {
                    var addrInput: [uint64; 128] = [0; 128]
                    var addresses: [uint64; 128] = [0; 128]
                    if dataIndependent {
                        addrInput[0] = pass as uint64
                        addrInput[1] = lane as uint64
                        addrInput[2] = slice as uint64
                        addrInput[3] = mPrime as uint64
                        addrInput[4] = passes as uint64
                        addrInput[5] = ARGON2_TYPE_ID as uint64
                    }
                    let startIdx: uint = if pass == 0 && slice == 0 { 2 } else { 0 }
                    var index = startIdx
                    while index < segmentLength {
                        let curOffset = slice * segmentLength + index
                        let prevOffset = if curOffset == 0 { laneLength - 1 } else { curOffset - 1 }

                        var pseudoRand: uint64 = 0
                        if dataIndependent {
                            if (index % BLOCK_WORDS) == 0 || (pass == 0 && slice == 0 && index == 2) {
                                addrInput[6] += 1
                                let tmp = compressBlock(&zeroBlock, &addrInput)
                                addresses = compressBlock(&zeroBlock, &tmp)
                            }
                            pseudoRand = addresses[index % BLOCK_WORDS]
                        } else {
                            pseudoRand = mem[lane * laneLength + prevOffset][0]
                        }

                        let j1 = (pseudoRand & 0xffffffff) as uint32
                        let j2 = (pseudoRand >> 32) as uint32
                        let refLane: uint = if pass == 0 && slice == 0 {
                            lane
                        } else {
                            (j2 as uint) % lanes
                        }
                        let refIndex = indexAlpha(
                            pass, slice, index, refLane == lane, segmentLength, laneLength, j1,
                        )
                        let prevBlock = mem[lane * laneLength + prevOffset]
                        let refBlock = mem[refLane * laneLength + refIndex]
                        let nextBlock = compressBlock(&prevBlock, &refBlock)
                        let dstIdx = lane * laneLength + curOffset
                        if pass == 0 {
                            mem[dstIdx] = nextBlock
                        } else {
                            var w: uint = 0
                            while w < BLOCK_WORDS {
                                mem[dstIdx][w] ^= nextBlock[w]
                                w += 1
                            }
                        }
                        index += 1
                    }
                    lane += 1
                }
                slice += 1
            }
            pass += 1
        }

        // Final block C = XOR of last block of each lane.
        var cBlock = mem[laneLength - 1]
        lane = 1
        while lane < lanes {
            let last = &mem[lane * laneLength + laneLength - 1]
            var w: uint = 0
            while w < BLOCK_WORDS {
                cBlock[w] ^= last[w]
                w += 1
            }
            lane += 1
        }

        var cBytes: [uint8; 1024] = [0; 1024]
        var w: uint = 0
        while w < BLOCK_WORDS {
            storeLe64(&mut cBytes, 8 * w, cBlock[w])
            w += 1
        }
        let out = argon2HPrime(&cBytes, self.outputLength)

        // Zero memory matrix.
        var bi: uint = 0
        while bi < mem.len() {
            zeroizeWords(&mut mem[bi])
            bi += 1
        }
        zeroize(&mut cBytes)
        Ok(out)
    }

    /// Derives a `SymmetricKey` using these Argon2id parameters.
    public func deriveKey(&self, password: &[uint8], salt: &[uint8]) -> Result<SymmetricKey> {
        var raw = self.deriveRaw(password, salt)?
        let key = SymmetricKey.fromBytes(raw.asSlice())
        zeroize(raw.asMutSlice())
        key
    }

    /// Hashes `password` with a fresh 16-byte OS random salt and formats as a
    /// PHC string (`$argon2id$v=19$m=...,t=...,p=...$<salt>$<hash>`).
    public func hashBlocking(&self, password: &[uint8]) -> Result<string> {
        var salt: [uint8; 16] = [0; 16]
        random.fill(&mut salt)
        let tag = self.deriveRaw(password, &salt)?
        let saltB64 = base64.encodeNoPad(&salt)
        let tagB64 = base64.encodeNoPad(tag.asSlice())
        Ok(format("$argon2id$v=19$m={},t={},p={}${}${}",
            self.memoryKiB, self.iterations, self.parallelism, saltB64, tagB64))
    }
}
