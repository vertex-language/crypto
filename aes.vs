// AES encryption (FIPS 197), bitsliced and constant-time.
//
// After BearSSL's `aes_ct64`: four blocks are spread across eight 64-bit
// words, one bit of every byte per word, and the S-box is the 113-gate
// Boyar–Peralta circuit. No table is indexed by secret data, so timing and
// cache use don't depend on the key or the data. Only encryption exists:
// GCM runs AES forwards in counter mode, and `hazmat` exposes the block
// function for QUIC header protection.
//
// Hardware AES (ARMv8 `aese`, x86 AES-NI) comes when the compiler has
// target intrinsics; this stays as the fallback.

package crypto

/// The AES S-box as a circuit over eight bit planes: `q[7]` holds the low
/// bit of each byte, `q[0]` the high bit.
internal func sbox(q: &mut [uint64; 8]) {
    let x0 = q[7]
    let x1 = q[6]
    let x2 = q[5]
    let x3 = q[4]
    let x4 = q[3]
    let x5 = q[2]
    let x6 = q[1]
    let x7 = q[0]

    // Top linear transformation.
    let y14 = x3 ^ x5
    let y13 = x0 ^ x6
    let y9 = x0 ^ x3
    let y8 = x0 ^ x5
    let t0 = x1 ^ x2
    let y1 = t0 ^ x7
    let y4 = y1 ^ x3
    let y12 = y13 ^ y14
    let y2 = y1 ^ x0
    let y5 = y1 ^ x6
    let y3 = y5 ^ y8
    let t1 = x4 ^ y12
    let y15 = t1 ^ x5
    let y20 = t1 ^ x1
    let y6 = y15 ^ x7
    let y10 = y15 ^ t0
    let y11 = y20 ^ y9
    let y7 = x7 ^ y11
    let y17 = y10 ^ y11
    let y19 = y10 ^ y8
    let y16 = t0 ^ y11
    let y21 = y13 ^ y16
    let y18 = x0 ^ y16

    // Non-linear section: inversion in GF(2^8) through GF(2^4).
    let t2 = y12 & y15
    let t3 = y3 & y6
    let t4 = t3 ^ t2
    let t5 = y4 & x7
    let t6 = t5 ^ t2
    let t7 = y13 & y16
    let t8 = y5 & y1
    let t9 = t8 ^ t7
    let t10 = y2 & y7
    let t11 = t10 ^ t7
    let t12 = y9 & y11
    let t13 = y14 & y17
    let t14 = t13 ^ t12
    let t15 = y8 & y10
    let t16 = t15 ^ t12
    let t17 = t4 ^ t14
    let t18 = t6 ^ t16
    let t19 = t9 ^ t14
    let t20 = t11 ^ t16
    let t21 = t17 ^ y20
    let t22 = t18 ^ y19
    let t23 = t19 ^ y21
    let t24 = t20 ^ y18

    let t25 = t21 ^ t22
    let t26 = t21 & t23
    let t27 = t24 ^ t26
    let t28 = t25 & t27
    let t29 = t28 ^ t22
    let t30 = t23 ^ t24
    let t31 = t22 ^ t26
    let t32 = t31 & t30
    let t33 = t32 ^ t24
    let t34 = t23 ^ t33
    let t35 = t27 ^ t33
    let t36 = t24 & t35
    let t37 = t36 ^ t34
    let t38 = t27 ^ t36
    let t39 = t29 & t38
    let t40 = t25 ^ t39

    let t41 = t40 ^ t37
    let t42 = t29 ^ t33
    let t43 = t29 ^ t40
    let t44 = t33 ^ t37
    let t45 = t42 ^ t41
    let z0 = t44 & y15
    let z1 = t37 & y6
    let z2 = t33 & x7
    let z3 = t43 & y16
    let z4 = t40 & y1
    let z5 = t29 & y7
    let z6 = t42 & y11
    let z7 = t45 & y17
    let z8 = t41 & y10
    let z9 = t44 & y12
    let z10 = t37 & y3
    let z11 = t33 & y4
    let z12 = t43 & y13
    let z13 = t40 & y5
    let z14 = t29 & y2
    let z15 = t42 & y9
    let z16 = t45 & y14
    let z17 = t41 & y8

    // Bottom linear transformation.
    let t46 = z15 ^ z16
    let t47 = z10 ^ z11
    let t48 = z5 ^ z13
    let t49 = z9 ^ z10
    let t50 = z2 ^ z12
    let t51 = z2 ^ z5
    let t52 = z7 ^ z8
    let t53 = z0 ^ z3
    let t54 = z6 ^ z7
    let t55 = z16 ^ z17
    let t56 = z12 ^ t48
    let t57 = t50 ^ t53
    let t58 = z4 ^ t46
    let t59 = z3 ^ t54
    let t60 = t46 ^ t57
    let t61 = z14 ^ t57
    let t62 = t52 ^ t58
    let t63 = t49 ^ t58
    let t64 = z4 ^ t59
    let t65 = t61 ^ t62
    let t66 = z1 ^ t63
    let s0 = t59 ^ t63
    let s6 = t56 ^ !t62
    let s7 = t48 ^ !t60
    let t67 = t64 ^ t65
    let s3 = t53 ^ t66
    let s4 = t51 ^ t66
    let s5 = t47 ^ t65
    let s1 = t64 ^ !s3
    let s2 = t55 ^ !t67

    q[7] = s0
    q[6] = s1
    q[5] = s2
    q[4] = s3
    q[3] = s4
    q[2] = s5
    q[1] = s6
    q[0] = s7
}

func swapBits(q: &mut [uint64; 8], i: uint, j: uint, low: uint64, shift: uint32) {
    let high = !low
    let a = q[i]
    let b = q[j]
    q[i] = (a & low) | ((b & low) << shift)
    q[j] = ((a & high) >> shift) | (b & high)
}

/// Transposes between the byte layout and the bit-plane layout (its own
/// inverse).
internal func orthogonalize(q: &mut [uint64; 8]) {
    swapBits(q, 0, 1, 0x5555555555555555, 1)
    swapBits(q, 2, 3, 0x5555555555555555, 1)
    swapBits(q, 4, 5, 0x5555555555555555, 1)
    swapBits(q, 6, 7, 0x5555555555555555, 1)
    swapBits(q, 0, 2, 0x3333333333333333, 2)
    swapBits(q, 1, 3, 0x3333333333333333, 2)
    swapBits(q, 4, 6, 0x3333333333333333, 2)
    swapBits(q, 5, 7, 0x3333333333333333, 2)
    swapBits(q, 0, 4, 0x0f0f0f0f0f0f0f0f, 4)
    swapBits(q, 1, 5, 0x0f0f0f0f0f0f0f0f, 4)
    swapBits(q, 2, 6, 0x0f0f0f0f0f0f0f0f, 4)
    swapBits(q, 3, 7, 0x0f0f0f0f0f0f0f0f, 4)
}

func spread(x: uint32) -> uint64 {
    var v = x as uint64
    v |= v << 16
    v &= 0x0000ffff0000ffff
    v |= v << 8
    v &= 0x00ff00ff00ff00ff
    v
}

func gather(x: uint64) -> uint32 {
    var v = x & 0x00ff00ff00ff00ff
    v |= v >> 8
    v &= 0x0000ffff0000ffff
    (v as uint32) | ((v >> 16) as uint32)
}

/// Loads a 16-byte block (four little-endian words) into `q[slot]` and
/// `q[slot + 4]`.
func interleaveIn(q: &mut [uint64; 8], slot: uint, w0: uint32, w1: uint32, w2: uint32, w3: uint32) {
    q[slot] = spread(w0) | (spread(w2) << 8)
    q[slot + 4] = spread(w1) | (spread(w3) << 8)
}

/// The inverse of `interleaveIn`.
func interleaveOut(q: &[uint64; 8], slot: uint, out: &mut [uint8], at: uint) {
    let a = q[slot]
    let b = q[slot + 4]
    storeLe32(out, at, gather(a))
    storeLe32(out, at + 4, gather(b))
    storeLe32(out, at + 8, gather(a >> 8))
    storeLe32(out, at + 12, gather(b >> 8))
}

func shiftRows(q: &mut [uint64; 8]) {
    var i: uint = 0
    while i < 8 {
        let x = q[i]
        q[i] = (x & 0x000000000000ffff)
            | ((x & 0x00000000fff00000) >> 4)
            | ((x & 0x00000000000f0000) << 12)
            | ((x & 0x0000ff0000000000) >> 8)
            | ((x & 0x000000ff00000000) << 8)
            | ((x & 0xf000000000000000) >> 12)
            | ((x & 0x0fff000000000000) << 4)
        i += 1
    }
}

func mixColumns(q: &mut [uint64; 8]) {
    let q0 = q[0]
    let q1 = q[1]
    let q2 = q[2]
    let q3 = q[3]
    let q4 = q[4]
    let q5 = q[5]
    let q6 = q[6]
    let q7 = q[7]
    let r0 = q0.rotateRight(16)
    let r1 = q1.rotateRight(16)
    let r2 = q2.rotateRight(16)
    let r3 = q3.rotateRight(16)
    let r4 = q4.rotateRight(16)
    let r5 = q5.rotateRight(16)
    let r6 = q6.rotateRight(16)
    let r7 = q7.rotateRight(16)
    q[0] = q7 ^ r7 ^ r0 ^ (q0 ^ r0).rotateRight(32)
    q[1] = q0 ^ r0 ^ q7 ^ r7 ^ r1 ^ (q1 ^ r1).rotateRight(32)
    q[2] = q1 ^ r1 ^ r2 ^ (q2 ^ r2).rotateRight(32)
    q[3] = q2 ^ r2 ^ q7 ^ r7 ^ r3 ^ (q3 ^ r3).rotateRight(32)
    q[4] = q3 ^ r3 ^ q7 ^ r7 ^ r4 ^ (q4 ^ r4).rotateRight(32)
    q[5] = q4 ^ r4 ^ r5 ^ (q5 ^ r5).rotateRight(32)
    q[6] = q5 ^ r5 ^ r6 ^ (q6 ^ r6).rotateRight(32)
    q[7] = q6 ^ r6 ^ r7 ^ (q7 ^ r7).rotateRight(32)
}

/// SubBytes on one word, for the key schedule.
func subWord(x: uint32) -> uint32 {
    var q: [uint64; 8] = [0; 8]
    q[0] = x as uint64
    orthogonalize(&mut q)
    sbox(&mut q)
    orthogonalize(&mut q)
    q[0] as uint32
}

const ROUND_CONSTANTS_AES: [uint32; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]

/// FIPS 197 key expansion of a 16- or 32-byte key: `4 * (rounds + 1)`
/// little-endian words (the caller checks the length and zeroizes).
internal func expandKeyWords(key: &[uint8]) -> [uint32; 60] {
    let nk = key.len() / 4
    let rounds = nk + 6
    let words = 4 * (rounds + 1)
    var w: [uint32; 60] = [0; 60]
    var i: uint = 0
    while i < nk {
        w[i] = loadLe32(key, 4 * i)
        i += 1
    }
    var j: uint = 0
    var k: uint = 0
    var temp = w[nk - 1]
    while i < words {
        if j == 0 {
            temp = subWord(temp.rotateRight(8)) ^ ROUND_CONSTANTS_AES[k]
        } else if nk > 6 && j == 4 {
            temp = subWord(temp)
        }
        temp ^= w[i - nk]
        w[i] = temp
        j += 1
        if j == nk {
            j = 0
            k += 1
        }
        i += 1
    }
    w
}

/// The round keys of a 16- or 32-byte key as bytes, in the order AES applies
/// them (176 or 240 bytes used): the layout hardware AES instructions take.
internal func roundKeyBytes(key: &[uint8]) -> [uint8; 240] {
    var w = expandKeyWords(key)
    var out: [uint8; 240] = [0; 240]
    let words = 4 * (key.len() / 4 + 7)
    var i: uint = 0
    while i < words {
        storeLe32(&mut out, 4 * i, w[i])
        i += 1
    }
    zeroizeWords(&mut w)
    out
}

/// An expanded AES-128 or AES-256 key, in bit-plane form: eight words per
/// round key.
internal struct AesCore {
    roundKeys: [uint64; 120]
    rounds: uint
}

implement AesCore {
    /// Expands a 16- or 32-byte key (the caller checks the length).
    internal func new(key: &[uint8]) -> AesCore {
        let rounds = key.len() / 4 + 6
        var w = expandKeyWords(key)
        // Each round key, copied into all four block slots and transposed.
        var roundKeys: [uint64; 120] = [0; 120]
        var round: uint = 0
        while round <= rounds {
            var q: [uint64; 8] = [0; 8]
            let at = 4 * round
            interleaveIn(&mut q, 0, w[at], w[at + 1], w[at + 2], w[at + 3])
            q[1] = q[0]
            q[2] = q[0]
            q[3] = q[0]
            q[5] = q[4]
            q[6] = q[4]
            q[7] = q[4]
            orthogonalize(&mut q)
            var b: uint = 0
            while b < 8 {
                roundKeys[8 * round + b] = q[b]
                b += 1
            }
            zeroizeWords(&mut q)
            round += 1
        }
        zeroizeWords(&mut w)
        AesCore { roundKeys, rounds }
    }

    func addRoundKey(&self, q: &mut [uint64; 8], round: uint) {
        var b: uint = 0
        while b < 8 {
            q[b] ^= self.roundKeys[8 * round + b]
            b += 1
        }
    }

    /// Encrypts four consecutive 16-byte blocks of `blocks` in place.
    internal func encrypt4(&self, blocks: &mut [uint8; 64]) {
        var q: [uint64; 8] = [0; 8]
        var slot: uint = 0
        while slot < 4 {
            let at = 16 * slot
            interleaveIn(&mut q, slot, loadLe32(blocks, at), loadLe32(blocks, at + 4), loadLe32(blocks, at + 8), loadLe32(blocks, at + 12))
            slot += 1
        }
        orthogonalize(&mut q)
        self.addRoundKey(&mut q, 0)
        var round: uint = 1
        while round < self.rounds {
            sbox(&mut q)
            shiftRows(&mut q)
            mixColumns(&mut q)
            self.addRoundKey(&mut q, round)
            round += 1
        }
        sbox(&mut q)
        shiftRows(&mut q)
        self.addRoundKey(&mut q, self.rounds)
        orthogonalize(&mut q)
        slot = 0
        while slot < 4 {
            interleaveOut(&q, slot, blocks, 16 * slot)
            slot += 1
        }
        zeroizeWords(&mut q)
    }

    /// Encrypts one block in place.
    internal func encryptBlock(&self, block: &mut [uint8; 16]) {
        var four: [uint8; 64] = [0; 64]
        copyInto(&mut four, block)
        self.encrypt4(&mut four)
        copyInto(block, &four[0..16])
        zeroize(&mut four)
    }
}

implement Drop for AesCore {
    func drop(&mut self) {
        zeroizeWords(&mut self.roundKeys)
    }
}
