// Field arithmetic modulo 2^255 - 19 and the X25519 Montgomery ladder.
//
// Ported from Go's `crypto/internal/fips140/edwards25519/field`: five 51-bit
// limbs in `uint64`, 128-bit products via `uint128`, constant-time selects
// and swaps. Shared internally by `crypto/x25519` and `crypto/ed25519`.

package crypto

import { blackBox } from "hint"

const MASK51: uint64 = 0x7ffffffffffff

/// An element of GF(2^255 - 19) in five 51-bit limbs.
@derive(Clone, Copy)
internal struct Fe25519 {
    l0: uint64
    l1: uint64
    l2: uint64
    l3: uint64
    l4: uint64
}

func mask64(cond: uint64) -> uint64 {
    blackBox(0 as uint64).wrappingSub(cond)
}

func mul19(v: uint64) -> uint64 {
    v.wrappingMul(19)
}

implement Fe25519 {
    internal func zero() -> Fe25519 {
        Fe25519 { l0: 0, l1: 0, l2: 0, l3: 0, l4: 0 }
    }

    internal func one() -> Fe25519 {
        Fe25519 { l0: 1, l1: 0, l2: 0, l3: 0, l4: 0 }
    }

    internal func fromLimbs(l0: uint64, l1: uint64, l2: uint64, l3: uint64, l4: uint64) -> Fe25519 {
        Fe25519 { l0, l1, l2, l3, l4 }
    }

    /// Loads a 32-byte little-endian encoding (top bit masked off, per
    /// RFC 7748 and Go's `edwards25519/field`).
    internal func fromBytes(x: &[uint8]) -> Fe25519 {
        let l0 = loadLe64(x, 0) & MASK51
        let l1 = (loadLe64(x, 6) >> 3) & MASK51
        let l2 = (loadLe64(x, 12) >> 6) & MASK51
        let l3 = (loadLe64(x, 19) >> 1) & MASK51
        let l4 = (loadLe64(x, 24) >> 12) & MASK51
        Fe25519 { l0, l1, l2, l3, l4 }
    }

    func carryPropagate(&mut self) {
        let c0 = self.l0 >> 51
        let c1 = self.l1 >> 51
        let c2 = self.l2 >> 51
        let c3 = self.l3 >> 51
        let c4 = self.l4 >> 51

        self.l0 = (self.l0 & MASK51) + mul19(c4)
        self.l1 = (self.l1 & MASK51) + c0
        self.l2 = (self.l2 & MASK51) + c1
        self.l3 = (self.l3 & MASK51) + c2
        self.l4 = (self.l4 & MASK51) + c3
    }

    func reduce(&mut self) {
        self.carryPropagate()
        var c = (self.l0 + 19) >> 51
        c = (self.l1 + c) >> 51
        c = (self.l2 + c) >> 51
        c = (self.l3 + c) >> 51
        c = (self.l4 + c) >> 51

        self.l0 += 19 * c
        self.l1 += self.l0 >> 51
        self.l0 &= MASK51
        self.l2 += self.l1 >> 51
        self.l1 &= MASK51
        self.l3 += self.l2 >> 51
        self.l2 &= MASK51
        self.l4 += self.l3 >> 51
        self.l3 &= MASK51
        self.l4 &= MASK51
    }

    /// Canonical 32-byte little-endian encoding.
    internal func toBytes(&self) -> [uint8; 32] {
        var t = *self
        t.reduce()
        let u0 = (t.l1 << 51) | t.l0
        let u1 = (t.l2 << 38) | (t.l1 >> 13)
        let u2 = (t.l3 << 25) | (t.l2 >> 26)
        let u3 = (t.l4 << 12) | (t.l3 >> 39)
        var out: [uint8; 32] = [0; 32]
        storeLe64(&mut out, 0, u0)
        storeLe64(&mut out, 8, u1)
        storeLe64(&mut out, 16, u2)
        storeLe64(&mut out, 24, u3)
        out
    }

    internal func add(&self, b: &Fe25519) -> Fe25519 {
        var v = Fe25519 {
            l0: self.l0 + b.l0,
            l1: self.l1 + b.l1,
            l2: self.l2 + b.l2,
            l3: self.l3 + b.l3,
            l4: self.l4 + b.l4,
        }
        v.carryPropagate()
        v
    }

    internal func sub(&self, b: &Fe25519) -> Fe25519 {
        var v = Fe25519 {
            l0: (self.l0 + 0xfffffffffffda) - b.l0,
            l1: (self.l1 + 0xffffffffffffe) - b.l1,
            l2: (self.l2 + 0xffffffffffffe) - b.l2,
            l3: (self.l3 + 0xffffffffffffe) - b.l3,
            l4: (self.l4 + 0xffffffffffffe) - b.l4,
        }
        v.carryPropagate()
        v
    }

    internal func neg(&self) -> Fe25519 {
        Fe25519.zero().sub(self)
    }

    internal func mul(&self, b: &Fe25519) -> Fe25519 {
        let a0 = self.l0 as uint128
        let a1 = self.l1 as uint128
        let a2 = self.l2 as uint128
        let a3 = self.l3 as uint128
        let a4 = self.l4 as uint128
        let b0 = b.l0 as uint128
        let b1 = b.l1 as uint128
        let b2 = b.l2 as uint128
        let b3 = b.l3 as uint128
        let b4 = b.l4 as uint128

        let a1_19 = (self.l1 * 19) as uint128
        let a2_19 = (self.l2 * 19) as uint128
        let a3_19 = (self.l3 * 19) as uint128
        let a4_19 = (self.l4 * 19) as uint128

        let r0 = a0 * b0 + a1_19 * b4 + a2_19 * b3 + a3_19 * b2 + a4_19 * b1
        let r1 = a0 * b1 + a1 * b0 + a2_19 * b4 + a3_19 * b3 + a4_19 * b2
        let r2 = a0 * b2 + a1 * b1 + a2 * b0 + a3_19 * b4 + a4_19 * b3
        let r3 = a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0 + a4_19 * b4
        let r4 = a0 * b4 + a1 * b3 + a2 * b2 + a3 * b1 + a4 * b0

        let c0 = (r0 >> 51) as uint64
        let c1 = (r1 >> 51) as uint64
        let c2 = (r2 >> 51) as uint64
        let c3 = (r3 >> 51) as uint64
        let c4 = (r4 >> 51) as uint64

        let rr0 = ((r0 as uint64) & MASK51) + mul19(c4)
        let rr1 = ((r1 as uint64) & MASK51) + c0
        let rr2 = ((r2 as uint64) & MASK51) + c1
        let rr3 = ((r3 as uint64) & MASK51) + c2
        let rr4 = ((r4 as uint64) & MASK51) + c3

        Fe25519 {
            l0: (rr0 & MASK51) + mul19(rr4 >> 51),
            l1: (rr1 & MASK51) + (rr0 >> 51),
            l2: (rr2 & MASK51) + (rr1 >> 51),
            l3: (rr3 & MASK51) + (rr2 >> 51),
            l4: (rr4 & MASK51) + (rr3 >> 51),
        }
    }

    internal func square(&self) -> Fe25519 {
        let l0 = self.l0 as uint128
        let l1 = self.l1 as uint128
        let l2 = self.l2 as uint128
        let l3 = self.l3 as uint128
        let l4 = self.l4 as uint128

        let l0_2 = (self.l0 * 2) as uint128
        let l1_2 = (self.l1 * 2) as uint128
        let l1_38 = (self.l1 * 38) as uint128
        let l2_38 = (self.l2 * 38) as uint128
        let l3_38 = (self.l3 * 38) as uint128
        let l3_19 = (self.l3 * 19) as uint128
        let l4_19 = (self.l4 * 19) as uint128

        let r0 = l0 * l0 + l1_38 * l4 + l2_38 * l3
        let r1 = l0_2 * l1 + l2_38 * l4 + l3_19 * l3
        let r2 = l0_2 * l2 + l1 * l1 + l3_38 * l4
        let r3 = l0_2 * l3 + l1_2 * l2 + l4_19 * l4
        let r4 = l0_2 * l4 + l1_2 * l3 + l2 * l2

        let c0 = (r0 >> 51) as uint64
        let c1 = (r1 >> 51) as uint64
        let c2 = (r2 >> 51) as uint64
        let c3 = (r3 >> 51) as uint64
        let c4 = (r4 >> 51) as uint64

        let rr0 = ((r0 as uint64) & MASK51) + mul19(c4)
        let rr1 = ((r1 as uint64) & MASK51) + c0
        let rr2 = ((r2 as uint64) & MASK51) + c1
        let rr3 = ((r3 as uint64) & MASK51) + c2
        let rr4 = ((r4 as uint64) & MASK51) + c3

        Fe25519 {
            l0: (rr0 & MASK51) + mul19(rr4 >> 51),
            l1: (rr1 & MASK51) + (rr0 >> 51),
            l2: (rr2 & MASK51) + (rr1 >> 51),
            l3: (rr3 & MASK51) + (rr2 >> 51),
            l4: (rr4 & MASK51) + (rr3 >> 51),
        }
    }

    internal func squareN(&self, n: uint) -> Fe25519 {
        var v = *self
        var i: uint = 0
        while i < n {
            v = v.square()
            i += 1
        }
        v
    }

    /// Multiplies by a small `uint32` constant (e.g. 121666 for X25519).
    internal func mul32(&self, y: uint32) -> Fe25519 {
        let yy = y as uint128
        let p0 = (self.l0 as uint128) * yy
        let p1 = (self.l1 as uint128) * yy
        let p2 = (self.l2 as uint128) * yy
        let p3 = (self.l3 as uint128) * yy
        let p4 = (self.l4 as uint128) * yy
        Fe25519 {
            l0: ((p0 as uint64) & MASK51) + 19 * ((p4 >> 51) as uint64),
            l1: ((p1 as uint64) & MASK51) + ((p0 >> 51) as uint64),
            l2: ((p2 as uint64) & MASK51) + ((p1 >> 51) as uint64),
            l3: ((p3 as uint64) & MASK51) + ((p2 >> 51) as uint64),
            l4: ((p4 as uint64) & MASK51) + ((p3 >> 51) as uint64),
        }
    }

    /// `self^(p - 2) mod p` (0 maps to 0).
    internal func invert(&self) -> Fe25519 {
        let t1 = self.square()
        let t = t1.square().square()
        let t2 = t.mul(self)
        let z11 = t2.mul(&t1)
        let t0 = z11.square().mul(&t2)
        let t2b = t0.squareN(5).mul(&t0)
        let t0b = t2b.squareN(5).mul(&t0)
        let t1b = t0b.squareN(15).mul(&t0b)
        let t0c = t1b.squareN(30).mul(&t1b)
        let t1c = t0c.squareN(60).mul(&t0c)
        let tc = t1c.squareN(120).mul(&t1c)
        let td = tc.squareN(10).mul(&t2b)
        td.squareN(5).mul(&z11)
    }

    /// `self^((p - 5) / 8) = self^(2^252 - 3)`.
    internal func pow22523(&self) -> Fe25519 {
        let t0 = self.square()
        let t1 = self.mul(&t0)
        let t0b = t1.square().square()
        let t0c = t1.mul(&t0b)
        let t0d = t0c.square().mul(self)

        let t1b = t0d.squareN(5).mul(&t0d)
        let t2 = t1b.squareN(5).mul(&t0d)
        let t2b = t2.squareN(15).mul(&t2)
        let t0e = t2b.squareN(30).mul(&t2b)
        let t2c = t0e.squareN(60).mul(&t0e)
        let t0f = t2c.squareN(120).mul(&t2c)
        let t0g = t0f.squareN(10).mul(&t1b)
        t0g.squareN(2).mul(self)
    }

    /// Returns `a` if `cond == 1`, `b` if `cond == 0`.
    internal func select(a: &Fe25519, b: &Fe25519, cond: uint64) -> Fe25519 {
        let m = mask64(cond)
        let nm = !m
        Fe25519 {
            l0: (m & a.l0) | (nm & b.l0),
            l1: (m & a.l1) | (nm & b.l1),
            l2: (m & a.l2) | (nm & b.l2),
            l3: (m & a.l3) | (nm & b.l3),
            l4: (m & a.l4) | (nm & b.l4),
        }
    }

    /// Conditionally swaps `self` and `other` when `cond == 1`.
    internal func swap(&mut self, other: &mut Fe25519, cond: uint64) {
        let m = mask64(cond)
        let t0 = m & (self.l0 ^ other.l0); self.l0 ^= t0; other.l0 ^= t0
        let t1 = m & (self.l1 ^ other.l1); self.l1 ^= t1; other.l1 ^= t1
        let t2 = m & (self.l2 ^ other.l2); self.l2 ^= t2; other.l2 ^= t2
        let t3 = m & (self.l3 ^ other.l3); self.l3 ^= t3; other.l3 ^= t3
        let t4 = m & (self.l4 ^ other.l4); self.l4 ^= t4; other.l4 ^= t4
    }

    /// Constant-time equality: 1 if equal, 0 otherwise.
    internal func ctEq(&self, other: &Fe25519) -> uint64 {
        let a = self.toBytes()
        let b = other.toBytes()
        if constantTimeEquals(&a, &b) { 1 } else { 0 }
    }

    /// 1 if the canonical encoding is odd ("negative"), 0 otherwise.
    internal func isNegative(&self) -> uint64 {
        (self.toBytes()[0] & 1) as uint64
    }

    /// Non-negative canonical value `|self|`.
    internal func abs(&self) -> Fe25519 {
        let neg = self.neg()
        Fe25519.select(&neg, self, self.isNegative())
    }

    /// Non-negative square root of `u / v`, plus 1 if `u / v` is square else 0.
    internal func sqrtRatio(u: &Fe25519, v: &Fe25519) -> (Fe25519, uint64) {
        let sqrtM1 = Fe25519.fromLimbs(
            1718705420411056, 234908883556509, 2233514472574048,
            2117202627021982, 765476049583133,
        )
        let v2 = v.square()
        let v3 = v2.mul(v)
        let uv3 = u.mul(&v3)
        let v4 = v2.square()
        let uv7 = uv3.mul(&v4)
        let r0 = uv3.mul(&uv7.pow22523())

        let check = v.mul(&r0.square())
        let uNeg = u.neg()
        let correctSign = check.ctEq(u)
        let flippedSign = check.ctEq(&uNeg)
        let flippedSignI = check.ctEq(&uNeg.mul(&sqrtM1))

        let rPrime = r0.mul(&sqrtM1)
        let r = Fe25519.select(&rPrime, &r0, flippedSign | flippedSignI)
        (r.abs(), correctSign | flippedSign)
    }
}

/// X25519 scalar multiplication (RFC 7748 section 5), constant-time
/// Montgomery ladder. Clamps a copy of `scalar` before use.
internal func x25519ScalarMult(scalar: &[uint8; 32], uBytes: &[uint8; 32]) -> [uint8; 32] {
    if x25519AsmAvailable() {
        return x25519ScalarMult64(scalar, uBytes)
    }
    x25519ScalarMultSoft(scalar, uBytes)
}

/// The portable `x25519ScalarMult`.
internal func x25519ScalarMultSoft(scalar: &[uint8; 32], uBytes: &[uint8; 32]) -> [uint8; 32] {
    var k = *scalar
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64

    let x1 = Fe25519.fromBytes(uBytes)
    var x2 = Fe25519.one()
    var z2 = Fe25519.zero()
    var x3 = x1
    var z3 = Fe25519.one()
    var swap: uint64 = 0

    var t: int32 = 254
    while t >= 0 {
        let kt = ((k[(t >> 3) as uint] >> ((t & 7) as uint32)) & 1) as uint64
        swap ^= kt
        x2.swap(&mut x3, swap)
        z2.swap(&mut z3, swap)
        swap = kt

        let a = x2.add(&z2)
        let aa = a.square()
        let b = x2.sub(&z2)
        let bb = b.square()
        let e = aa.sub(&bb)
        let c = x3.add(&z3)
        let d = x3.sub(&z3)
        let da = d.mul(&a)
        let cb = c.mul(&b)

        x3 = da.add(&cb).square()
        z3 = x1.mul(&da.sub(&cb).square())
        x2 = aa.mul(&bb)
        z2 = e.mul(&aa.add(&e.mul32(121665)))

        t -= 1
    }

    x2.swap(&mut x3, swap)
    z2.swap(&mut z3, swap)
    zeroize(&mut k)

    x2.mul(&z2.invert()).toBytes()
}

// ---------------------------------------------------------------------------
// AArch64: the field in four 64-bit limbs, kept below 2^256 and reduced with
// 2^256 = 38 (mod p). The ladder step, multiplication and repeated squaring
// are straight-line assembly: no secret-dependent branches or addresses.
// ---------------------------------------------------------------------------

/// One Montgomery-ladder step over `state` (x1, x2, z2, x3, z3, scratch,
/// then the constants 38 and 121665), after swapping (x2, z2) with
/// (x3, z3) when `swap` is 1.
@cfg(target_arch = "aarch64")
func x25519StepAsm(state: *mut uint64, swap: uint64) {
    unsafe {
        asm(
            "ldr x27, [x0, #480]",
            "sub x7, xzr, x1",
            "ldp x3, x4, [x0, #32]",
            "ldp x8, x9, [x0, #96]",
            "eor x28, x3, x8",
            "and x28, x28, x7",
            "eor x3, x3, x28",
            "eor x8, x8, x28",
            "eor x28, x4, x9",
            "and x28, x28, x7",
            "eor x4, x4, x28",
            "eor x9, x9, x28",
            "stp x3, x4, [x0, #32]",
            "stp x8, x9, [x0, #96]",
            "ldp x3, x4, [x0, #48]",
            "ldp x8, x9, [x0, #112]",
            "eor x28, x3, x8",
            "and x28, x28, x7",
            "eor x3, x3, x28",
            "eor x8, x8, x28",
            "eor x28, x4, x9",
            "and x28, x28, x7",
            "eor x4, x4, x28",
            "eor x9, x9, x28",
            "stp x3, x4, [x0, #48]",
            "stp x8, x9, [x0, #112]",
            "ldp x3, x4, [x0, #64]",
            "ldp x8, x9, [x0, #128]",
            "eor x28, x3, x8",
            "and x28, x28, x7",
            "eor x3, x3, x28",
            "eor x8, x8, x28",
            "eor x28, x4, x9",
            "and x28, x28, x7",
            "eor x4, x4, x28",
            "eor x9, x9, x28",
            "stp x3, x4, [x0, #64]",
            "stp x8, x9, [x0, #128]",
            "ldp x3, x4, [x0, #80]",
            "ldp x8, x9, [x0, #144]",
            "eor x28, x3, x8",
            "and x28, x28, x7",
            "eor x3, x3, x28",
            "eor x8, x8, x28",
            "eor x28, x4, x9",
            "and x28, x28, x7",
            "eor x4, x4, x28",
            "eor x9, x9, x28",
            "stp x3, x4, [x0, #80]",
            "stp x8, x9, [x0, #144]",
            "ldp x3, x4, [x0, #32]",
            "ldp x5, x6, [x0, #48]",
            "ldp x8, x9, [x0, #64]",
            "ldp x10, x11, [x0, #80]",
            "adds x3, x3, x8",
            "adcs x4, x4, x9",
            "adcs x5, x5, x10",
            "adcs x6, x6, x11",
            "csel x28, x27, xzr, cs",
            "adds x3, x3, x28",
            "adcs x4, x4, xzr",
            "adcs x5, x5, xzr",
            "adcs x6, x6, xzr",
            "csel x28, x27, xzr, cs",
            "add x3, x3, x28",
            "stp x3, x4, [x0, #160]",
            "stp x5, x6, [x0, #176]",
            "ldp x3, x4, [x0, #160]",
            "ldp x5, x6, [x0, #176]",
            "ldr x7, [x0, #160]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "orr x19, xzr, x8",
            "adds x20, x9, x12",
            "adcs x21, x10, x13",
            "adcs x22, x11, x14",
            "adc x23, x15, xzr",
            "ldr x7, [x0, #168]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x20, x20, x8",
            "adcs x21, x21, x9",
            "adcs x22, x22, x10",
            "adcs x23, x23, x11",
            "adc x24, xzr, xzr",
            "adds x21, x21, x12",
            "adcs x22, x22, x13",
            "adcs x23, x23, x14",
            "adc x24, x24, x15",
            "ldr x7, [x0, #176]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x21, x21, x8",
            "adcs x22, x22, x9",
            "adcs x23, x23, x10",
            "adcs x24, x24, x11",
            "adc x25, xzr, xzr",
            "adds x22, x22, x12",
            "adcs x23, x23, x13",
            "adcs x24, x24, x14",
            "adc x25, x25, x15",
            "ldr x7, [x0, #184]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x22, x22, x8",
            "adcs x23, x23, x9",
            "adcs x24, x24, x10",
            "adcs x25, x25, x11",
            "adc x26, xzr, xzr",
            "adds x23, x23, x12",
            "adcs x24, x24, x13",
            "adcs x25, x25, x14",
            "adc x26, x26, x15",
            "mul x8, x23, x27",
            "umulh x12, x23, x27",
            "mul x9, x24, x27",
            "umulh x13, x24, x27",
            "mul x10, x25, x27",
            "umulh x14, x25, x27",
            "mul x11, x26, x27",
            "umulh x15, x26, x27",
            "adds x19, x19, x8",
            "adcs x20, x20, x9",
            "adcs x21, x21, x10",
            "adcs x22, x22, x11",
            "adc x28, xzr, xzr",
            "adds x20, x20, x12",
            "adcs x21, x21, x13",
            "adcs x22, x22, x14",
            "adc x28, x28, x15",
            "mul x28, x28, x27",
            "adds x19, x19, x28",
            "adcs x20, x20, xzr",
            "adcs x21, x21, xzr",
            "adcs x22, x22, xzr",
            "csel x28, x27, xzr, cs",
            "add x19, x19, x28",
            "stp x19, x20, [x0, #192]",
            "stp x21, x22, [x0, #208]",
            "ldp x3, x4, [x0, #32]",
            "ldp x5, x6, [x0, #48]",
            "ldp x8, x9, [x0, #64]",
            "ldp x10, x11, [x0, #80]",
            "subs x3, x3, x8",
            "sbcs x4, x4, x9",
            "sbcs x5, x5, x10",
            "sbcs x6, x6, x11",
            "csel x28, xzr, x27, cs",
            "subs x3, x3, x28",
            "sbcs x4, x4, xzr",
            "sbcs x5, x5, xzr",
            "sbcs x6, x6, xzr",
            "csel x28, xzr, x27, cs",
            "sub x3, x3, x28",
            "stp x3, x4, [x0, #224]",
            "stp x5, x6, [x0, #240]",
            "ldp x3, x4, [x0, #224]",
            "ldp x5, x6, [x0, #240]",
            "ldr x7, [x0, #224]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "orr x19, xzr, x8",
            "adds x20, x9, x12",
            "adcs x21, x10, x13",
            "adcs x22, x11, x14",
            "adc x23, x15, xzr",
            "ldr x7, [x0, #232]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x20, x20, x8",
            "adcs x21, x21, x9",
            "adcs x22, x22, x10",
            "adcs x23, x23, x11",
            "adc x24, xzr, xzr",
            "adds x21, x21, x12",
            "adcs x22, x22, x13",
            "adcs x23, x23, x14",
            "adc x24, x24, x15",
            "ldr x7, [x0, #240]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x21, x21, x8",
            "adcs x22, x22, x9",
            "adcs x23, x23, x10",
            "adcs x24, x24, x11",
            "adc x25, xzr, xzr",
            "adds x22, x22, x12",
            "adcs x23, x23, x13",
            "adcs x24, x24, x14",
            "adc x25, x25, x15",
            "ldr x7, [x0, #248]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x22, x22, x8",
            "adcs x23, x23, x9",
            "adcs x24, x24, x10",
            "adcs x25, x25, x11",
            "adc x26, xzr, xzr",
            "adds x23, x23, x12",
            "adcs x24, x24, x13",
            "adcs x25, x25, x14",
            "adc x26, x26, x15",
            "mul x8, x23, x27",
            "umulh x12, x23, x27",
            "mul x9, x24, x27",
            "umulh x13, x24, x27",
            "mul x10, x25, x27",
            "umulh x14, x25, x27",
            "mul x11, x26, x27",
            "umulh x15, x26, x27",
            "adds x19, x19, x8",
            "adcs x20, x20, x9",
            "adcs x21, x21, x10",
            "adcs x22, x22, x11",
            "adc x28, xzr, xzr",
            "adds x20, x20, x12",
            "adcs x21, x21, x13",
            "adcs x22, x22, x14",
            "adc x28, x28, x15",
            "mul x28, x28, x27",
            "adds x19, x19, x28",
            "adcs x20, x20, xzr",
            "adcs x21, x21, xzr",
            "adcs x22, x22, xzr",
            "csel x28, x27, xzr, cs",
            "add x19, x19, x28",
            "stp x19, x20, [x0, #256]",
            "stp x21, x22, [x0, #272]",
            "ldp x3, x4, [x0, #192]",
            "ldp x5, x6, [x0, #208]",
            "ldp x8, x9, [x0, #256]",
            "ldp x10, x11, [x0, #272]",
            "subs x3, x3, x8",
            "sbcs x4, x4, x9",
            "sbcs x5, x5, x10",
            "sbcs x6, x6, x11",
            "csel x28, xzr, x27, cs",
            "subs x3, x3, x28",
            "sbcs x4, x4, xzr",
            "sbcs x5, x5, xzr",
            "sbcs x6, x6, xzr",
            "csel x28, xzr, x27, cs",
            "sub x3, x3, x28",
            "stp x3, x4, [x0, #288]",
            "stp x5, x6, [x0, #304]",
            "ldp x3, x4, [x0, #96]",
            "ldp x5, x6, [x0, #112]",
            "ldp x8, x9, [x0, #128]",
            "ldp x10, x11, [x0, #144]",
            "adds x3, x3, x8",
            "adcs x4, x4, x9",
            "adcs x5, x5, x10",
            "adcs x6, x6, x11",
            "csel x28, x27, xzr, cs",
            "adds x3, x3, x28",
            "adcs x4, x4, xzr",
            "adcs x5, x5, xzr",
            "adcs x6, x6, xzr",
            "csel x28, x27, xzr, cs",
            "add x3, x3, x28",
            "stp x3, x4, [x0, #320]",
            "stp x5, x6, [x0, #336]",
            "ldp x3, x4, [x0, #96]",
            "ldp x5, x6, [x0, #112]",
            "ldp x8, x9, [x0, #128]",
            "ldp x10, x11, [x0, #144]",
            "subs x3, x3, x8",
            "sbcs x4, x4, x9",
            "sbcs x5, x5, x10",
            "sbcs x6, x6, x11",
            "csel x28, xzr, x27, cs",
            "subs x3, x3, x28",
            "sbcs x4, x4, xzr",
            "sbcs x5, x5, xzr",
            "sbcs x6, x6, xzr",
            "csel x28, xzr, x27, cs",
            "sub x3, x3, x28",
            "stp x3, x4, [x0, #352]",
            "stp x5, x6, [x0, #368]",
            "ldp x3, x4, [x0, #352]",
            "ldp x5, x6, [x0, #368]",
            "ldr x7, [x0, #160]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "orr x19, xzr, x8",
            "adds x20, x9, x12",
            "adcs x21, x10, x13",
            "adcs x22, x11, x14",
            "adc x23, x15, xzr",
            "ldr x7, [x0, #168]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x20, x20, x8",
            "adcs x21, x21, x9",
            "adcs x22, x22, x10",
            "adcs x23, x23, x11",
            "adc x24, xzr, xzr",
            "adds x21, x21, x12",
            "adcs x22, x22, x13",
            "adcs x23, x23, x14",
            "adc x24, x24, x15",
            "ldr x7, [x0, #176]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x21, x21, x8",
            "adcs x22, x22, x9",
            "adcs x23, x23, x10",
            "adcs x24, x24, x11",
            "adc x25, xzr, xzr",
            "adds x22, x22, x12",
            "adcs x23, x23, x13",
            "adcs x24, x24, x14",
            "adc x25, x25, x15",
            "ldr x7, [x0, #184]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x22, x22, x8",
            "adcs x23, x23, x9",
            "adcs x24, x24, x10",
            "adcs x25, x25, x11",
            "adc x26, xzr, xzr",
            "adds x23, x23, x12",
            "adcs x24, x24, x13",
            "adcs x25, x25, x14",
            "adc x26, x26, x15",
            "mul x8, x23, x27",
            "umulh x12, x23, x27",
            "mul x9, x24, x27",
            "umulh x13, x24, x27",
            "mul x10, x25, x27",
            "umulh x14, x25, x27",
            "mul x11, x26, x27",
            "umulh x15, x26, x27",
            "adds x19, x19, x8",
            "adcs x20, x20, x9",
            "adcs x21, x21, x10",
            "adcs x22, x22, x11",
            "adc x28, xzr, xzr",
            "adds x20, x20, x12",
            "adcs x21, x21, x13",
            "adcs x22, x22, x14",
            "adc x28, x28, x15",
            "mul x28, x28, x27",
            "adds x19, x19, x28",
            "adcs x20, x20, xzr",
            "adcs x21, x21, xzr",
            "adcs x22, x22, xzr",
            "csel x28, x27, xzr, cs",
            "add x19, x19, x28",
            "stp x19, x20, [x0, #384]",
            "stp x21, x22, [x0, #400]",
            "ldp x3, x4, [x0, #320]",
            "ldp x5, x6, [x0, #336]",
            "ldr x7, [x0, #224]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "orr x19, xzr, x8",
            "adds x20, x9, x12",
            "adcs x21, x10, x13",
            "adcs x22, x11, x14",
            "adc x23, x15, xzr",
            "ldr x7, [x0, #232]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x20, x20, x8",
            "adcs x21, x21, x9",
            "adcs x22, x22, x10",
            "adcs x23, x23, x11",
            "adc x24, xzr, xzr",
            "adds x21, x21, x12",
            "adcs x22, x22, x13",
            "adcs x23, x23, x14",
            "adc x24, x24, x15",
            "ldr x7, [x0, #240]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x21, x21, x8",
            "adcs x22, x22, x9",
            "adcs x23, x23, x10",
            "adcs x24, x24, x11",
            "adc x25, xzr, xzr",
            "adds x22, x22, x12",
            "adcs x23, x23, x13",
            "adcs x24, x24, x14",
            "adc x25, x25, x15",
            "ldr x7, [x0, #248]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x22, x22, x8",
            "adcs x23, x23, x9",
            "adcs x24, x24, x10",
            "adcs x25, x25, x11",
            "adc x26, xzr, xzr",
            "adds x23, x23, x12",
            "adcs x24, x24, x13",
            "adcs x25, x25, x14",
            "adc x26, x26, x15",
            "mul x8, x23, x27",
            "umulh x12, x23, x27",
            "mul x9, x24, x27",
            "umulh x13, x24, x27",
            "mul x10, x25, x27",
            "umulh x14, x25, x27",
            "mul x11, x26, x27",
            "umulh x15, x26, x27",
            "adds x19, x19, x8",
            "adcs x20, x20, x9",
            "adcs x21, x21, x10",
            "adcs x22, x22, x11",
            "adc x28, xzr, xzr",
            "adds x20, x20, x12",
            "adcs x21, x21, x13",
            "adcs x22, x22, x14",
            "adc x28, x28, x15",
            "mul x28, x28, x27",
            "adds x19, x19, x28",
            "adcs x20, x20, xzr",
            "adcs x21, x21, xzr",
            "adcs x22, x22, xzr",
            "csel x28, x27, xzr, cs",
            "add x19, x19, x28",
            "stp x19, x20, [x0, #416]",
            "stp x21, x22, [x0, #432]",
            "ldp x3, x4, [x0, #384]",
            "ldp x5, x6, [x0, #400]",
            "ldp x8, x9, [x0, #416]",
            "ldp x10, x11, [x0, #432]",
            "adds x3, x3, x8",
            "adcs x4, x4, x9",
            "adcs x5, x5, x10",
            "adcs x6, x6, x11",
            "csel x28, x27, xzr, cs",
            "adds x3, x3, x28",
            "adcs x4, x4, xzr",
            "adcs x5, x5, xzr",
            "adcs x6, x6, xzr",
            "csel x28, x27, xzr, cs",
            "add x3, x3, x28",
            "stp x3, x4, [x0, #448]",
            "stp x5, x6, [x0, #464]",
            "ldp x3, x4, [x0, #448]",
            "ldp x5, x6, [x0, #464]",
            "ldr x7, [x0, #448]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "orr x19, xzr, x8",
            "adds x20, x9, x12",
            "adcs x21, x10, x13",
            "adcs x22, x11, x14",
            "adc x23, x15, xzr",
            "ldr x7, [x0, #456]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x20, x20, x8",
            "adcs x21, x21, x9",
            "adcs x22, x22, x10",
            "adcs x23, x23, x11",
            "adc x24, xzr, xzr",
            "adds x21, x21, x12",
            "adcs x22, x22, x13",
            "adcs x23, x23, x14",
            "adc x24, x24, x15",
            "ldr x7, [x0, #464]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x21, x21, x8",
            "adcs x22, x22, x9",
            "adcs x23, x23, x10",
            "adcs x24, x24, x11",
            "adc x25, xzr, xzr",
            "adds x22, x22, x12",
            "adcs x23, x23, x13",
            "adcs x24, x24, x14",
            "adc x25, x25, x15",
            "ldr x7, [x0, #472]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x22, x22, x8",
            "adcs x23, x23, x9",
            "adcs x24, x24, x10",
            "adcs x25, x25, x11",
            "adc x26, xzr, xzr",
            "adds x23, x23, x12",
            "adcs x24, x24, x13",
            "adcs x25, x25, x14",
            "adc x26, x26, x15",
            "mul x8, x23, x27",
            "umulh x12, x23, x27",
            "mul x9, x24, x27",
            "umulh x13, x24, x27",
            "mul x10, x25, x27",
            "umulh x14, x25, x27",
            "mul x11, x26, x27",
            "umulh x15, x26, x27",
            "adds x19, x19, x8",
            "adcs x20, x20, x9",
            "adcs x21, x21, x10",
            "adcs x22, x22, x11",
            "adc x28, xzr, xzr",
            "adds x20, x20, x12",
            "adcs x21, x21, x13",
            "adcs x22, x22, x14",
            "adc x28, x28, x15",
            "mul x28, x28, x27",
            "adds x19, x19, x28",
            "adcs x20, x20, xzr",
            "adcs x21, x21, xzr",
            "adcs x22, x22, xzr",
            "csel x28, x27, xzr, cs",
            "add x19, x19, x28",
            "stp x19, x20, [x0, #96]",
            "stp x21, x22, [x0, #112]",
            "ldp x3, x4, [x0, #384]",
            "ldp x5, x6, [x0, #400]",
            "ldp x8, x9, [x0, #416]",
            "ldp x10, x11, [x0, #432]",
            "subs x3, x3, x8",
            "sbcs x4, x4, x9",
            "sbcs x5, x5, x10",
            "sbcs x6, x6, x11",
            "csel x28, xzr, x27, cs",
            "subs x3, x3, x28",
            "sbcs x4, x4, xzr",
            "sbcs x5, x5, xzr",
            "sbcs x6, x6, xzr",
            "csel x28, xzr, x27, cs",
            "sub x3, x3, x28",
            "stp x3, x4, [x0, #448]",
            "stp x5, x6, [x0, #464]",
            "ldp x3, x4, [x0, #448]",
            "ldp x5, x6, [x0, #464]",
            "ldr x7, [x0, #448]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "orr x19, xzr, x8",
            "adds x20, x9, x12",
            "adcs x21, x10, x13",
            "adcs x22, x11, x14",
            "adc x23, x15, xzr",
            "ldr x7, [x0, #456]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x20, x20, x8",
            "adcs x21, x21, x9",
            "adcs x22, x22, x10",
            "adcs x23, x23, x11",
            "adc x24, xzr, xzr",
            "adds x21, x21, x12",
            "adcs x22, x22, x13",
            "adcs x23, x23, x14",
            "adc x24, x24, x15",
            "ldr x7, [x0, #464]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x21, x21, x8",
            "adcs x22, x22, x9",
            "adcs x23, x23, x10",
            "adcs x24, x24, x11",
            "adc x25, xzr, xzr",
            "adds x22, x22, x12",
            "adcs x23, x23, x13",
            "adcs x24, x24, x14",
            "adc x25, x25, x15",
            "ldr x7, [x0, #472]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x22, x22, x8",
            "adcs x23, x23, x9",
            "adcs x24, x24, x10",
            "adcs x25, x25, x11",
            "adc x26, xzr, xzr",
            "adds x23, x23, x12",
            "adcs x24, x24, x13",
            "adcs x25, x25, x14",
            "adc x26, x26, x15",
            "mul x8, x23, x27",
            "umulh x12, x23, x27",
            "mul x9, x24, x27",
            "umulh x13, x24, x27",
            "mul x10, x25, x27",
            "umulh x14, x25, x27",
            "mul x11, x26, x27",
            "umulh x15, x26, x27",
            "adds x19, x19, x8",
            "adcs x20, x20, x9",
            "adcs x21, x21, x10",
            "adcs x22, x22, x11",
            "adc x28, xzr, xzr",
            "adds x20, x20, x12",
            "adcs x21, x21, x13",
            "adcs x22, x22, x14",
            "adc x28, x28, x15",
            "mul x28, x28, x27",
            "adds x19, x19, x28",
            "adcs x20, x20, xzr",
            "adcs x21, x21, xzr",
            "adcs x22, x22, xzr",
            "csel x28, x27, xzr, cs",
            "add x19, x19, x28",
            "stp x19, x20, [x0, #448]",
            "stp x21, x22, [x0, #464]",
            "ldp x3, x4, [x0, #0]",
            "ldp x5, x6, [x0, #16]",
            "ldr x7, [x0, #448]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "orr x19, xzr, x8",
            "adds x20, x9, x12",
            "adcs x21, x10, x13",
            "adcs x22, x11, x14",
            "adc x23, x15, xzr",
            "ldr x7, [x0, #456]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x20, x20, x8",
            "adcs x21, x21, x9",
            "adcs x22, x22, x10",
            "adcs x23, x23, x11",
            "adc x24, xzr, xzr",
            "adds x21, x21, x12",
            "adcs x22, x22, x13",
            "adcs x23, x23, x14",
            "adc x24, x24, x15",
            "ldr x7, [x0, #464]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x21, x21, x8",
            "adcs x22, x22, x9",
            "adcs x23, x23, x10",
            "adcs x24, x24, x11",
            "adc x25, xzr, xzr",
            "adds x22, x22, x12",
            "adcs x23, x23, x13",
            "adcs x24, x24, x14",
            "adc x25, x25, x15",
            "ldr x7, [x0, #472]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x22, x22, x8",
            "adcs x23, x23, x9",
            "adcs x24, x24, x10",
            "adcs x25, x25, x11",
            "adc x26, xzr, xzr",
            "adds x23, x23, x12",
            "adcs x24, x24, x13",
            "adcs x25, x25, x14",
            "adc x26, x26, x15",
            "mul x8, x23, x27",
            "umulh x12, x23, x27",
            "mul x9, x24, x27",
            "umulh x13, x24, x27",
            "mul x10, x25, x27",
            "umulh x14, x25, x27",
            "mul x11, x26, x27",
            "umulh x15, x26, x27",
            "adds x19, x19, x8",
            "adcs x20, x20, x9",
            "adcs x21, x21, x10",
            "adcs x22, x22, x11",
            "adc x28, xzr, xzr",
            "adds x20, x20, x12",
            "adcs x21, x21, x13",
            "adcs x22, x22, x14",
            "adc x28, x28, x15",
            "mul x28, x28, x27",
            "adds x19, x19, x28",
            "adcs x20, x20, xzr",
            "adcs x21, x21, xzr",
            "adcs x22, x22, xzr",
            "csel x28, x27, xzr, cs",
            "add x19, x19, x28",
            "stp x19, x20, [x0, #128]",
            "stp x21, x22, [x0, #144]",
            "ldp x3, x4, [x0, #192]",
            "ldp x5, x6, [x0, #208]",
            "ldr x7, [x0, #256]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "orr x19, xzr, x8",
            "adds x20, x9, x12",
            "adcs x21, x10, x13",
            "adcs x22, x11, x14",
            "adc x23, x15, xzr",
            "ldr x7, [x0, #264]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x20, x20, x8",
            "adcs x21, x21, x9",
            "adcs x22, x22, x10",
            "adcs x23, x23, x11",
            "adc x24, xzr, xzr",
            "adds x21, x21, x12",
            "adcs x22, x22, x13",
            "adcs x23, x23, x14",
            "adc x24, x24, x15",
            "ldr x7, [x0, #272]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x21, x21, x8",
            "adcs x22, x22, x9",
            "adcs x23, x23, x10",
            "adcs x24, x24, x11",
            "adc x25, xzr, xzr",
            "adds x22, x22, x12",
            "adcs x23, x23, x13",
            "adcs x24, x24, x14",
            "adc x25, x25, x15",
            "ldr x7, [x0, #280]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x22, x22, x8",
            "adcs x23, x23, x9",
            "adcs x24, x24, x10",
            "adcs x25, x25, x11",
            "adc x26, xzr, xzr",
            "adds x23, x23, x12",
            "adcs x24, x24, x13",
            "adcs x25, x25, x14",
            "adc x26, x26, x15",
            "mul x8, x23, x27",
            "umulh x12, x23, x27",
            "mul x9, x24, x27",
            "umulh x13, x24, x27",
            "mul x10, x25, x27",
            "umulh x14, x25, x27",
            "mul x11, x26, x27",
            "umulh x15, x26, x27",
            "adds x19, x19, x8",
            "adcs x20, x20, x9",
            "adcs x21, x21, x10",
            "adcs x22, x22, x11",
            "adc x28, xzr, xzr",
            "adds x20, x20, x12",
            "adcs x21, x21, x13",
            "adcs x22, x22, x14",
            "adc x28, x28, x15",
            "mul x28, x28, x27",
            "adds x19, x19, x28",
            "adcs x20, x20, xzr",
            "adcs x21, x21, xzr",
            "adcs x22, x22, xzr",
            "csel x28, x27, xzr, cs",
            "add x19, x19, x28",
            "stp x19, x20, [x0, #32]",
            "stp x21, x22, [x0, #48]",
            "ldr x1, [x0, #488]",
            "ldp x3, x4, [x0, #288]",
            "ldp x5, x6, [x0, #304]",
            "mul x8, x3, x1",
            "umulh x12, x3, x1",
            "mul x9, x4, x1",
            "umulh x13, x4, x1",
            "mul x10, x5, x1",
            "umulh x14, x5, x1",
            "mul x11, x6, x1",
            "umulh x15, x6, x1",
            "adds x9, x9, x12",
            "adcs x10, x10, x13",
            "adcs x11, x11, x14",
            "adc x28, x15, xzr",
            "mul x28, x28, x27",
            "adds x8, x8, x28",
            "adcs x9, x9, xzr",
            "adcs x10, x10, xzr",
            "adcs x11, x11, xzr",
            "csel x28, x27, xzr, cs",
            "add x8, x8, x28",
            "stp x8, x9, [x0, #448]",
            "stp x10, x11, [x0, #464]",
            "ldp x3, x4, [x0, #192]",
            "ldp x5, x6, [x0, #208]",
            "ldp x8, x9, [x0, #448]",
            "ldp x10, x11, [x0, #464]",
            "adds x3, x3, x8",
            "adcs x4, x4, x9",
            "adcs x5, x5, x10",
            "adcs x6, x6, x11",
            "csel x28, x27, xzr, cs",
            "adds x3, x3, x28",
            "adcs x4, x4, xzr",
            "adcs x5, x5, xzr",
            "adcs x6, x6, xzr",
            "csel x28, x27, xzr, cs",
            "add x3, x3, x28",
            "stp x3, x4, [x0, #448]",
            "stp x5, x6, [x0, #464]",
            "ldp x3, x4, [x0, #288]",
            "ldp x5, x6, [x0, #304]",
            "ldr x7, [x0, #448]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "orr x19, xzr, x8",
            "adds x20, x9, x12",
            "adcs x21, x10, x13",
            "adcs x22, x11, x14",
            "adc x23, x15, xzr",
            "ldr x7, [x0, #456]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x20, x20, x8",
            "adcs x21, x21, x9",
            "adcs x22, x22, x10",
            "adcs x23, x23, x11",
            "adc x24, xzr, xzr",
            "adds x21, x21, x12",
            "adcs x22, x22, x13",
            "adcs x23, x23, x14",
            "adc x24, x24, x15",
            "ldr x7, [x0, #464]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x21, x21, x8",
            "adcs x22, x22, x9",
            "adcs x23, x23, x10",
            "adcs x24, x24, x11",
            "adc x25, xzr, xzr",
            "adds x22, x22, x12",
            "adcs x23, x23, x13",
            "adcs x24, x24, x14",
            "adc x25, x25, x15",
            "ldr x7, [x0, #472]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x22, x22, x8",
            "adcs x23, x23, x9",
            "adcs x24, x24, x10",
            "adcs x25, x25, x11",
            "adc x26, xzr, xzr",
            "adds x23, x23, x12",
            "adcs x24, x24, x13",
            "adcs x25, x25, x14",
            "adc x26, x26, x15",
            "mul x8, x23, x27",
            "umulh x12, x23, x27",
            "mul x9, x24, x27",
            "umulh x13, x24, x27",
            "mul x10, x25, x27",
            "umulh x14, x25, x27",
            "mul x11, x26, x27",
            "umulh x15, x26, x27",
            "adds x19, x19, x8",
            "adcs x20, x20, x9",
            "adcs x21, x21, x10",
            "adcs x22, x22, x11",
            "adc x28, xzr, xzr",
            "adds x20, x20, x12",
            "adcs x21, x21, x13",
            "adcs x22, x22, x14",
            "adc x28, x28, x15",
            "mul x28, x28, x27",
            "adds x19, x19, x28",
            "adcs x20, x20, xzr",
            "adcs x21, x21, xzr",
            "adcs x22, x22, xzr",
            "csel x28, x27, xzr, cs",
            "add x19, x19, x28",
            "stp x19, x20, [x0, #64]",
            "stp x21, x22, [x0, #80]",
            in("x0") state, inout("x1") swap => _,
            out("x3") _, out("x4") _, out("x5") _, out("x6") _, out("x7") _, out("x8") _, out("x9") _, out("x10") _, out("x11") _, out("x12") _, out("x13") _, out("x14") _, out("x15") _, out("x19") _, out("x20") _, out("x21") _, out("x22") _, out("x23") _, out("x24") _, out("x25") _, out("x26") _, out("x27") _, out("x28") _,
            options(raw)
        )
    }
}

/// `out = a * b`.
@cfg(target_arch = "aarch64")
func feMulAsm(out: *mut uint64, a: *const uint64, b: *const uint64) {
    unsafe {
        asm(
            "mov x27, #38",
            "ldp x3, x4, [x1, #0]",
            "ldp x5, x6, [x1, #16]",
            "ldr x7, [x2, #0]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "orr x19, xzr, x8",
            "adds x20, x9, x12",
            "adcs x21, x10, x13",
            "adcs x22, x11, x14",
            "adc x23, x15, xzr",
            "ldr x7, [x2, #8]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x20, x20, x8",
            "adcs x21, x21, x9",
            "adcs x22, x22, x10",
            "adcs x23, x23, x11",
            "adc x24, xzr, xzr",
            "adds x21, x21, x12",
            "adcs x22, x22, x13",
            "adcs x23, x23, x14",
            "adc x24, x24, x15",
            "ldr x7, [x2, #16]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x21, x21, x8",
            "adcs x22, x22, x9",
            "adcs x23, x23, x10",
            "adcs x24, x24, x11",
            "adc x25, xzr, xzr",
            "adds x22, x22, x12",
            "adcs x23, x23, x13",
            "adcs x24, x24, x14",
            "adc x25, x25, x15",
            "ldr x7, [x2, #24]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x22, x22, x8",
            "adcs x23, x23, x9",
            "adcs x24, x24, x10",
            "adcs x25, x25, x11",
            "adc x26, xzr, xzr",
            "adds x23, x23, x12",
            "adcs x24, x24, x13",
            "adcs x25, x25, x14",
            "adc x26, x26, x15",
            "mul x8, x23, x27",
            "umulh x12, x23, x27",
            "mul x9, x24, x27",
            "umulh x13, x24, x27",
            "mul x10, x25, x27",
            "umulh x14, x25, x27",
            "mul x11, x26, x27",
            "umulh x15, x26, x27",
            "adds x19, x19, x8",
            "adcs x20, x20, x9",
            "adcs x21, x21, x10",
            "adcs x22, x22, x11",
            "adc x28, xzr, xzr",
            "adds x20, x20, x12",
            "adcs x21, x21, x13",
            "adcs x22, x22, x14",
            "adc x28, x28, x15",
            "mul x28, x28, x27",
            "adds x19, x19, x28",
            "adcs x20, x20, xzr",
            "adcs x21, x21, xzr",
            "adcs x22, x22, xzr",
            "csel x28, x27, xzr, cs",
            "add x19, x19, x28",
            "stp x19, x20, [x0, #0]",
            "stp x21, x22, [x0, #16]",
            in("x0") out, in("x1") a, in("x2") b,
            out("x3") _, out("x4") _, out("x5") _, out("x6") _, out("x7") _, out("x8") _, out("x9") _, out("x10") _, out("x11") _, out("x12") _, out("x13") _, out("x14") _, out("x15") _, out("x19") _, out("x20") _, out("x21") _, out("x22") _, out("x23") _, out("x24") _, out("x25") _, out("x26") _, out("x27") _, out("x28") _,
            options(raw)
        )
    }
}

/// `out = a^(2^n)`, for `n >= 1`.
@cfg(target_arch = "aarch64")
func feSqrNAsm(out: *mut uint64, a: *const uint64, n: uint) {
    unsafe {
        asm(
            "mov x27, #38",
            "ldp x3, x4, [x1, #0]",
            "ldp x5, x6, [x1, #16]",
            "ldr x7, [x1, #0]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "orr x19, xzr, x8",
            "adds x20, x9, x12",
            "adcs x21, x10, x13",
            "adcs x22, x11, x14",
            "adc x23, x15, xzr",
            "ldr x7, [x1, #8]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x20, x20, x8",
            "adcs x21, x21, x9",
            "adcs x22, x22, x10",
            "adcs x23, x23, x11",
            "adc x24, xzr, xzr",
            "adds x21, x21, x12",
            "adcs x22, x22, x13",
            "adcs x23, x23, x14",
            "adc x24, x24, x15",
            "ldr x7, [x1, #16]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x21, x21, x8",
            "adcs x22, x22, x9",
            "adcs x23, x23, x10",
            "adcs x24, x24, x11",
            "adc x25, xzr, xzr",
            "adds x22, x22, x12",
            "adcs x23, x23, x13",
            "adcs x24, x24, x14",
            "adc x25, x25, x15",
            "ldr x7, [x1, #24]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x22, x22, x8",
            "adcs x23, x23, x9",
            "adcs x24, x24, x10",
            "adcs x25, x25, x11",
            "adc x26, xzr, xzr",
            "adds x23, x23, x12",
            "adcs x24, x24, x13",
            "adcs x25, x25, x14",
            "adc x26, x26, x15",
            "mul x8, x23, x27",
            "umulh x12, x23, x27",
            "mul x9, x24, x27",
            "umulh x13, x24, x27",
            "mul x10, x25, x27",
            "umulh x14, x25, x27",
            "mul x11, x26, x27",
            "umulh x15, x26, x27",
            "adds x19, x19, x8",
            "adcs x20, x20, x9",
            "adcs x21, x21, x10",
            "adcs x22, x22, x11",
            "adc x28, xzr, xzr",
            "adds x20, x20, x12",
            "adcs x21, x21, x13",
            "adcs x22, x22, x14",
            "adc x28, x28, x15",
            "mul x28, x28, x27",
            "adds x19, x19, x28",
            "adcs x20, x20, xzr",
            "adcs x21, x21, xzr",
            "adcs x22, x22, xzr",
            "csel x28, x27, xzr, cs",
            "add x19, x19, x28",
            "stp x19, x20, [x0, #0]",
            "stp x21, x22, [x0, #16]",
            "subs x2, x2, #1",
            "b.eq 2f",
            "1:",
            "ldp x3, x4, [x0, #0]",
            "ldp x5, x6, [x0, #16]",
            "ldr x7, [x0, #0]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "orr x19, xzr, x8",
            "adds x20, x9, x12",
            "adcs x21, x10, x13",
            "adcs x22, x11, x14",
            "adc x23, x15, xzr",
            "ldr x7, [x0, #8]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x20, x20, x8",
            "adcs x21, x21, x9",
            "adcs x22, x22, x10",
            "adcs x23, x23, x11",
            "adc x24, xzr, xzr",
            "adds x21, x21, x12",
            "adcs x22, x22, x13",
            "adcs x23, x23, x14",
            "adc x24, x24, x15",
            "ldr x7, [x0, #16]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x21, x21, x8",
            "adcs x22, x22, x9",
            "adcs x23, x23, x10",
            "adcs x24, x24, x11",
            "adc x25, xzr, xzr",
            "adds x22, x22, x12",
            "adcs x23, x23, x13",
            "adcs x24, x24, x14",
            "adc x25, x25, x15",
            "ldr x7, [x0, #24]",
            "mul x8, x3, x7",
            "umulh x12, x3, x7",
            "mul x9, x4, x7",
            "umulh x13, x4, x7",
            "mul x10, x5, x7",
            "umulh x14, x5, x7",
            "mul x11, x6, x7",
            "umulh x15, x6, x7",
            "adds x22, x22, x8",
            "adcs x23, x23, x9",
            "adcs x24, x24, x10",
            "adcs x25, x25, x11",
            "adc x26, xzr, xzr",
            "adds x23, x23, x12",
            "adcs x24, x24, x13",
            "adcs x25, x25, x14",
            "adc x26, x26, x15",
            "mul x8, x23, x27",
            "umulh x12, x23, x27",
            "mul x9, x24, x27",
            "umulh x13, x24, x27",
            "mul x10, x25, x27",
            "umulh x14, x25, x27",
            "mul x11, x26, x27",
            "umulh x15, x26, x27",
            "adds x19, x19, x8",
            "adcs x20, x20, x9",
            "adcs x21, x21, x10",
            "adcs x22, x22, x11",
            "adc x28, xzr, xzr",
            "adds x20, x20, x12",
            "adcs x21, x21, x13",
            "adcs x22, x22, x14",
            "adc x28, x28, x15",
            "mul x28, x28, x27",
            "adds x19, x19, x28",
            "adcs x20, x20, xzr",
            "adcs x21, x21, xzr",
            "adcs x22, x22, xzr",
            "csel x28, x27, xzr, cs",
            "add x19, x19, x28",
            "stp x19, x20, [x0, #0]",
            "stp x21, x22, [x0, #16]",
            "subs x2, x2, #1",
            "b.ne 1b",
            "2:",
            in("x0") out, in("x1") a, inout("x2") n => _,
            out("x3") _, out("x4") _, out("x5") _, out("x6") _, out("x7") _, out("x8") _, out("x9") _, out("x10") _, out("x11") _, out("x12") _, out("x13") _, out("x14") _, out("x15") _, out("x19") _, out("x20") _, out("x21") _, out("x22") _, out("x23") _, out("x24") _, out("x25") _, out("x26") _, out("x27") _, out("x28") _,
            options(raw)
        )
    }
}

@cfg(not(target_arch = "aarch64"))
func x25519StepAsm(state: *mut uint64, swap: uint64) { unreachable() }

@cfg(not(target_arch = "aarch64"))
func feMulAsm(out: *mut uint64, a: *const uint64, b: *const uint64) { unreachable() }

@cfg(not(target_arch = "aarch64"))
func feSqrNAsm(out: *mut uint64, a: *const uint64, n: uint) { unreachable() }

@cfg(target_arch = "aarch64")
func x25519AsmAvailable() -> bool { true }

@cfg(not(target_arch = "aarch64"))
func x25519AsmAvailable() -> bool { false }

func fe64Mul(a: &[uint64; 4], b: &[uint64; 4]) -> [uint64; 4] {
    var out: [uint64; 4] = [0; 4]
    feMulAsm(out.asMutPtr(), a.asPtr(), b.asPtr())
    out
}

func fe64SqrN(a: &[uint64; 4], n: uint) -> [uint64; 4] {
    var out: [uint64; 4] = [0; 4]
    feSqrNAsm(out.asMutPtr(), a.asPtr(), n)
    out
}

/// `z^(p-2)`, the inverse (ref10's addition chain).
func fe64Invert(z: &[uint64; 4]) -> [uint64; 4] {
    let z2 = fe64SqrN(z, 1)
    var t = fe64SqrN(&z2, 2)
    let z9 = fe64Mul(&t, z)
    let z11 = fe64Mul(&z9, &z2)
    t = fe64SqrN(&z11, 1)
    let z5 = fe64Mul(&t, &z9)
    t = fe64SqrN(&z5, 5)
    let z10 = fe64Mul(&t, &z5)
    t = fe64SqrN(&z10, 10)
    let z20 = fe64Mul(&t, &z10)
    t = fe64SqrN(&z20, 20)
    t = fe64Mul(&t, &z20)
    t = fe64SqrN(&t, 10)
    let z50 = fe64Mul(&t, &z10)
    t = fe64SqrN(&z50, 50)
    let z100 = fe64Mul(&t, &z50)
    t = fe64SqrN(&z100, 100)
    t = fe64Mul(&t, &z100)
    t = fe64SqrN(&t, 50)
    t = fe64Mul(&t, &z50)
    t = fe64SqrN(&t, 5)
    fe64Mul(&t, &z11)
}

/// The canonical 32 little-endian bytes of `v` (any value below 2^256),
/// in constant time.
func fe64ToBytes(v: &[uint64; 4]) -> [uint8; 32] {
    // Fold bit 255: v = (v mod 2^255) + 19 * bit255, now below 2^255 + 19.
    var x = *v
    let top = x[3] >> 63
    x[3] &= 0x7fffffffffffffff
    var carry = (19 * top) as uint128
    var i: uint = 0
    while i < 4 {
        let s = (x[i] as uint128) + carry
        x[i] = s as uint64
        carry = s >> 64
        i += 1
    }
    // Subtract p when x >= p, that is when x + 19 reaches 2^255.
    var y: [uint64; 4] = [0; 4]
    carry = 19
    i = 0
    while i < 4 {
        let s = (x[i] as uint128) + carry
        y[i] = s as uint64
        carry = s >> 64
        i += 1
    }
    let mask = (0 as uint64).wrappingSub(y[3] >> 63)
    y[3] &= 0x7fffffffffffffff
    var out: [uint8; 32] = [0; 32]
    i = 0
    while i < 4 {
        let limb = (y[i] & mask) | (x[i] & !mask)
        var b: uint = 0
        while b < 8 {
            out[8 * i + b] = (limb >> ((8 * b) as uint32)) as uint8
            b += 1
        }
        i += 1
    }
    out
}

/// `x25519ScalarMult` with the assembly field arithmetic.
func x25519ScalarMult64(scalar: &[uint8; 32], uBytes: &[uint8; 32]) -> [uint8; 32] {
    var k = *scalar
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    var st: [uint64; 62] = [0; 62]
    var i: uint = 0
    while i < 4 {
        var limb: uint64 = 0
        var b: uint = 0
        while b < 8 {
            limb |= (uBytes[8 * i + b] as uint64) << ((8 * b) as uint32)
            b += 1
        }
        st[i] = limb
        st[12 + i] = limb
        i += 1
    }
    st[3] &= 0x7fffffffffffffff
    st[15] &= 0x7fffffffffffffff
    st[4] = 1
    st[16] = 1
    st[60] = 38
    st[61] = 121665
    var swap: uint64 = 0
    var t: int32 = 254
    while t >= 0 {
        let kt = ((k[(t >> 3) as uint] >> ((t & 7) as uint32)) & 1) as uint64
        swap ^= kt
        x25519StepAsm(st.asMutPtr(), swap)
        swap = kt
        t -= 1
    }
    let mask = (0 as uint64).wrappingSub(swap)
    var x2: [uint64; 4] = [0; 4]
    var z2: [uint64; 4] = [0; 4]
    i = 0
    while i < 4 {
        x2[i] = (st[4 + i] & !mask) | (st[12 + i] & mask)
        z2[i] = (st[8 + i] & !mask) | (st[16 + i] & mask)
        i += 1
    }
    let x = fe64Mul(&x2, &fe64Invert(&z2))
    let out = fe64ToBytes(&x)
    zeroize(&mut k)
    i = 0
    while i < 62 {
        st[i] = 0
        i += 1
    }
    blackBox(&st)
    out
}
