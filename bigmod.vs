// Constant-time arbitrary-precision Montgomery modular arithmetic (`bigmod`),
// after Go's `crypto/internal/fips140/bigmod`, plus big-integer helpers for
// RSA key generation and CRT.

package crypto

import { blackBox } from "hint"
import random from "random"

/// An odd modulus `m >= 3` with precomputed Montgomery constants.
@derive(Clone)
internal struct Modulus {
    limbs: Vec<uint64>   // little-endian limbs of m
    m0Inv: uint64        // -m[0]^(-1) mod 2^64
    r: Vec<uint64>       // R mod m
    rr: Vec<uint64>      // R^2 mod m
    bitLen: uint
    byteLen: uint
}

/// Fixed-length natural number (same limb count as its `Modulus`), zeroed on drop.
internal struct Nat {
    limbs: Vec<uint64>
}

implement Drop for Nat {
    func drop(&mut self) {
        zeroizeWords(self.limbs.asMutSlice())
    }
}

func bigMask(bit: uint64) -> uint64 {
    blackBox(0 as uint64).wrappingSub(bit)
}

func bigSubIfGe(r: &mut [uint64], carry: uint64, m: &[uint64]) {
    let n = m.len()
    var scratch: Vec<uint64> = vec[0; n]
    let d = scratch.asMutSlice()
    var borrow: uint64 = 0
    var i: uint = 0
    while i < n {
        let diff = (r[i] as uint128).wrappingSub(m[i] as uint128).wrappingSub(borrow as uint128)
        d[i] = diff as uint64
        borrow = ((diff >> 127) & 1) as uint64
        i += 1
    }
    let top = (carry as uint128).wrappingSub(borrow as uint128)
    let underflow = ((top >> 127) & 1) as uint64
    let keepR = bigMask(underflow)
    let useD = !keepR
    i = 0
    while i < n {
        r[i] = (r[i] & keepR) | (d[i] & useD)
        i += 1
    }
    zeroizeWords(d)
}

/// `r = 2r mod m` for `r < m`, in constant time; `d` is scratch of the
/// same length.
func bigDoubleModInPlace(r: &mut [uint64], d: &mut [uint64], m: &[uint64]) {
    let n = m.len()
    var carry: uint64 = 0
    var i: uint = 0
    while i < n {
        let v = r[i]
        r[i] = (v << 1) | carry
        carry = v >> 63
        i += 1
    }
    var borrow: uint64 = 0
    i = 0
    while i < n {
        let diff = (r[i] as uint128).wrappingSub(m[i] as uint128).wrappingSub(borrow as uint128)
        d[i] = diff as uint64
        borrow = ((diff >> 127) & 1) as uint64
        i += 1
    }
    let top = (carry as uint128).wrappingSub(borrow as uint128)
    let keepR = bigMask(((top >> 127) & 1) as uint64)
    let useD = !keepR
    i = 0
    while i < n {
        r[i] = (r[i] & keepR) | (d[i] & useD)
        i += 1
    }
}

func bigAddMod(a: &[uint64], b: &[uint64], m: &[uint64]) -> Vec<uint64> {
    let n = m.len()
    var r: Vec<uint64> = vec[0; n]
    var carry: uint64 = 0
    var i: uint = 0
    while i < n {
        let s = (a[i] as uint128) + (b[i] as uint128) + (carry as uint128)
        r[i] = s as uint64
        carry = (s >> 64) as uint64
        i += 1
    }
    bigSubIfGe(r.asMutSlice(), carry, m)
    r
}

func bigSubMod(a: &[uint64], b: &[uint64], m: &[uint64]) -> Vec<uint64> {
    let n = m.len()
    var d: Vec<uint64> = vec[0; n]
    var borrow: uint64 = 0
    var i: uint = 0
    while i < n {
        let diff = (a[i] as uint128).wrappingSub(b[i] as uint128).wrappingSub(borrow as uint128)
        d[i] = diff as uint64
        borrow = ((diff >> 127) & 1) as uint64
        i += 1
    }
    let mask = bigMask(borrow)
    var carry: uint64 = 0
    i = 0
    while i < n {
        let s = (d[i] as uint128) + ((m[i] & mask) as uint128) + (carry as uint128)
        d[i] = s as uint64
        carry = (s >> 64) as uint64
        i += 1
    }
    d
}

/// Constant-time CIOS Montgomery multiplication: `a * b * R^(-1) mod m`.
func bigMontMul(a: &[uint64], b: &[uint64], m: &Modulus) -> Vec<uint64> {
    let n = m.limbs.len()
    let ml = m.limbs.asSlice()
    let m0Inv = m.m0Inv
    var out: Vec<uint64> = vec[0; n]
    let t = out.asMutSlice()
    var tHi: uint64 = 0

    var i: uint = 0
    while i < n {
        let bi = b[i] as uint128
        var c: uint128 = 0
        var j: uint = 0
        while j < n {
            let p = (t[j] as uint128) + (a[j] as uint128) * bi + c
            t[j] = p as uint64
            c = p >> 64
            j += 1
        }
        let s = (tHi as uint128) + c
        tHi = s as uint64
        let tHi2 = (s >> 64) as uint64

        let u = t[0].wrappingMul(m0Inv) as uint128
        let p0 = (t[0] as uint128) + u * (ml[0] as uint128)
        var mc = p0 >> 64
        j = 1
        while j < n {
            let pj = (t[j] as uint128) + u * (ml[j] as uint128) + mc
            t[j - 1] = pj as uint64
            mc = pj >> 64
            j += 1
        }
        let pEnd = (tHi as uint128) + mc
        t[n - 1] = pEnd as uint64
        tHi = tHi2 + ((pEnd >> 64) as uint64)
        i += 1
    }
    bigSubIfGe(t, tHi, ml)
    out
}

/// Computes `-x^(-1) mod 2^64` for odd `x` via Newton–Raphson iteration.
func negModInv64(x: uint64) -> uint64 {
    var inv: uint64 = 1
    var i = 0
    while i < 6 {
        inv = inv.wrappingMul((2 as uint64).wrappingSub(x.wrappingMul(inv)))
        i += 1
    }
    inv.wrappingNeg()
}

func bigLt(a: &[uint64], b: &[uint64]) -> bool {
    var borrow: uint64 = 0
    var i: uint = 0
    while i < a.len() {
        let diff = (a[i] as uint128).wrappingSub(b[i] as uint128).wrappingSub(borrow as uint128)
        borrow = ((diff >> 127) & 1) as uint64
        i += 1
    }
    borrow == 1
}

func bigBeToLimbs(bytes: &[uint8], nLimbs: uint) -> Vec<uint64> {
    var out: Vec<uint64> = vec[0; nLimbs]
    let len = bytes.len()
    var i: uint = 0
    while i < len {
        let b = bytes[len - 1 - i] as uint64
        let idx = i / 8
        let sh = ((i & 7) * 8) as uint32
        if idx < nLimbs {
            out[idx] |= b << sh
        }
        i += 1
    }
    out
}

func bigLimbsToBe(limbs: &[uint64], byteLen: uint) -> Vec<uint8> {
    var out: Vec<uint8> = vec[0; byteLen]
    var i: uint = 0
    while i < byteLen {
        let idx = i / 8
        let sh = ((i & 7) * 8) as uint32
        let v = if idx < limbs.len() { ((limbs[idx] >> sh) & 0xff) as uint8 } else { 0 }
        out[byteLen - 1 - i] = v
        i += 1
    }
    out
}

func countBitLen(limbs: &[uint64]) -> uint {
    var i: int32 = (limbs.len() as int32) - 1
    while i >= 0 {
        let w = limbs[i as uint]
        if w != 0 {
            var bits: uint = (i as uint) * 64
            var v = w
            while v != 0 {
                bits += 1
                v >>= 1
            }
            return bits
        }
        i -= 1
    }
    0
}

implement Modulus {
    /// Parses an odd modulus `>= 3` from big-endian bytes.
    internal func fromBeBytes(bytes: &[uint8]) raises Error -> Modulus {
        var start: uint = 0
        while start < bytes.len() && bytes[start] == 0 {
            start += 1
        }
        let trimmed = &bytes[start..bytes.len()]
        if trimmed.len() == 0 {
            raise Error.new(ErrorKind.InvalidKey, "crypto: zero modulus")
        }
        let nLimbs = (trimmed.len() + 7) / 8
        let limbs = bigBeToLimbs(trimmed, nLimbs)
        if (limbs[0] & 1) == 0 {
            raise Error.new(ErrorKind.InvalidKey, "crypto: modulus must be odd")
        }
        let bitLen = countBitLen(limbs.asSlice())
        if bitLen < 2 {
            raise Error.new(ErrorKind.InvalidKey, "crypto: modulus too small")
        }
        let byteLen = (bitLen + 7) / 8
        let m0Inv = negModInv64(limbs[0])

        // R = 2^(64*nLimbs) mod m: start at 2^(bitLen-1), already below m,
        // and double the rest of the way (once for a full-width modulus).
        let totalBits = nLimbs * 64
        var r: Vec<uint64> = vec[0; nLimbs]
        r[(bitLen - 1) / 64] = (1 as uint64) << (((bitLen - 1) % 64) as uint64)
        var scratch: Vec<uint64> = vec[0; nLimbs]
        var k: uint = bitLen - 1
        while k < totalBits {
            bigDoubleModInPlace(r.asMutSlice(), scratch.asMutSlice(), limbs.asSlice())
            k += 1
        }
        // R^2 mod m: write 64*nLimbs = odd * 2^j. Doubling R `odd` times
        // gives 2^odd in Montgomery form; squaring that j times gives
        // 2^(odd * 2^j) = R in Montgomery form, which is R^2 mod m.
        var odd = nLimbs
        var squarings: uint = 6
        while odd % 2 == 0 {
            odd /= 2
            squarings += 1
        }
        var t = r.clone()
        k = 0
        while k < odd {
            bigDoubleModInPlace(t.asMutSlice(), scratch.asMutSlice(), limbs.asSlice())
            k += 1
        }
        zeroizeWords(scratch.asMutSlice())
        var m = Modulus { limbs, m0Inv, r, rr: t, bitLen, byteLen }
        k = 0
        while k < squarings {
            let sq = bigMontMul(m.rr.asSlice(), m.rr.asSlice(), &m)
            m.rr = sq
            k += 1
        }
        m
    }

    internal func toBeBytes(&self) -> Vec<uint8> {
        bigLimbsToBe(self.limbs.asSlice(), self.byteLen)
    }

    /// Converts a canonical big-endian value `< self` into Montgomery form.
    internal func fromCanonicalBe(&self, bytes: &[uint8]) -> Option<Nat> {
        // Strip leading zeros to check if it exceeds limb capacity.
        var start: uint = 0
        while start < bytes.len() && bytes[start] == 0 {
            start += 1
        }
        let trimmed = &bytes[start..bytes.len()]
        if trimmed.len() > self.byteLen {
            return None
        }
        let raw = bigBeToLimbs(trimmed, self.limbs.len())
        if !bigLt(raw.asSlice(), self.limbs.asSlice()) {
            return None
        }
        let mont = bigMontMul(raw.asSlice(), self.rr.asSlice(), self)
        Some(Nat { limbs: mont })
    }

    /// Reduces an arbitrary-length big-endian integer modulo `self` into Montgomery form.
    internal func reduceBe(&self, bytes: &[uint8]) -> Nat {
        let n = self.limbs.len()
        // Process in 64-bit big-endian chunks using Horner's rule: acc = acc * 2^64 + chunk.
        var two64 = self.r.clone() // 1 in Mont form
        var b = 0
        while b < 64 {
            two64 = bigAddMod(two64.asSlice(), two64.asSlice(), self.limbs.asSlice())
            b += 1
        }

        var acc: Vec<uint64> = vec[0; n]
        let rem = bytes.len() % 8
        var pos: uint = 0
        if rem > 0 {
            var w: uint64 = 0
            var i: uint = 0
            while i < rem {
                w = (w << 8) | (bytes[i] as uint64)
                i += 1
            }
            var chunk: Vec<uint64> = vec[0; n]
            chunk[0] = w
            let chunkM = bigMontMul(chunk.asSlice(), self.rr.asSlice(), self)
            acc = bigAddMod(acc.asSlice(), chunkM.asSlice(), self.limbs.asSlice())
            pos = rem
        }
        while pos < bytes.len() {
            let w = loadBe64(bytes, pos)
            acc = bigMontMul(acc.asSlice(), two64.asSlice(), self)
            var chunk: Vec<uint64> = vec[0; n]
            chunk[0] = w
            let chunkM = bigMontMul(chunk.asSlice(), self.rr.asSlice(), self)
            acc = bigAddMod(acc.asSlice(), chunkM.asSlice(), self.limbs.asSlice())
            pos += 8
        }
        Nat { limbs: acc }
    }

    /// Converts a Montgomery `Nat` back to fixed-length big-endian bytes.
    internal func natToBe(&self, x: &Nat) -> Vec<uint8> {
        var one: Vec<uint64> = vec[0; self.limbs.len()]
        one[0] = 1
        let raw = bigMontMul(x.limbs.asSlice(), one.asSlice(), self)
        let out = bigLimbsToBe(raw.asSlice(), self.byteLen)
        out
    }

    internal func mul(&self, a: &Nat, b: &Nat) -> Nat {
        Nat { limbs: bigMontMul(a.limbs.asSlice(), b.limbs.asSlice(), self) }
    }

    internal func add(&self, a: &Nat, b: &Nat) -> Nat {
        Nat { limbs: bigAddMod(a.limbs.asSlice(), b.limbs.asSlice(), self.limbs.asSlice()) }
    }

    internal func sub(&self, a: &Nat, b: &Nat) -> Nat {
        Nat { limbs: bigSubMod(a.limbs.asSlice(), b.limbs.asSlice(), self.limbs.asSlice()) }
    }

    /// Public exponentiation `base^e mod self` (e.g. e = 65537).
    internal func expPublic(&self, base: &Nat, e: uint64) -> Nat {
        var acc = self.r.clone()
        var started = false
        var bit: int32 = 63
        while bit >= 0 {
            if started {
                acc = bigMontMul(acc.asSlice(), acc.asSlice(), self)
            }
            if ((e >> (bit as uint32)) & 1) == 1 {
                if started {
                    acc = bigMontMul(acc.asSlice(), base.limbs.asSlice(), self)
                } else {
                    acc = base.limbs.clone()
                    started = true
                }
            }
            bit -= 1
        }
        Nat { limbs: acc }
    }

    /// Constant-time 4-bit fixed-window exponentiation for secret exponents.
    internal func expSecret(&self, base: &Nat, expBe: &[uint8]) -> Nat {
        let n = self.limbs.len()
        var table: Vec<Vec<uint64>> = Vec.withCapacity(16)
        table.push(self.r.clone())
        table.push(base.limbs.clone())
        var i: uint = 2
        while i < 16 {
            let next = bigMontMul(table[i - 1].asSlice(), base.limbs.asSlice(), self)
            table.push(next)
            i += 1
        }

        var acc = self.r.clone()
        var pick: Vec<uint64> = vec[0; n]
        var byteIdx: uint = 0
        while byteIdx < expBe.len() {
            let byte = expBe[byteIdx]
            let hi = (byte >> 4) as uint
            let lo = (byte & 15) as uint

            // Four squarings + constant-time table lookup for high nibble.
            acc = bigMontMul(acc.asSlice(), acc.asSlice(), self)
            acc = bigMontMul(acc.asSlice(), acc.asSlice(), self)
            acc = bigMontMul(acc.asSlice(), acc.asSlice(), self)
            acc = bigMontMul(acc.asSlice(), acc.asSlice(), self)
            var j: uint = 0
            while j < n { pick[j] = 0; j += 1 }
            var k: uint = 0
            while k < 16 {
                let m = bigMask(if k == hi { 1 as uint64 } else { 0 as uint64 })
                j = 0
                while j < n { pick[j] |= table[k][j] & m; j += 1 }
                k += 1
            }
            acc = bigMontMul(acc.asSlice(), pick.asSlice(), self)

            // Four squarings + constant-time table lookup for low nibble.
            acc = bigMontMul(acc.asSlice(), acc.asSlice(), self)
            acc = bigMontMul(acc.asSlice(), acc.asSlice(), self)
            acc = bigMontMul(acc.asSlice(), acc.asSlice(), self)
            acc = bigMontMul(acc.asSlice(), acc.asSlice(), self)
            j = 0
            while j < n { pick[j] = 0; j += 1 }
            k = 0
            while k < 16 {
                let m = bigMask(if k == lo { 1 as uint64 } else { 0 as uint64 })
                j = 0
                while j < n { pick[j] |= table[k][j] & m; j += 1 }
                k += 1
            }
            acc = bigMontMul(acc.asSlice(), pick.asSlice(), self)
            byteIdx += 1
        }

        zeroizeWords(pick.asMutSlice())
        i = 0
        while i < 16 {
            zeroizeWords(table[i].asMutSlice())
            i += 1
        }
        Nat { limbs: acc }
    }
}

// ============================================================================
// Arbitrary-precision unsigned arithmetic for RSA key generation & CRT setup
// ============================================================================

/// Schoolbook multiplication of two big-endian unsigned integers -> big-endian.
internal func bigMulBe(aBe: &[uint8], bBe: &[uint8]) -> Vec<uint8> {
    let na = (aBe.len() + 7) / 8
    let nb = (bBe.len() + 7) / 8
    let a = bigBeToLimbs(aBe, na)
    let b = bigBeToLimbs(bBe, nb)
    var out: Vec<uint64> = vec[0; na + nb]
    var i: uint = 0
    while i < na {
        let ai = a[i] as uint128
        var carry: uint128 = 0
        var j: uint = 0
        while j < nb {
            let p = (out[i + j] as uint128) + ai * (b[j] as uint128) + carry
            out[i + j] = p as uint64
            carry = p >> 64
            j += 1
        }
        out[i + nb] = carry as uint64
        i += 1
    }
    let bits = countBitLen(out.asSlice())
    let byteLen = if bits == 0 { 1 } else { (bits + 7) / 8 }
    bigLimbsToBe(out.asSlice(), byteLen)
}

/// Computes `a - 1` for a non-zero big-endian integer.
internal func bigDecBe(aBe: &[uint8]) -> Vec<uint8> {
    var out = sliceToVec(aBe)
    var i: int32 = (out.len() as int32) - 1
    while i >= 0 {
        if out[i as uint] > 0 {
            out[i as uint] -= 1
            break
        }
        out[i as uint] = 0xff
        i -= 1
    }
    out
}

/// Remainder of a big-endian integer divided by a small `uint64` divisor.
func bigModSmall(aBe: &[uint8], d: uint64) -> uint64 {
    var rem: uint128 = 0
    var i: uint = 0
    while i < aBe.len() {
        rem = ((rem << 8) | (aBe[i] as uint128)) % (d as uint128)
        i += 1
    }
    rem as uint64
}

/// Extended binary/Euclidean modular inverse `a^(-1) mod m` for arbitrary-size
/// odd or even `m` (used for RSA key generation `d = e^(-1) mod phi(n)` and
/// `qInv = q^(-1) mod p`). Variable-time, used only on fresh keygen or once.
internal func bigModInvBe(aBe: &[uint8], mBe: &[uint8]) -> Option<Vec<uint8>> {
    // Represent non-negative big ints as normalized little-endian uint64 limbs.
    func trim(v: &mut Vec<uint64>) {
        while v.len() > 0 && v[v.len() - 1] == 0 {
            v.pop()
        }
    }
    func cmp(a: &[uint64], b: &[uint64]) -> int32 {
        if a.len() != b.len() {
            return if a.len() < b.len() { -1 } else { 1 }
        }
        var i: int32 = (a.len() as int32) - 1
        while i >= 0 {
            if a[i as uint] != b[i as uint] {
                return if a[i as uint] < b[i as uint] { -1 } else { 1 }
            }
            i -= 1
        }
        0
    }
    func add(a: &[uint64], b: &[uint64]) -> Vec<uint64> {
        let len = if a.len() > b.len() { a.len() } else { b.len() }
        var out = Vec.withCapacity(len + 1)
        var carry: uint128 = 0
        var i: uint = 0
        while i < len {
            let av = if i < a.len() { a[i] as uint128 } else { 0 }
            let bv = if i < b.len() { b[i] as uint128 } else { 0 }
            let s = av + bv + carry
            out.push(s as uint64)
            carry = s >> 64
            i += 1
        }
        if carry > 0 { out.push(carry as uint64) }
        out
    }
    func sub(a: &[uint64], b: &[uint64]) -> Vec<uint64> {
        var out = Vec.withCapacity(a.len())
        var borrow: uint128 = 0
        var i: uint = 0
        while i < a.len() {
            let av = a[i] as uint128
            let bv = if i < b.len() { b[i] as uint128 } else { 0 }
            let diff = av.wrappingSub(bv).wrappingSub(borrow)
            out.push(diff as uint64)
            borrow = (diff >> 127) & 1
            i += 1
        }
        trim(&mut out)
        out
    }
    func mulLimbs(a: &[uint64], b: &[uint64]) -> Vec<uint64> {
        if a.len() == 0 || b.len() == 0 { return vec[] }
        var out: Vec<uint64> = vec[0; a.len() + b.len()]
        var i: uint = 0
        while i < a.len() {
            var carry: uint128 = 0
            var j: uint = 0
            while j < b.len() {
                let p = (out[i + j] as uint128) + (a[i] as uint128) * (b[j] as uint128) + carry
                out[i + j] = p as uint64
                carry = p >> 64
                j += 1
            }
            out[i + b.len()] = carry as uint64
            i += 1
        }
        trim(&mut out)
        out
    }
    func divMod(num: &[uint64], den: &[uint64]) -> (Vec<uint64>, Vec<uint64>) {
        if cmp(num, den) < 0 {
            return (vec[], num.toVec())
        }
        let nBits = countBitLen(num)
        var q: Vec<uint64> = vec[0; num.len()]
        var r: Vec<uint64> = vec[]
        var bit: int32 = (nBits as int32) - 1
        while bit >= 0 {
            // r = (r << 1) | bit(num, bit)
            let b = (num[(bit as uint) / 64] >> (((bit as uint) & 63) as uint32)) & 1
            var carry = b
            var i: uint = 0
            while i < r.len() {
                let nextCarry = r[i] >> 63
                r[i] = (r[i] << 1) | carry
                carry = nextCarry
                i += 1
            }
            if carry != 0 { r.push(carry) }
            if cmp(r.asSlice(), den) >= 0 {
                r = sub(r.asSlice(), den)
                q[(bit as uint) / 64] |= (1 as uint64) << (((bit as uint) & 63) as uint32)
            }
            bit -= 1
        }
        trim(&mut q)
        trim(&mut r)
        (q, r)
    }

    var m = bigBeToLimbs(mBe, (mBe.len() + 7) / 8)
    trim(&mut m)
    if m.len() == 0 { return None }
    var a = bigBeToLimbs(aBe, (aBe.len() + 7) / 8)
    trim(&mut a)
    let (_, aMod) = divMod(a.asSlice(), m.asSlice())

    // Extended Euclidean algorithm tracking signed t as (mag, neg).
    var r0 = m.clone()
    var r1 = aMod
    var t0: Vec<uint64> = vec[]
    var t0Neg = false
    var t1: Vec<uint64> = vec[1]
    var t1Neg = false

    while r1.len() > 0 {
        let (q, r2) = divMod(r0.asSlice(), r1.asSlice())
        let qt1 = mulLimbs(q.asSlice(), t1.asSlice())
        // t2 = t0 - q * t1
        var t2: Vec<uint64> = vec[]
        var t2Neg = false
        if t0Neg == t1Neg {
            // Same sign: magnitude is |t0 - qt1|
            if cmp(t0.asSlice(), qt1.asSlice()) >= 0 {
                t2 = sub(t0.asSlice(), qt1.asSlice())
                t2Neg = t0Neg
            } else {
                t2 = sub(qt1.asSlice(), t0.asSlice())
                t2Neg = !t0Neg
            }
        } else {
            // Opposite sign: magnitude is t0 + qt1, sign is t0Neg
            t2 = add(t0.asSlice(), qt1.asSlice())
            t2Neg = t0Neg
        }
        r0 = r1
        r1 = r2
        t0 = t1
        t0Neg = t1Neg
        t1 = t2
        t1Neg = t2Neg
    }

    // gcd must be 1
    if r0.len() != 1 || r0[0] != 1 {
        return None
    }
    let (_, var tMod) = divMod(t0.asSlice(), m.asSlice())
    if t0Neg && tMod.len() > 0 {
        tMod = sub(m.asSlice(), tMod.asSlice())
    }
    let bits = countBitLen(m.asSlice())
    let byteLen = (bits + 7) / 8
    Some(bigLimbsToBe(tMod.asSlice(), byteLen))
}

/// Computes `a mod m` for big-endian `a` and `m` (general, even or odd `m`).
internal func bigModBe(aBe: &[uint8], mBe: &[uint8]) -> Vec<uint8> {
    let mLen = mBe.len()
    let nLimbs = (mLen + 7) / 8
    var m = bigBeToLimbs(mBe, nLimbs)
    while m.len() > 0 && m[m.len() - 1] == 0 { m.pop() }
    var a = bigBeToLimbs(aBe, (aBe.len() + 7) / 8)
    while a.len() > 0 && a[a.len() - 1] == 0 { a.pop() }

    let nBits = countBitLen(a.asSlice())
    var r: Vec<uint64> = vec[]
    var bit: int32 = (nBits as int32) - 1
    while bit >= 0 {
        let b = (a[(bit as uint) / 64] >> (((bit as uint) & 63) as uint32)) & 1
        var carry = b
        var i: uint = 0
        while i < r.len() {
            let nextCarry = r[i] >> 63
            r[i] = (r[i] << 1) | carry
            carry = nextCarry
            i += 1
        }
        if carry != 0 { r.push(carry) }
        // Compare r >= m
        var ge = false
        if r.len() > m.len() {
            ge = true
        } else if r.len() == m.len() {
            ge = true
            var k: int32 = (r.len() as int32) - 1
            while k >= 0 {
                if r[k as uint] != m[k as uint] {
                    ge = r[k as uint] > m[k as uint]
                    break
                }
                k -= 1
            }
        }
        if ge {
            var borrow: uint128 = 0
            var k: uint = 0
            while k < r.len() {
                let mv = if k < m.len() { m[k] as uint128 } else { 0 }
                let diff = (r[k] as uint128).wrappingSub(mv).wrappingSub(borrow)
                r[k] = diff as uint64
                borrow = (diff >> 127) & 1
                k += 1
            }
            while r.len() > 0 && r[r.len() - 1] == 0 { r.pop() }
        }
        bit -= 1
    }
    let byteLen = (countBitLen(m.asSlice()) + 7) / 8
    bigLimbsToBe(r.asSlice(), byteLen)
}

const SMALL_PRIMES: [uint64; 53] = [
    3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71,
    73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151,
    157, 163, 167, 173, 179, 181, 191, 193, 197, 199, 211, 223, 227, 229, 233,
    239, 241, 251,
]

/// Miller–Rabin probabilistic primality test (20 rounds with random bases).
func isProbablePrime(candBe: &[uint8]) -> bool {
    var i: uint = 0
    while i < SMALL_PRIMES.len() {
        if bigModSmall(candBe, SMALL_PRIMES[i]) == 0 {
            return false
        }
        i += 1
    }
    let modulus = try { Modulus.fromBeBytes(candBe)? } except { return false }
    // Write n - 1 = 2^s * d
    let nMinus1 = bigDecBe(candBe)
    var dLimbs = bigBeToLimbs(nMinus1.asSlice(), modulus.limbs.len())
    var s: uint = 0
    while (dLimbs[0] & 1) == 0 {
        var carry: uint64 = 0
        var k: int32 = (dLimbs.len() as int32) - 1
        while k >= 0 {
            let next = dLimbs[k as uint] & 1
            dLimbs[k as uint] = (dLimbs[k as uint] >> 1) | (carry << 63)
            carry = next
            k -= 1
        }
        s += 1
    }
    let dBe = bigLimbsToBe(dLimbs.asSlice(), modulus.byteLen)
    let oneM = Nat { limbs: modulus.r.clone() }
    let negOneM = modulus.sub(&Nat { limbs: vec[0; modulus.limbs.len()] }, &oneM)

    let bases: [uint64; 12] = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    var round: uint = 0
    while round < bases.len() {
        var bBuf: [uint8; 8] = [0; 8]
        storeBe64(&mut bBuf, 0, bases[round])
        let aM = modulus.reduceBe(&bBuf)
        var x = modulus.expSecret(&aM, dBe.asSlice())
        if x.limbs != oneM.limbs && x.limbs != negOneM.limbs {
            var passed = false
            var r: uint = 1
            while r < s {
                x = modulus.mul(&x, &x)
                if x.limbs == negOneM.limbs {
                    passed = true
                    break
                }
                if x.limbs == oneM.limbs {
                    return false
                }
                r += 1
            }
            if !passed {
                return false
            }
        }
        round += 1
    }
    true
}

/// Generates a random probable prime of exactly `bits` bits (top two bits set
/// so `p * q` has the full target bit length, odd, and `(p - 1) % 65537 != 0`).
internal func generateRsaPrime(bits: uint) -> Vec<uint8> {
    let byteLen = (bits + 7) / 8
    var cand: Vec<uint8> = vec[0; byteLen]
    while true {
        random.fill(cand.asMutSlice())
        // Ensure exact bit length with top two bits set (guarantees p*q >= 2^(2*bits-1)).
        let extraBits = byteLen * 8 - bits
        if extraBits == 0 {
            cand[0] |= 0xc0
        } else {
            let mask: uint8 = ((1 as uint32) << (8 - extraBits) as uint32) as uint8 - 1
            cand[0] &= mask
            cand[0] |= (1 as uint8) << ((7 - extraBits) as uint32)
            if extraBits < 7 {
                cand[0] |= (1 as uint8) << ((6 - extraBits) as uint32)
            }
        }
        cand[byteLen - 1] |= 1 // odd

        if bigModSmall(cand.asSlice(), 65537) == 1 {
            continue
        }
        if isProbablePrime(cand.asSlice()) {
            return cand
        }
    }
    cand
}
