// ML-DSA (FIPS 204): post-quantum digital signatures (ML-DSA-44, ML-DSA-65,
// ML-DSA-87).
//
// Ported from Go 1.27's `crypto/internal/fips140/mldsa`. Constant-time
// Montgomery arithmetic modulo q = 8380417, hedged signing with optional
// context string (<= 255 bytes), and deterministic signing for known-answer
// tests. Private keys are stored and exported as their 32-byte seed.

package mldsa

import { Debug, Formatter, Result as FmtResult } from "fmt"
import { blackBox } from "hint"
import { PhantomData } from "marker"
import random from "random"
import {
    Error, ErrorKind, Result, SecretBytes, Shake128, Shake256,
    constantTimeEquals, copyInto, sliceToVec, zeroize, zeroizeWords,
} from "crypto"

const N: uint = 256
const Q: uint32 = 8380417
const RR: uint32 = 2365951        // R^2 mod q, R = 2^32
const Q_NEG_INV: uint32 = 4236238847 // -q^(-1) mod 2^32
const ONE_M: uint32 = 4193792     // R mod q
const MINUS_ONE_M: uint32 = 4186625 // (q - 1) * R mod q

// ============================================================================
// Constant-time Z_q (q = 8380417) Montgomery arithmetic and NTT
// ============================================================================

func fieldReduceOnce(a: uint32) -> uint32 {
    let diff = (a as uint64).wrappingSub(Q as uint64)
    let borrow = (diff >> 63) & 1
    (diff as uint32).wrappingAdd((borrow as uint32).wrappingMul(Q))
}

func fieldAdd(a: uint32, b: uint32) -> uint32 {
    fieldReduceOnce(a.wrappingAdd(b))
}

func fieldSub(a: uint32, b: uint32) -> uint32 {
    fieldReduceOnce(a.wrappingSub(b).wrappingAdd(Q))
}

func fieldMontReduce(x: uint64) -> uint32 {
    let t = (x as uint32).wrappingMul(Q_NEG_INV)
    let u = (x.wrappingAdd((t as uint64) * (Q as uint64))) >> 32
    fieldReduceOnce(u as uint32)
}

func fieldMontMul(a: uint32, b: uint32) -> uint32 {
    fieldMontReduce((a as uint64) * (b as uint64))
}

func fieldMontMulSub(a: uint32, b: uint32, c: uint32) -> uint32 {
    fieldMontReduce((a as uint64) * (b.wrappingSub(c).wrappingAdd(Q) as uint64))
}

func fieldToMont(a: uint32) -> Option<uint32> {
    if a >= Q { return None }
    Some(fieldMontMul(a, RR))
}

func fieldSubToMont(a: uint32, b: uint32) -> uint32 {
    let x = a.wrappingSub(b).wrappingAdd(Q)
    fieldMontMul(x, RR)
}

func fieldFromMont(a: uint32) -> uint32 {
    fieldMontReduce(a as uint64)
}

func ctSelectI32(cond: uint32, yes: int32, no: int32) -> int32 {
    let m = blackBox(0 as uint32).wrappingSub(cond)
    (((yes as uint32) & m) | ((no as uint32) & !m)) as int32
}

func ctLeI32(a: int32, b: int32) -> uint32 {
    // a <= b iff b - a >= 0 (no overflow for |a|,|b| < 2^30)
    let diff = (b as int64) - (a as int64)
    1 - (((diff as uint64) >> 63) as uint32)
}

func fieldCenteredMod(r: uint32) -> int32 {
    let x = fieldFromMont(r) as int32
    let half = (Q / 2) as int32
    ctSelectI32(ctLeI32(x, half), x, x - (Q as int32))
}

func fieldInfinityNorm(r: uint32) -> uint32 {
    let x = fieldFromMont(r) as int32
    let half = (Q / 2) as int32
    ctSelectI32(ctLeI32(x, half), x, (Q as int32) - x) as uint32
}

func ctAbsI32(x: int32) -> uint32 {
    ctSelectI32(ctLeI32(0, x), x, -x) as uint32
}

const ZETAS: [uint32; 256] = [
    4193792, 25847, 5771523, 7861508, 237124, 7602457, 7504169, 466468,
    1826347, 2353451, 8021166, 6288512, 3119733, 5495562, 3111497, 2680103,
    2725464, 1024112, 7300517, 3585928, 7830929, 7260833, 2619752, 6271868,
    6262231, 4520680, 6980856, 5102745, 1757237, 8360995, 4010497, 280005,
    2706023, 95776, 3077325, 3530437, 6718724, 4788269, 5842901, 3915439,
    4519302, 5336701, 3574422, 5512770, 3539968, 8079950, 2348700, 7841118,
    6681150, 6736599, 3505694, 4558682, 3507263, 6239768, 6779997, 3699596,
    811944, 531354, 954230, 3881043, 3900724, 5823537, 2071892, 5582638,
    4450022, 6851714, 4702672, 5339162, 6927966, 3475950, 2176455, 6795196,
    7122806, 1939314, 4296819, 7380215, 5190273, 5223087, 4747489, 126922,
    3412210, 7396998, 2147896, 2715295, 5412772, 4686924, 7969390, 5903370,
    7709315, 7151892, 8357436, 7072248, 7998430, 1349076, 1852771, 6949987,
    5037034, 264944, 508951, 3097992, 44288, 7280319, 904516, 3958618,
    4656075, 8371839, 1653064, 5130689, 2389356, 8169440, 759969, 7063561,
    189548, 4827145, 3159746, 6529015, 5971092, 8202977, 1315589, 1341330,
    1285669, 6795489, 7567685, 6940675, 5361315, 4499357, 4751448, 3839961,
    2091667, 3407706, 2316500, 3817976, 5037939, 2244091, 5933984, 4817955,
    266997, 2434439, 7144689, 3513181, 4860065, 4621053, 7183191, 5187039,
    900702, 1859098, 909542, 819034, 495491, 6767243, 8337157, 7857917,
    7725090, 5257975, 2031748, 3207046, 4823422, 7855319, 7611795, 4784579,
    342297, 286988, 5942594, 4108315, 3437287, 5038140, 1735879, 203044,
    2842341, 2691481, 5790267, 1265009, 4055324, 1247620, 2486353, 1595974,
    4613401, 1250494, 2635921, 4832145, 5386378, 1869119, 1903435, 7329447,
    7047359, 1237275, 5062207, 6950192, 7929317, 1312455, 3306115, 6417775,
    7100756, 1917081, 5834105, 7005614, 1500165, 777191, 2235880, 3406031,
    7838005, 5548557, 6709241, 6533464, 5796124, 4656147, 594136, 4603424,
    6366809, 2432395, 2454455, 8215696, 1957272, 3369112, 185531, 7173032,
    5196991, 162844, 1616392, 3014001, 810149, 1652634, 4686184, 6581310,
    5341501, 3523897, 3866901, 269760, 2213111, 7404533, 1717735, 472078,
    7953734, 1723600, 6577327, 1910376, 6712985, 7276084, 8119771, 4546524,
    5441381, 6144432, 7959518, 6094090, 183443, 7403526, 1612842, 4834730,
    7826001, 3919660, 8332111, 7018208, 3937738, 1400424, 7534263, 1976782,
]

@derive(Clone, Copy)
struct Poly {
    c: [uint32; 256]
}

implement Poly {
    func zero() -> Poly { Poly { c: [0; 256] } }

    func add(&self, b: &Poly) -> Poly {
        var out = Poly.zero()
        var i: uint = 0
        while i < N { out.c[i] = fieldAdd(self.c[i], b.c[i]); i += 1 }
        out
    }

    func sub(&self, b: &Poly) -> Poly {
        var out = Poly.zero()
        var i: uint = 0
        while i < N { out.c[i] = fieldSub(self.c[i], b.c[i]); i += 1 }
        out
    }

    func nttMul(&self, b: &Poly) -> Poly {
        var out = Poly.zero()
        var i: uint = 0
        while i < N { out.c[i] = fieldMontMul(self.c[i], b.c[i]); i += 1 }
        out
    }

    func ntt(&self) -> Poly {
        var f = *self
        var m: uint = 0
        var len: uint = 128
        while len >= 1 {
            var start: uint = 0
            while start < N {
                m += 1
                let zeta = ZETAS[m]
                var j: uint = start
                while j < start + len {
                    let t = fieldMontMul(zeta, f.c[j + len])
                    f.c[j + len] = fieldSub(f.c[j], t)
                    f.c[j] = fieldAdd(f.c[j], t)
                    j += 1
                }
                start += 2 * len
            }
            len /= 2
        }
        f
    }

    func inverseNtt(&self) -> Poly {
        var f = *self
        var m: uint = 255
        var len: uint = 1
        while len < N {
            var start: uint = 0
            while start < N {
                let zeta = ZETAS[m]
                m -= 1
                var j: uint = start
                while j < start + len {
                    let t = f.c[j]
                    f.c[j] = fieldAdd(t, f.c[j + len])
                    f.c[j + len] = fieldMontMulSub(zeta, f.c[j + len], t)
                    j += 1
                }
                start += 2 * len
            }
            len *= 2
        }
        var i: uint = 0
        while i < N {
            f.c[i] = fieldMontMul(f.c[i], 16382) // 256^(-1) * R mod q
            i += 1
        }
        f
    }
}

// ============================================================================
// Sampling, rounding, decomposition, hints, bit-packing (FIPS 204)
// ============================================================================

@derive(Clone, Copy)
struct Params {
    k: uint
    l: uint
    eta: uint
    gamma1: uint
    gamma2Div: uint32 // 32 or 88
    lambda: uint
    tau: uint
    omega: uint
}

func sampleNtt(rho: &[uint8], s: uint8, r: uint8) -> Poly {
    var xof = Shake128.new()
    xof.update(rho)
    xof.update(&[s, r])
    var reader = xof.reader()
    var a = Poly.zero()
    var j: uint = 0
    var buf: [uint8; 168] = [0; 168]
    var off: uint = 168
    while j < N {
        if off >= 168 {
            reader.read(&mut buf)
            off = 0
        }
        let v = (buf[off] as uint32) | ((buf[off + 1] as uint32) << 8) | ((buf[off + 2] as uint32) << 16)
        off += 3
        match fieldToMont(v & 0x7fffff) {
            Some(fe) => { a.c[j] = fe; j += 1 }
            None => {}
        }
    }
    a
}

func coeffFromHalfByte(b: uint8, eta: uint) -> Option<uint32> {
    if eta == 2 {
        if b > 14 { return None }
        let q = ((b as uint32) * 0x3334) >> 16
        let rem = (b as uint32) - q * 5
        Some(fieldSubToMont(2, rem))
    } else {
        if b > 8 { return None }
        Some(fieldSubToMont(4, b as uint32))
    }
}

func sampleBoundedPoly(rhoPrime: &[uint8], r: uint8, eta: uint) -> Poly {
    var xof = Shake256.new()
    xof.update(rhoPrime)
    xof.update(&[r, 0])
    var reader = xof.reader()
    var a = Poly.zero()
    var j: uint = 0
    var buf: [uint8; 136] = [0; 136]
    var off: uint = 136
    while j < N {
        if off >= 136 {
            reader.read(&mut buf)
            off = 0
        }
        let byte = buf[off]
        off += 1
        match coeffFromHalfByte(byte & 0x0f, eta) {
            Some(fe) => { a.c[j] = fe; j += 1 }
            None => {}
        }
        if j >= N { break }
        match coeffFromHalfByte(byte >> 4, eta) {
            Some(fe) => { a.c[j] = fe; j += 1 }
            None => {}
        }
    }
    a
}

func sampleInBall(ch: &[uint8], tau: uint) -> Poly {
    var xof = Shake256.new()
    xof.update(ch)
    var reader = xof.reader()
    var s: [uint8; 8] = [0; 8]
    reader.read(&mut s)
    var c = Poly.zero()
    var jBuf: [uint8; 1] = [0]
    var i: uint = 256 - tau
    while i < 256 {
        while true {
            reader.read(&mut jBuf)
            if (jBuf[0] as uint) <= i { break }
        }
        let j = jBuf[0] as uint
        c.c[i] = c.c[j]
        let bitIdx = i + tau - 256
        let bit = (s[bitIdx / 8] >> ((bitIdx & 7) as uint32)) & 1
        c.c[j] = if bit == 0 { ONE_M } else { MINUS_ONE_M }
        i += 1
    }
    c
}

func power2Round(r: uint32) -> (uint16, uint32) {
    let rr = fieldFromMont(r)
    let r1 = (rr + (1 << 12) - 1) >> 13
    let r0 = fieldSubToMont(rr, r1 << 13)
    (r1 as uint16, r0)
}

func highBits32(x: uint32) -> uint8 {
    var r1 = (x + 127) >> 7
    r1 = (r1 * 1025 + (1 << 21)) >> 22
    (r1 & 15) as uint8
}

func decompose32(r: uint32) -> (uint8, int32) {
    let x = fieldFromMont(r)
    let r1 = highBits32(x)
    var r0 = (x as int32) - (r1 as int32) * (((2 * (Q - 1)) / 32) as int32)
    r0 = ctSelectI32(ctLeI32(((Q / 2) + 1) as int32, r0), r0 - (Q as int32), r0)
    (r1, r0)
}

func highBits88(x: uint32) -> uint8 {
    var r1 = (x + 127) >> 7
    r1 = (r1 * 11275 + (1 << 23)) >> 24
    let is44: uint32 = if r1 == 44 { 1 } else { 0 }
    let m = blackBox(0 as uint32).wrappingSub(is44)
    (r1 & !m) as uint8
}

func decompose88(r: uint32) -> (uint8, int32) {
    let x = fieldFromMont(r)
    let r1 = highBits88(x)
    var r0 = (x as int32) - (r1 as int32) * (((2 * (Q - 1)) / 88) as int32)
    r0 = ctSelectI32(ctLeI32(((Q / 2) + 1) as int32, r0), r0 - (Q as int32), r0)
    (r1, r0)
}

func highBitsPoly(r: &Poly, gamma2Div: uint32) -> [uint8; 256] {
    var w: [uint8; 256] = [0; 256]
    var i: uint = 0
    if gamma2Div == 32 {
        while i < N { w[i] = highBits32(fieldFromMont(r.c[i])); i += 1 }
    } else {
        while i < N { w[i] = highBits88(fieldFromMont(r.c[i])); i += 1 }
    }
    w
}

func makeHintPoly(ct0: &Poly, w: &Poly, cs2: &Poly, gamma2Div: uint32) -> ([uint8; 256], uint) {
    var h: [uint8; 256] = [0; 256]
    var count: uint = 0
    var i: uint = 0
    while i < N {
        let rPlusZ = fieldSub(w.c[i], cs2.c[i])
        let rVal = fieldAdd(rPlusZ, ct0.c[i])
        let v1 = if gamma2Div == 32 { highBits32(fieldFromMont(rPlusZ)) } else { highBits88(fieldFromMont(rPlusZ)) }
        let r1 = if gamma2Div == 32 { highBits32(fieldFromMont(rVal)) } else { highBits88(fieldFromMont(rVal)) }
        let diff: uint8 = if v1 != r1 { 1 } else { 0 }
        h[i] = diff
        count += diff as uint
        i += 1
    }
    (h, count)
}

func useHintPoly(r: &Poly, h: &[uint8; 256], gamma2Div: uint32) -> [uint8; 256] {
    var w: [uint8; 256] = [0; 256]
    let m: uint8 = if gamma2Div == 32 { 16 } else { 44 }
    var i: uint = 0
    while i < N {
        let (var r1, r0) = if gamma2Div == 32 { decompose32(r.c[i]) } else { decompose88(r.c[i]) }
        if h[i] == 1 {
            if r0 > 0 {
                r1 = if r1 == m - 1 { 0 } else { r1 + 1 }
            } else {
                r1 = if r1 == 0 { m - 1 } else { r1 - 1 }
            }
        }
        w[i] = r1
        i += 1
    }
    w
}

func w1EncodeInto(xof: &mut Shake256, w: &[uint8; 256], gamma2Div: uint32) {
    if gamma2Div == 32 {
        var buf: [uint8; 128] = [0; 128]
        var i: uint = 0
        while i < N {
            buf[i / 2] = w[i] | (w[i + 1] << 4)
            i += 2
        }
        xof.update(&buf)
    } else {
        var buf: [uint8; 192] = [0; 192]
        var i: uint = 0
        while i < N {
            let b0 = w[i]
            let b1 = w[i + 1]
            let b2 = w[i + 2]
            let b3 = w[i + 3]
            let o = (3 * i) / 4
            buf[o] = b0 | (b1 << 6)
            buf[o + 1] = (b1 >> 2) | (b2 << 4)
            buf[o + 2] = (b2 >> 4) | (b3 << 2)
            i += 4
        }
        xof.update(&buf)
    }
}

func bitPack(out: &mut Vec<uint8>, r: &Poly, gamma1: uint) {
    if gamma1 == 17 {
        let b: int32 = 1 << 17
        var i: uint = 0
        while i < N {
            let w0 = (b - fieldCenteredMod(r.c[i])) as uint32
            let w1 = (b - fieldCenteredMod(r.c[i + 1])) as uint32
            let w2 = (b - fieldCenteredMod(r.c[i + 2])) as uint32
            let w3 = (b - fieldCenteredMod(r.c[i + 3])) as uint32
            out.push((w0 & 0xff) as uint8)
            out.push(((w0 >> 8) & 0xff) as uint8)
            out.push((((w0 >> 16) | (w1 << 2)) & 0xff) as uint8)
            out.push(((w1 >> 6) & 0xff) as uint8)
            out.push((((w1 >> 14) | (w2 << 4)) & 0xff) as uint8)
            out.push(((w2 >> 4) & 0xff) as uint8)
            out.push((((w2 >> 12) | (w3 << 6)) & 0xff) as uint8)
            out.push(((w3 >> 2) & 0xff) as uint8)
            out.push(((w3 >> 10) & 0xff) as uint8)
            i += 4
        }
    } else {
        let b: int32 = 1 << 19
        var i: uint = 0
        while i < N {
            let w0 = (b - fieldCenteredMod(r.c[i])) as uint32
            let w1 = (b - fieldCenteredMod(r.c[i + 1])) as uint32
            out.push((w0 & 0xff) as uint8)
            out.push(((w0 >> 8) & 0xff) as uint8)
            out.push((((w0 >> 16) | (w1 << 4)) & 0xff) as uint8)
            out.push(((w1 >> 4) & 0xff) as uint8)
            out.push(((w1 >> 12) & 0xff) as uint8)
            i += 2
        }
    }
}

func bitUnpack(v: &[uint8], gamma1: uint) -> Poly {
    var r = Poly.zero()
    if gamma1 == 17 {
        let b: uint32 = 1 << 17
        let mask: uint32 = (1 << 18) - 1
        var i: uint = 0
        var p: uint = 0
        while i < N {
            let w0 = (v[p] as uint32) | ((v[p + 1] as uint32) << 8) | ((v[p + 2] as uint32) << 16)
            r.c[i] = fieldSubToMont(b, w0 & mask)
            let w1 = ((v[p + 2] as uint32) >> 2) | ((v[p + 3] as uint32) << 6) | ((v[p + 4] as uint32) << 14)
            r.c[i + 1] = fieldSubToMont(b, w1 & mask)
            let w2 = ((v[p + 4] as uint32) >> 4) | ((v[p + 5] as uint32) << 4) | ((v[p + 6] as uint32) << 12)
            r.c[i + 2] = fieldSubToMont(b, w2 & mask)
            let w3 = ((v[p + 6] as uint32) >> 6) | ((v[p + 7] as uint32) << 2) | ((v[p + 8] as uint32) << 10)
            r.c[i + 3] = fieldSubToMont(b, w3 & mask)
            i += 4
            p += 9
        }
    } else {
        let b: uint32 = 1 << 19
        let mask: uint32 = (1 << 20) - 1
        var i: uint = 0
        var p: uint = 0
        while i < N {
            let w0 = (v[p] as uint32) | ((v[p + 1] as uint32) << 8) | ((v[p + 2] as uint32) << 16)
            r.c[i] = fieldSubToMont(b, w0 & mask)
            let w1 = ((v[p + 2] as uint32) >> 4) | ((v[p + 3] as uint32) << 4) | ((v[p + 4] as uint32) << 12)
            r.c[i + 1] = fieldSubToMont(b, w1 & mask)
            i += 2
            p += 5
        }
    }
    r
}

func coeffsExceedBound(w: &Poly, bound: uint32) -> bool {
    var i: uint = 0
    while i < N {
        if fieldInfinityNorm(w.c[i]) >= bound { return true }
        i += 1
    }
    false
}

func lowBitsExceedBound(w: &Poly, bound: uint32, gamma2Div: uint32) -> bool {
    var i: uint = 0
    while i < N {
        let (_, r0) = if gamma2Div == 32 { decompose32(w.c[i]) } else { decompose88(w.c[i]) }
        if ctAbsI32(r0) >= bound { return true }
        i += 1
    }
    false
}

func computeMu(tr: &[uint8; 64], msg: &[uint8], context: &[uint8]) -> Result<[uint8; 64]> {
    if context.len() > 255 {
        return Err(Error.new(ErrorKind.InvalidLength, "crypto/mldsa: context string must be <= 255 bytes"))
    }
    var xof = Shake256.new()
    xof.update(tr)
    xof.update(&[0, context.len() as uint8])
    xof.update(context)
    xof.update(msg)
    var mu: [uint8; 64] = [0; 64]
    xof.reader().read(&mut mu)
    Ok(mu)
}

// ============================================================================
// Public parameter-set markers and API
// ============================================================================

/// Parameters for an ML-DSA security level (`MlDsa44`, `MlDsa65`, `MlDsa87`).
public trait MlDsaParameters: Copy + Eq + static {
    const PUBLIC_KEY_LENGTH: uint
    const SIGNATURE_LENGTH: uint
    const NAME: &static string
    const K: uint
    const L: uint
    const ETA: uint
    const GAMMA1: uint
    const GAMMA2_DIV: uint32
    const LAMBDA: uint
    const TAU: uint
    const OMEGA: uint
}

/// ML-DSA-44 (FIPS 204, NIST category 2).
@derive(Clone, Copy, PartialEq, Eq, Debug)
public struct MlDsa44

implement MlDsaParameters for MlDsa44 {
    const PUBLIC_KEY_LENGTH: uint = 1312
    const SIGNATURE_LENGTH: uint = 2420
    const NAME: &static string = "ML-DSA-44"
    const K: uint = 4
    const L: uint = 4
    const ETA: uint = 2
    const GAMMA1: uint = 17
    const GAMMA2_DIV: uint32 = 88
    const LAMBDA: uint = 128
    const TAU: uint = 39
    const OMEGA: uint = 80
}

/// ML-DSA-65 (FIPS 204, NIST category 3 — recommended default).
@derive(Clone, Copy, PartialEq, Eq, Debug)
public struct MlDsa65

implement MlDsaParameters for MlDsa65 {
    const PUBLIC_KEY_LENGTH: uint = 1952
    const SIGNATURE_LENGTH: uint = 3309
    const NAME: &static string = "ML-DSA-65"
    const K: uint = 6
    const L: uint = 5
    const ETA: uint = 4
    const GAMMA1: uint = 19
    const GAMMA2_DIV: uint32 = 32
    const LAMBDA: uint = 192
    const TAU: uint = 49
    const OMEGA: uint = 55
}

/// ML-DSA-87 (FIPS 204, NIST category 5).
@derive(Clone, Copy, PartialEq, Eq, Debug)
public struct MlDsa87

implement MlDsaParameters for MlDsa87 {
    const PUBLIC_KEY_LENGTH: uint = 2592
    const SIGNATURE_LENGTH: uint = 4627
    const NAME: &static string = "ML-DSA-87"
    const K: uint = 8
    const L: uint = 7
    const ETA: uint = 2
    const GAMMA1: uint = 19
    const GAMMA2_DIV: uint32 = 32
    const LAMBDA: uint = 256
    const TAU: uint = 60
    const OMEGA: uint = 75
}

func paramsOf<P: MlDsaParameters>() -> Params {
    Params {
        k: P.K, l: P.L, eta: P.ETA, gamma1: P.GAMMA1,
        gamma2Div: P.GAMMA2_DIV, lambda: P.LAMBDA, tau: P.TAU, omega: P.OMEGA,
    }
}

/// An ML-DSA signing private key, stored as its 32-byte seed plus precomputed
/// matrices. Zeroed on drop.
public struct PrivateKey<P: MlDsaParameters> {
    seed: [uint8; 32]
    pubRaw: Vec<uint8>
    tr: [uint8; 64]
    a: Vec<Poly>
    s1: Vec<Poly>
    s2: Vec<Poly>
    t0: Vec<Poly>
    kSecret: [uint8; 32]
    params: PhantomData<P>
}

/// An ML-DSA public verification key.
public struct PublicKey<P: MlDsaParameters> {
    raw: Vec<uint8>
    tr: [uint8; 64]
    params: PhantomData<P>
}

/// An ML-DSA signature.
public struct Signature<P: MlDsaParameters> {
    bytes: Vec<uint8>
    params: PhantomData<P>
}

implement<P: MlDsaParameters> PrivateKey<P> {
    /// Generates a fresh ML-DSA key pair from the OS random generator.
    public func generate() -> PrivateKey<P> {
        var seed: [uint8; 32] = [0; 32]
        random.fill(&mut seed)
        let key = PrivateKey<P>.fromSeed(&seed)
        zeroize(&mut seed)
        key
    }

    /// Derives an ML-DSA key pair from a 32-byte seed (FIPS 204 Algorithm 6).
    public func fromSeed(seed: &[uint8; 32]) -> PrivateKey<P> {
        let p = paramsOf<P>()
        var xi = Shake256.new()
        xi.update(seed)
        xi.update(&[p.k as uint8, p.l as uint8])
        var reader = xi.reader()
        var rho: [uint8; 32] = [0; 32]
        var rhoPrime: [uint8; 64] = [0; 64]
        var kSecret: [uint8; 32] = [0; 32]
        reader.read(&mut rho)
        reader.read(&mut rhoPrime)
        reader.read(&mut kSecret)

        var a: Vec<Poly> = Vec.withCapacity(p.k * p.l)
        var r: uint = 0
        while r < p.k {
            var s: uint = 0
            while s < p.l {
                a.push(sampleNtt(&rho, s as uint8, r as uint8))
                s += 1
            }
            r += 1
        }

        var s1: Vec<Poly> = Vec.withCapacity(p.l)
        r = 0
        while r < p.l {
            s1.push(sampleBoundedPoly(&rhoPrime, r as uint8, p.eta).ntt())
            r += 1
        }
        var s2: Vec<Poly> = Vec.withCapacity(p.k)
        r = 0
        while r < p.k {
            s2.push(sampleBoundedPoly(&rhoPrime, (p.l + r) as uint8, p.eta).ntt())
            r += 1
        }
        zeroize(&mut rhoPrime)

        // t = INTT(A * s1 + s2), split into (t1, t0) = Power2Round(t)
        var pubRaw: Vec<uint8> = Vec.withCapacity(P.PUBLIC_KEY_LENGTH)
        pubRaw.extendFromSlice(&rho)
        var t0: Vec<Poly> = Vec.withCapacity(p.k)

        var i: uint = 0
        while i < p.k {
            var tHat = s2[i]
            var j: uint = 0
            while j < p.l {
                tHat = tHat.add(&a[i * p.l + j].nttMul(&s1[j]))
                j += 1
            }
            let ti = tHat.inverseNtt()
            var t1Row: [uint16; 256] = [0; 256]
            var t0Row = Poly.zero()
            j = 0
            while j < N {
                let (hi, lo) = power2Round(ti.c[j])
                t1Row[j] = hi
                t0Row.c[j] = lo
                j += 1
            }
            t0.push(t0Row.ntt())
            // Pack 10-bit t1 coefficients (4 per 5 bytes) directly into pubRaw.
            j = 0
            while j < N {
                let c0 = t1Row[j]
                let c1 = t1Row[j + 1]
                let c2 = t1Row[j + 2]
                let c3 = t1Row[j + 3]
                pubRaw.push((c0 & 0xff) as uint8)
                pubRaw.push((((c0 >> 8) | (c1 << 2)) & 0xff) as uint8)
                pubRaw.push((((c1 >> 6) | (c2 << 4)) & 0xff) as uint8)
                pubRaw.push((((c2 >> 4) | (c3 << 6)) & 0xff) as uint8)
                pubRaw.push(((c3 >> 2) & 0xff) as uint8)
                j += 4
            }
            i += 1
        }

        var trXof = Shake256.new()
        trXof.update(pubRaw.asSlice())
        var tr: [uint8; 64] = [0; 64]
        trXof.reader().read(&mut tr)

        PrivateKey {
            seed: *seed, pubRaw, tr, a, s1, s2, t0, kSecret, params: PhantomData,
        }
    }

    public func fromBytes(bytes: &[uint8]) -> Result<PrivateKey<P>> {
        if bytes.len() != 32 {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/mldsa: private key seed must be 32 bytes"))
        }
        var seed: [uint8; 32] = [0; 32]
        copyInto(&mut seed, bytes)
        let key = PrivateKey<P>.fromSeed(&seed)
        zeroize(&mut seed)
        Ok(key)
    }

    public func toBytes(&self) -> SecretBytes<32> {
        SecretBytes.new(self.seed)
    }

    public func publicKey(&self) -> PublicKey<P> {
        PublicKey {
            raw: sliceToVec(self.pubRaw.asSlice()),
            tr: self.tr,
            params: PhantomData,
        }
    }

    /// Signs `message` with optional `context` string (`<= 255` bytes) using
    /// hedged FIPS 204 signing (32 bytes of fresh OS randomness).
    public func sign(&self, message: &[uint8], context: &[uint8]) -> Result<Signature<P>> {
        let mu = computeMu(&self.tr, message, context)?
        var rnd: [uint8; 32] = [0; 32]
        random.fill(&mut rnd)
        let sig = self.signInternal(&mu, &rnd)
        zeroize(&mut rnd)
        Ok(Signature { bytes: sig, params: PhantomData })
    }

    /// Deterministic FIPS 204 signing (`rnd = 0^32`), for known-answer tests.
    public func signDeterministic(&self, message: &[uint8], context: &[uint8]) -> Result<Signature<P>> {
        let mu = computeMu(&self.tr, message, context)?
        let rnd: [uint8; 32] = [0; 32]
        Ok(Signature { bytes: self.signInternal(&mu, &rnd), params: PhantomData })
    }

    func signInternal(&self, mu: &[uint8; 64], rnd: &[uint8; 32]) -> Vec<uint8> {
        let p = paramsOf<P>()
        let beta = (p.tau * p.eta) as uint32
        let gamma1: uint32 = 1 << (p.gamma1 as uint32)
        let gamma1Beta = gamma1 - beta
        let gamma2 = (Q - 1) / p.gamma2Div
        let gamma2Beta = gamma2 - beta

        var nXof = Shake256.new()
        nXof.update(&self.kSecret)
        nXof.update(rnd)
        nXof.update(mu)
        var nonce: [uint8; 64] = [0; 64]
        nXof.reader().read(&mut nonce)

        let yBytesLen = ((p.gamma1 + 1) * N) / 8
        let chLen = p.lambda / 4
        var kappa: uint16 = 0

        while true {
            var y: Vec<Poly> = Vec.withCapacity(p.l)
            var r: uint = 0
            while r < p.l {
                var yXof = Shake256.new()
                yXof.update(&nonce)
                yXof.update(&[(kappa & 0xff) as uint8, (kappa >> 8) as uint8])
                kappa = kappa.wrappingAdd(1)
                var v: Vec<uint8> = vec[0; yBytesLen]
                yXof.reader().read(v.asMutSlice())
                y.push(bitUnpack(v.asSlice(), p.gamma1))
                r += 1
            }

            var yHat: Vec<Poly> = Vec.withCapacity(p.l)
            var i: uint = 0
            while i < p.l { yHat.push(y[i].ntt()); i += 1 }

            var w: Vec<Poly> = Vec.withCapacity(p.k)
            i = 0
            while i < p.k {
                var wHat = Poly.zero()
                var j: uint = 0
                while j < p.l {
                    wHat = wHat.add(&self.a[i * p.l + j].nttMul(&yHat[j]))
                    j += 1
                }
                w.push(wHat.inverseNtt())
                i += 1
            }

            var chXof = Shake256.new()
            chXof.update(mu)
            i = 0
            while i < p.k {
                let w1i = highBitsPoly(&w[i], p.gamma2Div)
                w1EncodeInto(&mut chXof, &w1i, p.gamma2Div)
                i += 1
            }
            var ch: Vec<uint8> = vec[0; chLen]
            chXof.reader().read(ch.asMutSlice())

            let cHat = sampleInBall(ch.asSlice(), p.tau).ntt()

            var rejected = false
            var z: Vec<Poly> = Vec.withCapacity(p.l)
            i = 0
            while i < p.l {
                let cs1 = cHat.nttMul(&self.s1[i]).inverseNtt()
                let zi = y[i].add(&cs1)
                if coeffsExceedBound(&zi, gamma1Beta) {
                    rejected = true
                    break
                }
                z.push(zi)
                i += 1
            }
            if rejected { continue }

            var cs2: Vec<Poly> = Vec.withCapacity(p.k)
            i = 0
            while i < p.k {
                let cs2i = cHat.nttMul(&self.s2[i]).inverseNtt()
                let r0 = w[i].sub(&cs2i)
                if lowBitsExceedBound(&r0, gamma2Beta, p.gamma2Div) {
                    rejected = true
                    break
                }
                cs2.push(cs2i)
                i += 1
            }
            if rejected { continue }

            var ct0: Vec<Poly> = Vec.withCapacity(p.k)
            i = 0
            while i < p.k {
                let ct0i = cHat.nttMul(&self.t0[i]).inverseNtt()
                if coeffsExceedBound(&ct0i, gamma2) {
                    rejected = true
                    break
                }
                ct0.push(ct0i)
                i += 1
            }
            if rejected { continue }

            var hints: Vec<[uint8; 256]> = Vec.withCapacity(p.k)
            var count1s: uint = 0
            i = 0
            while i < p.k {
                let (hi, cnt) = makeHintPoly(&ct0[i], &w[i], &cs2[i], p.gamma2Div)
                hints.push(hi)
                count1s += cnt
                i += 1
            }
            if count1s > p.omega { continue }

            // Encode signature: ch || bitPack(z) || hintEncode(hints).
            var sig: Vec<uint8> = Vec.withCapacity(P.SIGNATURE_LENGTH)
            sig.extendFromSlice(ch.asSlice())
            i = 0
            while i < p.l {
                bitPack(&mut sig, &z[i], p.gamma1)
                i += 1
            }
            var hintBytes: Vec<uint8> = vec[0; p.omega + p.k]
            var hIdx: uint = 0
            i = 0
            while i < p.k {
                var j: uint = 0
                while j < N {
                    if hints[i][j] != 0 {
                        hintBytes[hIdx] = j as uint8
                        hIdx += 1
                    }
                    j += 1
                }
                hintBytes[p.omega + i] = hIdx as uint8
                i += 1
            }
            sig.extendFromSlice(hintBytes.asSlice())
            zeroize(&mut nonce)
            return sig
        }
        vec[]
    }
}

implement<P: MlDsaParameters> Debug for PrivateKey<P> {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("mldsa.PrivateKey<{}>(..)", P.NAME).asStr())
    }
}

implement<P: MlDsaParameters> Drop for PrivateKey<P> {
    func drop(&mut self) {
        zeroize(&mut self.seed)
        zeroize(&mut self.kSecret)
        var i: uint = 0
        while i < self.s1.len() { zeroizeWords(&mut self.s1[i].c); i += 1 }
        i = 0
        while i < self.s2.len() { zeroizeWords(&mut self.s2[i].c); i += 1 }
        i = 0
        while i < self.t0.len() { zeroizeWords(&mut self.t0[i].c); i += 1 }
    }
}

implement<P: MlDsaParameters> PublicKey<P> {
    public func fromBytes(bytes: &[uint8]) -> Result<PublicKey<P>> {
        if bytes.len() != P.PUBLIC_KEY_LENGTH {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/mldsa: invalid public key length"))
        }
        var trXof = Shake256.new()
        trXof.update(bytes)
        var tr: [uint8; 64] = [0; 64]
        trXof.reader().read(&mut tr)
        Ok(PublicKey { raw: sliceToVec(bytes), tr, params: PhantomData })
    }

    public func toBytes(&self) -> Vec<uint8> {
        sliceToVec(self.raw.asSlice())
    }

    /// Verifies `signature` over `message` and `context` (FIPS 204 Algorithm 3).
    public func verify(&self, message: &[uint8], context: &[uint8], signature: &Signature<P>) -> Result<()> {
        let mu = match computeMu(&self.tr, message, context) {
            Ok(m) => m
            Err(_) => return Err(Error.verificationFailed())
        }
        let sig = signature.bytes.asSlice()
        if sig.len() != P.SIGNATURE_LENGTH {
            return Err(Error.verificationFailed())
        }
        let p = paramsOf<P>()
        let beta = (p.tau * p.eta) as uint32
        let gamma1Beta = ((1 as uint32) << (p.gamma1 as uint32)) - beta

        // Decode pk: rho || t1
        let rho = &self.raw[0..32]
        var t1Hat: Vec<Poly> = Vec.withCapacity(p.k)
        var pos: uint = 32
        var i: uint = 0
        while i < p.k {
            var poly = Poly.zero()
            var j: uint = 0
            while j < N {
                let b0 = self.raw[pos] as uint32
                let b1 = self.raw[pos + 1] as uint32
                let b2 = self.raw[pos + 2] as uint32
                let b3 = self.raw[pos + 3] as uint32
                let b4 = self.raw[pos + 4] as uint32
                let c0 = b0 | ((b1 & 3) << 8)
                let c1 = (b1 >> 2) | ((b2 & 15) << 6)
                let c2 = (b2 >> 4) | ((b3 & 63) << 4)
                let c3 = (b3 >> 6) | (b4 << 2)
                poly.c[j] = fieldToMont(c0 << 13).unwrap()
                poly.c[j + 1] = fieldToMont(c1 << 13).unwrap()
                poly.c[j + 2] = fieldToMont(c2 << 13).unwrap()
                poly.c[j + 3] = fieldToMont(c3 << 13).unwrap()
                j += 4
                pos += 5
            }
            t1Hat.push(poly.ntt())
            i += 1
        }

        // Decode sig: ch || z || hints
        let chLen = p.lambda / 4
        let ch = &sig[0..chLen]
        let zPolyLen = ((p.gamma1 + 1) * N) / 8
        var zHat: Vec<Poly> = Vec.withCapacity(p.l)
        pos = chLen
        i = 0
        while i < p.l {
            let zi = bitUnpack(&sig[pos..pos + zPolyLen], p.gamma1)
            if coeffsExceedBound(&zi, gamma1Beta) {
                return Err(Error.verificationFailed())
            }
            zHat.push(zi.ntt())
            pos += zPolyLen
            i += 1
        }

        // Strict hint decoding
        let hintSlice = &sig[pos..sig.len()]
        if hintSlice.len() != p.omega + p.k {
            return Err(Error.verificationFailed())
        }
        var hints: Vec<[uint8; 256]> = vec[[0; 256]; p.k]
        var idx: uint = 0
        i = 0
        while i < p.k {
            let limit = hintSlice[p.omega + i] as uint
            if limit < idx || limit > p.omega {
                return Err(Error.verificationFailed())
            }
            let first = idx
            while idx < limit {
                if idx > first && hintSlice[idx - 1] >= hintSlice[idx] {
                    return Err(Error.verificationFailed())
                }
                hints[i][hintSlice[idx] as uint] = 1
                idx += 1
            }
            i += 1
        }
        while idx < p.omega {
            if hintSlice[idx] != 0 {
                return Err(Error.verificationFailed())
            }
            idx += 1
        }

        let cHat = sampleInBall(ch, p.tau).ntt()

        var chXof = Shake256.new()
        chXof.update(&mu)
        i = 0
        while i < p.k {
            var wHat = Poly.zero()
            var j: uint = 0
            while j < p.l {
                let aij = sampleNtt(rho, j as uint8, i as uint8)
                wHat = wHat.add(&aij.nttMul(&zHat[j]))
                j += 1
            }
            wHat = wHat.sub(&cHat.nttMul(&t1Hat[i]))
            let wi = wHat.inverseNtt()
            let w1i = useHintPoly(&wi, &hints[i], p.gamma2Div)
            w1EncodeInto(&mut chXof, &w1i, p.gamma2Div)
            i += 1
        }
        var computedCh: Vec<uint8> = vec[0; chLen]
        chXof.reader().read(computedCh.asMutSlice())

        if constantTimeEquals(ch, computedCh.asSlice()) {
            Ok(())
        } else {
            Err(Error.verificationFailed())
        }
    }
}

implement<P: MlDsaParameters> Clone for PublicKey<P> {
    func clone(&self) -> PublicKey<P> {
        PublicKey { raw: sliceToVec(self.raw.asSlice()), tr: self.tr, params: PhantomData }
    }
}

implement<P: MlDsaParameters> PartialEq for PublicKey<P> {
    func eq(&self, other: &PublicKey<P>) -> bool {
        self.raw == other.raw
    }
}

implement<P: MlDsaParameters> Eq for PublicKey<P> {}

implement<P: MlDsaParameters> Debug for PublicKey<P> {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("mldsa.PublicKey<{}>({} bytes)", P.NAME, self.raw.len()).asStr())
    }
}

implement<P: MlDsaParameters> Signature<P> {
    public func fromBytes(bytes: &[uint8]) -> Result<Signature<P>> {
        if bytes.len() != P.SIGNATURE_LENGTH {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/mldsa: invalid signature length"))
        }
        Ok(Signature { bytes: sliceToVec(bytes), params: PhantomData })
    }

    public func asBytes(&self) -> &[uint8] { self.bytes.asSlice() }
    public func toBytes(&self) -> Vec<uint8> { sliceToVec(self.bytes.asSlice()) }
}

implement<P: MlDsaParameters> Clone for Signature<P> {
    func clone(&self) -> Signature<P> {
        Signature { bytes: sliceToVec(self.bytes.asSlice()), params: PhantomData }
    }
}

implement<P: MlDsaParameters> PartialEq for Signature<P> {
    func eq(&self, other: &Signature<P>) -> bool {
        self.bytes == other.bytes
    }
}

implement<P: MlDsaParameters> Eq for Signature<P> {}

implement<P: MlDsaParameters> Debug for Signature<P> {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("mldsa.Signature<{}>({} bytes)", P.NAME, self.bytes.len()).asStr())
    }
}
