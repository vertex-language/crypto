// NIST prime curves P-256, P-384 and P-521 (FIPS 186-4 / SEC 2).
//
// Constant-time CIOS Montgomery arithmetic over fixed limb arrays (4, 6 and 9
// 64-bit limbs) paired with Renes–Costello–Batina complete projective point
// addition and doubling for a = -3 (ePrint 2015/1060 §A.2, as in Go's
// `nistec`). Shared internally by `crypto/ecdh` and `crypto/ecdsa`.

package crypto

import { blackBox } from "hint"
import random from "random"

/// A NIST prime-order elliptic curve marker: `P256`, `P384` or `P521`.
public trait Curve: Copy + Eq + static {
    /// Coordinate and scalar size in bytes (32, 48 or 66).
    const FIELD_SIZE: uint
    /// Uncompressed SEC 1 point size in bytes (`1 + 2 * FIELD_SIZE`).
    const UNCOMPRESSED_SIZE: uint
    /// Standard curve name.
    const NAME: &static string
    /// Paired ECDSA signature algorithm (`EcdsaP256Sha256`, …).
    const SIGNATURE_ALGORITHM: SignatureAlgorithm
    /// Default hash function paired with this curve.
    type DefaultHash: HashFunction
    /// Hashes `message` with this curve's paired hash function.
    func hashMessage(message: &[uint8]) -> Digest<Self.DefaultHash>
}

/// NIST P-256 (secp256r1 / prime256v1).
@derive(Clone, Copy, PartialEq, Eq, Debug)
public struct P256

implement Curve for P256 {
    const FIELD_SIZE: uint = 32
    const UNCOMPRESSED_SIZE: uint = 65
    const NAME: &static string = "P-256"
    const SIGNATURE_ALGORITHM: SignatureAlgorithm = SignatureAlgorithm.EcdsaP256Sha256
    type DefaultHash = Sha256
    func hashMessage(message: &[uint8]) -> Digest<Sha256> { Sha256.hash(message) }
}

/// NIST P-384 (secp384r1).
@derive(Clone, Copy, PartialEq, Eq, Debug)
public struct P384

implement Curve for P384 {
    const FIELD_SIZE: uint = 48
    const UNCOMPRESSED_SIZE: uint = 97
    const NAME: &static string = "P-384"
    const SIGNATURE_ALGORITHM: SignatureAlgorithm = SignatureAlgorithm.EcdsaP384Sha384
    type DefaultHash = Sha384
    func hashMessage(message: &[uint8]) -> Digest<Sha384> { Sha384.hash(message) }
}

/// NIST P-521 (secp521r1).
@derive(Clone, Copy, PartialEq, Eq, Debug)
public struct P521

implement Curve for P521 {
    const FIELD_SIZE: uint = 66
    const UNCOMPRESSED_SIZE: uint = 133
    const NAME: &static string = "P-521"
    const SIGNATURE_ALGORITHM: SignatureAlgorithm = SignatureAlgorithm.EcdsaP521Sha512
    type DefaultHash = Sha512
    func hashMessage(message: &[uint8]) -> Digest<Sha512> { Sha512.hash(message) }
}

// ============================================================================
// Constant-time fixed-limb Montgomery arithmetic (N = 4, 6, or 9)
// ============================================================================

func ctMask(bit: uint64) -> uint64 {
    blackBox(0 as uint64).wrappingSub(bit)
}

func limbsIsZero<const N: uint>(a: &[uint64; N]) -> uint64 {
    var acc: uint64 = 0
    var i: uint = 0
    while i < N {
        acc |= a[i]
        i += 1
    }
    let nz = (acc | acc.wrappingNeg()) >> 63
    1 - nz
}

func limbsEq<const N: uint>(a: &[uint64; N], b: &[uint64; N]) -> uint64 {
    var diff: uint64 = 0
    var i: uint = 0
    while i < N {
        diff |= a[i] ^ b[i]
        i += 1
    }
    let nz = (diff | diff.wrappingNeg()) >> 63
    1 - nz
}

/// Returns 1 if `a < b`, 0 if `a >= b` (constant time).
func limbsLt<const N: uint>(a: &[uint64; N], b: &[uint64; N]) -> uint64 {
    var borrow: uint64 = 0
    var i: uint = 0
    while i < N {
        let diff = (a[i] as uint128).wrappingSub(b[i] as uint128).wrappingSub(borrow as uint128)
        borrow = ((diff >> 127) & 1) as uint64
        i += 1
    }
    borrow
}

func limbsSelect<const N: uint>(a: &[uint64; N], b: &[uint64; N], cond: uint64) -> [uint64; N] {
    let m = ctMask(cond)
    let nm = !m
    var out: [uint64; N] = [0; N]
    var i: uint = 0
    while i < N {
        out[i] = (m & a[i]) | (nm & b[i])
        i += 1
    }
    out
}

func subIfGe<const N: uint>(r: &[uint64; N], carry: uint64, modulus: &[uint64; N]) -> [uint64; N] {
    var d: [uint64; N] = [0; N]
    var borrow: uint64 = 0
    var i: uint = 0
    while i < N {
        let diff = (r[i] as uint128).wrappingSub(modulus[i] as uint128).wrappingSub(borrow as uint128)
        d[i] = diff as uint64
        borrow = ((diff >> 127) & 1) as uint64
        i += 1
    }
    let top = (carry as uint128).wrappingSub(borrow as uint128)
    let underflow = ((top >> 127) & 1) as uint64
    limbsSelect(r, &d, underflow)
}

func addMod<const N: uint>(a: &[uint64; N], b: &[uint64; N], modulus: &[uint64; N]) -> [uint64; N] {
    var r: [uint64; N] = [0; N]
    var carry: uint64 = 0
    var i: uint = 0
    while i < N {
        let sum = (a[i] as uint128) + (b[i] as uint128) + (carry as uint128)
        r[i] = sum as uint64
        carry = (sum >> 64) as uint64
        i += 1
    }
    subIfGe(&r, carry, modulus)
}

func subMod<const N: uint>(a: &[uint64; N], b: &[uint64; N], modulus: &[uint64; N]) -> [uint64; N] {
    var d: [uint64; N] = [0; N]
    var borrow: uint64 = 0
    var i: uint = 0
    while i < N {
        let diff = (a[i] as uint128).wrappingSub(b[i] as uint128).wrappingSub(borrow as uint128)
        d[i] = diff as uint64
        borrow = ((diff >> 127) & 1) as uint64
        i += 1
    }
    let m = ctMask(borrow)
    var out: [uint64; N] = [0; N]
    var carry: uint64 = 0
    i = 0
    while i < N {
        let sum = (d[i] as uint128) + ((modulus[i] & m) as uint128) + (carry as uint128)
        out[i] = sum as uint64
        carry = (sum >> 64) as uint64
        i += 1
    }
    out
}

/// CIOS Montgomery multiplication: `a * b * R^(-1) mod modulus`.
func montMul<const N: uint>(
    a: &[uint64; N],
    b: &[uint64; N],
    modulus: &[uint64; N],
    mInv: uint64,
) -> [uint64; N] {
    var t: [uint64; N] = [0; N]
    var tHi: uint64 = 0
    var i: uint = 0
    while i < N {
        let bi = b[i] as uint128
        var c: uint128 = 0
        var j: uint = 0
        while j < N {
            let p = (t[j] as uint128) + (a[j] as uint128) * bi + c
            t[j] = p as uint64
            c = p >> 64
            j += 1
        }
        let s = (tHi as uint128) + c
        tHi = s as uint64
        let tHi2 = (s >> 64) as uint64

        let m = t[0].wrappingMul(mInv) as uint128
        let p0 = (t[0] as uint128) + m * (modulus[0] as uint128)
        var mc = p0 >> 64
        j = 1
        while j < N {
            let pj = (t[j] as uint128) + m * (modulus[j] as uint128) + mc
            t[j - 1] = pj as uint64
            mc = pj >> 64
            j += 1
        }
        let pEnd = (tHi as uint128) + mc
        t[N - 1] = pEnd as uint64
        tHi = tHi2 + ((pEnd >> 64) as uint64)
        i += 1
    }
    subIfGe(&t, tHi, modulus)
}

/// Constant-time modular exponentiation in Montgomery form (`base^exp mod modulus`).
func montPow<const N: uint>(
    base: &[uint64; N],
    exp: &[uint64; N],
    modulus: &[uint64; N],
    mInv: uint64,
    rMod: &[uint64; N],
) -> [uint64; N] {
    var acc = *rMod
    var limbIdx: int32 = (N as int32) - 1
    while limbIdx >= 0 {
        let w = exp[limbIdx as uint]
        var bit: int32 = 63
        while bit >= 0 {
            acc = montMul(&acc, &acc, modulus, mInv)
            let prod = montMul(&acc, base, modulus, mInv)
            let b = (w >> (bit as uint32)) & 1
            acc = limbsSelect(&prod, &acc, b)
            bit -= 1
        }
        limbIdx -= 1
    }
    acc
}

func limbsFromBeBytes<const N: uint>(bytes: &[uint8]) -> [uint64; N] {
    var out: [uint64; N] = [0; N]
    let len = bytes.len()
    var i: uint = 0
    while i < len {
        let byteVal = bytes[len - 1 - i] as uint64
        let limbIdx = i / 8
        let shift = ((i & 7) * 8) as uint32
        if limbIdx < N {
            out[limbIdx] |= byteVal << shift
        }
        i += 1
    }
    out
}

func limbsToBeBytes<const N: uint>(limbs: &[uint64; N], fieldSize: uint) -> Vec<uint8> {
    var out: Vec<uint8> = vec[0; fieldSize]
    var i: uint = 0
    while i < fieldSize {
        let limbIdx = i / 8
        let shift = ((i & 7) * 8) as uint32
        let byteVal = if limbIdx < N { ((limbs[limbIdx] >> shift) & 0xff) as uint8 } else { 0 }
        out[fieldSize - 1 - i] = byteVal
        i += 1
    }
    out
}

// ============================================================================
// Complete projective curve operations (a = -3) over generic limb count N
// ============================================================================

struct CurveSpec<const N: uint> {
    fieldSize: uint
    qBits: uint
    p: [uint64; N]
    pInv: uint64
    pR: [uint64; N]
    pR2: [uint64; N]
    pM2: [uint64; N]
    bM: [uint64; N]
    gxM: [uint64; N]
    gyM: [uint64; N]
    n: [uint64; N]
    nInv: uint64
    nR: [uint64; N]
    nR2: [uint64; N]
    nM2: [uint64; N]
}

@derive(Clone, Copy)
struct ProjPoint<const N: uint> {
    x: [uint64; N]
    y: [uint64; N]
    z: [uint64; N]
}

func ptInfinity<const N: uint>(spec: &CurveSpec<N>) -> ProjPoint<N> {
    ProjPoint { x: [0; N], y: spec.pR, z: [0; N] }
}

func ptGenerator<const N: uint>(spec: &CurveSpec<N>) -> ProjPoint<N> {
    ProjPoint { x: spec.gxM, y: spec.gyM, z: spec.pR }
}

func ptSelect<const N: uint>(a: &ProjPoint<N>, b: &ProjPoint<N>, cond: uint64) -> ProjPoint<N> {
    ProjPoint {
        x: limbsSelect(&a.x, &b.x, cond),
        y: limbsSelect(&a.y, &b.y, cond),
        z: limbsSelect(&a.z, &b.z, cond),
    }
}

/// Complete addition for a = -3 (Renes–Costello–Batina 2015, §A.2).
func ptAdd<const N: uint>(spec: &CurveSpec<N>, p1: &ProjPoint<N>, p2: &ProjPoint<N>) -> ProjPoint<N> {
    let p = &spec.p
    let inv = spec.pInv
    let b = &spec.bM

    let t0 = montMul(&p1.x, &p2.x, p, inv)
    let t1 = montMul(&p1.y, &p2.y, p, inv)
    let t2 = montMul(&p1.z, &p2.z, p, inv)
    var t3 = addMod(&p1.x, &p1.y, p)
    var t4 = addMod(&p2.x, &p2.y, p)
    t3 = montMul(&t3, &t4, p, inv)
    t4 = addMod(&t0, &t1, p)
    t3 = subMod(&t3, &t4, p)
    t4 = addMod(&p1.y, &p1.z, p)
    var x3 = addMod(&p2.y, &p2.z, p)
    t4 = montMul(&t4, &x3, p, inv)
    x3 = addMod(&t1, &t2, p)
    t4 = subMod(&t4, &x3, p)
    x3 = addMod(&p1.x, &p1.z, p)
    var y3 = addMod(&p2.x, &p2.z, p)
    x3 = montMul(&x3, &y3, p, inv)
    y3 = addMod(&t0, &t2, p)
    y3 = subMod(&x3, &y3, p)
    var z3 = montMul(b, &t2, p, inv)
    x3 = subMod(&y3, &z3, p)
    z3 = addMod(&x3, &x3, p)
    x3 = addMod(&x3, &z3, p)
    z3 = subMod(&t1, &x3, p)
    x3 = addMod(&t1, &x3, p)
    y3 = montMul(b, &y3, p, inv)
    var t1b = addMod(&t2, &t2, p)
    var t2b = addMod(&t1b, &t2, p)
    y3 = subMod(&y3, &t2b, p)
    y3 = subMod(&y3, &t0, p)
    t1b = addMod(&y3, &y3, p)
    y3 = addMod(&t1b, &y3, p)
    t1b = addMod(&t0, &t0, p)
    var t0b = addMod(&t1b, &t0, p)
    t0b = subMod(&t0b, &t2b, p)
    t1b = montMul(&t4, &y3, p, inv)
    t2b = montMul(&t0b, &y3, p, inv)
    y3 = montMul(&x3, &z3, p, inv)
    y3 = addMod(&y3, &t2b, p)
    x3 = montMul(&t3, &x3, p, inv)
    x3 = subMod(&x3, &t1b, p)
    z3 = montMul(&t4, &z3, p, inv)
    t1b = montMul(&t3, &t0b, p, inv)
    z3 = addMod(&z3, &t1b, p)

    ProjPoint { x: x3, y: y3, z: z3 }
}

/// Complete doubling for a = -3 (Renes–Costello–Batina 2015, §A.2).
func ptDouble<const N: uint>(spec: &CurveSpec<N>, pt: &ProjPoint<N>) -> ProjPoint<N> {
    let p = &spec.p
    let inv = spec.pInv
    let b = &spec.bM

    var t0 = montMul(&pt.x, &pt.x, p, inv)
    let t1 = montMul(&pt.y, &pt.y, p, inv)
    var t2 = montMul(&pt.z, &pt.z, p, inv)
    var t3 = montMul(&pt.x, &pt.y, p, inv)
    t3 = addMod(&t3, &t3, p)
    var z3 = montMul(&pt.x, &pt.z, p, inv)
    z3 = addMod(&z3, &z3, p)
    var y3 = montMul(b, &t2, p, inv)
    y3 = subMod(&y3, &z3, p)
    var x3 = addMod(&y3, &y3, p)
    y3 = addMod(&x3, &y3, p)
    x3 = subMod(&t1, &y3, p)
    y3 = addMod(&t1, &y3, p)
    y3 = montMul(&x3, &y3, p, inv)
    x3 = montMul(&x3, &t3, p, inv)
    t3 = addMod(&t2, &t2, p)
    t2 = addMod(&t2, &t3, p)
    z3 = montMul(b, &z3, p, inv)
    z3 = subMod(&z3, &t2, p)
    z3 = subMod(&z3, &t0, p)
    t3 = addMod(&z3, &z3, p)
    z3 = addMod(&z3, &t3, p)
    t3 = addMod(&t0, &t0, p)
    t0 = addMod(&t3, &t0, p)
    t0 = subMod(&t0, &t2, p)
    t0 = montMul(&t0, &z3, p, inv)
    y3 = addMod(&y3, &t0, p)
    t0 = montMul(&pt.y, &pt.z, p, inv)
    t0 = addMod(&t0, &t0, p)
    z3 = montMul(&t0, &z3, p, inv)
    x3 = subMod(&x3, &z3, p)
    z3 = montMul(&t0, &t1, p, inv)
    z3 = addMod(&z3, &z3, p)
    z3 = addMod(&z3, &z3, p)

    ProjPoint { x: x3, y: y3, z: z3 }
}

/// Constant-time 4-bit fixed-window scalar multiplication.
func ptScalarMult<const N: uint>(
    spec: &CurveSpec<N>,
    pt: &ProjPoint<N>,
    scalarBe: &[uint8],
) -> ProjPoint<N> {
    var table: [ProjPoint<N>; 16] = [ptInfinity(spec); 16]
    table[1] = *pt
    var i: uint = 2
    while i < 16 {
        table[i] = ptAdd(spec, &table[i - 1], pt)
        i += 1
    }
    var acc = ptInfinity(spec)
    var byteIdx: uint = 0
    while byteIdx < scalarBe.len() {
        let byte = scalarBe[byteIdx]
        let hi = (byte >> 4) as uint
        let lo = (byte & 15) as uint

        acc = ptDouble(spec, &ptDouble(spec, &ptDouble(spec, &ptDouble(spec, &acc))))
        var pick = table[0]
        var k: uint = 1
        while k < 16 {
            let eq = if k == hi { 1 as uint64 } else { 0 as uint64 }
            pick = ptSelect(&table[k], &pick, blackBox(eq))
            k += 1
        }
        acc = ptAdd(spec, &acc, &pick)

        acc = ptDouble(spec, &ptDouble(spec, &ptDouble(spec, &ptDouble(spec, &acc))))
        pick = table[0]
        k = 1
        while k < 16 {
            let eq = if k == lo { 1 as uint64 } else { 0 as uint64 }
            pick = ptSelect(&table[k], &pick, blackBox(eq))
            k += 1
        }
        acc = ptAdd(spec, &acc, &pick)
        byteIdx += 1
    }
    acc
}

/// Decodes and strictly validates an uncompressed SEC 1 point `0x04 || X || Y`.
func ptFromUncompressed<const N: uint>(spec: &CurveSpec<N>, bytes: &[uint8]) -> Option<ProjPoint<N>> {
    if bytes.len() != 1 + 2 * spec.fieldSize || bytes[0] != 0x04 {
        return None
    }
    let fs = spec.fieldSize
    let xRaw = limbsFromBeBytes<N>(&bytes[1..1 + fs])
    let yRaw = limbsFromBeBytes<N>(&bytes[1 + fs..1 + 2 * fs])
    if limbsLt(&xRaw, &spec.p) == 0 || limbsLt(&yRaw, &spec.p) == 0 {
        return None
    }
    let xM = montMul(&xRaw, &spec.pR2, &spec.p, spec.pInv)
    let yM = montMul(&yRaw, &spec.pR2, &spec.p, spec.pInv)

    // Verify y^2 == x^3 - 3x + b mod p.
    let y2 = montMul(&yM, &yM, &spec.p, spec.pInv)
    let x2 = montMul(&xM, &xM, &spec.p, spec.pInv)
    let x3 = montMul(&x2, &xM, &spec.p, spec.pInv)
    let x2a = addMod(&xM, &xM, &spec.p)
    let threeX = addMod(&x2a, &xM, &spec.p)
    let rhs = addMod(&subMod(&x3, &threeX, &spec.p), &spec.bM, &spec.p)
    if limbsEq(&y2, &rhs) == 0 {
        return None
    }
    Some(ProjPoint { x: xM, y: yM, z: spec.pR })
}

func ptToAffine<const N: uint>(spec: &CurveSpec<N>, pt: &ProjPoint<N>) -> Option<([uint64; N], [uint64; N])> {
    if limbsIsZero(&pt.z) == 1 {
        return None
    }
    let zInv = montPow(&pt.z, &spec.pM2, &spec.p, spec.pInv, &spec.pR)
    let xM = montMul(&pt.x, &zInv, &spec.p, spec.pInv)
    let yM = montMul(&pt.y, &zInv, &spec.p, spec.pInv)
    var one: [uint64; N] = [0; N]
    one[0] = 1
    let x = montMul(&xM, &one, &spec.p, spec.pInv)
    let y = montMul(&yM, &one, &spec.p, spec.pInv)
    Some((x, y))
}

func ptToUncompressed<const N: uint>(spec: &CurveSpec<N>, pt: &ProjPoint<N>) -> Option<Vec<uint8>> {
    let (x, y) = match ptToAffine(spec, pt) {
        Some(xy) => xy
        None => return None
    }
    var out = Vec.withCapacity(1 + 2 * spec.fieldSize)
    out.push(0x04)
    out.extendFromSlice(limbsToBeBytes(&x, spec.fieldSize).asSlice())
    out.extendFromSlice(limbsToBeBytes(&y, spec.fieldSize).asSlice())
    Some(out)
}

func specValidateScalar<const N: uint>(spec: &CurveSpec<N>, bytes: &[uint8]) -> bool {
    if bytes.len() != spec.fieldSize {
        return false
    }
    let s = limbsFromBeBytes<N>(bytes)
    limbsIsZero(&s) == 0 && limbsLt(&s, &spec.n) == 1
}

func specGenerateScalar<const N: uint>(spec: &CurveSpec<N>) -> Vec<uint8> {
    var buf: Vec<uint8> = vec[0; spec.fieldSize]
    let topMask: uint8 = if spec.qBits == 521 { 0x01 } else { 0xff }
    while true {
        random.fill(buf.asMutSlice())
        buf[0] &= topMask
        if specValidateScalar(spec, buf.asSlice()) {
            return buf
        }
    }
    buf
}

/// Converts a hash/byte slice to an integer modulo `n` per FIPS 186-4 / RFC 6979.
func bits2intModN<const N: uint>(spec: &CurveSpec<N>, hash: &[uint8]) -> [uint64; N] {
    let rlen = spec.fieldSize
    var buf: Vec<uint8> = vec[0; rlen]
    let blen = hash.len() * 8
    if blen <= spec.qBits {
        // Left-pad with zeros to rlen bytes.
        let off = rlen - hash.len()
        copyInto(&mut buf[off..rlen], hash)
    } else {
        // Take the leftmost qBits bits.
        copyInto(&mut buf[0..rlen], &hash[0..rlen])
        let excess = (rlen * 8 - spec.qBits) as uint32
        if excess > 0 {
            var i: int32 = (rlen as int32) - 1
            while i >= 0 {
                let lo = buf[i as uint] >> excess
                let hi = if i > 0 { buf[(i - 1) as uint] << (8 - excess) } else { 0 }
                buf[i as uint] = lo | hi
                i -= 1
            }
        }
    }
    let val = limbsFromBeBytes<N>(buf.asSlice())
    // Reduce mod n once (val < 2^qBits < 2*n for all NIST curves).
    subIfGe(&val, 0, &spec.n)
}

/// RFC 6979 HMAC-DRBG signing (optionally hedged with `extraEntropy` per §3.6).
func specSign<const N: uint, H: HashFunction>(
    spec: &CurveSpec<N>,
    privBytes: &[uint8],
    hash: &[uint8],
    extraEntropy: Option<&[uint8]>,
) -> (Vec<uint8>, Vec<uint8>) {
    let rlen = spec.fieldSize
    let hlen = H.OUTPUT_LENGTH

    let dRaw = limbsFromBeBytes<N>(privBytes)
    let zRaw = bits2intModN(spec, hash)
    let zOctets = limbsToBeBytes(&zRaw, rlen)

    var v: Vec<uint8> = vec[0x01; hlen]
    var k: Vec<uint8> = vec[0x00; hlen]

    // Step d: K = HMAC_K(V || 0x00 || int2octets(x) || bits2octets(h1) [|| extra])
    var mac = Hmac<H>.new(k.asSlice())
    mac.update(v.asSlice())
    mac.update(&[0x00])
    mac.update(privBytes)
    mac.update(zOctets.asSlice())
    match extraEntropy {
        Some(extra) => mac.update(extra)
        None => {}
    }
    let kTag1 = mac.finalize()
    copyInto(k.asMutSlice(), kTag1.asBytes())

    // Step e: V = HMAC_K(V)
    let vTag1 = Hmac<H>.sign(k.asSlice(), v.asSlice())
    copyInto(v.asMutSlice(), vTag1.asBytes())

    // Step f: K = HMAC_K(V || 0x01 || int2octets(x) || bits2octets(h1) [|| extra])
    var mac2 = Hmac<H>.new(k.asSlice())
    mac2.update(v.asSlice())
    mac2.update(&[0x01])
    mac2.update(privBytes)
    mac2.update(zOctets.asSlice())
    match extraEntropy {
        Some(extra) => mac2.update(extra)
        None => {}
    }
    let kTag2 = mac2.finalize()
    copyInto(k.asMutSlice(), kTag2.asBytes())

    // Step g: V = HMAC_K(V)
    let vTag2 = Hmac<H>.sign(k.asSlice(), v.asSlice())
    copyInto(v.asMutSlice(), vTag2.asBytes())

    let dM = montMul(&dRaw, &spec.nR2, &spec.n, spec.nInv)
    let zM = montMul(&zRaw, &spec.nR2, &spec.n, spec.nInv)
    var one: [uint64; N] = [0; N]
    one[0] = 1
    let g = ptGenerator(spec)
    let excess = (rlen * 8 - spec.qBits) as uint32

    var tBuf: Vec<uint8> = Vec.withCapacity(rlen + hlen)
    var rOut: Vec<uint8> = vec[]
    var sOut: Vec<uint8> = vec[]

    while true {
        tBuf.clear()
        while tBuf.len() < rlen {
            let vn = Hmac<H>.sign(k.asSlice(), v.asSlice())
            copyInto(v.asMutSlice(), vn.asBytes())
            tBuf.extendFromSlice(v.asSlice())
        }
        // Take leftmost qBits bits of tBuf.
        var cand: Vec<uint8> = vec[0; rlen]
        copyInto(cand.asMutSlice(), &tBuf[0..rlen])
        if excess > 0 {
            var i: int32 = (rlen as int32) - 1
            while i >= 0 {
                let lo = cand[i as uint] >> excess
                let hi = if i > 0 { cand[(i - 1) as uint] << (8 - excess) } else { 0 }
                cand[i as uint] = lo | hi
                i -= 1
            }
        }
        let kRaw = limbsFromBeBytes<N>(cand.asSlice())
        if limbsIsZero(&kRaw) == 0 && limbsLt(&kRaw, &spec.n) == 1 {
            let rPt = ptScalarMult(spec, &g, cand.asSlice())
            match ptToAffine(spec, &rPt) {
                Some((rx, _)) => {
                    let rRaw = subIfGe(&rx, 0, &spec.n)
                    if limbsIsZero(&rRaw) == 0 {
                        let kM = montMul(&kRaw, &spec.nR2, &spec.n, spec.nInv)
                        let kInvM = montPow(&kM, &spec.nM2, &spec.n, spec.nInv, &spec.nR)
                        let rM = montMul(&rRaw, &spec.nR2, &spec.n, spec.nInv)
                        let rdM = montMul(&rM, &dM, &spec.n, spec.nInv)
                        let sumM = addMod(&zM, &rdM, &spec.n)
                        let sM = montMul(&kInvM, &sumM, &spec.n, spec.nInv)
                        let sRaw = montMul(&sM, &one, &spec.n, spec.nInv)
                        if limbsIsZero(&sRaw) == 0 {
                            rOut = limbsToBeBytes(&rRaw, rlen)
                            sOut = limbsToBeBytes(&sRaw, rlen)
                            zeroize(cand.asMutSlice())
                            break
                        }
                    }
                }
                None => {}
            }
        }
        zeroize(cand.asMutSlice())

        // Retry: K = HMAC_K(V || 0x00), V = HMAC_K(V).
        var retryMac = Hmac<H>.new(k.asSlice())
        retryMac.update(v.asSlice())
        retryMac.update(&[0x00])
        let kr = retryMac.finalize()
        copyInto(k.asMutSlice(), kr.asBytes())
        let vr = Hmac<H>.sign(k.asSlice(), v.asSlice())
        copyInto(v.asMutSlice(), vr.asBytes())
    }

    zeroize(v.asMutSlice())
    zeroize(k.asMutSlice())
    zeroize(tBuf.asMutSlice())
    (rOut, sOut)
}

func specVerify<const N: uint>(
    spec: &CurveSpec<N>,
    pubUncompressed: &[uint8],
    hash: &[uint8],
    rBytes: &[uint8],
    sBytes: &[uint8],
) -> bool {
    let qPt = match ptFromUncompressed(spec, pubUncompressed) {
        Some(p) => p
        None => return false
    }
    if rBytes.len() != spec.fieldSize || sBytes.len() != spec.fieldSize {
        return false
    }
    let rRaw = limbsFromBeBytes<N>(rBytes)
    let sRaw = limbsFromBeBytes<N>(sBytes)
    if limbsIsZero(&rRaw) == 1 || limbsLt(&rRaw, &spec.n) == 0 {
        return false
    }
    if limbsIsZero(&sRaw) == 1 || limbsLt(&sRaw, &spec.n) == 0 {
        return false
    }

    let zRaw = bits2intModN(spec, hash)
    let zM = montMul(&zRaw, &spec.nR2, &spec.n, spec.nInv)
    let rM = montMul(&rRaw, &spec.nR2, &spec.n, spec.nInv)
    let sM = montMul(&sRaw, &spec.nR2, &spec.n, spec.nInv)
    let wM = montPow(&sM, &spec.nM2, &spec.n, spec.nInv, &spec.nR)

    var one: [uint64; N] = [0; N]
    one[0] = 1
    let u1M = montMul(&zM, &wM, &spec.n, spec.nInv)
    let u2M = montMul(&rM, &wM, &spec.n, spec.nInv)
    let u1Raw = montMul(&u1M, &one, &spec.n, spec.nInv)
    let u2Raw = montMul(&u2M, &one, &spec.n, spec.nInv)
    let u1Be = limbsToBeBytes(&u1Raw, spec.fieldSize)
    let u2Be = limbsToBeBytes(&u2Raw, spec.fieldSize)

    let g = ptGenerator(spec)
    let p1 = ptScalarMult(spec, &g, u1Be.asSlice())
    let p2 = ptScalarMult(spec, &qPt, u2Be.asSlice())
    let sum = ptAdd(spec, &p1, &p2)
    match ptToAffine(spec, &sum) {
        Some((rx, _)) => {
            let v = subIfGe(&rx, 0, &spec.n)
            limbsEq(&v, &rRaw) == 1
        }
        None => false
    }
}

// ============================================================================
// Concrete curve parameter tables (verified against FIPS 186-4)
// ============================================================================

func p256Spec() -> CurveSpec<4> {
    CurveSpec {
        fieldSize: 32,
        qBits: 256,
        p: [0xffffffffffffffff, 0x00000000ffffffff, 0x0000000000000000, 0xffffffff00000001],
        pInv: 0x0000000000000001,
        pR: [0x0000000000000001, 0xffffffff00000000, 0xffffffffffffffff, 0x00000000fffffffe],
        pR2: [0x0000000000000003, 0xfffffffbffffffff, 0xfffffffffffffffe, 0x00000004fffffffd],
        pM2: [0xfffffffffffffffd, 0x00000000ffffffff, 0x0000000000000000, 0xffffffff00000001],
        bM: [0xd89cdf6229c4bddf, 0xacf005cd78843090, 0xe5a220abf7212ed6, 0xdc30061d04874834],
        gxM: [0x79e730d418a9143c, 0x75ba95fc5fedb601, 0x79fb732b77622510, 0x18905f76a53755c6],
        gyM: [0xddf25357ce95560a, 0x8b4ab8e4ba19e45c, 0xd2e88688dd21f325, 0x8571ff1825885d85],
        n: [0xf3b9cac2fc632551, 0xbce6faada7179e84, 0xffffffffffffffff, 0xffffffff00000000],
        nInv: 0xccd1c8aaee00bc4f,
        nR: [0x0c46353d039cdaaf, 0x4319055258e8617b, 0x0000000000000000, 0x00000000ffffffff],
        nR2: [0x83244c95be79eea2, 0x4699799c49bd6fa6, 0x2845b2392b6bec59, 0x66e12d94f3d95620],
        nM2: [0xf3b9cac2fc63254f, 0xbce6faada7179e84, 0xffffffffffffffff, 0xffffffff00000000],
    }
}

func p384Spec() -> CurveSpec<6> {
    CurveSpec {
        fieldSize: 48,
        qBits: 384,
        p: [0x00000000ffffffff, 0xffffffff00000000, 0xfffffffffffffffe, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff],
        pInv: 0x0000000100000001,
        pR: [0xffffffff00000001, 0x00000000ffffffff, 0x0000000000000001, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000],
        pR2: [0xfffffffe00000001, 0x0000000200000000, 0xfffffffe00000000, 0x0000000200000000, 0x0000000000000001, 0x0000000000000000],
        pM2: [0x00000000fffffffd, 0xffffffff00000000, 0xfffffffffffffffe, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff],
        bM: [0x081188719d412dcc, 0xf729add87a4c32ec, 0x77f2209b1920022e, 0xe3374bee94938ae2, 0xb62b21f41f022094, 0xcd08114b604fbff9],
        gxM: [0x3dd0756649c0b528, 0x20e378e2a0d6ce38, 0x879c3afc541b4d6e, 0x6454868459a30eff, 0x812ff723614ede2b, 0x4d3aadc2299e1513],
        gyM: [0x23043dad4b03a4fe, 0xa1bfa8bf7bb4a9ac, 0x8bade7562e83b050, 0xc6c3521968f4ffd9, 0xdd8002263969a840, 0x2b78abc25a15c5e9],
        n: [0xecec196accc52973, 0x581a0db248b0a77a, 0xc7634d81f4372ddf, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff],
        nInv: 0x6ed46089e88fdc45,
        nR: [0x1313e695333ad68d, 0xa7e5f24db74f5885, 0x389cb27e0bc8d220, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000],
        nR2: [0x2d319b2419b409a9, 0xff3d81e5df1aa419, 0xbc3e483afcb82947, 0xd40d49174aab1cc5, 0x3fb05b7a28266895, 0x0c84ee012b39bf21],
        nM2: [0xecec196accc52971, 0x581a0db248b0a77a, 0xc7634d81f4372ddf, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff],
    }
}

func p521Spec() -> CurveSpec<9> {
    CurveSpec {
        fieldSize: 66,
        qBits: 521,
        p: [0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0x00000000000001ff],
        pInv: 0x0000000000000001,
        pR: [0x0080000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000],
        pR2: [0x0000000000000000, 0x0000400000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000],
        pM2: [0xfffffffffffffffd, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0x00000000000001ff],
        bM: [0x8014654fae586387, 0x78f7a28fea35a81f, 0x839ab9efc41e961a, 0xbd8b29605e9dd8df, 0xf0ab0c9ca8f63f49, 0xf9dc5a44c8c77884, 0x77516d392dccd98a, 0x0fc94d10d05b42a0, 0x000000000000004d],
        gxM: [0xb331a16381adc101, 0x4dfcbf3f18e172de, 0x6f19a459e0c2b521, 0x947f0ee093d17fd4, 0xdd50a5af3bf7f3ac, 0x90fc1457b035a69e, 0x214e32409c829fda, 0xe6cf1f65b311cada, 0x0000000000000074],
        gyM: [0x28460e4a5a9e268e, 0x20445f4a3b4fe8b3, 0xb09a9e3843513961, 0x2062a85c809fd683, 0x164bf7394caf7a13, 0x340bd7de8b939f33, 0xeccc7aa224abcda2, 0x022e452fda163e8d, 0x00000000000001e0],
        n: [0xbb6fb71e91386409, 0x3bb5c9b8899c47ae, 0x7fcc0148f709a5d0, 0x51868783bf2f966b, 0xfffffffffffffffa, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0x00000000000001ff],
        nInv: 0x1d2f5ccd79a995c7,
        nR: [0xfb80000000000000, 0x28a2482470b763cd, 0x17e2251b23bb31dc, 0xca4019ff5b847b2d, 0x02d73cbc3e206834, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000, 0x0000000000000000],
        nR2: [0x137cd04dcf15dd04, 0xf707badce5547ea3, 0x12a78d38794573ff, 0xd3721ef557f75e06, 0xdd6e23d82e49c7db, 0xcff3d142b7756e3e, 0x5bcc6d61a8e567bc, 0x2d8e03d1492d0d45, 0x000000000000003d],
        nM2: [0xbb6fb71e91386407, 0x3bb5c9b8899c47ae, 0x7fcc0148f709a5d0, 0x51868783bf2f966b, 0xfffffffffffffffa, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff, 0x00000000000001ff],
    }
}

// ============================================================================
// Module-internal dispatchers for `crypto/ecdh` and `crypto/ecdsa`
// ============================================================================

internal func nistValidateScalar(fieldSize: uint, bytes: &[uint8]) -> bool {
    if fieldSize == 32 {
        specValidateScalar(&p256Spec(), bytes)
    } else if fieldSize == 48 {
        specValidateScalar(&p384Spec(), bytes)
    } else if fieldSize == 66 {
        specValidateScalar(&p521Spec(), bytes)
    } else {
        false
    }
}

internal func nistGenerateScalar(fieldSize: uint) -> Vec<uint8> {
    if fieldSize == 32 {
        specGenerateScalar(&p256Spec())
    } else if fieldSize == 48 {
        specGenerateScalar(&p384Spec())
    } else {
        specGenerateScalar(&p521Spec())
    }
}

internal func nistPublicKey(fieldSize: uint, scalarBe: &[uint8]) -> Vec<uint8> {
    if fieldSize == 32 {
        let s = p256Spec()
        ptToUncompressed(&s, &ptScalarMult(&s, &ptGenerator(&s), scalarBe)).unwrap()
    } else if fieldSize == 48 {
        let s = p384Spec()
        ptToUncompressed(&s, &ptScalarMult(&s, &ptGenerator(&s), scalarBe)).unwrap()
    } else {
        let s = p521Spec()
        ptToUncompressed(&s, &ptScalarMult(&s, &ptGenerator(&s), scalarBe)).unwrap()
    }
}

internal func nistValidatePoint(fieldSize: uint, uncompressed: &[uint8]) -> bool {
    if fieldSize == 32 {
        ptFromUncompressed(&p256Spec(), uncompressed).isSome()
    } else if fieldSize == 48 {
        ptFromUncompressed(&p384Spec(), uncompressed).isSome()
    } else if fieldSize == 66 {
        ptFromUncompressed(&p521Spec(), uncompressed).isSome()
    } else {
        false
    }
}

internal func nistEcdh(fieldSize: uint, scalarBe: &[uint8], peerUncompressed: &[uint8]) -> Result<Vec<uint8>> {
    if fieldSize == 32 {
        let s = p256Spec()
        let peer = match ptFromUncompressed(&s, peerUncompressed) {
            Some(p) => p
            None => return Err(Error.new(ErrorKind.InvalidKey, "crypto/ecdh: invalid peer point"))
        }
        let shared = ptScalarMult(&s, &peer, scalarBe)
        match ptToAffine(&s, &shared) {
            Some((x, _)) => Ok(limbsToBeBytes(&x, 32))
            None => Err(Error.new(ErrorKind.InvalidKey, "crypto/ecdh: shared point is at infinity"))
        }
    } else if fieldSize == 48 {
        let s = p384Spec()
        let peer = match ptFromUncompressed(&s, peerUncompressed) {
            Some(p) => p
            None => return Err(Error.new(ErrorKind.InvalidKey, "crypto/ecdh: invalid peer point"))
        }
        let shared = ptScalarMult(&s, &peer, scalarBe)
        match ptToAffine(&s, &shared) {
            Some((x, _)) => Ok(limbsToBeBytes(&x, 48))
            None => Err(Error.new(ErrorKind.InvalidKey, "crypto/ecdh: shared point is at infinity"))
        }
    } else {
        let s = p521Spec()
        let peer = match ptFromUncompressed(&s, peerUncompressed) {
            Some(p) => p
            None => return Err(Error.new(ErrorKind.InvalidKey, "crypto/ecdh: invalid peer point"))
        }
        let shared = ptScalarMult(&s, &peer, scalarBe)
        match ptToAffine(&s, &shared) {
            Some((x, _)) => Ok(limbsToBeBytes(&x, 66))
            None => Err(Error.new(ErrorKind.InvalidKey, "crypto/ecdh: shared point is at infinity"))
        }
    }
}

internal func nistEcdsaSign<H: HashFunction>(
    fieldSize: uint,
    privBe: &[uint8],
    hash: &[uint8],
    extraEntropy: Option<&[uint8]>,
) -> (Vec<uint8>, Vec<uint8>) {
    if fieldSize == 32 {
        specSign<4, H>(&p256Spec(), privBe, hash, extraEntropy)
    } else if fieldSize == 48 {
        specSign<6, H>(&p384Spec(), privBe, hash, extraEntropy)
    } else {
        specSign<9, H>(&p521Spec(), privBe, hash, extraEntropy)
    }
}

internal func nistEcdsaVerify(
    fieldSize: uint,
    pubUncompressed: &[uint8],
    hash: &[uint8],
    rBytes: &[uint8],
    sBytes: &[uint8],
) -> bool {
    if fieldSize == 32 {
        specVerify(&p256Spec(), pubUncompressed, hash, rBytes, sBytes)
    } else if fieldSize == 48 {
        specVerify(&p384Spec(), pubUncompressed, hash, rBytes, sBytes)
    } else if fieldSize == 66 {
        specVerify(&p521Spec(), pubUncompressed, hash, rBytes, sBytes)
    } else {
        false
    }
}

/// SubjectPublicKeyInfo DER encoding for an uncompressed NIST EC public key.
internal func nistSpkiDer(fieldSize: uint, pubUncompressed: &[uint8]) -> Vec<uint8> {
    // Fixed RFC 5480 SPKI prefixes (id-ecPublicKey + namedCurve OID + BIT STRING header).
    if fieldSize == 32 {
        // P-256 (1.2.840.10045.3.1.7): 26-byte prefix + 65-byte point = 91 bytes
        let prefix: [uint8; 26] = [
            0x30, 0x59, 0x30, 0x13,
            0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
            0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
            0x03, 0x42, 0x00,
        ]
        var out = Vec.withCapacity(prefix.len() + pubUncompressed.len())
        out.extendFromSlice(&prefix)
        out.extendFromSlice(pubUncompressed)
        out
    } else if fieldSize == 48 {
        // P-384 (1.3.132.0.34): 23-byte prefix + 97-byte point = 120 bytes
        let prefix: [uint8; 23] = [
            0x30, 0x76, 0x30, 0x10,
            0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
            0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22,
            0x03, 0x62, 0x00,
        ]
        var out = Vec.withCapacity(prefix.len() + pubUncompressed.len())
        out.extendFromSlice(&prefix)
        out.extendFromSlice(pubUncompressed)
        out
    } else {
        // P-521 (1.3.132.0.35): 25-byte prefix + 133-byte point = 158 bytes
        let prefix: [uint8; 25] = [
            0x30, 0x81, 0x9b, 0x30, 0x10,
            0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
            0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23,
            0x03, 0x81, 0x86, 0x00,
        ]
        var out = Vec.withCapacity(prefix.len() + pubUncompressed.len())
        out.extendFromSlice(&prefix)
        out.extendFromSlice(pubUncompressed)
        out
    }
}
