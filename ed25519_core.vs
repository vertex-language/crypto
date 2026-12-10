// Ed25519 core scalar/point arithmetic (module-internal so both
// `crypto/ed25519` and `crypto.AnyPrivateKey` share one implementation).

package crypto

import { blackBox } from "hint"

const ED_L0: uint64 = 0x5812631a5cf5d3ed
const ED_L1: uint64 = 0x14def9dea2f79cd6
const ED_L2: uint64 = 0x0000000000000000
const ED_L3: uint64 = 0x1000000000000000
const ED_L_INV: uint64 = 0xd2b51da312547e1b
const ED_R2: [uint64; 4] = [
    0xa40611e3449c0f01, 0xd00e1ba768859347, 0xceec73d217f5be65, 0x0399411b7c309a3d,
]
const ED_TWO168_M: [uint64; 4] = [
    0x5b8ab432eac74798, 0x38afddd6de59d5d7, 0xa2c131b399411b7c, 0x06329a7ed9ce5a30,
]
const ED_TWO336_M: [uint64; 4] = [
    0xbd3d108e2b35ecc5, 0x5c3a3718bdf9c90b, 0x63aa97a331b4f2ee, 0x03d217f5be65cb5c,
]

@derive(Clone, Copy)
internal struct EdScalar {
    limbs: [uint64; 4]
}

func edSubBorrow(a: uint64, b: uint64, borrow: uint64) -> (uint64, uint64) {
    let diff = (a as uint128).wrappingSub(b as uint128).wrappingSub(borrow as uint128)
    (diff as uint64, ((diff >> 127) & 1) as uint64)
}

func edAddCarry(a: uint64, b: uint64, carry: uint64) -> (uint64, uint64) {
    let sum = (a as uint128) + (b as uint128) + (carry as uint128)
    (sum as uint64, (sum >> 64) as uint64)
}

func edSubIfGeL(r: [uint64; 4], carry: uint64) -> [uint64; 4] {
    let (d0, b0) = edSubBorrow(r[0], ED_L0, 0)
    let (d1, b1) = edSubBorrow(r[1], ED_L1, b0)
    let (d2, b2) = edSubBorrow(r[2], ED_L2, b1)
    let (d3, b3) = edSubBorrow(r[3], ED_L3, b2)
    let (_, underflow) = edSubBorrow(carry, 0, b3)
    let mask = blackBox(0 as uint64).wrappingSub(underflow)
    let nmask = !mask
    [
        (r[0] & mask) | (d0 & nmask),
        (r[1] & mask) | (d1 & nmask),
        (r[2] & mask) | (d2 & nmask),
        (r[3] & mask) | (d3 & nmask),
    ]
}

func edMontMul(a: &[uint64; 4], b: &[uint64; 4]) -> [uint64; 4] {
    var t: [uint64; 5] = [0; 5]
    var i: uint = 0
    while i < 4 {
        let bi = b[i] as uint128
        var c: uint128 = 0
        var j: uint = 0
        while j < 4 {
            let p = (t[j] as uint128) + (a[j] as uint128) * bi + c
            t[j] = p as uint64
            c = p >> 64
            j += 1
        }
        let s = (t[4] as uint128) + c
        t[4] = s as uint64
        let t5 = (s >> 64) as uint64

        let m = t[0].wrappingMul(ED_L_INV) as uint128
        let p0 = (t[0] as uint128) + m * (ED_L0 as uint128)
        var mc = p0 >> 64
        let p1 = (t[1] as uint128) + m * (ED_L1 as uint128) + mc
        t[0] = p1 as uint64
        mc = p1 >> 64
        let p2 = (t[2] as uint128) + m * (ED_L2 as uint128) + mc
        t[1] = p2 as uint64
        mc = p2 >> 64
        let p3 = (t[3] as uint128) + m * (ED_L3 as uint128) + mc
        t[2] = p3 as uint64
        mc = p3 >> 64
        let p4 = (t[4] as uint128) + mc
        t[3] = p4 as uint64
        t[4] = t5 + ((p4 >> 64) as uint64)
        i += 1
    }
    edSubIfGeL([t[0], t[1], t[2], t[3]], t[4])
}

func edIsCanonical(bytes: &[uint8]) -> bool {
    if bytes.len() != 32 { return false }
    let (_, b0) = edSubBorrow(loadLe64(bytes, 0), ED_L0, 0)
    let (_, b1) = edSubBorrow(loadLe64(bytes, 8), ED_L1, b0)
    let (_, b2) = edSubBorrow(loadLe64(bytes, 16), ED_L2, b1)
    let (_, b3) = edSubBorrow(loadLe64(bytes, 24), ED_L3, b2)
    b3 == 1
}

implement EdScalar {
    func fromShortBytes(x: &[uint8]) -> EdScalar {
        var buf: [uint8; 32] = [0; 32]
        copyInto(&mut buf[0..x.len()], x)
        let raw = [loadLe64(&buf, 0), loadLe64(&buf, 8), loadLe64(&buf, 16), loadLe64(&buf, 24)]
        EdScalar { limbs: edMontMul(&raw, &ED_R2) }
    }

    internal func fromUniformBytes(x: &[uint8]) -> EdScalar {
        let a = EdScalar.fromShortBytes(&x[0..21])
        let b = EdScalar.fromShortBytes(&x[21..42])
        let c = EdScalar.fromShortBytes(&x[42..64])
        let s168 = EdScalar { limbs: ED_TWO168_M }
        let s336 = EdScalar { limbs: ED_TWO336_M }
        a.add(&b.mul(&s168)).add(&c.mul(&s336))
    }

    internal func fromClampedBytes(x: &[uint8]) -> EdScalar {
        var wide: [uint8; 64] = [0; 64]
        copyInto(&mut wide[0..32], x)
        wide[0] &= 248
        wide[31] &= 63
        wide[31] |= 64
        let s = EdScalar.fromUniformBytes(&wide)
        zeroize(&mut wide)
        s
    }

    internal func fromCanonicalBytes(x: &[uint8]) -> Option<EdScalar> {
        if !edIsCanonical(x) { return None }
        let raw = [loadLe64(x, 0), loadLe64(x, 8), loadLe64(x, 16), loadLe64(x, 24)]
        Some(EdScalar { limbs: edMontMul(&raw, &ED_R2) })
    }

    internal func add(&self, other: &EdScalar) -> EdScalar {
        let (s0, c0) = edAddCarry(self.limbs[0], other.limbs[0], 0)
        let (s1, c1) = edAddCarry(self.limbs[1], other.limbs[1], c0)
        let (s2, c2) = edAddCarry(self.limbs[2], other.limbs[2], c1)
        let (s3, c3) = edAddCarry(self.limbs[3], other.limbs[3], c2)
        EdScalar { limbs: edSubIfGeL([s0, s1, s2, s3], c3) }
    }

    internal func mul(&self, other: &EdScalar) -> EdScalar {
        EdScalar { limbs: edMontMul(&self.limbs, &other.limbs) }
    }

    internal func toBytes(&self) -> [uint8; 32] {
        let one: [uint64; 4] = [1, 0, 0, 0]
        let raw = edMontMul(&self.limbs, &one)
        var out: [uint8; 32] = [0; 32]
        storeLe64(&mut out, 0, raw[0])
        storeLe64(&mut out, 8, raw[1])
        storeLe64(&mut out, 16, raw[2])
        storeLe64(&mut out, 24, raw[3])
        out
    }
}

func edFeD() -> Fe25519 {
    let bytes: [uint8; 32] = [
        0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75,
        0xab, 0xd8, 0x41, 0x41, 0x4d, 0x0a, 0x70, 0x00,
        0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c,
        0x73, 0xfe, 0x6f, 0x2b, 0xee, 0x6c, 0x03, 0x52,
    ]
    Fe25519.fromBytes(&bytes)
}

func edFeD2() -> Fe25519 {
    let d = edFeD()
    d.add(&d)
}

@derive(Clone, Copy)
internal struct EdPoint {
    x: Fe25519
    y: Fe25519
    z: Fe25519
    t: Fe25519
}

implement EdPoint {
    internal func identity() -> EdPoint {
        EdPoint { x: Fe25519.zero(), y: Fe25519.one(), z: Fe25519.one(), t: Fe25519.zero() }
    }

    internal func generator() -> EdPoint {
        let gy: [uint8; 32] = [
            0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
            0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        ]
        EdPoint.fromBytes(&gy).unwrap()
    }

    internal func fromBytes(bytes: &[uint8]) -> Option<EdPoint> {
        if bytes.len() != 32 { return None }
        let y = Fe25519.fromBytes(bytes)
        let y2 = y.square()
        let one = Fe25519.one()
        let u = y2.sub(&one)
        let v = y2.mul(&edFeD()).add(&one)
        let (x0, wasSquare) = Fe25519.sqrtRatio(&u, &v)
        if wasSquare == 0 { return None }
        let xNeg = x0.neg()
        let x = Fe25519.select(&xNeg, &x0, (bytes[31] >> 7) as uint64)
        Some(EdPoint { x, y, z: one, t: x.mul(&y) })
    }

    internal func toBytes(&self) -> [uint8; 32] {
        let zInv = self.z.invert()
        let x = self.x.mul(&zInv)
        let y = self.y.mul(&zInv)
        var out = y.toBytes()
        out[31] |= (x.isNegative() as uint8) << 7
        out
    }

    func neg(&self) -> EdPoint {
        EdPoint { x: self.x.neg(), y: self.y, z: self.z, t: self.t.neg() }
    }

    func select(a: &EdPoint, b: &EdPoint, cond: uint64) -> EdPoint {
        EdPoint {
            x: Fe25519.select(&a.x, &b.x, cond),
            y: Fe25519.select(&a.y, &b.y, cond),
            z: Fe25519.select(&a.z, &b.z, cond),
            t: Fe25519.select(&a.t, &b.t, cond),
        }
    }

    internal func add(&self, q: &EdPoint) -> EdPoint {
        let ypx1 = self.y.add(&self.x)
        let ymx1 = self.y.sub(&self.x)
        let ypx2 = q.y.add(&q.x)
        let ymx2 = q.y.sub(&q.x)
        let a = ymx1.mul(&ymx2)
        let b = ypx1.mul(&ypx2)
        let c = self.t.mul(&q.t).mul(&edFeD2())
        let zz = self.z.mul(&q.z)
        let d = zz.add(&zz)
        let e = b.sub(&a)
        let f = d.sub(&c)
        let g = d.add(&c)
        let h = b.add(&a)
        EdPoint { x: e.mul(&f), y: g.mul(&h), z: f.mul(&g), t: e.mul(&h) }
    }

    internal func sub(&self, q: &EdPoint) -> EdPoint {
        self.add(&q.neg())
    }

    internal func double(&self) -> EdPoint {
        let a = self.x.square()
        let b = self.y.square()
        let z2 = self.z.square()
        let c = z2.add(&z2)
        let h = a.add(&b)
        let xy = self.x.add(&self.y).square()
        let e = h.sub(&xy)
        let g = a.sub(&b)
        let f = c.add(&g)
        EdPoint { x: e.mul(&f), y: g.mul(&h), z: f.mul(&g), t: e.mul(&h) }
    }

    internal func scalarMult(&self, scalar: &EdScalar) -> EdPoint {
        let bytes = scalar.toBytes()
        var table: [EdPoint; 16] = [EdPoint.identity(); 16]
        table[1] = *self
        var i: uint = 2
        while i < 16 {
            table[i] = table[i - 1].add(self)
            i += 1
        }
        var acc = EdPoint.identity()
        var byteIdx: int32 = 31
        while byteIdx >= 0 {
            let b = bytes[byteIdx as uint]
            let hi = (b >> 4) as uint
            let lo = (b & 15) as uint
            acc = acc.double().double().double().double()
            var pick = table[0]
            var k: uint = 1
            while k < 16 {
                let eq = if k == hi { 1 as uint64 } else { 0 as uint64 }
                pick = EdPoint.select(&table[k], &pick, blackBox(eq))
                k += 1
            }
            acc = acc.add(&pick)

            acc = acc.double().double().double().double()
            pick = table[0]
            k = 1
            while k < 16 {
                let eq = if k == lo { 1 as uint64 } else { 0 as uint64 }
                pick = EdPoint.select(&table[k], &pick, blackBox(eq))
                k += 1
            }
            acc = acc.add(&pick)
            byteIdx -= 1
        }
        acc
    }

    internal func scalarBaseMult(scalar: &EdScalar) -> EdPoint {
        EdPoint.generator().scalarMult(scalar)
    }

    internal func isIdentity(&self) -> bool {
        let x0 = self.x.ctEq(&Fe25519.zero())
        let yz = self.y.ctEq(&self.z)
        (x0 & yz) == 1
    }
}

internal func ed25519ExpandSeed(seed: &[uint8; 32]) -> (EdScalar, [uint8; 32], [uint8; 32]) {
    let h = Sha512.hash(seed)
    let hb = h.asBytes()
    let scalar = EdScalar.fromClampedBytes(&hb[0..32])
    let pubBytes = EdPoint.scalarBaseMult(&scalar).toBytes()
    var prefix: [uint8; 32] = [0; 32]
    copyInto(&mut prefix, &hb[32..64])
    (scalar, prefix, pubBytes)
}

internal func ed25519SignExpanded(scalar: &EdScalar, prefix: &[uint8; 32], pubBytes: &[uint8; 32], message: &[uint8]) -> [uint8; 64] {
    var mh = Sha512.new()
    mh.update(prefix)
    mh.update(message)
    let rDigest = mh.finalize()
    let r = EdScalar.fromUniformBytes(rDigest.asBytes())
    let rBytes = EdPoint.scalarBaseMult(&r).toBytes()

    var kh = Sha512.new()
    kh.update(&rBytes)
    kh.update(pubBytes)
    kh.update(message)
    let kDigest = kh.finalize()
    let k = EdScalar.fromUniformBytes(kDigest.asBytes())

    let sBytes = k.mul(scalar).add(&r).toBytes()
    var sig: [uint8; 64] = [0; 64]
    copyInto(&mut sig[0..32], &rBytes)
    copyInto(&mut sig[32..64], &sBytes)
    sig
}

internal func ed25519VerifyRaw(pubBytes: &[uint8; 32], message: &[uint8], sigBytes: &[uint8; 64]) -> bool {
    let rBytes = &sigBytes[0..32]
    let sBytes = &sigBytes[32..64]
    let s = match EdScalar.fromCanonicalBytes(sBytes) {
        Some(v) => v
        None => return false
    }
    let rPoint = match EdPoint.fromBytes(rBytes) {
        Some(p) => p
        None => return false
    }
    let aPoint = match EdPoint.fromBytes(pubBytes) {
        Some(p) => p
        None => return false
    }
    var kh = Sha512.new()
    kh.update(rBytes)
    kh.update(pubBytes)
    kh.update(message)
    let kDigest = kh.finalize()
    let k = EdScalar.fromUniformBytes(kDigest.asBytes())
    let diff = EdPoint.scalarBaseMult(&s).sub(&aPoint.scalarMult(&k)).sub(&rPoint)
    diff.double().double().double().isIdentity()
}
