// ML-KEM (FIPS 203): ML-KEM-768 and ML-KEM-1024.
//
// Ported from Go's `crypto/internal/fips140/mlkem`. Constant-time field
// arithmetic, Barrett reduction, NTT/INTT, FIPS 203 section 7.2 modulus
// validation on encapsulation keys, and implicit rejection on decapsulation.
//
// In FIPS 203 terminology, `PrivateKey` is a decapsulation key (`dk`) stored
// as its 64-byte `d || z` seed, and `PublicKey` is an encapsulation key (`ek`).

package mlkem

import hex from "encoding/hex"
import { Debug, Formatter, Result as FmtResult } from "fmt"
import { blackBox } from "hint"
import { PhantomData } from "marker"
import random from "random"
import {
    Error, ErrorKind, Kem, MlKem768, MlKem1024, Result, SecretBytes,
    Sha3_256, Sha3_512, Shake128, Shake256, SharedSecret,
    constantTimeEquals, copyInto, sliceToVec, zeroize, zeroizeWords,
} from "crypto"

const N: uint = 256
const Q: uint16 = 3329
const Q32: uint32 = 3329
const BARRETT_MULT: uint64 = 5039 // floor(2^24 / 3329)
const BARRETT_SHIFT: uint32 = 24
const ENCODING_SIZE_12: uint = 384

// ============================================================================
// Constant-time Z_q field and polynomial / NTT arithmetic
// ============================================================================

func fieldReduceOnce(a: uint16) -> uint16 {
    var x = a.wrappingSub(Q)
    x = x.wrappingAdd((x >> 15).wrappingMul(Q))
    x
}

func fieldAdd(a: uint16, b: uint16) -> uint16 {
    fieldReduceOnce(a.wrappingAdd(b))
}

func fieldSub(a: uint16, b: uint16) -> uint16 {
    fieldReduceOnce(a.wrappingSub(b).wrappingAdd(Q))
}

func fieldReduce(a: uint32) -> uint16 {
    let quotient = (((a as uint64) * BARRETT_MULT) >> BARRETT_SHIFT) as uint32
    fieldReduceOnce((a.wrappingSub(quotient.wrappingMul(Q32))) as uint16)
}

func fieldMul(a: uint16, b: uint16) -> uint16 {
    fieldReduce((a as uint32) * (b as uint32))
}

func fieldMulSub(a: uint16, b: uint16, c: uint16) -> uint16 {
    fieldReduce((a as uint32) * ((b.wrappingSub(c).wrappingAdd(Q)) as uint32))
}

func fieldAddMul(a: uint16, b: uint16, c: uint16, d: uint16) -> uint16 {
    let x = (a as uint32) * (b as uint32) + (c as uint32) * (d as uint32)
    fieldReduce(x)
}

/// FIPS 203 Definition 4.7: Compress_d(x) in constant time.
func compress(x: uint16, d: uint8) -> uint16 {
    let dividend = (x as uint32) << (d as uint32)
    var quotient = (((dividend as uint64) * BARRETT_MULT) >> BARRETT_SHIFT) as uint32
    let remainder = dividend.wrappingSub(quotient.wrappingMul(Q32))
    quotient = quotient.wrappingAdd(((Q32 / 2).wrappingSub(remainder) >> 31) & 1)
    quotient = quotient.wrappingAdd(((Q32 + Q32 / 2).wrappingSub(remainder) >> 31) & 1)
    let mask = ((1 as uint32) << (d as uint32)) - 1
    (quotient & mask) as uint16
}

/// FIPS 203 Definition 4.8: Decompress_d(y).
func decompress(y: uint16, d: uint8) -> uint16 {
    let dividend = (y as uint32) * Q32
    var quotient = dividend >> (d as uint32)
    quotient += (dividend >> ((d - 1) as uint32)) & 1
    quotient as uint16
}

const GAMMAS: [uint16; 128] = [
    17, 3312, 2761, 568, 583, 2746, 2649, 680, 1637, 1692, 723, 2606, 2288, 1041, 1100, 2229,
    1409, 1920, 2662, 667, 3281, 48, 233, 3096, 756, 2573, 2156, 1173, 3015, 314, 3050, 279,
    1703, 1626, 1651, 1678, 2789, 540, 1789, 1540, 1847, 1482, 952, 2377, 1461, 1868, 2687, 642,
    939, 2390, 2308, 1021, 2437, 892, 2388, 941, 733, 2596, 2337, 992, 268, 3061, 641, 2688,
    1584, 1745, 2298, 1031, 2037, 1292, 3220, 109, 375, 2954, 2549, 780, 2090, 1239, 1645, 1684,
    1063, 2266, 319, 3010, 2773, 556, 757, 2572, 2099, 1230, 561, 2768, 2466, 863, 2594, 735,
    2804, 525, 1092, 2237, 403, 2926, 1026, 2303, 1143, 2186, 2150, 1179, 2775, 554, 886, 2443,
    1722, 1607, 1212, 2117, 1874, 1455, 1029, 2300, 2110, 1219, 2935, 394, 885, 2444, 2154, 1175,
]

@derive(Clone, Copy)
struct Poly {
    c: [uint16; 256]
}

const ZETAS_FIPS203: [uint16; 128] = [
    1, 1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746,
    296, 2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821,
    289, 331, 3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915,
    2319, 1435, 807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910,
    17, 2761, 583, 2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050,
    1703, 1651, 2789, 1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641,
    1584, 2298, 2037, 3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594,
    2804, 1092, 403, 1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154,
]

implement Poly {
    func zero() -> Poly {
        Poly { c: [0; 256] }
    }

    func add(&self, b: &Poly) -> Poly {
        var out = Poly.zero()
        var i: uint = 0
        while i < N {
            out.c[i] = fieldAdd(self.c[i], b.c[i])
            i += 1
        }
        out
    }

    func sub(&self, b: &Poly) -> Poly {
        var out = Poly.zero()
        var i: uint = 0
        while i < N {
            out.c[i] = fieldSub(self.c[i], b.c[i])
            i += 1
        }
        out
    }

    /// FIPS 203 Algorithm 9: forward NTT.
    func ntt(&self) -> Poly {
        var f = *self
        var k: uint = 1
        var len: uint = 128
        while len >= 2 {
            var start: uint = 0
            while start < N {
                let zeta = ZETAS_FIPS203[k]
                k += 1
                var j: uint = start
                while j < start + len {
                    let t = fieldMul(zeta, f.c[j + len])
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

    /// FIPS 203 Algorithm 10: inverse NTT.
    func inverseNtt(&self) -> Poly {
        var f = *self
        var k: uint = 127
        var len: uint = 2
        while len <= 128 {
            var start: uint = 0
            while start < N {
                let zeta = ZETAS_FIPS203[k]
                k -= 1
                var j: uint = start
                while j < start + len {
                    let t = f.c[j]
                    f.c[j] = fieldAdd(t, f.c[j + len])
                    f.c[j + len] = fieldMulSub(zeta, f.c[j + len], t)
                    j += 1
                }
                start += 2 * len
            }
            len *= 2
        }
        var i: uint = 0
        while i < N {
            f.c[i] = fieldMul(f.c[i], 3303) // 128^(-1) mod 3329
            i += 1
        }
        f
    }

    /// FIPS 203 Algorithm 11: MultiplyNTTs.
    func nttMul(&self, g: &Poly) -> Poly {
        var h = Poly.zero()
        var i: uint = 0
        while i < N {
            let a0 = self.c[i]
            let a1 = self.c[i + 1]
            let b0 = g.c[i]
            let b1 = g.c[i + 1]
            h.c[i] = fieldAddMul(a0, b0, fieldMul(a1, b1), GAMMAS[i / 2])
            h.c[i + 1] = fieldAddMul(a0, b1, a1, b0)
            i += 2
        }
        h
    }
}

/// FIPS 203 Algorithm 5: ByteEncode_12.
func polyByteEncode12(out: &mut Vec<uint8>, f: &Poly) {
    var i: uint = 0
    while i < N {
        let x = (f.c[i] as uint32) | ((f.c[i + 1] as uint32) << 12)
        out.push((x & 0xff) as uint8)
        out.push(((x >> 8) & 0xff) as uint8)
        out.push(((x >> 16) & 0xff) as uint8)
        i += 2
    }
}

/// FIPS 203 Algorithm 6: ByteDecode_12 with strict modulus check (`< q`).
func polyByteDecode12(b: &[uint8]) -> Option<Poly> {
    if b.len() != ENCODING_SIZE_12 {
        return None
    }
    var f = Poly.zero()
    var i: uint = 0
    var pos: uint = 0
    while i < N {
        let d = (b[pos] as uint32) | ((b[pos + 1] as uint32) << 8) | ((b[pos + 2] as uint32) << 16)
        let c0 = (d & 0xfff) as uint16
        let c1 = (d >> 12) as uint16
        if c0 >= Q || c1 >= Q {
            return None
        }
        f.c[i] = c0
        f.c[i + 1] = c1
        i += 2
        pos += 3
    }
    Some(f)
}

/// Compress_d + ByteEncode_d for any d in {1, 4, 5, 10, 11}.
func polyCompressAndEncode(out: &mut Vec<uint8>, f: &Poly, d: uint8) {
    var cur: uint8 = 0
    var bIdx: uint8 = 0
    var i: uint = 0
    while i < N {
        let c = compress(f.c[i], d)
        var cIdx: uint8 = 0
        while cIdx < d {
            cur |= ((c >> (cIdx as uint32)) as uint8) << (bIdx as uint32)
            let remB = 8 - bIdx
            let remC = d - cIdx
            let bits = if remB < remC { remB } else { remC }
            bIdx += bits
            cIdx += bits
            if bIdx == 8 {
                out.push(cur)
                cur = 0
                bIdx = 0
            }
        }
        i += 1
    }
}

/// ByteDecode_d + Decompress_d for d in {4, 5, 10, 11}.
func polyDecodeAndDecompress(b: &[uint8], d: uint8) -> Poly {
    var f = Poly.zero()
    var bPos: uint = 0
    var bIdx: uint8 = 0
    let mask: uint16 = (((1 as uint32) << (d as uint32)) - 1) as uint16
    var i: uint = 0
    while i < N {
        var c: uint16 = 0
        var cIdx: uint8 = 0
        while cIdx < d {
            c |= ((b[bPos] >> (bIdx as uint32)) as uint16) << (cIdx as uint32)
            c &= mask
            let remB = 8 - bIdx
            let remC = d - cIdx
            let bits = if remB < remC { remB } else { remC }
            bIdx += bits
            cIdx += bits
            if bIdx == 8 {
                bPos += 1
                bIdx = 0
            }
        }
        f.c[i] = decompress(c, d)
        i += 1
    }
    f
}

/// ByteDecode_1 + Decompress_1 for a 32-byte message.
func polyDecodeAndDecompress1(b: &[uint8; 32]) -> Poly {
    var f = Poly.zero()
    let halfQ: uint16 = (Q + 1) / 2
    var i: uint = 0
    while i < N {
        let bit = ((b[i / 8] >> ((i & 7) as uint32)) & 1) as uint16
        f.c[i] = bit * halfQ
        i += 1
    }
    f
}

/// FIPS 203 Algorithm 8: SamplePolyCBD with eta = 2 (both ML-KEM-768 and 1024).
func samplePolyCbd2(sigma: &[uint8], domainSep: uint8) -> Poly {
    var xof = Shake256.new()
    xof.update(sigma)
    xof.update(&[domainSep])
    var reader = xof.reader()
    var buf: [uint8; 128] = [0; 128]
    reader.read(&mut buf)
    var f = Poly.zero()
    var i: uint = 0
    while i < N {
        let b = buf[i / 2]
        let b0 = (b & 1) as uint16
        let b1 = ((b >> 1) & 1) as uint16
        let b2 = ((b >> 2) & 1) as uint16
        let b3 = ((b >> 3) & 1) as uint16
        let b4 = ((b >> 4) & 1) as uint16
        let b5 = ((b >> 5) & 1) as uint16
        let b6 = ((b >> 6) & 1) as uint16
        let b7 = ((b >> 7) & 1) as uint16
        f.c[i] = fieldSub(b0 + b1, b2 + b3)
        f.c[i + 1] = fieldSub(b4 + b5, b6 + b7)
        i += 2
    }
    zeroize(&mut buf)
    f
}

/// FIPS 203 Algorithm 7: SampleNTT from SHAKE128(rho || ii || jj).
func sampleNtt(rho: &[uint8; 32], ii: uint8, jj: uint8) -> Poly {
    var xof = Shake128.new()
    xof.update(rho)
    xof.update(&[ii, jj])
    var reader = xof.reader()
    var a = Poly.zero()
    var j: uint = 0
    var buf: [uint8; 24] = [0; 24]
    var off: uint = 24
    while j < N {
        if off >= 24 {
            reader.read(&mut buf)
            off = 0
        }
        let b0 = buf[off] as uint16
        let b1 = buf[off + 1] as uint16
        let b2 = buf[off + 2] as uint16
        off += 3
        let d1 = (b0 | (b1 << 8)) & 0xfff
        let d2 = (b1 >> 4) | (b2 << 4)
        if d1 < Q {
            a.c[j] = d1
            j += 1
        }
        if j >= N {
            break
        }
        if d2 < Q {
            a.c[j] = d2
            j += 1
        }
    }
    a
}

// ============================================================================
// Parameter sets (`MlKem768`, `MlKem1024`) and core KEM operations
// ============================================================================

/// Parameters for an ML-KEM variant (`MlKem768` or `MlKem1024`).
public trait MlKemParameters: Copy + Eq + static {
    const K: uint
    const DU: uint8
    const DV: uint8
    const PUBLIC_KEY_LENGTH: uint
    const CIPHERTEXT_LENGTH: uint
    const NAME: &static string
}

implement MlKemParameters for MlKem768 {
    const K: uint = 3
    const DU: uint8 = 10
    const DV: uint8 = 4
    const PUBLIC_KEY_LENGTH: uint = 1184
    const CIPHERTEXT_LENGTH: uint = 1088
    const NAME: &static string = "ML-KEM-768"
}

implement MlKemParameters for MlKem1024 {
    const K: uint = 4
    const DU: uint8 = 11
    const DV: uint8 = 5
    const PUBLIC_KEY_LENGTH: uint = 1568
    const CIPHERTEXT_LENGTH: uint = 1568
    const NAME: &static string = "ML-KEM-1024"
}

/// An ML-KEM private (decapsulation) key, stored as its 64-byte `d || z` seed
/// plus precomputed polynomials. Zeroed on drop.
public struct PrivateKey<P: MlKemParameters> {
    d: [uint8; 32]
    z: [uint8; 32]
    rho: [uint8; 32]
    h: [uint8; 32]
    t: Vec<Poly>
    a: Vec<Poly>
    s: Vec<Poly>
    params: PhantomData<P>
}

/// An ML-KEM public (encapsulation) key.
public struct PublicKey<P: MlKemParameters> {
    rho: [uint8; 32]
    h: [uint8; 32]
    t: Vec<Poly>
    a: Vec<Poly>
    params: PhantomData<P>
}

/// An ML-KEM ciphertext (`1088` bytes for ML-KEM-768, `1568` for ML-KEM-1024).
public struct Ciphertext<P: MlKemParameters> {
    bytes: Vec<uint8>
    params: PhantomData<P>
}

func pkeEncryptCore(
    k: uint,
    du: uint8,
    dv: uint8,
    t: &[Poly],
    a: &[Poly],
    m: &[uint8; 32],
    rnd: &[uint8],
) -> Vec<uint8> {
    var nonce: uint8 = 0
    var r: Vec<Poly> = Vec.withCapacity(k)
    var i: uint = 0
    while i < k {
        r.push(samplePolyCbd2(rnd, nonce).ntt())
        nonce += 1
        i += 1
    }
    var e1: Vec<Poly> = Vec.withCapacity(k)
    i = 0
    while i < k {
        e1.push(samplePolyCbd2(rnd, nonce))
        nonce += 1
        i += 1
    }
    let e2 = samplePolyCbd2(rnd, nonce)

    var out: Vec<uint8> = Vec.withCapacity(k * ((du as uint) * 32) + (dv as uint) * 32)
    i = 0
    while i < k {
        var uHat = Poly.zero()
        var j: uint = 0
        while j < k {
            // Transposed A: A[j*k + i]
            uHat = uHat.add(&a[j * k + i].nttMul(&r[j]))
            j += 1
        }
        let ui = e1[i].add(&uHat.inverseNtt())
        polyCompressAndEncode(&mut out, &ui, du)
        i += 1
    }

    let mu = polyDecodeAndDecompress1(m)
    var vNtt = Poly.zero()
    i = 0
    while i < k {
        vNtt = vNtt.add(&t[i].nttMul(&r[i]))
        i += 1
    }
    let v = vNtt.inverseNtt().add(&e2).add(&mu)
    polyCompressAndEncode(&mut out, &v, dv)

    // Zero ephemeral randomness polynomials.
    i = 0
    while i < k {
        zeroizeWords(&mut r[i].c)
        zeroizeWords(&mut e1[i].c)
        i += 1
    }
    out
}

func pkeDecryptCore(k: uint, du: uint8, dv: uint8, s: &[Poly], ct: &[uint8]) -> [uint8; 32] {
    let uPolyLen = (du as uint) * 32
    var mask = Poly.zero()
    var i: uint = 0
    while i < k {
        let ui = polyDecodeAndDecompress(&ct[i * uPolyLen..(i + 1) * uPolyLen], du)
        mask = mask.add(&s[i].nttMul(&ui.ntt()))
        i += 1
    }
    let v = polyDecodeAndDecompress(&ct[k * uPolyLen..ct.len()], dv)
    let w = v.sub(&mask.inverseNtt())
    var mVec: Vec<uint8> = Vec.withCapacity(32)
    polyCompressAndEncode(&mut mVec, &w, 1)
    var m: [uint8; 32] = [0; 32]
    copyInto(&mut m, mVec.asSlice())
    zeroize(mVec.asMutSlice())
    m
}

func encodePublicKeyBytes(t: &[Poly], rho: &[uint8; 32]) -> Vec<uint8> {
    var out = Vec.withCapacity(t.len() * ENCODING_SIZE_12 + 32)
    var i: uint = 0
    while i < t.len() {
        polyByteEncode12(&mut out, &t[i])
        i += 1
    }
    out.extendFromSlice(rho)
    out
}

implement<P: MlKemParameters> PrivateKey<P> {
    /// Generates a new ML-KEM decapsulation key from the OS random generator.
    public func generate() -> PrivateKey<P> {
        var seed: [uint8; 64] = [0; 64]
        random.fill(&mut seed)
        let key = PrivateKey<P>.fromSeed(&seed)
        zeroize(&mut seed)
        key
    }

    /// Derives a decapsulation key from a 64-byte `d || z` seed (FIPS 203
    /// Algorithm 16).
    public func fromSeed(seed: &[uint8; 64]) -> PrivateKey<P> {
        var d: [uint8; 32] = [0; 32]
        var z: [uint8; 32] = [0; 32]
        copyInto(&mut d, &seed[0..32])
        copyInto(&mut z, &seed[32..64])

        let k = P.K
        var gHash = Sha3_512.new()
        gHash.update(&d)
        gHash.update(&[k as uint8])
        let g = gHash.finalize()
        let gb = g.asBytes()
        var rho: [uint8; 32] = [0; 32]
        copyInto(&mut rho, &gb[0..32])
        let sigma = &gb[32..64]

        var a: Vec<Poly> = Vec.withCapacity(k * k)
        var i: uint = 0
        while i < k {
            var j: uint = 0
            while j < k {
                a.push(sampleNtt(&rho, j as uint8, i as uint8))
                j += 1
            }
            i += 1
        }

        var nonce: uint8 = 0
        var s: Vec<Poly> = Vec.withCapacity(k)
        i = 0
        while i < k {
            s.push(samplePolyCbd2(sigma, nonce).ntt())
            nonce += 1
            i += 1
        }
        var e: Vec<Poly> = Vec.withCapacity(k)
        i = 0
        while i < k {
            e.push(samplePolyCbd2(sigma, nonce).ntt())
            nonce += 1
            i += 1
        }

        var t: Vec<Poly> = Vec.withCapacity(k)
        i = 0
        while i < k {
            var ti = e[i]
            var j: uint = 0
            while j < k {
                ti = ti.add(&a[i * k + j].nttMul(&s[j]))
                j += 1
            }
            t.push(ti)
            zeroizeWords(&mut e[i].c)
            i += 1
        }

        let ekBytes = encodePublicKeyBytes(t.asSlice(), &rho)
        let hDigest = Sha3_256.hash(ekBytes.asSlice())
        var h: [uint8; 32] = [0; 32]
        copyInto(&mut h, hDigest.asBytes())

        PrivateKey { d, z, rho, h, t, a, s, params: PhantomData }
    }

    /// Loads a 64-byte `d || z` seed as a decapsulation key.
    public func fromBytes(bytes: &[uint8]) -> Result<PrivateKey<P>> {
        if bytes.len() != 64 {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/mlkem: private key seed must be 64 bytes"))
        }
        var seed: [uint8; 64] = [0; 64]
        copyInto(&mut seed, bytes)
        let key = PrivateKey<P>.fromSeed(&seed)
        zeroize(&mut seed)
        Ok(key)
    }

    /// Exports the 64-byte `d || z` seed inside a zeroizing `SecretBytes`.
    public func toBytes(&self) -> SecretBytes<64> {
        var seed: [uint8; 64] = [0; 64]
        copyInto(&mut seed[0..32], &self.d)
        copyInto(&mut seed[32..64], &self.z)
        SecretBytes.new(seed)
    }

    /// The corresponding encapsulation (public) key.
    public func publicKey(&self) -> PublicKey<P> {
        PublicKey {
            rho: self.rho,
            h: self.h,
            t: self.t.clone(),
            a: self.a.clone(),
            params: PhantomData,
        }
    }

    /// Recovers the 32-byte shared secret from `ciphertext` (FIPS 203 Algorithm 18).
    ///
    /// Uses constant-time implicit rejection: a forged ciphertext of the right
    /// length yields a pseudorandom secret derived from `z || ciphertext`.
    /// Only a wrong ciphertext length returns an error.
    public func decapsulate(&self, ciphertext: &[uint8]) -> Result<SharedSecret> {
        if ciphertext.len() != P.CIPHERTEXT_LENGTH {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/mlkem: invalid ciphertext length"))
        }
        var m = pkeDecryptCore(P.K, P.DU, P.DV, self.s.asSlice(), ciphertext)
        var gHash = Sha3_512.new()
        gHash.update(&m)
        gHash.update(&self.h)
        let g = gHash.finalize()
        let gb = g.asBytes()
        let kPrime = &gb[0..32]
        let r = &gb[32..64]

        // Implicit rejection secret J(z || c)
        var jXof = Shake256.new()
        jXof.update(&self.z)
        jXof.update(ciphertext)
        var kOut: [uint8; 32] = [0; 32]
        jXof.reader().read(&mut kOut)

        let c1 = pkeEncryptCore(P.K, P.DU, P.DV, self.t.asSlice(), self.a.asSlice(), &m, r)
        zeroize(&mut m)

        // Constant-time select: kOut = equal ? kPrime : kOut.
        let eq: uint8 = if constantTimeEquals(ciphertext, c1.asSlice()) { 1 } else { 0 }
        let mask = blackBox(0 as uint8).wrappingSub(eq)
        let nmask = !mask
        var i: uint = 0
        while i < 32 {
            kOut[i] = (mask & kPrime[i]) | (nmask & kOut[i])
            i += 1
        }
        let secret = SharedSecret.fromSlice(&kOut)
        zeroize(&mut kOut)
        Ok(secret)
    }
}

implement<P: MlKemParameters> Debug for PrivateKey<P> {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("mlkem.PrivateKey<{}>(..)", P.NAME).asStr())
    }
}

implement<P: MlKemParameters> Drop for PrivateKey<P> {
    func drop(&mut self) {
        zeroize(&mut self.d)
        zeroize(&mut self.z)
        var i: uint = 0
        while i < self.s.len() {
            zeroizeWords(&mut self.s[i].c)
            i += 1
        }
    }
}

implement<P: MlKemParameters> PublicKey<P> {
    /// Parses an encapsulation key and performs the FIPS 203 section 7.2
    /// length and modulus check (every 12-bit coefficient must be `< 3329`).
    public func fromBytes(bytes: &[uint8]) -> Result<PublicKey<P>> {
        if bytes.len() != P.PUBLIC_KEY_LENGTH {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/mlkem: invalid public key length"))
        }
        let k = P.K
        var t: Vec<Poly> = Vec.withCapacity(k)
        var i: uint = 0
        while i < k {
            match polyByteDecode12(&bytes[i * ENCODING_SIZE_12..(i + 1) * ENCODING_SIZE_12]) {
                Some(poly) => t.push(poly)
                None => return Err(Error.new(ErrorKind.InvalidKey, "crypto/mlkem: non-canonical public key coefficient"))
            }
            i += 1
        }
        var rho: [uint8; 32] = [0; 32]
        copyInto(&mut rho, &bytes[k * ENCODING_SIZE_12..bytes.len()])

        var a: Vec<Poly> = Vec.withCapacity(k * k)
        i = 0
        while i < k {
            var j: uint = 0
            while j < k {
                a.push(sampleNtt(&rho, j as uint8, i as uint8))
                j += 1
            }
            i += 1
        }

        let hDigest = Sha3_256.hash(bytes)
        var h: [uint8; 32] = [0; 32]
        copyInto(&mut h, hDigest.asBytes())

        Ok(PublicKey { rho, h, t, a, params: PhantomData })
    }

    /// Encapsulates a fresh 32-byte shared secret from the OS random generator
    /// (FIPS 203 Algorithm 17).
    public func encapsulate(&self) -> (SharedSecret, Ciphertext<P>) {
        var m: [uint8; 32] = [0; 32]
        random.fill(&mut m)
        let res = self.encapsulateDeterministic(&m)
        zeroize(&mut m)
        res
    }

    /// Deterministic encapsulation (`ML-KEM.Encaps_internal`) with explicit
    /// 32-byte randomness `m`, for known-answer tests.
    public func encapsulateDeterministic(&self, m: &[uint8; 32]) -> (SharedSecret, Ciphertext<P>) {
        var gHash = Sha3_512.new()
        gHash.update(m)
        gHash.update(&self.h)
        let g = gHash.finalize()
        let gb = g.asBytes()
        let shared = SharedSecret.fromSlice(&gb[0..32])
        let r = &gb[32..64]
        let ctBytes = pkeEncryptCore(P.K, P.DU, P.DV, self.t.asSlice(), self.a.asSlice(), m, r)
        (shared, Ciphertext { bytes: ctBytes, params: PhantomData })
    }

    /// Encodes the encapsulation key bytes.
    public func toBytes(&self) -> Vec<uint8> {
        encodePublicKeyBytes(self.t.asSlice(), &self.rho)
    }
}

implement<P: MlKemParameters> Clone for PublicKey<P> {
    func clone(&self) -> PublicKey<P> {
        PublicKey {
            rho: self.rho,
            h: self.h,
            t: self.t.clone(),
            a: self.a.clone(),
            params: PhantomData,
        }
    }
}

implement<P: MlKemParameters> PartialEq for PublicKey<P> {
    func eq(&self, other: &PublicKey<P>) -> bool {
        constantTimeEquals(&self.h, &other.h)
    }
}

implement<P: MlKemParameters> Eq for PublicKey<P> {}

implement<P: MlKemParameters> Debug for PublicKey<P> {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("mlkem.PublicKey<{}>(h={})", P.NAME, hex.encode(&self.h)).asStr())
    }
}

implement<P: MlKemParameters> Ciphertext<P> {
    public func fromBytes(bytes: &[uint8]) -> Result<Ciphertext<P>> {
        if bytes.len() != P.CIPHERTEXT_LENGTH {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto/mlkem: invalid ciphertext length"))
        }
        Ok(Ciphertext { bytes: sliceToVec(bytes), params: PhantomData })
    }

    public func asBytes(&self) -> &[uint8] {
        self.bytes.asSlice()
    }

    public func toBytes(&self) -> Vec<uint8> {
        sliceToVec(self.bytes.asSlice())
    }
}

implement<P: MlKemParameters> Clone for Ciphertext<P> {
    func clone(&self) -> Ciphertext<P> {
        Ciphertext { bytes: sliceToVec(self.bytes.asSlice()), params: PhantomData }
    }
}

implement<P: MlKemParameters> PartialEq for Ciphertext<P> {
    func eq(&self, other: &Ciphertext<P>) -> bool {
        self.bytes == other.bytes
    }
}

implement<P: MlKemParameters> Eq for Ciphertext<P> {}

implement<P: MlKemParameters> Debug for Ciphertext<P> {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("mlkem.Ciphertext<{}>({} bytes)", P.NAME, self.bytes.len()).asStr())
    }
}

// ============================================================================
// `Kem` trait implementations for `MlKem768` and `MlKem1024`
// ============================================================================

implement Kem for MlKem768 {
    const PUBLIC_KEY_LENGTH: uint = 1184
    const CIPHERTEXT_LENGTH: uint = 1088
    const SHARED_SECRET_LENGTH: uint = 32

    type PrivateKey = PrivateKey<MlKem768>
    type PublicKey = PublicKey<MlKem768>

    func generate() -> PrivateKey<MlKem768> { PrivateKey<MlKem768>.generate() }
    func publicKey(key: &PrivateKey<MlKem768>) -> PublicKey<MlKem768> { key.publicKey() }
    func publicKeyFromBytes(bytes: &[uint8]) -> Result<PublicKey<MlKem768>> { PublicKey<MlKem768>.fromBytes(bytes) }
    func publicKeyBytes(key: &PublicKey<MlKem768>) -> Vec<uint8> { key.toBytes() }
    func encapsulate(key: &PublicKey<MlKem768>) -> (SharedSecret, Vec<uint8>) {
        let (ss, ct) = key.encapsulate()
        (ss, ct.toBytes())
    }
    func decapsulate(key: &PrivateKey<MlKem768>, ciphertext: &[uint8]) -> Result<SharedSecret> {
        key.decapsulate(ciphertext)
    }
}

implement Kem for MlKem1024 {
    const PUBLIC_KEY_LENGTH: uint = 1568
    const CIPHERTEXT_LENGTH: uint = 1568
    const SHARED_SECRET_LENGTH: uint = 32

    type PrivateKey = PrivateKey<MlKem1024>
    type PublicKey = PublicKey<MlKem1024>

    func generate() -> PrivateKey<MlKem1024> { PrivateKey<MlKem1024>.generate() }
    func publicKey(key: &PrivateKey<MlKem1024>) -> PublicKey<MlKem1024> { key.publicKey() }
    func publicKeyFromBytes(bytes: &[uint8]) -> Result<PublicKey<MlKem1024>> { PublicKey<MlKem1024>.fromBytes(bytes) }
    func publicKeyBytes(key: &PublicKey<MlKem1024>) -> Vec<uint8> { key.toBytes() }
    func encapsulate(key: &PublicKey<MlKem1024>) -> (SharedSecret, Vec<uint8>) {
        let (ss, ct) = key.encapsulate()
        (ss, ct.toBytes())
    }
    func decapsulate(key: &PrivateKey<MlKem1024>, ciphertext: &[uint8]) -> Result<SharedSecret> {
        key.decapsulate(ciphertext)
    }
}
