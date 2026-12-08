//! SHA-2 (FIPS 180-4): `Sha256`, `Sha384`, `Sha512`, `Sha512_256`.

package crypto

const K256: [uint32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]

const IV256: [uint32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]

const K512: [uint64; 80] = [
    0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
    0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
    0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
    0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
    0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
    0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
    0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
    0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
    0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
    0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
    0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
    0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
    0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
    0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
]

const IV384: [uint64; 8] = [
    0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939,
    0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4,
]

const IV512: [uint64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
]

const IV512_256: [uint64; 8] = [
    0x22312194fc2bf72c, 0x9f555fa3c84c64c2, 0x2393b86b6f53b151, 0x963877195940eabd,
    0x96283ee2a88effe3, 0xbe5e1e2553863992, 0x2b0199fc2c85b8aa, 0x0eb72ddc81c52ca2,
]

func compress256(state: &mut [uint32; 8], block: &[uint8]) {
    var w: [uint32; 64] = [0; 64]
    var t: uint = 0
    while t < 16 {
        w[t] = loadBe32(block, 4 * t)
        t += 1
    }
    while t < 64 {
        let s0 = rotr32(w[t - 15], 7) ^ rotr32(w[t - 15], 18) ^ (w[t - 15] >> 3)
        let s1 = rotr32(w[t - 2], 17) ^ rotr32(w[t - 2], 19) ^ (w[t - 2] >> 10)
        w[t] = w[t - 16].wrappingAdd(s0).wrappingAdd(w[t - 7]).wrappingAdd(s1)
        t += 1
    }

    var a = state[0]
    var b = state[1]
    var c = state[2]
    var d = state[3]
    var e = state[4]
    var f = state[5]
    var g = state[6]
    var h = state[7]
    t = 0
    while t < 64 {
        let bigS1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25)
        let choose = (e & f) ^ (!e & g)
        let t1 = h.wrappingAdd(bigS1).wrappingAdd(choose).wrappingAdd(K256[t]).wrappingAdd(w[t])
        let bigS0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22)
        let majority = (a & b) ^ (a & c) ^ (b & c)
        let t2 = bigS0.wrappingAdd(majority)
        h = g
        g = f
        f = e
        e = d.wrappingAdd(t1)
        d = c
        c = b
        b = a
        a = t1.wrappingAdd(t2)
        t += 1
    }
    state[0] = state[0].wrappingAdd(a)
    state[1] = state[1].wrappingAdd(b)
    state[2] = state[2].wrappingAdd(c)
    state[3] = state[3].wrappingAdd(d)
    state[4] = state[4].wrappingAdd(e)
    state[5] = state[5].wrappingAdd(f)
    state[6] = state[6].wrappingAdd(g)
    state[7] = state[7].wrappingAdd(h)
}

func compress512(state: &mut [uint64; 8], block: &[uint8]) {
    var w: [uint64; 80] = [0; 80]
    var t: uint = 0
    while t < 16 {
        w[t] = loadBe64(block, 8 * t)
        t += 1
    }
    while t < 80 {
        let s0 = rotr64(w[t - 15], 1) ^ rotr64(w[t - 15], 8) ^ (w[t - 15] >> 7)
        let s1 = rotr64(w[t - 2], 19) ^ rotr64(w[t - 2], 61) ^ (w[t - 2] >> 6)
        w[t] = w[t - 16].wrappingAdd(s0).wrappingAdd(w[t - 7]).wrappingAdd(s1)
        t += 1
    }

    var a = state[0]
    var b = state[1]
    var c = state[2]
    var d = state[3]
    var e = state[4]
    var f = state[5]
    var g = state[6]
    var h = state[7]
    t = 0
    while t < 80 {
        let bigS1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41)
        let choose = (e & f) ^ (!e & g)
        let t1 = h.wrappingAdd(bigS1).wrappingAdd(choose).wrappingAdd(K512[t]).wrappingAdd(w[t])
        let bigS0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39)
        let majority = (a & b) ^ (a & c) ^ (b & c)
        let t2 = bigS0.wrappingAdd(majority)
        h = g
        g = f
        f = e
        e = d.wrappingAdd(t1)
        d = c
        c = b
        b = a
        a = t1.wrappingAdd(t2)
        t += 1
    }
    state[0] = state[0].wrappingAdd(a)
    state[1] = state[1].wrappingAdd(b)
    state[2] = state[2].wrappingAdd(c)
    state[3] = state[3].wrappingAdd(d)
    state[4] = state[4].wrappingAdd(e)
    state[5] = state[5].wrappingAdd(f)
    state[6] = state[6].wrappingAdd(g)
    state[7] = state[7].wrappingAdd(h)
}

// --- SHA-256 ---

/// SHA-256. The hash for TLS, certificates, HMAC and checksums.
///
/// ```vertex
/// let digest = Sha256.hash(b"abc")
///
/// var hasher = Sha256.new()
/// hasher.update(b"a")
/// hasher.update(b"bc")
/// assert(hasher.finalize() == digest)
/// ```
@derive(Clone)
public struct Sha256 {
    state: [uint32; 8]
    buffer: [uint8; 64]
    buffered: uint
    length: uint64
}

implement Sha256 {
    /// The digest size in bytes.
    public const OUTPUT_LENGTH: uint = 32
    /// The block size in bytes.
    public const BLOCK_LENGTH: uint = 64

    /// A fresh hasher.
    public func new() -> Sha256 {
        Sha256 { state: IV256, buffer: [0; 64], buffered: 0, length: 0 }
    }

    /// Feeds more input.
    public func update(&mut self, data: &[uint8]) {
        self.length = self.length.wrappingAdd(data.len() as uint64)
        var i: uint = 0
        if self.buffered > 0 {
            while self.buffered < 64 && i < data.len() {
                self.buffer[self.buffered] = data[i]
                self.buffered += 1
                i += 1
            }
            if self.buffered < 64 {
                return
            }
            compress256(&mut self.state, &self.buffer)
            self.buffered = 0
        }
        while i + 64 <= data.len() {
            compress256(&mut self.state, &data[i..i + 64])
            i += 64
        }
        while i < data.len() {
            self.buffer[self.buffered] = data[i]
            self.buffered += 1
            i += 1
        }
    }

    /// Finishes hashing.
    public func finalize(self) -> Digest<Sha256> {
        var digest = Digest.zeroed()
        self.finish(&mut digest.bytes)
        digest
    }

    /// Hashes `data` in one call.
    public func hash(data: &[uint8]) -> Digest<Sha256> {
        var hasher = Sha256.new()
        hasher.update(data)
        hasher.finalize()
    }

    package func finish(var self, out: &mut [uint8]) {
        let bitLength = self.length << 3
        var pad: [uint8; 64] = [0; 64]
        pad[0] = 0x80
        let padLength = if self.buffered < 56 { 56 - self.buffered } else { 120 - self.buffered }
        self.update(&pad[0..padLength])
        var lengthBytes: [uint8; 8] = [0; 8]
        storeBe64(&mut lengthBytes, 0, bitLength)
        self.update(&lengthBytes)
        var i: uint = 0
        while i < 8 {
            storeBe32(out, 4 * i, self.state[i])
            i += 1
        }
    }
}

implement HashFunction for Sha256 {
    const OUTPUT_LENGTH: uint = 32
    const BLOCK_LENGTH: uint = 64

    func new() -> Sha256 { Sha256.new() }
    func update(&mut self, data: &[uint8]) { Sha256.update(self, data) }
    func finalizeInto(self, out: &mut [uint8]) { self.finish(out) }
}

// --- the SHA-512 family ---

@derive(Clone)
struct Sha512Core {
    state: [uint64; 8]
    buffer: [uint8; 128]
    buffered: uint
    length: uint64
}

implement Sha512Core {
    func new(iv: [uint64; 8]) -> Sha512Core {
        Sha512Core { state: iv, buffer: [0; 128], buffered: 0, length: 0 }
    }

    func update(&mut self, data: &[uint8]) {
        self.length = self.length.wrappingAdd(data.len() as uint64)
        var i: uint = 0
        if self.buffered > 0 {
            while self.buffered < 128 && i < data.len() {
                self.buffer[self.buffered] = data[i]
                self.buffered += 1
                i += 1
            }
            if self.buffered < 128 {
                return
            }
            compress512(&mut self.state, &self.buffer)
            self.buffered = 0
        }
        while i + 128 <= data.len() {
            compress512(&mut self.state, &data[i..i + 128])
            i += 128
        }
        while i < data.len() {
            self.buffer[self.buffered] = data[i]
            self.buffered += 1
            i += 1
        }
    }

    func finish(var self, out: &mut [uint8], outputLength: uint) {
        let highBits = self.length >> 61
        let lowBits = self.length << 3
        var pad: [uint8; 128] = [0; 128]
        pad[0] = 0x80
        let padLength = if self.buffered < 112 { 112 - self.buffered } else { 240 - self.buffered }
        self.update(&pad[0..padLength])
        var lengthBytes: [uint8; 16] = [0; 16]
        storeBe64(&mut lengthBytes, 0, highBits)
        storeBe64(&mut lengthBytes, 8, lowBits)
        self.update(&lengthBytes)
        var full: [uint8; 64] = [0; 64]
        var i: uint = 0
        while i < 8 {
            storeBe64(&mut full, 8 * i, self.state[i])
            i += 1
        }
        i = 0
        while i < outputLength {
            out[i] = full[i]
            i += 1
        }
    }
}

/// SHA-384: SHA-512 with a different start and a 48-byte output. TLS's
/// `TLS_AES_256_GCM_SHA384` and P-384 certificates use it.
@derive(Clone)
public struct Sha384 {
    core: Sha512Core
}

implement Sha384 {
    public const OUTPUT_LENGTH: uint = 48
    public const BLOCK_LENGTH: uint = 128

    public func new() -> Sha384 { Sha384 { core: Sha512Core.new(IV384) } }
    public func update(&mut self, data: &[uint8]) { self.core.update(data) }

    public func finalize(self) -> Digest<Sha384> {
        var digest = Digest.zeroed()
        self.core.finish(&mut digest.bytes, 48)
        digest
    }

    public func hash(data: &[uint8]) -> Digest<Sha384> {
        var hasher = Sha384.new()
        hasher.update(data)
        hasher.finalize()
    }
}

implement HashFunction for Sha384 {
    const OUTPUT_LENGTH: uint = 48
    const BLOCK_LENGTH: uint = 128

    func new() -> Sha384 { Sha384.new() }
    func update(&mut self, data: &[uint8]) { self.core.update(data) }
    func finalizeInto(self, out: &mut [uint8]) { self.core.finish(out, 48) }
}

/// SHA-512.
@derive(Clone)
public struct Sha512 {
    core: Sha512Core
}

implement Sha512 {
    public const OUTPUT_LENGTH: uint = 64
    public const BLOCK_LENGTH: uint = 128

    public func new() -> Sha512 { Sha512 { core: Sha512Core.new(IV512) } }
    public func update(&mut self, data: &[uint8]) { self.core.update(data) }

    public func finalize(self) -> Digest<Sha512> {
        var digest = Digest.zeroed()
        self.core.finish(&mut digest.bytes, 64)
        digest
    }

    public func hash(data: &[uint8]) -> Digest<Sha512> {
        var hasher = Sha512.new()
        hasher.update(data)
        hasher.finalize()
    }
}

implement HashFunction for Sha512 {
    const OUTPUT_LENGTH: uint = 64
    const BLOCK_LENGTH: uint = 128

    func new() -> Sha512 { Sha512.new() }
    func update(&mut self, data: &[uint8]) { self.core.update(data) }
    func finalizeInto(self, out: &mut [uint8]) { self.core.finish(out, 64) }
}

/// SHA-512/256: SHA-512 with its own start, cut to 32 bytes. Faster than
/// SHA-256 on 64-bit machines, and immune to length extension.
@derive(Clone)
public struct Sha512_256 {
    core: Sha512Core
}

implement Sha512_256 {
    public const OUTPUT_LENGTH: uint = 32
    public const BLOCK_LENGTH: uint = 128

    public func new() -> Sha512_256 { Sha512_256 { core: Sha512Core.new(IV512_256) } }
    public func update(&mut self, data: &[uint8]) { self.core.update(data) }

    public func finalize(self) -> Digest<Sha512_256> {
        var digest = Digest.zeroed()
        self.core.finish(&mut digest.bytes, 32)
        digest
    }

    public func hash(data: &[uint8]) -> Digest<Sha512_256> {
        var hasher = Sha512_256.new()
        hasher.update(data)
        hasher.finalize()
    }
}

implement HashFunction for Sha512_256 {
    const OUTPUT_LENGTH: uint = 32
    const BLOCK_LENGTH: uint = 128

    func new() -> Sha512_256 { Sha512_256.new() }
    func update(&mut self, data: &[uint8]) { self.core.update(data) }
    func finalizeInto(self, out: &mut [uint8]) { self.core.finish(out, 32) }
}
