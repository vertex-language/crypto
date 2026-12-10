// GHASH, GCM's universal hash (NIST SP 800-38D section 6.4), in constant
// time.
//
// After BearSSL's `ghash_ctmul64`: carry-less 64x64 multiplication from
// ordinary integer multiplies with the bits spread four apart, so carries
// land in holes that are masked away. Karatsuba makes three of those per
// half; bit-reversed copies give the high halves. Integer multiplication is
// constant-time on the CPUs Vertex targets.

package crypto

import { blackBox } from "hint"

/// Carry-less multiplication, low 64 bits.
func clmulLow(x: uint64, y: uint64) -> uint64 {
    let m0: uint64 = 0x1111111111111111
    let m1: uint64 = 0x2222222222222222
    let m2: uint64 = 0x4444444444444444
    let m3: uint64 = 0x8888888888888888
    let x0 = x & m0
    let x1 = x & m1
    let x2 = x & m2
    let x3 = x & m3
    let y0 = y & m0
    let y1 = y & m1
    let y2 = y & m2
    let y3 = y & m3
    let z0 = x0.wrappingMul(y0) ^ x1.wrappingMul(y3) ^ x2.wrappingMul(y2) ^ x3.wrappingMul(y1)
    let z1 = x0.wrappingMul(y1) ^ x1.wrappingMul(y0) ^ x2.wrappingMul(y3) ^ x3.wrappingMul(y2)
    let z2 = x0.wrappingMul(y2) ^ x1.wrappingMul(y1) ^ x2.wrappingMul(y0) ^ x3.wrappingMul(y3)
    let z3 = x0.wrappingMul(y3) ^ x1.wrappingMul(y2) ^ x2.wrappingMul(y1) ^ x3.wrappingMul(y0)
    (z0 & m0) | (z1 & m1) | (z2 & m2) | (z3 & m3)
}

/// Reverses the bits of `x`.
func reverse64(x: uint64) -> uint64 {
    var v = x
    v = ((v & 0x5555555555555555) << 1) | ((v >> 1) & 0x5555555555555555)
    v = ((v & 0x3333333333333333) << 2) | ((v >> 2) & 0x3333333333333333)
    v = ((v & 0x0f0f0f0f0f0f0f0f) << 4) | ((v >> 4) & 0x0f0f0f0f0f0f0f0f)
    v = ((v & 0x00ff00ff00ff00ff) << 8) | ((v >> 8) & 0x00ff00ff00ff00ff)
    v = ((v & 0x0000ffff0000ffff) << 16) | ((v >> 16) & 0x0000ffff0000ffff)
    v.rotateLeft(32)
}

/// A running GHASH: `update` and `padToBlock` as GCM feeds it, then
/// `finalize`.
internal struct Ghash {
    // H, its halves bit-reversed, and the Karatsuba middle terms.
    h0: uint64
    h1: uint64
    h0r: uint64
    h1r: uint64
    h2: uint64
    h2r: uint64
    // The accumulator Y.
    y0: uint64
    y1: uint64
    buffer: [uint8; 16]
    buffered: uint
}

implement Ghash {
    /// GHASH keyed with `h` (in GCM, the encryption of the zero block).
    internal func new(h: &[uint8; 16]) -> Ghash {
        let h1 = loadBe64(h, 0)
        let h0 = loadBe64(h, 8)
        let h0r = reverse64(h0)
        let h1r = reverse64(h1)
        Ghash {
            h0, h1, h0r, h1r, h2: h0 ^ h1, h2r: h0r ^ h1r,
            y0: 0, y1: 0, buffer: [0; 16], buffered: 0,
        }
    }

    /// Y = (Y xor block) * H in GF(2^128), GCM's bit order.
    func multiply(&mut self, block: &[uint8]) {
        let y1 = self.y1 ^ loadBe64(block, 0)
        let y0 = self.y0 ^ loadBe64(block, 8)
        let y0r = reverse64(y0)
        let y1r = reverse64(y1)
        let y2 = y0 ^ y1
        let y2r = y0r ^ y1r

        let z0 = clmulLow(y0, self.h0)
        let z1 = clmulLow(y1, self.h1)
        var z2 = clmulLow(y2, self.h2)
        var z0h = clmulLow(y0r, self.h0r)
        var z1h = clmulLow(y1r, self.h1r)
        var z2h = clmulLow(y2r, self.h2r)
        z2 ^= z0 ^ z1
        z2h ^= z0h ^ z1h
        z0h = reverse64(z0h) >> 1
        z1h = reverse64(z1h) >> 1
        z2h = reverse64(z2h) >> 1

        // The 256-bit product, shifted one bit for GCM's reflected order…
        var v0 = z0
        var v1 = z0h ^ z2
        var v2 = z1 ^ z2h
        var v3 = z1h
        v3 = (v3 << 1) | (v2 >> 63)
        v2 = (v2 << 1) | (v1 >> 63)
        v1 = (v1 << 1) | (v0 >> 63)
        v0 = v0 << 1
        // …reduced modulo x^128 + x^7 + x^2 + x + 1.
        v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7)
        v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57)
        v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7)
        v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57)
        self.y0 = v2
        self.y1 = v3
    }

    /// Feeds more input.
    internal func update(&mut self, data: &[uint8]) {
        var i: uint = 0
        if self.buffered > 0 {
            while self.buffered < 16 && i < data.len() {
                self.buffer[self.buffered] = data[i]
                self.buffered += 1
                i += 1
            }
            if self.buffered < 16 {
                return
            }
            let block = self.buffer
            self.multiply(&block)
            self.buffered = 0
        }
        while i + 16 <= data.len() {
            self.multiply(&data[i..i + 16])
            i += 16
        }
        while i < data.len() {
            self.buffer[self.buffered] = data[i]
            self.buffered += 1
            i += 1
        }
    }

    /// Zero-pads a partial block, as GCM does after the associated data and
    /// after the ciphertext.
    internal func padToBlock(&mut self) {
        if self.buffered > 0 {
            while self.buffered < 16 {
                self.buffer[self.buffered] = 0
                self.buffered += 1
            }
            let block = self.buffer
            self.multiply(&block)
            self.buffered = 0
        }
    }

    /// The hash of everything fed (after a final `padToBlock`).
    internal func finalize(var self) -> [uint8; 16] {
        self.padToBlock()
        var out: [uint8; 16] = [0; 16]
        storeBe64(&mut out, 0, self.y1)
        storeBe64(&mut out, 8, self.y0)
        out
    }
}

implement Drop for Ghash {
    func drop(&mut self) {
        self.h0 = blackBox(0)
        self.h1 = blackBox(0)
        self.h0r = blackBox(0)
        self.h1r = blackBox(0)
        self.h2 = blackBox(0)
        self.h2r = blackBox(0)
        self.y0 = blackBox(0)
        self.y1 = blackBox(0)
        zeroize(&mut self.buffer)
    }
}
