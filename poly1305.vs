// The Poly1305 one-time authenticator (RFC 8439 section 2.5), in 26-bit
// limbs so every product fits in a `uint64` and nothing branches on
// secret data. Package-private until `crypto/hazmat` exists.

package crypto

const MASK26: uint32 = 0x3ffffff

internal struct Poly1305 {
    r: [uint32; 5]
    h: [uint32; 5]
    pad: [uint32; 4]
    buffer: [uint8; 16]
    buffered: uint
}

implement Poly1305 {
    /// A one-time authenticator. `key` must never be used twice.
    internal func new(key: &[uint8; 32]) -> Poly1305 {
        Poly1305 {
            r: [
                loadLe32(key, 0) & 0x3ffffff,
                (loadLe32(key, 3) >> 2) & 0x3ffff03,
                (loadLe32(key, 6) >> 4) & 0x3ffc0ff,
                (loadLe32(key, 9) >> 6) & 0x3f03fff,
                (loadLe32(key, 12) >> 8) & 0x00fffff,
            ],
            h: [0; 5],
            pad: [loadLe32(key, 16), loadLe32(key, 20), loadLe32(key, 24), loadLe32(key, 28)],
            buffer: [0; 16],
            buffered: 0,
        }
    }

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
            self.processBlock(&block, 1 << 24)
            self.buffered = 0
        }
        while i + 16 <= data.len() {
            self.processBlock(&data[i..i + 16], 1 << 24)
            i += 16
        }
        while i < data.len() {
            self.buffer[self.buffered] = data[i]
            self.buffered += 1
            i += 1
        }
    }

    /// Pads the input with zeros to a 16-byte boundary, as the AEAD's MAC
    /// layout needs.
    internal func padToBlock(&mut self) {
        if self.buffered > 0 {
            let zeros: [uint8; 16] = [0; 16]
            let missing = 16 - self.buffered
            self.update(&zeros[0..missing])
        }
    }

    func processBlock(&mut self, m: &[uint8], highBit: uint32) {
        let r0 = self.r[0] as uint64
        let r1 = self.r[1] as uint64
        let r2 = self.r[2] as uint64
        let r3 = self.r[3] as uint64
        let r4 = self.r[4] as uint64
        let s1 = r1 * 5
        let s2 = r2 * 5
        let s3 = r3 * 5
        let s4 = r4 * 5

        let h0 = (self.h[0] + (loadLe32(m, 0) & MASK26)) as uint64
        let h1 = (self.h[1] + ((loadLe32(m, 3) >> 2) & MASK26)) as uint64
        let h2 = (self.h[2] + ((loadLe32(m, 6) >> 4) & MASK26)) as uint64
        let h3 = (self.h[3] + ((loadLe32(m, 9) >> 6) & MASK26)) as uint64
        let h4 = (self.h[4] + ((loadLe32(m, 12) >> 8) | highBit)) as uint64

        let d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1
        var d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2
        var d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3
        var d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4
        var d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0

        var c = d0 >> 26
        var n0 = (d0 as uint32) & MASK26
        d1 += c
        c = d1 >> 26
        let n1 = (d1 as uint32) & MASK26
        d2 += c
        c = d2 >> 26
        let n2 = (d2 as uint32) & MASK26
        d3 += c
        c = d3 >> 26
        let n3 = (d3 as uint32) & MASK26
        d4 += c
        c = d4 >> 26
        let n4 = (d4 as uint32) & MASK26
        n0 += (c as uint32) * 5
        let carry = n0 >> 26
        n0 = n0 & MASK26

        self.h = [n0, n1 + carry, n2, n3, n4]
    }

    /// Finishes and returns the 16-byte tag.
    internal func finalize(var self) -> [uint8; 16] {
        if self.buffered > 0 {
            var last: [uint8; 16] = [0; 16]
            var i: uint = 0
            while i < self.buffered {
                last[i] = self.buffer[i]
                i += 1
            }
            last[self.buffered] = 1
            self.processBlock(&last, 0)
        }

        var h0 = self.h[0]
        var h1 = self.h[1]
        var h2 = self.h[2]
        var h3 = self.h[3]
        var h4 = self.h[4]

        // Carry fully.
        var c = h1 >> 26
        h1 = h1 & MASK26
        h2 += c
        c = h2 >> 26
        h2 = h2 & MASK26
        h3 += c
        c = h3 >> 26
        h3 = h3 & MASK26
        h4 += c
        c = h4 >> 26
        h4 = h4 & MASK26
        h0 += c * 5
        c = h0 >> 26
        h0 = h0 & MASK26
        h1 += c

        // g = h + 5 - 2^130; use g if it didn't go negative (h >= p).
        var g0 = h0 + 5
        c = g0 >> 26
        g0 = g0 & MASK26
        var g1 = h1 + c
        c = g1 >> 26
        g1 = g1 & MASK26
        var g2 = h2 + c
        c = g2 >> 26
        g2 = g2 & MASK26
        var g3 = h3 + c
        c = g3 >> 26
        g3 = g3 & MASK26
        var g4 = (h4 + c).wrappingSub(1 << 26)

        let useG = (g4 >> 31).wrappingSub(1)       // all ones when g4 >= 0
        let useH = !useG
        h0 = (h0 & useH) | (g0 & useG)
        h1 = (h1 & useH) | (g1 & useG)
        h2 = (h2 & useH) | (g2 & useG)
        h3 = (h3 & useH) | (g3 & useG)
        h4 = (h4 & useH) | (g4 & useG)

        // h mod 2^128, then + pad.
        let w0 = h0 | (h1 << 26)
        let w1 = (h1 >> 6) | (h2 << 20)
        let w2 = (h2 >> 12) | (h3 << 14)
        let w3 = (h3 >> 18) | (h4 << 8)

        var f = (w0 as uint64) + (self.pad[0] as uint64)
        let t0 = f as uint32
        f = (w1 as uint64) + (self.pad[1] as uint64) + (f >> 32)
        let t1 = f as uint32
        f = (w2 as uint64) + (self.pad[2] as uint64) + (f >> 32)
        let t2 = f as uint32
        f = (w3 as uint64) + (self.pad[3] as uint64) + (f >> 32)
        let t3 = f as uint32

        var tag: [uint8; 16] = [0; 16]
        storeLe32(&mut tag, 0, t0)
        storeLe32(&mut tag, 4, t1)
        storeLe32(&mut tag, 8, t2)
        storeLe32(&mut tag, 12, t3)
        tag
    }
}

implement Drop for Poly1305 {
    func drop(&mut self) {
        zeroizeWords(&mut self.r)
        zeroizeWords(&mut self.h)
        zeroizeWords(&mut self.pad)
        zeroize(&mut self.buffer)
    }
}
