// SHA-1 (FIPS 180-4). Collisions are practical (SHAttered, 2017).

package insecure

import { Digest, HashFunction, loadBe32, storeBe32, storeBe64, rotl32 } from "crypto"
import { BlockingWriter, Writer, Result as IoResult } from "io"

const SHA1_IV: [uint32; 5] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]

/// The round constants: `floor(2^30 * sqrt(n))` for 2, 3, 5 and 10.
const SHA1_K0: uint32 = 0x5a827999
const SHA1_K1: uint32 = 0x6ed9eba1
const SHA1_K2: uint32 = 0x8f1bbcdc
const SHA1_K3: uint32 = 0xca62c1d6

func compressSha1(state: &mut [uint32; 5], block: &[uint8]) {
    var w: [uint32; 80] = [0; 80]
    var t: uint = 0
    while t < 16 {
        w[t] = loadBe32(block, 4 * t)
        t += 1
    }
    while t < 80 {
        w[t] = rotl32(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1)
        t += 1
    }
    var a = state[0]
    var b = state[1]
    var c = state[2]
    var d = state[3]
    var e = state[4]
    t = 0
    while t < 80 {
        let (f, k) = if t < 20 {
            ((b & c) | (!b & d), SHA1_K0)
        } else if t < 40 {
            (b ^ c ^ d, SHA1_K1)
        } else if t < 60 {
            ((b & c) | (b & d) | (c & d), SHA1_K2)
        } else {
            (b ^ c ^ d, SHA1_K3)
        }
        let next = rotl32(a, 5).wrappingAdd(f).wrappingAdd(e).wrappingAdd(k).wrappingAdd(w[t])
        e = d
        d = c
        c = rotl32(b, 30)
        b = a
        a = next
        t += 1
    }
    state[0] = state[0].wrappingAdd(a)
    state[1] = state[1].wrappingAdd(b)
    state[2] = state[2].wrappingAdd(c)
    state[3] = state[3].wrappingAdd(d)
    state[4] = state[4].wrappingAdd(e)
}

/// SHA-1: a 160-bit digest. Broken for collisions; see the package docs.
///
/// ```vertex
/// import { Sha1 } from "crypto/insecure"
/// let accept = base64.encode(Sha1.hash(keyAndGuid).asBytes())
/// ```
@derive(Clone)
public struct Sha1 {
    state: [uint32; 5]
    buffer: [uint8; 64]
    buffered: uint
    length: uint64
}

implement Sha1 {
    /// The digest size in bytes.
    public const OUTPUT_LENGTH: uint = 20
    /// The block size in bytes.
    public const BLOCK_LENGTH: uint = 64

    /// A fresh hasher.
    public func new() -> Sha1 {
        Sha1 { state: SHA1_IV, buffer: [0; 64], buffered: 0, length: 0 }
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
            compressSha1(&mut self.state, &self.buffer)
            self.buffered = 0
        }
        while i + 64 <= data.len() {
            compressSha1(&mut self.state, &data[i..i + 64])
            i += 64
        }
        while i < data.len() {
            self.buffer[self.buffered] = data[i]
            self.buffered += 1
            i += 1
        }
    }

    /// Finishes hashing.
    public func finalize(self) -> Digest<Sha1> {
        HashFunction.finalize(self)
    }

    /// Hashes `data` in one call.
    public func hash(data: &[uint8]) -> Digest<Sha1> {
        var hasher = Sha1.new()
        hasher.update(data)
        hasher.finalize()
    }

    func finish(var self, out: &mut [uint8]) {
        let bitLength = self.length << 3
        var pad: [uint8; 64] = [0; 64]
        pad[0] = 0x80
        let padLength = if self.buffered < 56 { 56 - self.buffered } else { 120 - self.buffered }
        self.update(&pad[0..padLength])
        var lengthBytes: [uint8; 8] = [0; 8]
        storeBe64(&mut lengthBytes, 0, bitLength)
        self.update(&lengthBytes)
        var i: uint = 0
        while i < 5 {
            storeBe32(out, 4 * i, self.state[i])
            i += 1
        }
    }
}

implement HashFunction for Sha1 {
    const OUTPUT_LENGTH: uint = 20
    const BLOCK_LENGTH: uint = 64

    func new() -> Sha1 { Sha1.new() }
    func update(&mut self, data: &[uint8]) { Sha1.update(self, data) }
    func finalizeInto(self, out: &mut [uint8]) { self.finish(out) }
}

implement BlockingWriter for Sha1 {
    func writeBlocking(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    func flushBlocking(&mut self) -> IoResult<()> { Ok(()) }
}

implement Writer for Sha1 {
    async func write(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    async func flush(&mut self) -> IoResult<()> { Ok(()) }
    async func close(&mut self) -> IoResult<()> { Ok(()) }
}
