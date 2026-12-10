// MD5 (RFC 1321). Collisions take seconds on a laptop.

package insecure

import { Digest, HashFunction, loadLe32, storeLe32, storeLe64, rotl32 } from "crypto"
import { BlockingWriter, Writer, Result as IoResult } from "io"

const MD5_IV: [uint32; 4] = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476]

/// `floor(abs(sin(i + 1)) * 2^32)`.
const K: [uint32; 64] = [
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
    0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
    0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
    0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
    0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
    0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
    0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
    0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
    0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
]

/// The rotation for each step.
const SHIFTS: [uint32; 64] = [
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
]

func compressMd5(state: &mut [uint32; 4], block: &[uint8]) {
    var m: [uint32; 16] = [0; 16]
    var i: uint = 0
    while i < 16 {
        m[i] = loadLe32(block, 4 * i)
        i += 1
    }
    var a = state[0]
    var b = state[1]
    var c = state[2]
    var d = state[3]
    i = 0
    while i < 64 {
        let (f, g) = if i < 16 {
            ((b & c) | (!b & d), i)
        } else if i < 32 {
            ((d & b) | (!d & c), (5 * i + 1) % 16)
        } else if i < 48 {
            (b ^ c ^ d, (3 * i + 5) % 16)
        } else {
            (c ^ (b | !d), (7 * i) % 16)
        }
        let rotated = rotl32(a.wrappingAdd(f).wrappingAdd(K[i]).wrappingAdd(m[g]), SHIFTS[i])
        a = d
        d = c
        c = b
        b = b.wrappingAdd(rotated)
        i += 1
    }
    state[0] = state[0].wrappingAdd(a)
    state[1] = state[1].wrappingAdd(b)
    state[2] = state[2].wrappingAdd(c)
    state[3] = state[3].wrappingAdd(d)
}

/// MD5: a 128-bit digest. Broken; see the package docs.
@derive(Clone)
public struct Md5 {
    state: [uint32; 4]
    buffer: [uint8; 64]
    buffered: uint
    length: uint64
}

implement Md5 {
    /// The digest size in bytes.
    public const OUTPUT_LENGTH: uint = 16
    /// The block size in bytes.
    public const BLOCK_LENGTH: uint = 64

    /// A fresh hasher.
    public func new() -> Md5 {
        Md5 { state: MD5_IV, buffer: [0; 64], buffered: 0, length: 0 }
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
            compressMd5(&mut self.state, &self.buffer)
            self.buffered = 0
        }
        while i + 64 <= data.len() {
            compressMd5(&mut self.state, &data[i..i + 64])
            i += 64
        }
        while i < data.len() {
            self.buffer[self.buffered] = data[i]
            self.buffered += 1
            i += 1
        }
    }

    /// Finishes hashing.
    public func finalize(self) -> Digest<Md5> {
        HashFunction.finalize(self)
    }

    /// Hashes `data` in one call.
    public func hash(data: &[uint8]) -> Digest<Md5> {
        var hasher = Md5.new()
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
        storeLe64(&mut lengthBytes, 0, bitLength)
        self.update(&lengthBytes)
        var i: uint = 0
        while i < 4 {
            storeLe32(out, 4 * i, self.state[i])
            i += 1
        }
    }
}

implement HashFunction for Md5 {
    const OUTPUT_LENGTH: uint = 16
    const BLOCK_LENGTH: uint = 64

    func new() -> Md5 { Md5.new() }
    func update(&mut self, data: &[uint8]) { Md5.update(self, data) }
    func finalizeInto(self, out: &mut [uint8]) { self.finish(out) }
}

implement BlockingWriter for Md5 {
    func writeBlocking(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    func flushBlocking(&mut self) -> IoResult<()> { Ok(()) }
}

implement Writer for Md5 {
    async func write(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    async func flush(&mut self) -> IoResult<()> { Ok(()) }
    async func close(&mut self) -> IoResult<()> { Ok(()) }
}
