// SHA-3 (FIPS 202): the fixed-size hashes `Sha3_224` … `Sha3_512` and the
// extendable-output functions `Shake128` and `Shake256`.
//
// One Keccak-f[1600] sponge underneath, after Go's
// `crypto/internal/fips140/sha3` and the Keccak team's compact reference
// code. The state is kept as 25 little-endian lanes, so it reads the same on
// any byte order.

package crypto

const ROUND_CONSTANTS: [uint64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]

/// The ρ rotation for each lane, in π order.
const RHO: [uint32; 24] = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44]

/// The π lane order, starting from lane 1.
const PI: [uint; 24] = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1]

// Hardware Keccak-f[1600] (the Armv8.2 SHA3 instructions `eor3`, `rax1`,
// `xar` and `bcax`), on Apple silicon where every core has them.

@cfg(all(target_arch = "aarch64", target_os = "macos"))
func keccakHwAvailable() -> bool { true }

@cfg(not(all(target_arch = "aarch64", target_os = "macos")))
func keccakHwAvailable() -> bool { false }

static ROUND_CONSTANTS_TABLE: [uint64; 24] = ROUND_CONSTANTS

@cfg(target_arch = "aarch64")
func keccakF1600Hw(lanes: *mut uint64) {
    let rc = &ROUND_CONSTANTS_TABLE as *const [uint64; 24] as *const uint64
    unsafe {
        asm(
            "ldr d0, [x0, #0]",
            "ldr d1, [x0, #8]",
            "ldr d2, [x0, #16]",
            "ldr d3, [x0, #24]",
            "ldr d4, [x0, #32]",
            "ldr d5, [x0, #40]",
            "ldr d6, [x0, #48]",
            "ldr d7, [x0, #56]",
            "ldr d8, [x0, #64]",
            "ldr d9, [x0, #72]",
            "ldr d10, [x0, #80]",
            "ldr d11, [x0, #88]",
            "ldr d12, [x0, #96]",
            "ldr d13, [x0, #104]",
            "ldr d14, [x0, #112]",
            "ldr d15, [x0, #120]",
            "ldr d16, [x0, #128]",
            "ldr d17, [x0, #136]",
            "ldr d18, [x0, #144]",
            "ldr d19, [x0, #152]",
            "ldr d20, [x0, #160]",
            "ldr d21, [x0, #168]",
            "ldr d22, [x0, #176]",
            "ldr d23, [x0, #184]",
            "ldr d24, [x0, #192]",
            "mov x2, #24",
            "1:",
            "eor3 v25.16b, v0.16b, v5.16b, v10.16b",
            "eor3 v26.16b, v1.16b, v6.16b, v11.16b",
            "eor3 v27.16b, v2.16b, v7.16b, v12.16b",
            "eor3 v28.16b, v3.16b, v8.16b, v13.16b",
            "eor3 v29.16b, v4.16b, v9.16b, v14.16b",
            "eor3 v25.16b, v25.16b, v15.16b, v20.16b",
            "eor3 v26.16b, v26.16b, v16.16b, v21.16b",
            "eor3 v27.16b, v27.16b, v17.16b, v22.16b",
            "eor3 v28.16b, v28.16b, v18.16b, v23.16b",
            "eor3 v29.16b, v29.16b, v19.16b, v24.16b",
            "rax1 v30.2d, v25.2d, v27.2d",
            "rax1 v31.2d, v27.2d, v29.2d",
            "rax1 v27.2d, v26.2d, v28.2d",
            "rax1 v28.2d, v28.2d, v25.2d",
            "rax1 v29.2d, v29.2d, v26.2d",
            "eor v0.16b, v0.16b, v29.16b",
            "xar v25.2d, v1.2d, v30.2d, #63",
            "xar v1.2d, v6.2d, v30.2d, #20",
            "xar v6.2d, v9.2d, v28.2d, #44",
            "xar v9.2d, v22.2d, v27.2d, #3",
            "xar v22.2d, v14.2d, v28.2d, #25",
            "xar v14.2d, v20.2d, v29.2d, #46",
            "xar v20.2d, v2.2d, v27.2d, #2",
            "xar v2.2d, v12.2d, v27.2d, #21",
            "xar v12.2d, v13.2d, v31.2d, #39",
            "xar v13.2d, v19.2d, v28.2d, #56",
            "xar v19.2d, v23.2d, v31.2d, #8",
            "xar v23.2d, v15.2d, v29.2d, #23",
            "xar v15.2d, v4.2d, v28.2d, #37",
            "xar v4.2d, v24.2d, v28.2d, #50",
            "xar v24.2d, v21.2d, v30.2d, #62",
            "xar v21.2d, v8.2d, v31.2d, #9",
            "xar v8.2d, v16.2d, v30.2d, #19",
            "xar v16.2d, v5.2d, v29.2d, #28",
            "xar v5.2d, v3.2d, v31.2d, #36",
            "xar v3.2d, v18.2d, v31.2d, #43",
            "xar v18.2d, v17.2d, v27.2d, #49",
            "xar v17.2d, v11.2d, v30.2d, #54",
            "xar v11.2d, v7.2d, v27.2d, #58",
            "xar v7.2d, v10.2d, v29.2d, #61",
            "orr v10.16b, v25.16b, v25.16b",
            "bcax v25.16b, v0.16b, v2.16b, v1.16b",
            "bcax v26.16b, v1.16b, v3.16b, v2.16b",
            "bcax v2.16b, v2.16b, v4.16b, v3.16b",
            "bcax v3.16b, v3.16b, v0.16b, v4.16b",
            "bcax v4.16b, v4.16b, v1.16b, v0.16b",
            "orr v0.16b, v25.16b, v25.16b",
            "orr v1.16b, v26.16b, v26.16b",
            "bcax v25.16b, v5.16b, v7.16b, v6.16b",
            "bcax v26.16b, v6.16b, v8.16b, v7.16b",
            "bcax v7.16b, v7.16b, v9.16b, v8.16b",
            "bcax v8.16b, v8.16b, v5.16b, v9.16b",
            "bcax v9.16b, v9.16b, v6.16b, v5.16b",
            "orr v5.16b, v25.16b, v25.16b",
            "orr v6.16b, v26.16b, v26.16b",
            "bcax v25.16b, v10.16b, v12.16b, v11.16b",
            "bcax v26.16b, v11.16b, v13.16b, v12.16b",
            "bcax v12.16b, v12.16b, v14.16b, v13.16b",
            "bcax v13.16b, v13.16b, v10.16b, v14.16b",
            "bcax v14.16b, v14.16b, v11.16b, v10.16b",
            "orr v10.16b, v25.16b, v25.16b",
            "orr v11.16b, v26.16b, v26.16b",
            "bcax v25.16b, v15.16b, v17.16b, v16.16b",
            "bcax v26.16b, v16.16b, v18.16b, v17.16b",
            "bcax v17.16b, v17.16b, v19.16b, v18.16b",
            "bcax v18.16b, v18.16b, v15.16b, v19.16b",
            "bcax v19.16b, v19.16b, v16.16b, v15.16b",
            "orr v15.16b, v25.16b, v25.16b",
            "orr v16.16b, v26.16b, v26.16b",
            "bcax v25.16b, v20.16b, v22.16b, v21.16b",
            "bcax v26.16b, v21.16b, v23.16b, v22.16b",
            "bcax v22.16b, v22.16b, v24.16b, v23.16b",
            "bcax v23.16b, v23.16b, v20.16b, v24.16b",
            "bcax v24.16b, v24.16b, v21.16b, v20.16b",
            "orr v20.16b, v25.16b, v25.16b",
            "orr v21.16b, v26.16b, v26.16b",
            "ldr d25, [x1], #8",
            "eor v0.16b, v0.16b, v25.16b",
            "subs x2, x2, #1",
            "b.ne 1b",
            "str d0, [x0, #0]",
            "str d1, [x0, #8]",
            "str d2, [x0, #16]",
            "str d3, [x0, #24]",
            "str d4, [x0, #32]",
            "str d5, [x0, #40]",
            "str d6, [x0, #48]",
            "str d7, [x0, #56]",
            "str d8, [x0, #64]",
            "str d9, [x0, #72]",
            "str d10, [x0, #80]",
            "str d11, [x0, #88]",
            "str d12, [x0, #96]",
            "str d13, [x0, #104]",
            "str d14, [x0, #112]",
            "str d15, [x0, #120]",
            "str d16, [x0, #128]",
            "str d17, [x0, #136]",
            "str d18, [x0, #144]",
            "str d19, [x0, #152]",
            "str d20, [x0, #160]",
            "str d21, [x0, #168]",
            "str d22, [x0, #176]",
            "str d23, [x0, #184]",
            "str d24, [x0, #192]",
            in("x0") lanes, inout("x1") rc => _, out("x2") _,
            out("v0") _, out("v1") _, out("v2") _, out("v3") _, out("v4") _, out("v5") _, out("v6") _, out("v7") _, out("v8") _, out("v9") _, out("v10") _, out("v11") _, out("v12") _, out("v13") _, out("v14") _, out("v15") _, out("v16") _, out("v17") _, out("v18") _, out("v19") _, out("v20") _, out("v21") _, out("v22") _, out("v23") _, out("v24") _, out("v25") _, out("v26") _, out("v27") _, out("v28") _, out("v29") _, out("v30") _, out("v31") _,
            options(raw)
        )
    }
}

@cfg(not(target_arch = "aarch64"))
func keccakF1600Hw(lanes: *mut uint64) {
    unreachable()
}

/// Keccak-f[1600]: 24 rounds of θ, ρ, π, χ and ι.
internal func keccakF1600(a: &mut [uint64; 25]) {
    if keccakHwAvailable() {
        keccakF1600Hw(a.asMutPtr())
        return
    }
    keccakF1600Soft(a)
}

/// The portable Keccak-f[1600].
internal func keccakF1600Soft(a: &mut [uint64; 25]) {
    var c: [uint64; 5] = [0; 5]
    var round: uint = 0
    while round < 24 {
        // θ: each column's parity into its neighbours.
        var x: uint = 0
        while x < 5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20]
            x += 1
        }
        x = 0
        while x < 5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotateLeft(1)
            var y: uint = 0
            while y < 25 {
                a[y + x] ^= d
                y += 5
            }
            x += 1
        }
        // ρ and π: rotate each lane and move it.
        var carried = a[1]
        var i: uint = 0
        while i < 24 {
            let to = PI[i]
            let next = a[to]
            a[to] = carried.rotateLeft(RHO[i])
            carried = next
            i += 1
        }
        // χ: the only non-linear step, along each row.
        var y: uint = 0
        while y < 25 {
            x = 0
            while x < 5 {
                c[x] = a[y + x]
                x += 1
            }
            x = 0
            while x < 5 {
                a[y + x] = c[x] ^ (!c[(x + 1) % 5] & c[(x + 2) % 5])
                x += 1
            }
            y += 5
        }
        // ι
        a[0] ^= ROUND_CONSTANTS[round]
        round += 1
    }
}

/// The SHA-3 suffix and first padding bit.
const SHA3_SUFFIX: uint8 = 0x06
/// The SHAKE suffix and first padding bit.
const SHAKE_SUFFIX: uint8 = 0x1f

/// A Keccak sponge: absorbs, pads once, then squeezes.
@derive(Clone)
internal struct Sponge {
    lanes: [uint64; 25]
    /// Bytes per block: 200 minus twice the security level.
    rate: uint
    /// The byte position within the current block.
    position: uint
    suffix: uint8
}

implement Sponge {
    internal func new(rate: uint, suffix: uint8) -> Sponge {
        Sponge { lanes: [0; 25], rate, position: 0, suffix }
    }

    func xorByte(&mut self, at: uint, b: uint8) {
        self.lanes[at / 8] ^= (b as uint64) << (8 * (at % 8))
    }

    func byteAt(&self, at: uint) -> uint8 {
        (self.lanes[at / 8] >> (8 * (at % 8))) as uint8
    }

    internal func absorb(&mut self, data: &[uint8]) {
        var i: uint = 0
        while i < data.len() {
            if self.position == 0 && data.len() - i >= self.rate {
                // A whole block: XOR in lane by lane.
                var lane: uint = 0
                while lane < self.rate / 8 {
                    self.lanes[lane] ^= loadLe64(data, i + 8 * lane)
                    lane += 1
                }
                keccakF1600(&mut self.lanes)
                i += self.rate
                continue
            }
            self.xorByte(self.position, data[i])
            self.position += 1
            i += 1
            if self.position == self.rate {
                keccakF1600(&mut self.lanes)
                self.position = 0
            }
        }
    }

    /// Ends absorbing: the domain suffix, pad10*1, and a permutation.
    internal func pad(&mut self) {
        self.xorByte(self.position, self.suffix)
        self.xorByte(self.rate - 1, 0x80)
        keccakF1600(&mut self.lanes)
        self.position = 0
    }

    /// Fills `out` with the next output bytes (after `pad`).
    internal func squeeze(&mut self, out: &mut [uint8]) {
        var i: uint = 0
        while i < out.len() {
            if self.position == self.rate {
                keccakF1600(&mut self.lanes)
                self.position = 0
            }
            out[i] = self.byteAt(self.position)
            self.position += 1
            i += 1
        }
    }
}

implement Drop for Sponge {
    func drop(&mut self) {
        // An HMAC key or a KEM seed may have gone through.
        zeroizeWords(&mut self.lanes)
    }
}

/// SHA3-224 (FIPS 202): a 224-bit digest from the Keccak sponge.
@derive(Clone)
public struct Sha3_224 {
    sponge: Sponge
}

implement Sha3_224 {
    /// The digest size in bytes.
    public const OUTPUT_LENGTH: uint = 28
    /// The block size (the sponge's rate) in bytes.
    public const BLOCK_LENGTH: uint = 144

    /// A fresh hasher.
    public func new() -> Sha3_224 {
        Sha3_224 { sponge: Sponge.new(144, SHA3_SUFFIX) }
    }

    /// Feeds more input.
    public func update(&mut self, data: &[uint8]) {
        self.sponge.absorb(data)
    }

    /// Finishes hashing.
    public func finalize(self) -> Digest<Sha3_224> {
        var digest = Digest.zeroed()
        self.finish(&mut digest.bytes[0..28])
        digest
    }

    /// Hashes `data` in one call.
    public func hash(data: &[uint8]) -> Digest<Sha3_224> {
        var hasher = Sha3_224.new()
        hasher.update(data)
        hasher.finalize()
    }

    func finish(var self, out: &mut [uint8]) {
        self.sponge.pad()
        self.sponge.squeeze(out)
    }
}

implement HashFunction for Sha3_224 {
    const OUTPUT_LENGTH: uint = 28
    const BLOCK_LENGTH: uint = 144

    func new() -> Sha3_224 { Sha3_224.new() }
    func update(&mut self, data: &[uint8]) { Sha3_224.update(self, data) }
    func finalizeInto(self, out: &mut [uint8]) { self.finish(&mut out[0..28]) }
}

/// SHA3-256 (FIPS 202): a 256-bit digest from the Keccak sponge.
@derive(Clone)
public struct Sha3_256 {
    sponge: Sponge
}

implement Sha3_256 {
    /// The digest size in bytes.
    public const OUTPUT_LENGTH: uint = 32
    /// The block size (the sponge's rate) in bytes.
    public const BLOCK_LENGTH: uint = 136

    /// A fresh hasher.
    public func new() -> Sha3_256 {
        Sha3_256 { sponge: Sponge.new(136, SHA3_SUFFIX) }
    }

    /// Feeds more input.
    public func update(&mut self, data: &[uint8]) {
        self.sponge.absorb(data)
    }

    /// Finishes hashing.
    public func finalize(self) -> Digest<Sha3_256> {
        var digest = Digest.zeroed()
        self.finish(&mut digest.bytes[0..32])
        digest
    }

    /// Hashes `data` in one call.
    public func hash(data: &[uint8]) -> Digest<Sha3_256> {
        var hasher = Sha3_256.new()
        hasher.update(data)
        hasher.finalize()
    }

    func finish(var self, out: &mut [uint8]) {
        self.sponge.pad()
        self.sponge.squeeze(out)
    }
}

implement HashFunction for Sha3_256 {
    const OUTPUT_LENGTH: uint = 32
    const BLOCK_LENGTH: uint = 136

    func new() -> Sha3_256 { Sha3_256.new() }
    func update(&mut self, data: &[uint8]) { Sha3_256.update(self, data) }
    func finalizeInto(self, out: &mut [uint8]) { self.finish(&mut out[0..32]) }
}

/// SHA3-384 (FIPS 202): a 384-bit digest from the Keccak sponge.
@derive(Clone)
public struct Sha3_384 {
    sponge: Sponge
}

implement Sha3_384 {
    /// The digest size in bytes.
    public const OUTPUT_LENGTH: uint = 48
    /// The block size (the sponge's rate) in bytes.
    public const BLOCK_LENGTH: uint = 104

    /// A fresh hasher.
    public func new() -> Sha3_384 {
        Sha3_384 { sponge: Sponge.new(104, SHA3_SUFFIX) }
    }

    /// Feeds more input.
    public func update(&mut self, data: &[uint8]) {
        self.sponge.absorb(data)
    }

    /// Finishes hashing.
    public func finalize(self) -> Digest<Sha3_384> {
        var digest = Digest.zeroed()
        self.finish(&mut digest.bytes[0..48])
        digest
    }

    /// Hashes `data` in one call.
    public func hash(data: &[uint8]) -> Digest<Sha3_384> {
        var hasher = Sha3_384.new()
        hasher.update(data)
        hasher.finalize()
    }

    func finish(var self, out: &mut [uint8]) {
        self.sponge.pad()
        self.sponge.squeeze(out)
    }
}

implement HashFunction for Sha3_384 {
    const OUTPUT_LENGTH: uint = 48
    const BLOCK_LENGTH: uint = 104

    func new() -> Sha3_384 { Sha3_384.new() }
    func update(&mut self, data: &[uint8]) { Sha3_384.update(self, data) }
    func finalizeInto(self, out: &mut [uint8]) { self.finish(&mut out[0..48]) }
}

/// SHA3-512 (FIPS 202): a 512-bit digest from the Keccak sponge.
@derive(Clone)
public struct Sha3_512 {
    sponge: Sponge
}

implement Sha3_512 {
    /// The digest size in bytes.
    public const OUTPUT_LENGTH: uint = 64
    /// The block size (the sponge's rate) in bytes.
    public const BLOCK_LENGTH: uint = 72

    /// A fresh hasher.
    public func new() -> Sha3_512 {
        Sha3_512 { sponge: Sponge.new(72, SHA3_SUFFIX) }
    }

    /// Feeds more input.
    public func update(&mut self, data: &[uint8]) {
        self.sponge.absorb(data)
    }

    /// Finishes hashing.
    public func finalize(self) -> Digest<Sha3_512> {
        var digest = Digest.zeroed()
        self.finish(&mut digest.bytes[0..64])
        digest
    }

    /// Hashes `data` in one call.
    public func hash(data: &[uint8]) -> Digest<Sha3_512> {
        var hasher = Sha3_512.new()
        hasher.update(data)
        hasher.finalize()
    }

    func finish(var self, out: &mut [uint8]) {
        self.sponge.pad()
        self.sponge.squeeze(out)
    }
}

implement HashFunction for Sha3_512 {
    const OUTPUT_LENGTH: uint = 64
    const BLOCK_LENGTH: uint = 72

    func new() -> Sha3_512 { Sha3_512.new() }
    func update(&mut self, data: &[uint8]) { Sha3_512.update(self, data) }
    func finalizeInto(self, out: &mut [uint8]) { self.finish(&mut out[0..64]) }
}

/// An extendable-output function (XOF): a hash whose output is as long as
/// asked for. `Shake128` and `Shake256`.
///
/// ```vertex
/// var xof = Shake256.new()
/// xof.update(b"seed")
/// var reader = xof.reader()
/// var first: [uint8; 32] = [0; 32]
/// reader.read(&mut first)        // and more reads continue the stream
/// ```
public trait ExtendableOutput: Clone {
    /// The block size (the sponge's rate) in bytes.
    const BLOCK_LENGTH: uint

    /// A fresh hasher.
    func new() -> Self
    /// Feeds more input.
    func update(&mut self, data: &[uint8])
    /// Finishes and fills `out`, however long it is.
    func finalizeInto(self, out: &mut [uint8])
    /// Finishes and returns a reader over the endless output.
    func reader(self) -> XofReader

    /// `length` bytes of output for `data`, in one call.
    func digest(data: &[uint8], length: uint) -> Vec<uint8> {
        var xof = Self.new()
        xof.update(data)
        var out: Vec<uint8> = vec[0; length]
        xof.finalizeInto(out.asMutSlice())
        out
    }
}

enum XofInner {
    Keccak(Sponge)
    Blake3(Blake3Reader)
}

/// The output stream of a `Shake128`, `Shake256` or `Blake3`: each `read`
/// continues where the last stopped.
public struct XofReader {
    inner: XofInner
}

implement XofReader {
    internal func fromSponge(sponge: Sponge) -> XofReader {
        XofReader { inner: XofInner.Keccak(sponge) }
    }

    internal func fromBlake3(reader: Blake3Reader) -> XofReader {
        XofReader { inner: XofInner.Blake3(reader) }
    }

    /// Fills `out` with the next output bytes.
    public func read(&mut self, out: &mut [uint8]) {
        match &mut self.inner {
            XofInner.Keccak(s) => s.squeeze(out)
            XofInner.Blake3(r) => r.read(out)
        }
    }
}

/// SHAKE128 (FIPS 202): an extendable-output function with 128-bit
/// security. ML-KEM uses both SHAKEs.
@derive(Clone)
public struct Shake128 {
    sponge: Sponge
}

implement Shake128 {
    /// The block size (the sponge's rate) in bytes.
    public const BLOCK_LENGTH: uint = 168

    /// A fresh hasher.
    public func new() -> Shake128 {
        Shake128 { sponge: Sponge.new(168, SHAKE_SUFFIX) }
    }

    /// Feeds more input.
    public func update(&mut self, data: &[uint8]) {
        self.sponge.absorb(data)
    }

    /// Finishes and fills `out`.
    public func finalizeInto(var self, out: &mut [uint8]) {
        self.sponge.pad()
        self.sponge.squeeze(out)
    }

    /// Finishes and returns a reader over the output.
    public func reader(var self) -> XofReader {
        self.sponge.pad()
        XofReader.fromSponge(self.sponge)
    }

    /// `length` bytes of output for `data`, in one call.
    public func digest(data: &[uint8], length: uint) -> Vec<uint8> {
        var xof = Shake128.new()
        xof.update(data)
        var out: Vec<uint8> = vec[0; length]
        xof.finalizeInto(out.asMutSlice())
        out
    }
}

implement ExtendableOutput for Shake128 {
    const BLOCK_LENGTH: uint = 168

    func new() -> Shake128 { Shake128.new() }
    func update(&mut self, data: &[uint8]) { Shake128.update(self, data) }
    func finalizeInto(self, out: &mut [uint8]) { Shake128.finalizeInto(self, out) }
    func reader(self) -> XofReader { Shake128.reader(self) }
}

/// SHAKE256 (FIPS 202): an extendable-output function with 256-bit
/// security. ML-KEM uses both SHAKEs.
@derive(Clone)
public struct Shake256 {
    sponge: Sponge
}

implement Shake256 {
    /// The block size (the sponge's rate) in bytes.
    public const BLOCK_LENGTH: uint = 136

    /// A fresh hasher.
    public func new() -> Shake256 {
        Shake256 { sponge: Sponge.new(136, SHAKE_SUFFIX) }
    }

    /// Feeds more input.
    public func update(&mut self, data: &[uint8]) {
        self.sponge.absorb(data)
    }

    /// Finishes and fills `out`.
    public func finalizeInto(var self, out: &mut [uint8]) {
        self.sponge.pad()
        self.sponge.squeeze(out)
    }

    /// Finishes and returns a reader over the output.
    public func reader(var self) -> XofReader {
        self.sponge.pad()
        XofReader.fromSponge(self.sponge)
    }

    /// `length` bytes of output for `data`, in one call.
    public func digest(data: &[uint8], length: uint) -> Vec<uint8> {
        var xof = Shake256.new()
        xof.update(data)
        var out: Vec<uint8> = vec[0; length]
        xof.finalizeInto(out.asMutSlice())
        out
    }
}

implement ExtendableOutput for Shake256 {
    const BLOCK_LENGTH: uint = 136

    func new() -> Shake256 { Shake256.new() }
    func update(&mut self, data: &[uint8]) { Shake256.update(self, data) }
    func finalizeInto(self, out: &mut [uint8]) { Shake256.finalizeInto(self, out) }
    func reader(self) -> XofReader { Shake256.reader(self) }
}
