// BLAKE3 cryptographic hash function and XOF.
//
// Implements the BLAKE3 specification (256-bit default digest, arbitrary-length
// XOF via `ExtendableOutput`, keyed MAC mode via `keyedHash`, and key
// derivation mode via `deriveKey`).

package crypto

import { BlockingWriter, Writer, Result as IoResult } from "io"

const B3_IV: [uint32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]

const B3_MSG_PERM: [uint; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]

const B3_CHUNK_START: uint32 = 1
const B3_CHUNK_END: uint32 = 2
const B3_PARENT: uint32 = 4
const B3_ROOT: uint32 = 8
const B3_KEYED_HASH: uint32 = 16
const B3_DERIVE_KEY_CONTEXT: uint32 = 32
const B3_DERIVE_KEY_MATERIAL: uint32 = 64

func b3G(state: &mut [uint32; 16], a: uint, b: uint, c: uint, d: uint, mx: uint32, my: uint32) {
    state[a] = state[a].wrappingAdd(state[b]).wrappingAdd(mx)
    state[d] = rotr32(state[d] ^ state[a], 16)
    state[c] = state[c].wrappingAdd(state[d])
    state[b] = rotr32(state[b] ^ state[c], 12)
    state[a] = state[a].wrappingAdd(state[b]).wrappingAdd(my)
    state[d] = rotr32(state[d] ^ state[a], 8)
    state[c] = state[c].wrappingAdd(state[d])
    state[b] = rotr32(state[b] ^ state[c], 7)
}

func b3Round(state: &mut [uint32; 16], m: &[uint32; 16]) {
    b3G(state, 0, 4, 8, 12, m[0], m[1])
    b3G(state, 1, 5, 9, 13, m[2], m[3])
    b3G(state, 2, 6, 10, 14, m[4], m[5])
    b3G(state, 3, 7, 11, 15, m[6], m[7])
    b3G(state, 0, 5, 10, 15, m[8], m[9])
    b3G(state, 1, 6, 11, 12, m[10], m[11])
    b3G(state, 2, 7, 8, 13, m[12], m[13])
    b3G(state, 3, 4, 9, 14, m[14], m[15])
}

func b3Permute(m: &mut [uint32; 16]) {
    var next: [uint32; 16] = [0; 16]
    var i: uint = 0
    while i < 16 {
        next[i] = m[B3_MSG_PERM[i]]
        i += 1
    }
    *m = next
}

func b3Compress(cv: &[uint32; 8], blockWords: &[uint32; 16], counter: uint64, blockLen: uint32, flags: uint32) -> [uint32; 16] {
    var state: [uint32; 16] = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        B3_IV[0], B3_IV[1], B3_IV[2], B3_IV[3],
        counter as uint32, (counter >> 32) as uint32, blockLen, flags,
    ]
    var m = *blockWords
    var r = 0
    while r < 7 {
        b3Round(&mut state, &m)
        if r < 6 {
            b3Permute(&mut m)
        }
        r += 1
    }
    var i: uint = 0
    while i < 8 {
        state[i] ^= state[i + 8]
        state[i + 8] ^= cv[i]
        i += 1
    }
    state
}

func b3First8(s: &[uint32; 16]) -> [uint32; 8] {
    [s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]
}

func b3WordsFromBytes(bytes: &[uint8]) -> [uint32; 16] {
    var out: [uint32; 16] = [0; 16]
    var i: uint = 0
    while i < 16 {
        out[i] = loadLe32(bytes, 4 * i)
        i += 1
    }
    out
}

@derive(Clone, Copy)
struct B3Output {
    inputCv: [uint32; 8]
    blockWords: [uint32; 16]
    counter: uint64
    blockLen: uint32
    flags: uint32
}

implement B3Output {
    func chainingValue(&self) -> [uint32; 8] {
        b3First8(&b3Compress(&self.inputCv, &self.blockWords, self.counter, self.blockLen, self.flags))
    }

    func rootBlock(&self, outBlockCounter: uint64, out: &mut [uint8; 64]) {
        let words = b3Compress(&self.inputCv, &self.blockWords, outBlockCounter, self.blockLen, self.flags | B3_ROOT)
        var i: uint = 0
        while i < 16 {
            storeLe32(out, 4 * i, words[i])
            i += 1
        }
    }
}

@derive(Clone)
struct B3ChunkState {
    cv: [uint32; 8]
    chunkCounter: uint64
    block: [uint8; 64]
    blockLen: uint
    blocksCompressed: uint8
    flags: uint32
}

implement B3ChunkState {
    func new(keyWords: [uint32; 8], chunkCounter: uint64, flags: uint32) -> B3ChunkState {
        B3ChunkState {
            cv: keyWords,
            chunkCounter,
            block: [0; 64],
            blockLen: 0,
            blocksCompressed: 0,
            flags,
        }
    }

    func len(&self) -> uint {
        (self.blocksCompressed as uint) * 64 + self.blockLen
    }

    func startFlag(&self) -> uint32 {
        if self.blocksCompressed == 0 { B3_CHUNK_START } else { 0 }
    }

    func update(&mut self, data: &[uint8]) {
        var pos: uint = 0
        while pos < data.len() {
            if self.blockLen == 64 {
                let words = b3WordsFromBytes(&self.block)
                self.cv = b3First8(&b3Compress(&self.cv, &words, self.chunkCounter, 64, self.flags | self.startFlag()))
                self.blocksCompressed += 1
                self.block = [0; 64]
                self.blockLen = 0
            }
            let want = 64 - self.blockLen
            let rem = data.len() - pos
            let take = if rem < want { rem } else { want }
            copyInto(&mut self.block[self.blockLen..self.blockLen + take], &data[pos..pos + take])
            self.blockLen += take
            pos += take
        }
    }

    func output(&self) -> B3Output {
        let words = b3WordsFromBytes(&self.block)
        B3Output {
            inputCv: self.cv,
            blockWords: words,
            counter: self.chunkCounter,
            blockLen: self.blockLen as uint32,
            flags: self.flags | self.startFlag() | B3_CHUNK_END,
        }
    }
}

func b3ParentOutput(left: [uint32; 8], right: [uint32; 8], keyWords: [uint32; 8], flags: uint32) -> B3Output {
    let blockWords: [uint32; 16] = [
        left[0], left[1], left[2], left[3], left[4], left[5], left[6], left[7],
        right[0], right[1], right[2], right[3], right[4], right[5], right[6], right[7],
    ]
    B3Output {
        inputCv: keyWords,
        blockWords,
        counter: 0,
        blockLen: 64,
        flags: B3_PARENT | flags,
    }
}

/// Streaming XOF reader for `Blake3`.
@derive(Clone)
public struct Blake3Reader {
    root: B3Output
    blockCounter: uint64
    buf: [uint8; 64]
    bufPos: uint
}

implement Blake3Reader {
    /// Fills `out` with the next bytes of the BLAKE3 XOF output stream.
    public func read(&mut self, out: &mut [uint8]) {
        var pos: uint = 0
        while pos < out.len() {
            if self.bufPos == 64 {
                self.root.rootBlock(self.blockCounter, &mut self.buf)
                self.blockCounter += 1
                self.bufPos = 0
            }
            let avail = 64 - self.bufPos
            let rem = out.len() - pos
            let take = if rem < avail { rem } else { avail }
            copyInto(&mut out[pos..pos + take], &self.buf[self.bufPos..self.bufPos + take])
            self.bufPos += take
            pos += take
        }
    }
}

/// BLAKE3 hasher and extendable-output function (default 32-byte digest).
@derive(Clone)
public struct Blake3 {
    chunkState: B3ChunkState
    keyWords: [uint32; 8]
    cvStack: [[uint32; 8]; 54]
    cvStackLen: uint
    flags: uint32
}

implement Blake3 {
    public const OUTPUT_LENGTH: uint = 32
    public const BLOCK_LENGTH: uint = 64

    func newInternal(keyWords: [uint32; 8], flags: uint32) -> Blake3 {
        Blake3 {
            chunkState: B3ChunkState.new(keyWords, 0, flags),
            keyWords,
            cvStack: [[0; 8]; 54],
            cvStackLen: 0,
            flags,
        }
    }

    /// A fresh BLAKE3 hasher.
    public func new() -> Blake3 {
        Blake3.newInternal(B3_IV, 0)
    }

    /// A fresh BLAKE3 keyed-hash (MAC) hasher with a 32-byte key.
    public func newKeyed(key: &[uint8; 32]) -> Blake3 {
        var kw: [uint32; 8] = [0; 8]
        var i: uint = 0
        while i < 8 {
            kw[i] = loadLe32(key, 4 * i)
            i += 1
        }
        Blake3.newInternal(kw, B3_KEYED_HASH)
    }

    /// A fresh BLAKE3 key-derivation hasher for `context`.
    public func newDeriveKey(context: &string) -> Blake3 {
        var ctxHasher = Blake3.newInternal(B3_IV, B3_DERIVE_KEY_CONTEXT)
        ctxHasher.update(context.asBytes())
        var ctxKey: [uint8; 32] = [0; 32]
        ctxHasher.finalizeInto(&mut ctxKey)
        var kw: [uint32; 8] = [0; 8]
        var i: uint = 0
        while i < 8 {
            kw[i] = loadLe32(&ctxKey, 4 * i)
            i += 1
        }
        Blake3.newInternal(kw, B3_DERIVE_KEY_MATERIAL)
    }

    func addChunkCv(&mut self, var newCv: [uint32; 8], var totalChunks: uint64) {
        while (totalChunks & 1) == 0 {
            self.cvStackLen -= 1
            let left = self.cvStack[self.cvStackLen]
            newCv = b3ParentOutput(left, newCv, self.keyWords, self.flags).chainingValue()
            totalChunks >>= 1
        }
        self.cvStack[self.cvStackLen] = newCv
        self.cvStackLen += 1
    }

    /// Feeds more input.
    public func update(&mut self, data: &[uint8]) {
        var pos: uint = 0
        while pos < data.len() {
            if self.chunkState.len() == 1024 {
                let chunkCv = self.chunkState.output().chainingValue()
                let totalChunks = self.chunkState.chunkCounter + 1
                self.addChunkCv(chunkCv, totalChunks)
                self.chunkState = B3ChunkState.new(self.keyWords, totalChunks, self.flags)
            }
            let want = 1024 - self.chunkState.len()
            let rem = data.len() - pos
            let take = if rem < want { rem } else { want }
            self.chunkState.update(&data[pos..pos + take])
            pos += take
        }
    }

    func rootOutput(&self) -> B3Output {
        var output = self.chunkState.output()
        var rem = self.cvStackLen
        while rem > 0 {
            rem -= 1
            output = b3ParentOutput(self.cvStack[rem], output.chainingValue(), self.keyWords, self.flags)
        }
        output
    }

    /// Switches into XOF squeeze mode.
    public func reader(&self) -> Blake3Reader {
        Blake3Reader {
            root: self.rootOutput(),
            blockCounter: 0,
            buf: [0; 64],
            bufPos: 64,
        }
    }

    /// Writes `out.len()` XOF output bytes into `out`.
    public func finalizeInto(self, out: &mut [uint8]) {
        var r = self.reader()
        r.read(out)
    }

    /// Returns the standard 32-byte `Digest<Blake3>`.
    public func finalize(self) -> Digest<Blake3> {
        HashFunction.finalize(self)
    }

    /// One-shot 32-byte BLAKE3 hash.
    public func hash(data: &[uint8]) -> Digest<Blake3> {
        var h = Blake3.new()
        h.update(data)
        h.finalize()
    }

    /// One-shot 32-byte keyed BLAKE3 MAC.
    public func keyedHash(key: &[uint8; 32], data: &[uint8]) -> Digest<Blake3> {
        var h = Blake3.newKeyed(key)
        h.update(data)
        h.finalize()
    }

    /// One-shot BLAKE3 key derivation producing `length` bytes.
    public func deriveKey(context: &string, keyMaterial: &[uint8], length: uint) -> Vec<uint8> {
        var h = Blake3.newDeriveKey(context)
        h.update(keyMaterial)
        var out: Vec<uint8> = vec[0; length]
        h.finalizeInto(out.asMutSlice())
        out
    }

    /// One-shot XOF digest of `length` bytes.
    public func digest(data: &[uint8], length: uint) -> Vec<uint8> {
        var h = Blake3.new()
        h.update(data)
        var out: Vec<uint8> = vec[0; length]
        h.finalizeInto(out.asMutSlice())
        out
    }
}

implement HashFunction for Blake3 {
    const OUTPUT_LENGTH: uint = 32
    const BLOCK_LENGTH: uint = 64

    func new() -> Blake3 { Blake3.new() }
    func update(&mut self, data: &[uint8]) { Blake3.update(self, data) }
    func finalizeInto(self, out: &mut [uint8]) { Blake3.finalizeInto(self, out) }
}

implement ExtendableOutput for Blake3 {
    const BLOCK_LENGTH: uint = 64

    func new() -> Blake3 { Blake3.new() }
    func update(&mut self, data: &[uint8]) { Blake3.update(self, data) }
    func finalizeInto(self, out: &mut [uint8]) { Blake3.finalizeInto(self, out) }
    func reader(self) -> XofReader { XofReader.fromBlake3(Blake3.reader(&self)) }
}

implement BlockingWriter for Blake3 {
    func writeBlocking(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    func flushBlocking(&mut self) -> IoResult<()> { Ok(()) }
}

implement Writer for Blake3 {
    async func write(&mut self, buf: &[uint8]) -> IoResult<uint> {
        self.update(buf)
        Ok(buf.len())
    }
    async func flush(&mut self) -> IoResult<()> { Ok(()) }
    async func close(&mut self) -> IoResult<()> { Ok(()) }
}
