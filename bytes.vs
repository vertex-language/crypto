// Big- and little-endian loads and stores, and rotations.

package crypto

internal func loadBe32(b: &[uint8], at: uint) -> uint32 {
    ((b[at] as uint32) << 24) | ((b[at + 1] as uint32) << 16)
        | ((b[at + 2] as uint32) << 8) | (b[at + 3] as uint32)
}

internal func storeBe32(out: &mut [uint8], at: uint, v: uint32) {
    out[at] = (v >> 24) as uint8
    out[at + 1] = (v >> 16) as uint8
    out[at + 2] = (v >> 8) as uint8
    out[at + 3] = v as uint8
}

internal func loadBe64(b: &[uint8], at: uint) -> uint64 {
    ((loadBe32(b, at) as uint64) << 32) | (loadBe32(b, at + 4) as uint64)
}

internal func storeBe64(out: &mut [uint8], at: uint, v: uint64) {
    storeBe32(out, at, (v >> 32) as uint32)
    storeBe32(out, at + 4, v as uint32)
}

internal func loadLe32(b: &[uint8], at: uint) -> uint32 {
    (b[at] as uint32) | ((b[at + 1] as uint32) << 8)
        | ((b[at + 2] as uint32) << 16) | ((b[at + 3] as uint32) << 24)
}

internal func storeLe32(out: &mut [uint8], at: uint, v: uint32) {
    out[at] = v as uint8
    out[at + 1] = (v >> 8) as uint8
    out[at + 2] = (v >> 16) as uint8
    out[at + 3] = (v >> 24) as uint8
}

internal func loadLe64(b: &[uint8], at: uint) -> uint64 {
    (loadLe32(b, at) as uint64) | ((loadLe32(b, at + 4) as uint64) << 32)
}

internal func storeLe64(out: &mut [uint8], at: uint, v: uint64) {
    storeLe32(out, at, v as uint32)
    storeLe32(out, at + 4, (v >> 32) as uint32)
}

internal func rotr32(x: uint32, n: uint32) -> uint32 {
    (x >> n) | (x << (32 - n))
}

internal func rotl32(x: uint32, n: uint32) -> uint32 {
    (x << n) | (x >> (32 - n))
}

internal func rotr64(x: uint64, n: uint32) -> uint64 {
    (x >> n) | (x << (64 - n))
}

internal func sliceToVec(bytes: &[uint8]) -> Vec<uint8> {
    var out = Vec.withCapacity(bytes.len())
    out.extendFromSlice(bytes)
    out
}
