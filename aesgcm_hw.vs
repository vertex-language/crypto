// Hardware AES-GCM for AArch64: AES rounds with the Crypto extension's
// `aese`/`aesmc` and GHASH with `pmull` carry-less multiplies.
//
// Both are constant-time: no table lookups and no data-dependent branches.
// `HwAesGcm.new` returns `None` where the instructions aren't known to be
// present, and AES-GCM then uses the bitsliced software path.
//
// GHASH works on blocks with the bits of each byte reversed (`rbit`), which
// turns GCM's reflected field elements into ordinary polynomials over
// GF(2): bit `i` of the 128-bit little-endian value is the coefficient of
// x^i. A product is reduced modulo x^128 + x^7 + x^2 + x + 1 by folding the
// high half twice with a multiply by 0x87.

package crypto

/// Whether this CPU has the AES and PMULL instructions. Every Apple Silicon
/// Mac does.
@cfg(all(target_arch = "aarch64", target_os = "macos"))
func hardwareAesAvailable() -> bool { true }

@cfg(not(all(target_arch = "aarch64", target_os = "macos")))
func hardwareAesAvailable() -> bool { false }

/// XORs `blocks` 16-byte blocks at `data` with AES-CTR keystream: the
/// counter block is `block` with its last four bytes replaced by the
/// big-endian `counter`, `counter + 1`, … (10 rounds).
@cfg(target_arch = "aarch64")
func ctrBlocks128(rk: *const uint8, block: *const uint8, counter: uint32, data: *mut uint8, blocks: uint) {
    unsafe {
        asm(
            "ldr q16, [x0, #0]",
            "ldr q17, [x0, #16]",
            "ldr q18, [x0, #32]",
            "ldr q19, [x0, #48]",
            "ldr q20, [x0, #64]",
            "ldr q21, [x0, #80]",
            "ldr q22, [x0, #96]",
            "ldr q23, [x0, #112]",
            "ldr q24, [x0, #128]",
            "ldr q25, [x0, #144]",
            "ldr q26, [x0, #160]",
            "ldr q0, [x1]",
            "1:",
            "rev w5, w2",
            "mov v0.s[3], w5",
            "mov v1.16b, v0.16b",
            "aese v1.16b, v16.16b", "aesmc v1.16b, v1.16b",
            "aese v1.16b, v17.16b", "aesmc v1.16b, v1.16b",
            "aese v1.16b, v18.16b", "aesmc v1.16b, v1.16b",
            "aese v1.16b, v19.16b", "aesmc v1.16b, v1.16b",
            "aese v1.16b, v20.16b", "aesmc v1.16b, v1.16b",
            "aese v1.16b, v21.16b", "aesmc v1.16b, v1.16b",
            "aese v1.16b, v22.16b", "aesmc v1.16b, v1.16b",
            "aese v1.16b, v23.16b", "aesmc v1.16b, v1.16b",
            "aese v1.16b, v24.16b", "aesmc v1.16b, v1.16b",
            "aese v1.16b, v25.16b", "eor v1.16b, v1.16b, v26.16b",
            "ldr q2, [x3]",
            "eor v2.16b, v2.16b, v1.16b",
            "str q2, [x3], #16",
            "add w2, w2, #1",
            "subs x4, x4, #1",
            "b.ne 1b",
            in("x0") rk, in("x1") block, inout("x2") counter => _, inout("x3") data => _, inout("x4") blocks => _,
            out("x5") _, out("v0") _, out("v1") _, out("v2") _,
            out("v16") _, out("v17") _, out("v18") _, out("v19") _, out("v20") _, out("v21") _, out("v22") _, out("v23") _, out("v24") _, out("v25") _, out("v26") _,
            options(raw)
        )
    }
}

/// XORs `blocks` 16-byte blocks at `data` with AES-CTR keystream: the
/// counter block is `block` with its last four bytes replaced by the
/// big-endian `counter`, `counter + 1`, … (14 rounds).
@cfg(target_arch = "aarch64")
func ctrBlocks256(rk: *const uint8, block: *const uint8, counter: uint32, data: *mut uint8, blocks: uint) {
    unsafe {
        asm(
            "ldr q16, [x0, #0]",
            "ldr q17, [x0, #16]",
            "ldr q18, [x0, #32]",
            "ldr q19, [x0, #48]",
            "ldr q20, [x0, #64]",
            "ldr q21, [x0, #80]",
            "ldr q22, [x0, #96]",
            "ldr q23, [x0, #112]",
            "ldr q24, [x0, #128]",
            "ldr q25, [x0, #144]",
            "ldr q26, [x0, #160]",
            "ldr q27, [x0, #176]",
            "ldr q28, [x0, #192]",
            "ldr q29, [x0, #208]",
            "ldr q30, [x0, #224]",
            "ldr q0, [x1]",
            "1:",
            "rev w5, w2",
            "mov v0.s[3], w5",
            "mov v1.16b, v0.16b",
            "aese v1.16b, v16.16b", "aesmc v1.16b, v1.16b",
            "aese v1.16b, v17.16b", "aesmc v1.16b, v1.16b",
            "aese v1.16b, v18.16b", "aesmc v1.16b, v1.16b",
            "aese v1.16b, v19.16b", "aesmc v1.16b, v1.16b",
            "aese v1.16b, v20.16b", "aesmc v1.16b, v1.16b",
            "aese v1.16b, v21.16b", "aesmc v1.16b, v1.16b",
            "aese v1.16b, v22.16b", "aesmc v1.16b, v1.16b",
            "aese v1.16b, v23.16b", "aesmc v1.16b, v1.16b",
            "aese v1.16b, v24.16b", "aesmc v1.16b, v1.16b",
            "aese v1.16b, v25.16b", "aesmc v1.16b, v1.16b",
            "aese v1.16b, v26.16b", "aesmc v1.16b, v1.16b",
            "aese v1.16b, v27.16b", "aesmc v1.16b, v1.16b",
            "aese v1.16b, v28.16b", "aesmc v1.16b, v1.16b",
            "aese v1.16b, v29.16b", "eor v1.16b, v1.16b, v30.16b",
            "ldr q2, [x3]",
            "eor v2.16b, v2.16b, v1.16b",
            "str q2, [x3], #16",
            "add w2, w2, #1",
            "subs x4, x4, #1",
            "b.ne 1b",
            in("x0") rk, in("x1") block, inout("x2") counter => _, inout("x3") data => _, inout("x4") blocks => _,
            out("x5") _, out("v0") _, out("v1") _, out("v2") _,
            out("v16") _, out("v17") _, out("v18") _, out("v19") _, out("v20") _, out("v21") _, out("v22") _, out("v23") _, out("v24") _, out("v25") _, out("v26") _, out("v27") _, out("v28") _, out("v29") _, out("v30") _,
            options(raw)
        )
    }
}

/// GHASH `blocks` 16-byte blocks at `data` into the 16-byte state `x`, with
/// hash key `h` (both in GCM's byte order).
@cfg(target_arch = "aarch64")
func ghashBlocks(h: *const uint8, x: *mut uint8, data: *const uint8, blocks: uint) {
    unsafe {
        asm(
            "ldr q16, [x0]",
            "rbit v16.16b, v16.16b",
            "ext v17.16b, v16.16b, v16.16b, #8",
            "mov x5, #0x87",
            "dup v18.2d, x5",
            "movi v19.2d, #0",
            "ldr q0, [x1]",
            "rbit v0.16b, v0.16b",
            "1:",
            "ldr q1, [x2], #16",
            "rbit v1.16b, v1.16b",
            "eor v0.16b, v0.16b, v1.16b",
            // 256-bit product: lo = a0*h0, hi = a1*h1, mid = a0*h1 + a1*h0.
            "pmull v2.1q, v0.1d, v16.1d",
            "pmull2 v3.1q, v0.2d, v16.2d",
            "pmull v4.1q, v0.1d, v17.1d",
            "pmull2 v5.1q, v0.2d, v17.2d",
            "eor v4.16b, v4.16b, v5.16b",
            "ext v5.16b, v19.16b, v4.16b, #8",
            "eor v2.16b, v2.16b, v5.16b",
            "ext v5.16b, v4.16b, v19.16b, #8",
            "eor v3.16b, v3.16b, v5.16b",
            // Reduce: x^192 = x^64 * 0x87 and x^128 = 0x87.
            "pmull2 v4.1q, v3.2d, v18.2d",
            "ext v5.16b, v4.16b, v4.16b, #8",
            "eor v3.16b, v3.16b, v5.16b",
            "ext v5.16b, v19.16b, v4.16b, #8",
            "eor v2.16b, v2.16b, v5.16b",
            "pmull v4.1q, v3.1d, v18.1d",
            "eor v0.16b, v2.16b, v4.16b",
            "subs x3, x3, #1",
            "b.ne 1b",
            "rbit v0.16b, v0.16b",
            "str q0, [x1]",
            in("x0") h, in("x1") x, inout("x2") data => _, inout("x3") blocks => _,
            out("x5") _, out("v0") _, out("v1") _, out("v2") _, out("v3") _, out("v4") _, out("v5") _, out("v16") _, out("v17") _, out("v18") _, out("v19") _,
            options(raw)
        )
    }
}

@cfg(target_arch = "aarch64")
func ctrBlocks(rounds: uint, rk: *const uint8, block: *const uint8, counter: uint32, data: *mut uint8, blocks: uint) {
    if rounds == 10 {
        ctrBlocks128(rk, block, counter, data, blocks)
    } else {
        ctrBlocks256(rk, block, counter, data, blocks)
    }
}

@cfg(not(target_arch = "aarch64"))
func ctrBlocks(rounds: uint, rk: *const uint8, block: *const uint8, counter: uint32, data: *mut uint8, blocks: uint) {
    unreachable("hardware AES on a CPU without it")
}

@cfg(not(target_arch = "aarch64"))
func ghashBlocks(h: *const uint8, x: *mut uint8, data: *const uint8, blocks: uint) {
    unreachable("hardware GHASH on a CPU without it")
}

/// AES-GCM keyed for the hardware path.
internal struct HwAesGcm {
    roundKeys: [uint8; 240]
    rounds: uint
    hashKey: [uint8; 16]
}

implement HwAesGcm {
    /// Keys a 16- or 32-byte AES key, or `None` without hardware AES.
    internal func new(key: &[uint8]) -> Option<HwAesGcm> {
        if !hardwareAesAvailable() || (key.len() != 16 && key.len() != 32) {
            return None
        }
        var gcm = HwAesGcm { roundKeys: roundKeyBytes(key), rounds: key.len() / 4 + 6, hashKey: [0; 16] }
        // H = AES_K(0^128): the keystream of the all-zero counter block.
        let zero: [uint8; 16] = [0; 16]
        var h: [uint8; 16] = [0; 16]
        gcm.keystreamXor(&zero, 0, &mut h)
        gcm.hashKey = h
        zeroize(&mut h)
        Some(gcm)
    }

    /// XORs `data` with the keystream of counter block `block` (last four
    /// bytes replaced) from `counter` on.
    func keystreamXor(&self, block: &[uint8; 16], counter: uint32, data: &mut [uint8]) {
        let full = data.len() / 16
        if full > 0 {
            ctrBlocks(self.rounds, self.roundKeys.asPtr(), block.asPtr(), counter, data.asMutPtr(), full)
        }
        let rem = data.len() - full * 16
        if rem > 0 {
            var tail: [uint8; 16] = [0; 16]
            let at = full * 16
            copyInto(&mut tail[0..rem], &data[at..data.len()])
            ctrBlocks(self.rounds, self.roundKeys.asPtr(), block.asPtr(), counter.wrappingAdd(full as uint32), tail.asMutPtr(), 1)
            copyInto(&mut data[at..data.len()], &tail[0..rem])
            zeroize(&mut tail)
        }
    }

    /// GHASHes `data` into `state`, zero-padding a final partial block.
    func ghash(&self, state: &mut [uint8; 16], data: &[uint8]) {
        let full = data.len() / 16
        if full > 0 {
            ghashBlocks(self.hashKey.asPtr(), state.asMutPtr(), data.asPtr(), full)
        }
        let rem = data.len() - full * 16
        if rem > 0 {
            var tail: [uint8; 16] = [0; 16]
            copyInto(&mut tail[0..rem], &data[full * 16..data.len()])
            ghashBlocks(self.hashKey.asPtr(), state.asMutPtr(), tail.asPtr(), 1)
        }
    }

    /// AES-CTR from 32-bit big-endian counter `2` (`inc32(J0)`).
    internal func ctr(&self, nonce: &[uint8; 12], data: &mut [uint8]) {
        var block: [uint8; 16] = [0; 16]
        copyInto(&mut block[0..12], nonce)
        self.keystreamXor(&block, 2, data)
    }

    /// The GCM tag over `associatedData` and `ciphertext`.
    internal func tag(&self, nonce: &[uint8; 12], associatedData: &[uint8], ciphertext: &[uint8]) -> [uint8; 16] {
        var s: [uint8; 16] = [0; 16]
        self.ghash(&mut s, associatedData)
        self.ghash(&mut s, ciphertext)
        var lengths: [uint8; 16] = [0; 16]
        storeBe64(&mut lengths, 0, (associatedData.len() as uint64) << 3)
        storeBe64(&mut lengths, 8, (ciphertext.len() as uint64) << 3)
        self.ghash(&mut s, &lengths)
        // T = AES_K(J0) ^ S, J0 = nonce || 0x00000001.
        var block: [uint8; 16] = [0; 16]
        copyInto(&mut block[0..12], nonce)
        self.keystreamXor(&block, 1, &mut s)
        s
    }
}

implement Drop for HwAesGcm {
    func drop(&mut self) {
        zeroize(&mut self.roundKeys)
        zeroize(&mut self.hashKey)
    }
}
