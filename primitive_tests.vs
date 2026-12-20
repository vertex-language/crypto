// Known-answer tests for the package-private primitives (RFC 8439).

package crypto

func hexBytes(text: &string) -> Vec<uint8> {
    var out: Vec<uint8> = vec[0; text.len() / 2]
    decodeHexInto(text, out.asMutSlice()).unwrap()
    out
}

func array32(text: &string) -> [uint8; 32] {
    var out: [uint8; 32] = [0; 32]
    decodeHexInto(text, &mut out).unwrap()
    out
}

func array16(text: &string) -> [uint8; 16] {
    var out: [uint8; 16] = [0; 16]
    decodeHexInto(text, &mut out).unwrap()
    out
}

func array12(text: &string) -> [uint8; 12] {
    var out: [uint8; 12] = [0; 12]
    decodeHexInto(text, &mut out).unwrap()
    out
}

const KEY_00_1F: &static string = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

@test
func chacha20BlockRfc8439Section2_3_2() {
    let cipher = ChaCha20.new(&array32(KEY_00_1F), &array12("000000090000004a00000000"))
    var block: [uint8; 64] = [0; 64]
    cipher.block(1, &mut block)
    assertEq(encodeHex(&block).asStr(),
        "10f1e7e4d13b5915500fdd1fa32071c4c7d1f4c733c068030422aa9ac3d46c4ed2826446079faa0914c2d705d98b02a2b5129cd1de164eb9cbd083e8a2503c4e")
}

const SUNSCREEN: &static string = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."

@test
func chacha20EncryptionRfc8439Section2_4_2() {
    let cipher = ChaCha20.new(&array32(KEY_00_1F), &array12("000000000000004a00000000"))
    var data = sliceToVec(SUNSCREEN.asBytes())
    cipher.applyKeystream(1, data.asMutSlice())
    assertEq(encodeHex(data.asSlice()).asStr(),
        "6e2e359a2568f98041ba0728dd0d6981e97e7aec1d4360c20a27afccfd9fae0bf91b65c5524733ab8f593dabcd62b3571639d624e65152ab8f530c359f0861d807ca0dbf500d6a6156a38e088a22b65e52bc514d16ccf806818ce91ab77937365af90bbf74a35be6b40b8eedf2785e42874d")
}

@test
func poly1305Rfc8439Section2_5_2() {
    var mac = Poly1305.new(&array32("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b"))
    mac.update(b"Cryptographic Forum Research Group")
    assertEq(encodeHex(&mac.finalize()).asStr(), "a8061dc1305136c6c22b8baf0c0127a9")
}

@test
func poly1305StreamingMatchesOneShot() {
    let key = array32("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
    let message = b"Cryptographic Forum Research Group"
    var whole = Poly1305.new(&key)
    whole.update(message)
    let expected = whole.finalize()
    var split: uint = 0
    while split <= message.len() {
        var parts = Poly1305.new(&key)
        parts.update(&message[0..split])
        parts.update(&message[split..message.len()])
        assertEq(encodeHex(&parts.finalize()).asStr(), encodeHex(&expected).asStr())
        split += 1
    }
}

@test
func poly1305ReducesValuesAboveThePrime() {
    // RFC 8439 appendix A.3 test vectors 5 and 7: values at and just above
    // 2^130 - 5 must reduce.
    var five = Poly1305.new(&array32("0200000000000000000000000000000000000000000000000000000000000000"))
    five.update(hexBytes("ffffffffffffffffffffffffffffffff").asSlice())
    assertEq(encodeHex(&five.finalize()).asStr(), "03000000000000000000000000000000")

    var seven = Poly1305.new(&array32("0100000000000000000000000000000000000000000000000000000000000000"))
    seven.update(hexBytes("fffffffffffffffffffffffffffffffff0ffffffffffffffffffffffffffffff11000000000000000000000000000000").asSlice())
    assertEq(encodeHex(&seven.finalize()).asStr(), "05000000000000000000000000000000")
}

const AES_SBOX: [uint8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
]

@test
func aesSboxCircuitMatchesTable() {
    var x: uint = 0
    while x < 256 {
        let b = x as uint32
        let word = b | (b << 8) | (b << 16) | (b << 24)
        let expected = AES_SBOX[x] as uint32
        assertEq(subWord(word), expected | (expected << 8) | (expected << 16) | (expected << 24))
        x += 1
    }
}

@test
func aesFips197() {
    // FIPS 197 appendix C.1 and C.3.
    var block = array16("00112233445566778899aabbccddeeff")
    AesCore.new(&array16("000102030405060708090a0b0c0d0e0f")).encryptBlock(&mut block)
    assertEq(encodeHex(&block).asStr(), "69c4e0d86a7b0430d8cdb78070b4c55a")
    var block256 = array16("00112233445566778899aabbccddeeff")
    let key256 = hexBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    AesCore.new(key256.asSlice()).encryptBlock(&mut block256)
    assertEq(encodeHex(&block256).asStr(), "8ea2b7ca516745bfeafc49904b496089")
}

@test
func aesFourBlocksAtOnce() {
    // Four different blocks in one call match four single-block calls.
    let aes = AesCore.new(&array16("2b7e151628aed2a6abf7158809cf4f3c"))
    var four: [uint8; 64] = [0; 64]
    var i: uint = 0
    while i < 64 {
        four[i] = (i * 13 + 1) as uint8
        i += 1
    }
    var singles = four
    aes.encrypt4(&mut four)
    var slot: uint = 0
    while slot < 4 {
        var one: [uint8; 16] = [0; 16]
        copyInto(&mut one, &singles[16 * slot..16 * slot + 16])
        aes.encryptBlock(&mut one)
        assertEq(&one[..], &four[16 * slot..16 * slot + 16])
        slot += 1
    }
}

/// A software-only AES-GCM core, for checking the hardware path against.
func softwareGcm(key: &[uint8]) -> AesGcmCore {
    let aes = AesCore.new(key)
    var hashKey: [uint8; 16] = [0; 16]
    aes.encryptBlock(&mut hashKey)
    AesGcmCore { aes, hashKey, hw: None }
}

@test
func aesGcmHardwareMatchesSoftware() {
    // On CPUs with AES/PMULL, `AesGcmCore.new` takes the instruction path;
    // it must agree with the bitsliced path for every length and both key
    // sizes, including partial blocks and counter carries.
    var keyLen: uint = 16
    while keyLen <= 32 {
        var key: Vec<uint8> = vec[0; keyLen]
        var i: uint = 0
        while i < keyLen {
            key[i] = (i * 37 + 11) as uint8
            i += 1
        }
        let hw = AesGcmCore.new(key.asSlice())
        let sw = softwareGcm(key.asSlice())
        assertEq(hw.hw.isSome(), hardwareAesAvailable())
        var nonce: [uint8; 12] = [0; 12]
        var len: uint = 0
        while len <= 300 {
            nonce[0] = len as uint8
            nonce[11] = keyLen as uint8
            var data: Vec<uint8> = vec[0; len]
            var j: uint = 0
            while j < len {
                data[j] = (j * 7 + len) as uint8
                j += 1
            }
            let aad = &data[0..len % 41]
            let a = hw.seal(&nonce, data.asSlice(), aad)
            let b = sw.seal(&nonce, data.asSlice(), aad)
            assertEq(a, b)
            assertEq(hw.open(&nonce, a.asSlice(), aad).unwrap(), data)
            len += if len < 70 { 1 } else { 23 }
        }
        keyLen += 16
    }
    // A long message: thousands of counter increments in one call.
    let big: Vec<uint8> = vec[0x5a; 70000]
    let hw = AesGcmCore.new(&[7 as uint8; 16])
    let sw = softwareGcm(&[7 as uint8; 16])
    let n: [uint8; 12] = [9; 12]
    assertEq(hw.seal(&n, big.asSlice(), b"aad"), sw.seal(&n, big.asSlice(), b"aad"))
}

@test
func sha256AndKeccakHardwareMatchSoftware() {
    var seed: uint64 = 0x9e3779b97f4a7c15
    var data: Vec<uint8> = Vec.new()
    var i: uint = 0
    while i < 64 * 40 {
        seed = seed.wrappingMul(6364136223846793005).wrappingAdd(1442695040888963407)
        data.push((seed >> 33) as uint8)
        i += 1
    }
    var blocks: uint = 0
    while blocks <= 40 {
        var a: [uint32; 8] = [1, 2, 3, 4, 5, 6, 7, 8]
        var b = a
        compress256Blocks(&mut a, &data[0..64 * blocks])
        compress256BlocksSoft(&mut b, &data[0..64 * blocks])
        assertEq(a, b)
        blocks += 1
    }
    var round: uint = 0
    while round < 50 {
        var lanes: [uint64; 25] = [0; 25]
        var j: uint = 0
        while j < 25 {
            seed = seed.wrappingMul(6364136223846793005).wrappingAdd(1442695040888963407)
            lanes[j] = seed
            j += 1
        }
        var soft = lanes
        keccakF1600(&mut lanes)
        keccakF1600Soft(&mut soft)
        assertEq(lanes, soft)
        round += 1
    }
}

@test
func p256MontMulMatchesGeneric() {
    let spec = p256Spec()
    var seed: uint64 = 0x243f6a8885a308d3
    var round: uint = 0
    while round < 2000 {
        var a: [uint64; 4] = [0; 4]
        var b: [uint64; 4] = [0; 4]
        var j: uint = 0
        while j < 4 {
            seed = seed.wrappingMul(6364136223846793005).wrappingAdd(1442695040888963407)
            a[j] = seed
            seed = seed.wrappingMul(6364136223846793005).wrappingAdd(1442695040888963407)
            b[j] = seed
            j += 1
        }
        // Edge values: p - 1 and small numbers.
        if round == 0 {
            a = spec.p
            a[0] -= 1
            b = a
        }
        if round == 1 {
            a = [1, 0, 0, 0]
        }
        a = subIfGe(&a, 0, &spec.p)
        b = subIfGe(&b, 0, &spec.p)
        let fast = montMul(&a, &b, &spec.p, spec.pInv)
        let slow = montMulGeneric(&a, &b, &spec.p, spec.pInv)
        assertEq(fast, slow)
        let fastN = montMul(&a, &b, &spec.n, spec.nInv)
        let slowN = montMulGeneric(&a, &b, &spec.n, spec.nInv)
        assertEq(fastN, slowN)
        round += 1
    }
}

@test
func x25519AssemblyMatchesPortable() {
    var seed: uint64 = 0x3243f6a8885a308d
    var round: uint = 0
    while round < 300 {
        var k: [uint8; 32] = [0; 32]
        var u: [uint8; 32] = [0; 32]
        var j: uint = 0
        while j < 32 {
            seed = seed.wrappingMul(6364136223846793005).wrappingAdd(1442695040888963407)
            k[j] = (seed >> 33) as uint8
            seed = seed.wrappingMul(6364136223846793005).wrappingAdd(1442695040888963407)
            u[j] = (seed >> 33) as uint8
            j += 1
        }
        // Edge u-coordinates: 0, 1, p - 1, p, p + 1, 2^255 - 1 (non-canonical),
        // and the top bit set.
        if round < 7 {
            u = [0; 32]
            if round == 1 { u[0] = 1 }
            if round >= 2 && round <= 5 {
                u = [0xff; 32]
                u[31] = 0x7f
                u[0] = [0xec, 0xed, 0xee, 0xff][round - 2]
            }
            if round == 6 { u[31] = 0x80 }
        }
        assertEq(x25519ScalarMult(&k, &u), x25519ScalarMultSoft(&k, &u))
        round += 1
    }
}
