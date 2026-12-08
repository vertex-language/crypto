//! Known-answer tests for the package-private primitives (RFC 8439).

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
