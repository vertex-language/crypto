package crypto_tests

import { Hmac, Hkdf, Sha256, Sha384, Sha512, SymmetricKey, ErrorKind } from "crypto"

func hexToBytes(text: &string) -> Vec<uint8> {
    let digits = text.asBytes()
    var out: Vec<uint8> = vec[]
    var i: uint = 0
    while i + 1 < digits.len() {
        out.push(nibble(digits[i]) * 16 + nibble(digits[i + 1]))
        i += 2
    }
    out
}

func nibble(c: uint8) -> uint8 {
    if c >= 97 { c - 87 } else { c - 48 }
}

func hexOf(bytes: &[uint8]) -> string {
    let digits = "0123456789abcdef".asBytes()
    var out = String.new()
    for b in bytes {
        out.push(digits[(*b >> 4) as uint] as char)
        out.push(digits[(*b & 15) as uint] as char)
    }
    out
}

// RFC 4231: HMAC-SHA-2 test cases.

@test
func rfc4231Case1() {
    let key: [uint8; 20] = [0x0b; 20]
    assertEq(Hmac<Sha256>.sign(&key, b"Hi There").toHex().asStr(),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    assertEq(Hmac<Sha384>.sign(&key, b"Hi There").toHex().asStr(),
        "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6")
    assertEq(Hmac<Sha512>.sign(&key, b"Hi There").toHex().asStr(),
        "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854")
}

@test
func rfc4231Case2ShortKey() {
    let data = b"what do ya want for nothing?"
    assertEq(Hmac<Sha256>.sign(b"Jefe", data).toHex().asStr(),
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
    assertEq(Hmac<Sha384>.sign(b"Jefe", data).toHex().asStr(),
        "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649")
    assertEq(Hmac<Sha512>.sign(b"Jefe", data).toHex().asStr(),
        "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737")
}

@test
func rfc4231Cases3And4() {
    let key3: [uint8; 20] = [0xaa; 20]
    let data3: [uint8; 50] = [0xdd; 50]
    assertEq(Hmac<Sha256>.sign(&key3, &data3).toHex().asStr(),
        "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe")
    assertEq(Hmac<Sha512>.sign(&key3, &data3).toHex().asStr(),
        "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb")

    let key4 = hexToBytes("0102030405060708090a0b0c0d0e0f10111213141516171819")
    let data4: [uint8; 50] = [0xcd; 50]
    assertEq(Hmac<Sha256>.sign(key4.asSlice(), &data4).toHex().asStr(),
        "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b")
}

@test
func rfc4231Case5Truncated() {
    let key: [uint8; 20] = [0x0c; 20]
    let data = b"Test With Truncation"
    let truncated = hexToBytes("a3b6167473100ee06e0c796c2955552b")
    assert(Hmac<Sha256>.verifyTruncated(&key, data, truncated.asSlice(), 16).isOk())
    assertEq(Hmac<Sha256>.verifyTruncated(&key, data, truncated.asSlice(), 32).unwrapErr().kind(),
        ErrorKind.VerificationFailed)
    assertEq(Hmac<Sha256>.verify(&key, data, truncated.asSlice()).unwrapErr().kind(),
        ErrorKind.VerificationFailed)
}

@test
func rfc4231Cases6And7LongKey() {
    let key: [uint8; 131] = [0xaa; 131]
    let data6 = b"Test Using Larger Than Block-Size Key - Hash Key First"
    assertEq(Hmac<Sha256>.sign(&key, data6).toHex().asStr(),
        "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")
    assertEq(Hmac<Sha512>.sign(&key, data6).toHex().asStr(),
        "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598")
    let data7 = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."
    assertEq(Hmac<Sha256>.sign(&key, data7).toHex().asStr(),
        "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2")
}

@test
func verifyAndStreaming() {
    let key = b"secret key"
    let tag = Hmac<Sha256>.sign(key, b"session=42")
    assert(Hmac<Sha256>.verify(key, b"session=42", tag.asBytes()).isOk())
    assertEq(Hmac<Sha256>.verify(key, b"session=43", tag.asBytes()).unwrapErr().kind(),
        ErrorKind.VerificationFailed)
    assertEq(Hmac<Sha256>.verify(b"other key", b"session=42", tag.asBytes()).unwrapErr().kind(),
        ErrorKind.VerificationFailed)

    var mac = Hmac<Sha256>.new(key)
    mac.update(b"session=")
    mac.update(b"42")
    assert(mac.clone().finalize() == tag)
    assert(mac.finalizeAndVerify(tag.asBytes()).isOk())
    assertEq(format("{tag}").asStr(), tag.toHex().asStr())
    assertEq(tag.len(), 32)
}

// RFC 5869: HKDF-SHA-256 test cases.

@test
func rfc5869Case1() {
    let ikm: [uint8; 22] = [0x0b; 22]
    let salt = hexToBytes("000102030405060708090a0b0c")
    let info = hexToBytes("f0f1f2f3f4f5f6f7f8f9")
    assertEq(Hmac<Sha256>.sign(salt.asSlice(), &ikm).toHex().asStr(),
        "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5")

    let hkdf = Hkdf<Sha256>.extract(salt.asSlice(), &ikm)
    var okm: [uint8; 42] = [0; 42]
    hkdf.expand(info.asSlice(), &mut okm).unwrap()
    assertEq(hexOf(&okm).asStr(),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")

    let key = Hkdf<Sha256>.deriveKey(&ikm, salt.asSlice(), info.asSlice(), 42).unwrap()
    assertEq(hexOf(key.exposeSecret()).asStr(), hexOf(&okm).asStr())
}

@test
func rfc5869Case3EmptySaltAndInfo() {
    let ikm: [uint8; 22] = [0x0b; 22]
    assertEq(Hmac<Sha256>.sign(b"", &ikm).toHex().asStr(),
        "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04")
    var okm: [uint8; 42] = [0; 42]
    Hkdf<Sha256>.extract(b"", &ikm).expand(b"", &mut okm).unwrap()
    assertEq(hexOf(&okm).asStr(),
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")

    let prk = Hmac<Sha256>.sign(b"", &ikm)
    var again: [uint8; 42] = [0; 42]
    Hkdf<Sha256>.fromPseudorandomKey(prk.asBytes()).unwrap().expand(b"", &mut again).unwrap()
    assertEq(hexOf(&again).asStr(), hexOf(&okm).asStr())
}

@test
func hkdfLimits() {
    let hkdf = Hkdf<Sha256>.extract(b"salt", b"input")
    var tooLong: Vec<uint8> = vec[0; 255 * 32 + 1]
    assertEq(hkdf.expand(b"", tooLong.asMutSlice()).unwrapErr().kind(), ErrorKind.InvalidLength)
    var longest: Vec<uint8> = vec[0; 255 * 32]
    assert(hkdf.expand(b"", longest.asMutSlice()).isOk())
    assertEq(Hkdf<Sha256>.fromPseudorandomKey(b"short").unwrapErr().kind(), ErrorKind.InvalidLength)
}

@test
func symmetricKeyNeverPrintsItsBytes() {
    let key = SymmetricKey.fromBytes(b"0123456789abcdef").unwrap()
    assertEq(format("{key:?}").asStr(), "SymmetricKey(16 bytes)")
    assertEq(key.len(), 16)
    assert(key == key.clone())
    assert(key != SymmetricKey.fromBytes(b"0123456789abcdeF").unwrap())
    assertEq(SymmetricKey.fromBytes(b"").unwrapErr().kind(), ErrorKind.InvalidLength)
}
