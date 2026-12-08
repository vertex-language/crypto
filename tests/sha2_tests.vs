package crypto_tests

import { Sha256, Sha384, Sha512, Sha512_256, Digest, HashFunction, ErrorKind } from "crypto"

// FIPS 180-4 examples (NIST CSRC "Examples with Intermediate Values").

const ABC_448: &static string = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
const ABC_896: &static string = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"

@test
func sha256KnownAnswers() {
    assertEq(Sha256.hash(b"").toHex().asStr(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
    assertEq(Sha256.hash(b"abc").toHex().asStr(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    assertEq(Sha256.hash(ABC_448.asBytes()).toHex().asStr(),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")
}

@test
func sha256MillionA() {
    let chunk: [uint8; 1000] = [97; 1000]
    var hasher = Sha256.new()
    var i = 0
    while i < 1000 {
        hasher.update(&chunk)
        i += 1
    }
    assertEq(hasher.finalize().toHex().asStr(),
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0")
}

@test
func sha384KnownAnswers() {
    assertEq(Sha384.hash(b"").toHex().asStr(),
        "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b")
    assertEq(Sha384.hash(b"abc").toHex().asStr(),
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7")
}

@test
func sha512KnownAnswers() {
    assertEq(Sha512.hash(b"").toHex().asStr(),
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e")
    assertEq(Sha512.hash(b"abc").toHex().asStr(),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")
    assertEq(Sha512.hash(ABC_896.asBytes()).toHex().asStr(),
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909")
}

@test
func sha512_256KnownAnswer() {
    assertEq(Sha512_256.hash(b"abc").toHex().asStr(),
        "53048e2681941ef99b2e29b76b4c7dabe4c2d0c634fc6d46e0e2f13107e7af23")
}

@test
func streamingMatchesOneShotAtEverySplit() {
    let message = ABC_896.asBytes()
    let expected256 = Sha256.hash(message)
    let expected512 = Sha512.hash(message)
    var split: uint = 0
    while split <= message.len() {
        var a = Sha256.new()
        a.update(&message[0..split])
        a.update(&message[split..message.len()])
        assert(a.finalize() == expected256)

        var b = Sha512.new()
        b.update(&message[0..split])
        b.update(&message[split..message.len()])
        assert(b.finalize() == expected512)
        split += 1
    }
}

@test
func genericOverHashFunction() {
    assertEq(oneShot<Sha256>(b"abc"), Sha256.hash(b"abc").toVec())
    assertEq(oneShot<Sha384>(b"abc"), Sha384.hash(b"abc").toVec())
    assertEq(Sha512.OUTPUT_LENGTH, 64)
}

func oneShot<H: HashFunction>(data: &[uint8]) -> Vec<uint8> {
    var hasher = H.new()
    hasher.update(data)
    hasher.finalize().toVec()
}

@test
func digestDisplayAndParsing() {
    let digest = Sha256.hash(b"abc")
    assertEq(format("{digest}").asStr(), digest.toHex().asStr())
    assertEq(format("{digest:?}").asStr(), digest.toHex().asStr())

    let parsed = Digest<Sha256>.fromHex("BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD").unwrap()
    assert(parsed == digest)
    assert(parsed != Sha256.hash(b"abd"))
    assertEq(Digest<Sha256>.fromHex("ba78").unwrapErr().kind(), ErrorKind.InvalidLength)
    assertEq(Digest<Sha256>.fromHex("zz7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad").unwrapErr().kind(),
        ErrorKind.InvalidEncoding)
    assertEq(Digest<Sha256>.fromBytes(digest.asBytes()).unwrap(), digest)
    assertEq(digest.len(), 32)
}
