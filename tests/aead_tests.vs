package crypto_tests

import { Aead, ChaCha20Poly1305, SymmetricKey, ErrorKind } from "crypto"
import { ByteBuffer } from "bytes"

const SUNSCREEN: &static string = "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."

func rfc8439Key() -> SymmetricKey {
    SymmetricKey.fromBytes(hexToBytes("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f").asSlice()).unwrap()
}

func rfc8439Nonce() -> [uint8; 12] {
    [0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47]
}

const RFC8439_SEALED: &static string = "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"

// RFC 8439 section 2.8.2.

@test
func chacha20Poly1305SealRfc8439() {
    let aead = ChaCha20Poly1305.fromKey(&rfc8439Key()).unwrap()
    let aad = hexToBytes("50515253c0c1c2c3c4c5c6c7")
    let sealed = aead.seal(&rfc8439Nonce(), SUNSCREEN.asBytes(), aad.asSlice())
    assertEq(hexOf(sealed.asSlice()).asStr(), RFC8439_SEALED)
    assertEq(sealed.len(), SUNSCREEN.len() + ChaCha20Poly1305.TAG_LENGTH)
}

@test
func chacha20Poly1305OpenRfc8439() {
    let aead = ChaCha20Poly1305.fromKey(&rfc8439Key()).unwrap()
    let aad = hexToBytes("50515253c0c1c2c3c4c5c6c7")
    let sealed = hexToBytes(RFC8439_SEALED)
    let opened = aead.open(&rfc8439Nonce(), sealed.asSlice(), aad.asSlice()).unwrap()
    assertEq(opened.asSlice(), SUNSCREEN.asBytes())
}

@test
func openRejectsEveryTamperedByte() {
    let aead = ChaCha20Poly1305.fromKey(&rfc8439Key()).unwrap()
    let nonce = rfc8439Nonce()
    let sealed = aead.seal(&nonce, b"attack at dawn", b"header")
    var i: uint = 0
    while i < sealed.len() {
        var tampered = hexToBytes(hexOf(sealed.asSlice()).asStr())
        tampered[i] = tampered[i] ^ 1
        assertEq(aead.open(&nonce, tampered.asSlice(), b"header").unwrapErr().kind(), ErrorKind.VerificationFailed)
        i += 1
    }
    assertEq(aead.open(&nonce, sealed.asSlice(), b"Header").unwrapErr().kind(), ErrorKind.VerificationFailed)
    let otherNonce: [uint8; 12] = [1; 12]
    assertEq(aead.open(&otherNonce, sealed.asSlice(), b"header").unwrapErr().kind(), ErrorKind.VerificationFailed)
    assertEq(aead.open(&nonce, &sealed.asSlice()[0..15], b"header").unwrapErr().kind(), ErrorKind.VerificationFailed)
}

@test
func emptyMessagesAndLengths() {
    let aead = ChaCha20Poly1305.fromKey(&rfc8439Key()).unwrap()
    let nonce = rfc8439Nonce()
    let sealed = aead.seal(&nonce, b"", b"")
    assertEq(sealed.len(), 16)
    assertEq(aead.open(&nonce, sealed.asSlice(), b"").unwrap().len(), 0)

    // Every length around the 64-byte block and 16-byte MAC block edges.
    var n: uint = 0
    while n < 140 {
        let message: Vec<uint8> = vec[0x5a; n]
        let s = aead.seal(&nonce, message.asSlice(), &message.asSlice()[0..n / 3])
        assertEq(aead.open(&nonce, s.asSlice(), &message.asSlice()[0..n / 3]).unwrap(), message)
        n += 1
    }
    assertEq(ChaCha20Poly1305.fromBytes(b"short").unwrapErr().kind(), ErrorKind.InvalidLength)
}

@test
func inPlaceMatchesAllocating() {
    let aead = ChaCha20Poly1305.fromKey(&rfc8439Key()).unwrap()
    let nonce = rfc8439Nonce()
    let aad = hexToBytes("50515253c0c1c2c3c4c5c6c7")

    var buffer = ByteBuffer.new()
    buffer.extendFromSlice(SUNSCREEN.asBytes())
    aead.sealInPlace(&nonce, aad.asSlice(), &mut buffer)
    assertEq(hexOf(buffer.asSlice()).asStr(), RFC8439_SEALED)

    let plaintext = aead.openInPlace(&nonce, aad.asSlice(), buffer.asMutSlice()).unwrap()
    assertEq(&*plaintext, SUNSCREEN.asBytes())

    var bad = hexToBytes(RFC8439_SEALED)
    bad[0] = bad[0] ^ 0x80
    assertEq(aead.openInPlace(&nonce, aad.asSlice(), bad.asMutSlice()).unwrapErr().kind(), ErrorKind.VerificationFailed)
    assert(bad.iter().all(func(b: &uint8) -> bool { *b == 0 }))
}

@test
func genericOverAead() {
    let sealed = sealWith<ChaCha20Poly1305>(&rfc8439Key(), &rfc8439Nonce(), SUNSCREEN.asBytes(),
        hexToBytes("50515253c0c1c2c3c4c5c6c7").asSlice())
    assertEq(hexOf(sealed.asSlice()).asStr(), RFC8439_SEALED)
    let aead = ChaCha20Poly1305.fromKey(&rfc8439Key()).unwrap()
    assertEq(format("{aead:?}").asStr(), "ChaCha20Poly1305(..)")
}

func sealWith<A: Aead>(key: &SymmetricKey, nonce: &A.Nonce, plaintext: &[uint8], associatedData: &[uint8]) -> Vec<uint8> {
    A.fromKey(key).unwrap().seal(nonce, plaintext, associatedData)
}
