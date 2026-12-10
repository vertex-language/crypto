package crypto_tests

import { ByteBuffer } from "bytes"
import hex from "encoding/hex"
import {
    Aead, Aes128Gcm, Aes256Gcm, ChaCha20Poly1305, ErrorKind, SymmetricKey,
    XChaCha20Poly1305, sealBox, unbox,
} from "crypto"
import {
    Aes128, Aes256, ChaCha20, Ghash, Poly1305, aeadOpenDetached, aeadSealDetached,
} from "crypto/hazmat"

func decodeHex(s: &string) -> Vec<uint8> {
    hex.decode(s).unwrap()
}

func patternBytes(n: uint, mult: uint, add: uint) -> Vec<uint8> {
    var out: Vec<uint8> = vec[]
    var i: uint = 0
    while i < n {
        out.push(((i * mult + add) & 255) as uint8)
        i += 1
    }
    out
}

func makeNonce12(bytes: &[uint8]) -> [uint8; 12] {
    var n: [uint8; 12] = [0; 12]
    var i: uint = 0
    while i < 12 {
        n[i] = bytes[i]
        i += 1
    }
    n
}

@test
func aes128GcmNistVectors() {
    // NIST SP 800-38D / McGrew-Viega Test Case 1: all-zero key, nonce, empty pt/aad.
    let k0 = Aes128Gcm.fromBytes(&[0 as uint8; 16]).unwrap()
    let n0: [uint8; 12] = [0; 12]
    let c1 = k0.seal(&n0, b"", b"")
    assertEq(hex.encode(c1.asSlice()).asStr(), "58e2fccefa7e3061367f1d57a4e7455a")
    assertEq(k0.open(&n0, c1.asSlice(), b"").unwrap().len(), 0)

    // Test Case 2: all-zero key, nonce, 16-byte zero pt, empty aad.
    let c2 = k0.seal(&n0, &[0 as uint8; 16], b"")
    assertEq(hex.encode(c2.asSlice()).asStr(),
        "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf")
    assertEq(k0.open(&n0, c2.asSlice(), b"").unwrap(), vec[0 as uint8; 16])

    // Test Case 3: feffe992... key, cafebabefacedbaddecaf888 nonce, 64-byte pt.
    let key3 = decodeHex("feffe9928665731c6d6a8f9467308308")
    let nonce3 = makeNonce12(decodeHex("cafebabefacedbaddecaf888").asSlice())
    let pt3 = decodeHex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255")
    let aead3 = Aes128Gcm.fromBytes(key3.asSlice()).unwrap()
    let sealed3 = aead3.seal(&nonce3, pt3.asSlice(), b"")
    assertEq(hex.encode(sealed3.asSlice()).asStr(),
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f59854d5c2af327cd64a62cf35abd2ba6fab4")
    assertEq(aead3.open(&nonce3, sealed3.asSlice(), b"").unwrap(), pt3)

    // Test Case 4: same key/nonce, 60-byte pt, 20-byte aad.
    let pt4 = decodeHex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
    let aad4 = decodeHex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    let sealed4 = aead3.seal(&nonce3, pt4.asSlice(), aad4.asSlice())
    assertEq(hex.encode(sealed4.asSlice()).asStr(),
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e0915bc94fbc3221a5db94fae95ae7121a47")
    assertEq(aead3.open(&nonce3, sealed4.asSlice(), aad4.asSlice()).unwrap(), pt4)
}

@test
func aes256GcmNistVectors() {
    // Test Case 13: 32-byte zero key, 12-byte zero nonce, empty pt/aad.
    let k0 = Aes256Gcm.fromBytes(&[0 as uint8; 32]).unwrap()
    let n0: [uint8; 12] = [0; 12]
    let c13 = k0.seal(&n0, b"", b"")
    assertEq(hex.encode(c13.asSlice()).asStr(), "530f8afbc74536b9a963b4f1c4cb738b")

    // Test Case 16: 32-byte key, 60-byte pt, 20-byte aad.
    let key16 = decodeHex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308")
    let nonce16 = makeNonce12(decodeHex("cafebabefacedbaddecaf888").asSlice())
    let pt16 = decodeHex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
    let aad16 = decodeHex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
    let aead16 = Aes256Gcm.fromBytes(key16.asSlice()).unwrap()
    let sealed16 = aead16.seal(&nonce16, pt16.asSlice(), aad16.asSlice())
    assertEq(hex.encode(sealed16.asSlice()).asStr(),
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f66276fc6ece0f4e1768cddf8853bb2d551b")
    assertEq(aead16.open(&nonce16, sealed16.asSlice(), aad16.asSlice()).unwrap(), pt16)
}

@test
func aesGcmCrossCheckedWithOpenSsl() {
    let k128 = patternBytes(16, 11, 5)
    let k256 = patternBytes(32, 11, 5)
    let nonce = makeNonce12(patternBytes(12, 13, 7).asSlice())
    let a128 = Aes128Gcm.fromBytes(k128.asSlice()).unwrap()
    let a256 = Aes256Gcm.fromBytes(k256.asSlice()).unwrap()

    assertEq(hex.encode(a128.seal(&nonce, b"", b"").asSlice()).asStr(),
        "b5f9132937a8086e22cdea979919bac8")
    assertEq(hex.encode(a128.seal(&nonce, patternBytes(16, 7, 3).asSlice(), b"").asSlice()).asStr(),
        "8a3b50cf34e7d996ca1d8ab23ac10adfc618653d8fc22884539e5646d8d94db5")
    assertEq(hex.encode(a128.seal(&nonce, patternBytes(65, 7, 3).asSlice(), patternBytes(20, 5, 1).asSlice()).asSlice()).asStr(),
        "8a3b50cf34e7d996ca1d8ab23ac10adf4d57f56a2ded7470df63733e0de3f6077d322405cdcdbe1b648c26592d8767a6937278dd6012aa5b2c139e1c83fa26e335233c06052ec4ce5d027da8a72ad8aaec")
    let pt200 = patternBytes(200, 7, 3)
    let aad33 = patternBytes(33, 5, 1)
    let s200 = a128.seal(&nonce, pt200.asSlice(), aad33.asSlice())
    assertEq(hex.encode(s200.asSlice()).asStr(),
        "8a3b50cf34e7d996ca1d8ab23ac10adf4d57f56a2ded7470df63733e0de3f6077d322405cdcdbe1b648c26592d8767a6937278dd6012aa5b2c139e1c83fa26e33574b261a5a69c5855c3b14f2f04260e9b89704aeb82d0e78657340523181880f3f7e694ca99f9212d651d7d08b2a631249167def6672dd411aa2f06ce885ccf6d2f083bd671ecbb8f170b6ca049ac2ed0e3d715b0be70211da5171c8479504b3df001d07d214529524895ec9f6252c0da156ab2f2d4669255a9add11b072190e8e7c620191a833c2a9f07b58c3c4c20d147c53628aeaca2")
    assertEq(a128.open(&nonce, s200.asSlice(), aad33.asSlice()).unwrap(), pt200)

    assertEq(hex.encode(a256.seal(&nonce, b"", patternBytes(17, 5, 1).asSlice()).asSlice()).asStr(),
        "6c30b72c05d1b4ea7ddcdd420498e68d")
    assertEq(hex.encode(a256.seal(&nonce, patternBytes(16, 7, 3).asSlice(), patternBytes(16, 5, 1).asSlice()).asSlice()).asStr(),
        "e171f9859a4f1221b9a0099c78f8976f558cddcbe51314dd8c408ddd5fd6e886")
    let pt130 = patternBytes(130, 7, 3)
    let aad45 = patternBytes(45, 5, 1)
    let s130 = a256.seal(&nonce, pt130.asSlice(), aad45.asSlice())
    assertEq(hex.encode(s130.asSlice()).asStr(),
        "e171f9859a4f1221b9a0099c78f8976f78c2fc4f0ab8634d997daea30676d515078dd356c4aca1651dc9b9b2d9b04fa7933e54ce09eb5d06afcc86d4239043f6f372126e2fc8433c87902cb243e733994cd5a18777b3bfa383ad79f6dbca844b751cc1f6f82aca3d31a8fc58180c7a49ed812a431f6cb1fa32c970c7b266beba0f66d020c3dde59506b1606d7c0a13b3c43d")
    assertEq(a256.open(&nonce, s130.asSlice(), aad45.asSlice()).unwrap(), pt130)
}

@test
func aesGcmInPlaceAndTamperZeroes() {
    let key = SymmetricKey.generate(32).unwrap()
    let aead = Aes256Gcm.fromKey(&key).unwrap()
    let nonce: [uint8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]
    let pt = b"the quick brown fox jumps over the lazy dog and more bytes for 4-block path!"
    let aad = b"header"

    var buf = ByteBuffer.new()
    buf.extendFromSlice(pt)
    aead.sealInPlace(&nonce, aad, &mut buf)
    assertEq(buf.asSlice(), aead.seal(&nonce, pt, aad).asSlice())

    var copy = buf.asSlice().toVec()
    let opened = aead.openInPlace(&nonce, aad, copy.asMutSlice()).unwrap()
    assertEq(opened.toVec(), pt.toVec())

    // Flipping a bit causes VerificationFailed and zeroes the buffer in place.
    var bad = buf.asSlice().toVec()
    bad[5] ^= 1
    let err = aead.openInPlace(&nonce, aad, bad.asMutSlice()).unwrapErr()
    assertEq(err.kind(), ErrorKind.VerificationFailed)
    var i: uint = 0
    while i < bad.len() {
        assertEq(bad[i], 0)
        i += 1
    }

    // Wrong key sizes fail with InvalidLength.
    assertEq(Aes128Gcm.fromBytes(&[0; 32]).unwrapErr().kind(), ErrorKind.InvalidLength)
    assertEq(Aes256Gcm.fromBytes(&[0; 16]).unwrapErr().kind(), ErrorKind.InvalidLength)
}

@test
func xchacha20Poly1305DraftVector() {
    // draft-irtf-cfrg-xchacha section 2.2.1 (HChaCha20)
    let hkeyVec = decodeHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    var hkey: [uint8; 32] = [0; 32]
    var i: uint = 0
    while i < 32 { hkey[i] = hkeyVec[i]; i += 1 }
    let hnonceVec = decodeHex("000000090000004a0000000031415927")
    var hnonce: [uint8; 16] = [0; 16]
    i = 0
    while i < 16 { hnonce[i] = hnonceVec[i]; i += 1 }
    let subkey = ChaCha20.hchacha20(&hkey, &hnonce)
    assertEq(hex.encode(&subkey).asStr(), "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")

    // draft-irtf-cfrg-xchacha section A.3.1 (XChaCha20-Poly1305)
    let key = decodeHex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    let nonceVec = decodeHex("404142434445464748494a4b4c4d4e4f5051525354555657")
    var nonce: [uint8; 24] = [0; 24]
    i = 0
    while i < 24 { nonce[i] = nonceVec[i]; i += 1 }
    let aad = decodeHex("50515253c0c1c2c3c4c5c6c7")
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."

    let aead = XChaCha20Poly1305.fromBytes(key.asSlice()).unwrap()
    let sealed = aead.seal(&nonce, pt, aad.asSlice())
    assertEq(hex.encode(sealed.asSlice()).asStr(),
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52ec0875924c1c7987947deafd8780acf49")
    assertEq(aead.open(&nonce, sealed.asSlice(), aad.asSlice()).unwrap(), pt.toVec())
}

@test
func sealBoxAndUnbox() {
    let key = SymmetricKey.generate(32).unwrap()
    let msg = b"hello boxed world"
    let s1 = sealBox(&key, msg).unwrap()
    let s2 = sealBox(&key, msg).unwrap()
    assertEq(s1[0], 1)
    assert(s1 != s2) // fresh random 24-byte nonces
    assertEq(unbox(&key, s1.asSlice()).unwrap(), msg.toVec())
    assertEq(unbox(&key, s2.asSlice()).unwrap(), msg.toVec())

    // Wrong version fails with Unsupported.
    var badVer = s1.clone()
    badVer[0] = 2
    assertEq(unbox(&key, badVer.asSlice()).unwrapErr().kind(), ErrorKind.Unsupported)

    // Tampered ciphertext fails with VerificationFailed.
    var badCt = s1.clone()
    badCt[30] ^= 0x80
    assertEq(unbox(&key, badCt.asSlice()).unwrapErr().kind(), ErrorKind.VerificationFailed)

    // Short key fails with InvalidLength.
    let shortKey = SymmetricKey.generate(16).unwrap()
    assertEq(sealBox(&shortKey, msg).unwrapErr().kind(), ErrorKind.InvalidLength)
    assertEq(unbox(&shortKey, s1.asSlice()).unwrapErr().kind(), ErrorKind.InvalidLength)
}

@test
func hazmatPrimitivesAndDetachedAead() {
    // FIPS-197 AES-128 block via hazmat.
    let k128 = decodeHex("000102030405060708090a0b0c0d0e0f")
    let aes128 = Aes128.fromBytes(k128.asSlice()).unwrap()
    var block: [uint8; 16] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]
    aes128.encryptBlock(&mut block)
    assertEq(hex.encode(&block).asStr(), "69c4e0d86a7b0430d8cdb78070b4c55a")

    // FIPS-197 AES-256 block via hazmat.
    let k256 = decodeHex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    let aes256 = Aes256.fromBytes(k256.asSlice()).unwrap()
    block = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]
    aes256.encryptBlock(&mut block)
    assertEq(hex.encode(&block).asStr(), "8ea2b7ca516745bfeafc49904b496089")

    // Hazmat ChaCha20 streaming across partial block boundaries.
    let ckey: [uint8; 32] = [1; 32]
    let cnonce: [uint8; 12] = [2; 12]
    var c1 = ChaCha20.new(&ckey, &cnonce, 1)
    var c2 = ChaCha20.new(&ckey, &cnonce, 1)
    var d1: [uint8; 100] = [0; 100]
    var d2: [uint8; 100] = [0; 100]
    c1.applyKeystream(&mut d1)
    c2.applyKeystream(&mut d2[0..17])
    c2.applyKeystream(&mut d2[17..64])
    c2.applyKeystream(&mut d2[64..100])
    assertEq(&d1, &d2)

    // Hazmat Poly1305 & Ghash basic checks.
    var p = Poly1305.new(&ckey)
    p.update(b"hello")
    let _ = p.finalize()
    var g = Ghash.new(&block)
    g.update(b"hello")
    let _ = g.finalize()

    // Detached AEAD seal/open with Aes128Gcm and ChaCha20Poly1305.
    let gcm = Aes128Gcm.fromBytes(k128.asSlice()).unwrap()
    var payload = b"detached plaintext".toVec()
    let tag = aeadSealDetached(&gcm, &cnonce, b"aad", payload.asMutSlice())
    assertEq(tag.len(), 16)
    aeadOpenDetached(&gcm, &cnonce, b"aad", payload.asMutSlice(), tag.asSlice()).unwrap()
    assertEq(payload, b"detached plaintext".toVec())

    let chacha = ChaCha20Poly1305.fromBytes(&ckey).unwrap()
    let tag2 = aeadSealDetached(&chacha, &cnonce, b"aad", payload.asMutSlice())
    aeadOpenDetached(&chacha, &cnonce, b"aad", payload.asMutSlice(), tag2.asSlice()).unwrap()
    assertEq(payload, b"detached plaintext".toVec())
}
