package crypto_tests

import { ByteBuffer } from "bytes"
import hex from "encoding/hex"
import {
    Aead, Aes256GcmSiv, Blake3, ErrorKind, ExtendableOutput, Sha256,
} from "crypto"
import hpke from "crypto/hpke"
import mldsa from "crypto/mldsa"
import rsa from "crypto/rsa"
import x25519 from "crypto/x25519"
import ecdh from "crypto/ecdh"
import { P256 } from "crypto"

func seqBytes(n: uint, mult: uint, add: uint) -> Vec<uint8> {
    var out: Vec<uint8> = vec[]
    var i: uint = 0
    while i < n {
        out.push(((i * mult + add) & 255) as uint8)
        i += 1
    }
    out
}

func mod251Bytes(n: uint) -> Vec<uint8> {
    var out: Vec<uint8> = vec[]
    var i: uint = 0
    while i < n {
        out.push((i % 251) as uint8)
        i += 1
    }
    out
}

@test
func blake3OfficialTestVectors() {
    // Official BLAKE3 test vectors (test_vectors.json: input = i % 251).
    assertEq(Blake3.hash(b"").toHex().asStr(),
        "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
    assertEq(Blake3.hash(mod251Bytes(1).asSlice()).toHex().asStr(),
        "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213")
    assertEq(Blake3.hash(mod251Bytes(64).asSlice()).toHex().asStr(),
        "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98")
    assertEq(Blake3.hash(mod251Bytes(1024).asSlice()).toHex().asStr(),
        "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7")
    assertEq(Blake3.hash(mod251Bytes(1025).asSlice()).toHex().asStr(),
        "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444")
    assertEq(Blake3.hash(mod251Bytes(10240).asSlice()).toHex().asStr(),
        "dccc225642830d32489c56d1e65478fb790324dc9ebbcc0de9aaa64944e6fe7e")

    // Streaming XOF reader matches one-shot `digest` across 64-byte block boundaries.
    let oneShot = Blake3.digest(b"hello blake3", 200)
    var h = Blake3.new()
    h.update(b"hello ")
    h.update(b"blake3")
    var reader = h.reader()
    var streamed: Vec<uint8> = vec[0; 200]
    reader.read(&mut streamed[0..13])
    reader.read(&mut streamed[13..77])
    reader.read(&mut streamed[77..200])
    assertEq(streamed, oneShot)

    // Keyed hash & deriveKey official vectors (input = empty, key = "whats the Elvish word for friend").
    let keyBytes = b"whats the Elvish word for friend"
    var key32: [uint8; 32] = [0; 32]
    var i: uint = 0
    while i < 32 { key32[i] = keyBytes[i]; i += 1 }
    assertEq(Blake3.keyedHash(&key32, b"").toHex().asStr(),
        "92b2b75604ed3c761f9d6f62392c8a9227ad0ea3f09573e783f1498a4ed60d26")
    let derived = Blake3.deriveKey("BLAKE3 2019-12-27 16:29:52 test vectors context", b"", 32)
    assertEq(hex.encode(derived.asSlice()).asStr(),
        "2cc39783c223154fea8dfb7c1b1660f2ac2dcbd1c1de8277b0b0dd39b7e50d7d")
}

@test
func aes256GcmSivRfc8452AndOpenSsl() {
    // RFC 8452 Appendix C.2: key = 0100..00, nonce = 0300..00, empty pt & aad.
    var key: [uint8; 32] = [0; 32]
    key[0] = 1
    var nonce: [uint8; 12] = [0; 12]
    nonce[0] = 3
    let aead = Aes256GcmSiv.fromBytes(&key).unwrap()
    let c0 = aead.seal(&nonce, b"", b"")
    assertEq(hex.encode(c0.asSlice()).asStr(), "07f5f4169bbf55a8400cd47ea6fd400f")
    assertEq(aead.open(&nonce, c0.asSlice(), b"").unwrap().len(), 0)

    // OpenSSL 4.1.1 cross-check: 80-byte plaintext, 25-byte AAD.
    let oKey = seqBytes(32, 3, 1)
    let oNonceVec = seqBytes(12, 5, 2)
    var oNonce: [uint8; 12] = [0; 12]
    var i: uint = 0
    while i < 12 { oNonce[i] = oNonceVec[i]; i += 1 }
    let oPt = seqBytes(80, 9, 4)
    let oAad = seqBytes(25, 11, 6)
    let oAead = Aes256GcmSiv.fromBytes(oKey.asSlice()).unwrap()
    let oSealed = oAead.seal(&oNonce, oPt.asSlice(), oAad.asSlice())
    assertEq(hex.encode(oSealed.asSlice()).asStr(),
        "e8670f1c2c8e1fdaa911bdce59f646de187682cb44d943ac60199fc7acbefbf200c975f5eb4b075edd22080b1c6e77ee7f5a3cb9dc6a3e7cab06a5b4a0cda74e7fcfeb33af90b232ca6f6adb268bb5a8660f776a3fa3913dbfe86e6406fecd88")
    assertEq(oAead.open(&oNonce, oSealed.asSlice(), oAad.asSlice()).unwrap(), oPt)

    // In-place tamper zeroes buffer.
    var buf = ByteBuffer.new()
    buf.extendFromSlice(oPt.asSlice())
    oAead.sealInPlace(&oNonce, oAad.asSlice(), &mut buf)
    var copy = buf.asSlice().toVec()
    copy[10] ^= 1
    assertEq(oAead.openInPlace(&oNonce, oAad.asSlice(), copy.asMutSlice()).unwrapErr().kind(),
        ErrorKind.VerificationFailed)
    i = 0
    while i < copy.len() { assertEq(copy[i], 0); i += 1 }
}

@test
func hpkeRfc9180AppendixA1_1AndRoundTrip() {
    // RFC 9180 Appendix A.1.1: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM (Base mode).
    let suite = hpke.Suite.x25519Aes128Gcm()
    let skEm = hex.decode("52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736").unwrap()
    let skRm = hex.decode("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8").unwrap()
    let pkRm = hex.decode("3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d").unwrap()
    let info = hex.decode("4f6465206f6e2061204772656369616e2055726e").unwrap()
    let aad0 = hex.decode("436f756e742d30").unwrap()
    let pt0 = hex.decode("4265617574792069732074727574682c20747275746820626561757479").unwrap()

    let (enc, var sender) = hpke.Sender.newWithEphemeral(suite, pkRm.asSlice(), skEm.asSlice(), info.asSlice()).unwrap()
    assertEq(hex.encode(enc.asSlice()).asStr(),
        "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431")
    let ct0 = sender.seal(aad0.asSlice(), pt0.asSlice()).unwrap()
    assertEq(hex.encode(ct0.asSlice()).asStr(),
        "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a")

    var recipient = hpke.Recipient.new(suite, skRm.asSlice(), enc.asSlice(), info.asSlice()).unwrap()
    let opened0 = recipient.open(aad0.asSlice(), ct0.asSlice()).unwrap()
    assertEq(opened0, pt0)

    // RFC 9180 A.1.1 exporter vector (empty context, L = 32).
    let expS = sender.export(b"", 32).unwrap()
    let expR = recipient.export(b"", 32).unwrap()
    assertEq(expS, expR)
    assertEq(hex.encode(expS.asSlice()).asStr(),
        "3853fe2b4035195a573ffc53856e77058e15d9ea064de3e59f4961d0095250ee")

    // Multi-message round-trip over P-256 + AES-128-GCM.
    let p256Suite = hpke.Suite.p256Aes128Gcm()
    let recPriv = ecdh.PrivateKey<P256>.generate()
    let recPub = recPriv.publicKey().toBytes()
    let (encP, var sP) = hpke.Sender.new(p256Suite, recPub.asSlice(), b"ech-info").unwrap()
    let recBytes = recPriv.toBytes()
    var rP = hpke.Recipient.new(p256Suite, recBytes.exposeSecret(), encP.asSlice(), b"ech-info").unwrap()
    let c1 = sP.seal(b"a1", b"msg1").unwrap()
    let c2 = sP.seal(b"a2", b"msg2").unwrap()
    assertEq(rP.open(b"a1", c1.asSlice()).unwrap(), b"msg1".toVec())
    assertEq(rP.open(b"a2", c2.asSlice()).unwrap(), b"msg2".toVec())
    // Replaying c1 at sequence 2 fails!
    assertEq(rP.open(b"a1", c1.asSlice()).unwrapErr().kind(), ErrorKind.VerificationFailed)
}

@test
func mldsaCrossCheckedWithOpenSsl() {
    var seed: [uint8; 32] = [0; 32]
    var i: uint = 0
    while i < 32 { seed[i] = ((i * 7 + 3) & 255) as uint8; i += 1 }
    let msg = b"post-quantum message"
    let ctx = b"ctx"

    // ML-DSA-44 matches OpenSSL 4.1.1 keygen + deterministic sign byte-for-byte!
    let k44 = mldsa.PrivateKey<mldsa.MlDsa44>.fromSeed(&seed)
    let p44 = k44.publicKey()
    assertEq(p44.toBytes().len(), 1312)
    assertEq(Sha256.hash(p44.toBytes().asSlice()).toHex().asStr(),
        "a207cb9e9ad50f8145547382d21cae5daa39a1b3c55e043d41052de273af5a20")
    let s44 = k44.signDeterministic(msg, ctx).unwrap()
    assertEq(s44.asBytes().len(), 2420)
    assertEq(Sha256.hash(s44.asBytes()).toHex().asStr(),
        "a29261f6df8407e386d2a0a12792be7e8abd41e0a5a0c71c62f0573fccf26eaf")
    p44.verify(msg, ctx, &s44).unwrap()
    assertEq(p44.verify(msg, b"wrong", &s44).unwrapErr().kind(), ErrorKind.VerificationFailed)

    // ML-DSA-65 matches OpenSSL 4.1.1 byte-for-byte!
    let k65 = mldsa.PrivateKey<mldsa.MlDsa65>.fromSeed(&seed)
    let p65 = k65.publicKey()
    assertEq(p65.toBytes().len(), 1952)
    assertEq(Sha256.hash(p65.toBytes().asSlice()).toHex().asStr(),
        "f03a276f0d38544fe656170c0098c2507ac0a4936f1f0bbf6a3e73cba5dcc42d")
    let s65 = k65.signDeterministic(msg, ctx).unwrap()
    assertEq(s65.asBytes().len(), 3309)
    assertEq(Sha256.hash(s65.asBytes()).toHex().asStr(),
        "10b1440bb7921bd8dee8e2b3e9228f1246bc37619ce5f5711e9499eb4585febf")
    p65.verify(msg, ctx, &s65).unwrap()

    // Hedged ML-DSA-65 signing round-trip
    let s65H = k65.sign(msg, b"").unwrap()
    p65.verify(msg, b"", &s65H).unwrap()

    // ML-DSA-87 matches OpenSSL 4.1.1 byte-for-byte!
    let k87 = mldsa.PrivateKey<mldsa.MlDsa87>.fromSeed(&seed)
    let p87 = k87.publicKey()
    assertEq(p87.toBytes().len(), 2592)
    assertEq(Sha256.hash(p87.toBytes().asSlice()).toHex().asStr(),
        "97eb9d55f88e0a2af8068bf2367fa639f125d4a7ecb358e31dda19ce75b86625")
    let s87 = k87.signDeterministic(msg, ctx).unwrap()
    assertEq(s87.asBytes().len(), 4627)
    assertEq(Sha256.hash(s87.asBytes()).toHex().asStr(),
        "54809a6c6d9a44fa2b249295404a34192ddb529a255a6a0891998ef94e1c5ef6")
    p87.verify(msg, ctx, &s87).unwrap()
}

@test
func rsaKeyGenerationRoundTrip() {
    let privKey = rsa.PrivateKey.generate(2048).unwrap()
    let pubKey = privKey.publicKey()
    assertEq(pubKey.bitLen(), 2048)

    let sigPss = privKey.sign(b"generated key", rsa.Pss<Sha256>.new()).unwrap()
    pubKey.verify(b"generated key", sigPss.asSlice(), rsa.Pss<Sha256>.new()).unwrap()

    let sigPkcs = privKey.sign(b"generated key", rsa.Pkcs1v15<Sha256>.new()).unwrap()
    pubKey.verify(b"generated key", sigPkcs.asSlice(), rsa.Pkcs1v15<Sha256>.new()).unwrap()

    let ct = pubKey.encrypt(b"oaep test", rsa.Oaep<Sha256>.new(), b"lbl").unwrap()
    let pt = privKey.decrypt(ct.asSlice(), rsa.Oaep<Sha256>.new(), b"lbl").unwrap()
    assertEq(pt, b"oaep test".toVec())
}
