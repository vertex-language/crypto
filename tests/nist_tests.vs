package crypto_tests

import hex from "encoding/hex"
import { ErrorKind, P256, P384, P521, Sha256, Sha512, SignatureAlgorithm, Signer, Verifier } from "crypto"
import ecdh from "crypto/ecdh"
import ecdsa from "crypto/ecdsa"

func fromHex(s: &string) -> Vec<uint8> {
    hex.decode(s).unwrap()
}

@test
func ecdhP256P384P521CrossCheckedWithGo() {
    // P-256
    let d256A = fromHex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")
    let d256B = fromHex("0000000000000000000000000000000000000000000000000000000000000007")
    let priv256A = ecdh.PrivateKey<P256>.fromBytes(d256A.asSlice()).unwrap()
    let priv256B = ecdh.PrivateKey<P256>.fromBytes(d256B.asSlice()).unwrap()
    assertEq(hex.encode(priv256A.publicKey().toBytes().asSlice()).asStr(),
        "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb67903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299")
    assertEq(hex.encode(priv256B.publicKey().toBytes().asSlice()).asStr(),
        "048e533b6fa0bf7b4625bb30667c01fb607ef9f8b8a80fef5b300628703187b2a373eb1dbde03318366d069f83a6f5900053c73633cb041b21c55e1a86c1f400b4")
    let ss256A = priv256A.sharedSecret(&priv256B.publicKey()).unwrap()
    let ss256B = priv256B.sharedSecret(&priv256A.publicKey()).unwrap()
    assert(ss256A == ss256B)
    assertEq(hex.encode(ss256A.exposeSecret()).asStr(),
        "aaa093a5fccec23718f3a69b83ef28e6c258a9692e18c43b95e2874e878b2e8e")

    // P-384
    let d384A = fromHex("6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5")
    let d384B = fromHex("00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000b")
    let priv384A = ecdh.PrivateKey<P384>.fromBytes(d384A.asSlice()).unwrap()
    let priv384B = ecdh.PrivateKey<P384>.fromBytes(d384B.asSlice()).unwrap()
    assertEq(hex.encode(priv384A.publicKey().toBytes().asSlice()).asStr(),
        "04ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc138015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720")
    let ss384A = priv384A.sharedSecret(&priv384B.publicKey()).unwrap()
    let ss384B = priv384B.sharedSecret(&priv384A.publicKey()).unwrap()
    assert(ss384A == ss384B)
    assertEq(hex.encode(ss384A.exposeSecret()).asStr(),
        "1f85f328db810b68103b1450a579d4d136dc4e58a5c22939251446c57be7d6ccb50f25550a7172d68baf4f42547860cc")

    // P-521
    let d521A = fromHex("00fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75dbf89660417f7017f18b7e636120264c97d810a24b1373284f0f491a774b76b0bb71")
    var d521B: Vec<uint8> = vec[0; 66]
    d521B[65] = 13
    let priv521A = ecdh.PrivateKey<P521>.fromBytes(d521A.asSlice()).unwrap()
    let priv521B = ecdh.PrivateKey<P521>.fromBytes(d521B.asSlice()).unwrap()
    assertEq(hex.encode(priv521A.publicKey().toBytes().asSlice()).asStr(),
        "040039d55169e73d27dc4f6d998f7d124be16b488e5d1a0a91002a5480f9faab7be1c514dd341226a0f0404271b23f19eaf47c9cd16450f36ca17681030f3bdb9b51b6015b556790a2a9da8e078454c010026a96d983dec622da4b6092bac608ad3865c7aa4e22683defb4e3468a658f8cb9733ddf4def366bced2b6700eb320121e1ff65e")
    let ss521A = priv521A.sharedSecret(&priv521B.publicKey()).unwrap()
    let ss521B = priv521B.sharedSecret(&priv521A.publicKey()).unwrap()
    assert(ss521A == ss521B)
    assertEq(hex.encode(ss521A.exposeSecret()).asStr(),
        "01673f6fbc7638c10705ed3cd2f499a71da1cfd5bda0d62beaf2aebaa7cb590aa3c2b02ecf47a3a13bdf50ac28aef3b9e342bc7a9ac8df4122c2436f9248ceaed125")
}

@test
func ecdhRejectsOffCurveAndInvalidScalars() {
    // Zero scalar rejected.
    assertEq(ecdh.PrivateKey<P256>.fromBytes(&[0; 32]).unwrapErr().kind(), ErrorKind.InvalidKey)
    // Scalar == n rejected.
    let n256 = fromHex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")
    assertEq(ecdh.PrivateKey<P256>.fromBytes(n256.asSlice()).unwrapErr().kind(), ErrorKind.InvalidKey)
    // Off-curve point rejected.
    var badPt = ecdh.PrivateKey<P256>.generate().publicKey().toBytes()
    badPt[64] ^= 1
    assertEq(ecdh.PublicKey<P256>.fromBytes(badPt.asSlice()).unwrapErr().kind(), ErrorKind.InvalidKey)
    // Wrong prefix byte rejected.
    var badPrefix = ecdh.PrivateKey<P256>.generate().publicKey().toBytes()
    badPrefix[0] = 0x02
    assertEq(ecdh.PublicKey<P256>.fromBytes(badPrefix.asSlice()).unwrapErr().kind(), ErrorKind.InvalidKey)
}

@test
func ecdsaRfc6979Vectors() {
    // RFC 6979 Appendix A.2.5: P-256, SHA-256, message = "sample"
    let d256 = fromHex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")
    let k256 = ecdsa.PrivateKey<P256>.fromBytes(d256.asSlice()).unwrap()
    let sig256 = k256.signDeterministic(b"sample")
    assertEq(hex.encode(sig256.toFixed().asSlice()).asStr(),
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8")
    k256.publicKey().verify(b"sample", &sig256).unwrap()
    assertEq(k256.publicKey().verify(b"sample2", &sig256).unwrapErr().kind(), ErrorKind.VerificationFailed)

    // RFC 6979 Appendix A.2.6: P-384, SHA-384, message = "sample"
    let d384 = fromHex("6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5")
    let k384 = ecdsa.PrivateKey<P384>.fromBytes(d384.asSlice()).unwrap()
    let sig384 = k384.signDeterministic(b"sample")
    assertEq(hex.encode(sig384.toFixed().asSlice()).asStr(),
        "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe4699ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8")
    k384.publicKey().verify(b"sample", &sig384).unwrap()

    // RFC 6979 Appendix A.2.7: P-521, SHA-512, message = "sample"
    let d521 = fromHex("00fad06daa62ba3b25d2fb40133da757205de67f5bb0018fee8c86e1b68c7e75dbf89660417f7017f18b7e636120264c97d810a24b1373284f0f491a774b76b0bb71")
    let k521 = ecdsa.PrivateKey<P521>.fromBytes(d521.asSlice()).unwrap()
    let sig521 = k521.signDeterministic(b"sample")
    assertEq(hex.encode(sig521.toFixed().asSlice()).asStr(),
        "00b92b05a3fe82522b3bd020b5d0172a24ab36840417c7894ece3e6aacd9156abdc394a5b6e93abc38d08e9f39a8a1dd033850c156950604934b25356c31c0626a4100133db3d57659b8b414b4fc7a95b861989cc82774f29f5a2137f3e4fe6ef9da986e78f36840d6b87f9ba1d931e373010db994381ab57d2fa6c37c615b2abc44a9a4")
    k521.publicKey().verify(b"sample", &sig521).unwrap()
}

@test
func ecdsaHedgedSignDerRoundTripAndTraits() {
    let k256 = ecdsa.PrivateKey<P256>.generate()
    let p256 = k256.publicKey()
    let s1 = k256.sign(b"hedged message")
    let s2 = k256.sign(b"hedged message")
    assert(s1 != s2) // fresh hedging entropy produces distinct nonces
    p256.verify(b"hedged message", &s1).unwrap()
    p256.verify(b"hedged message", &s2).unwrap()

    // DER round-trip & strict validation.
    let der = s1.toDer()
    let parsed = ecdsa.Signature<P256>.fromDer(der.asSlice()).unwrap()
    assert(parsed == s1)
    var trailing = der.clone()
    trailing.push(0x00)
    assertEq(ecdsa.Signature<P256>.fromDer(trailing.asSlice()).unwrapErr().kind(), ErrorKind.InvalidEncoding)

    // Cross-hash signDigest/verifyDigest (SHA-512 on P-256).
    let d512 = Sha512.hash(b"cross hash")
    let sCross = k256.signDigest(&d512)
    p256.verifyDigest(&d512, &sCross).unwrap()
    let d256 = Sha256.hash(b"cross hash")
    assertEq(p256.verifyDigest(&d256, &sCross).unwrapErr().kind(), ErrorKind.VerificationFailed)

    // Signer & Verifier trait objects for P-256, P-384, P-521.
    let signer256: Box<dyn Signer> = Box.new(k256)
    assertEq(signer256.algorithm(), SignatureAlgorithm.EcdsaP256Sha256)
    let derSig256 = signer256.sign(b"tls handshake").unwrap()
    assertEq(signer256.publicKeyDer().len(), 91)
    Verifier.verify(&p256, b"tls handshake", derSig256.asSlice()).unwrap()

    let k384 = ecdsa.PrivateKey<P384>.generate()
    let p384 = k384.publicKey()
    let signer384: Box<dyn Signer> = Box.new(k384)
    assertEq(signer384.algorithm(), SignatureAlgorithm.EcdsaP384Sha384)
    assertEq(signer384.publicKeyDer().len(), 120)
    let derSig384 = signer384.sign(b"tls384").unwrap()
    Verifier.verify(&p384, b"tls384", derSig384.asSlice()).unwrap()

    let k521 = ecdsa.PrivateKey<P521>.generate()
    let p521 = k521.publicKey()
    let signer521: Box<dyn Signer> = Box.new(k521)
    assertEq(signer521.algorithm(), SignatureAlgorithm.EcdsaP521Sha512)
    assertEq(signer521.publicKeyDer().len(), 158)
    let derSig521 = signer521.sign(b"tls521").unwrap()
    Verifier.verify(&p521, b"tls521", derSig521.asSlice()).unwrap()
}

@test
func ecdsaVerifyManyKeysAndTamperedInputs() {
    var round: uint = 0
    while round < 12 {
        let msg = format("message number {round}")
        let k256 = ecdsa.PrivateKey<P256>.generate()
        let s256 = k256.sign(msg.asBytes())
        k256.publicKey().verify(msg.asBytes(), &s256).unwrap()
        assertEq(k256.publicKey().verify(b"other", &s256).unwrapErr().kind(), ErrorKind.VerificationFailed)
        var bad = s256.toFixed()
        bad[5] ^= 1
        let badSig = ecdsa.Signature<P256>.fromFixed(bad.asSlice()).unwrap()
        assert(k256.publicKey().verify(msg.asBytes(), &badSig).isErr())
        let other = ecdsa.PrivateKey<P256>.generate().publicKey()
        assert(other.verify(msg.asBytes(), &s256).isErr())

        let k384 = ecdsa.PrivateKey<P384>.generate()
        let s384 = k384.sign(msg.asBytes())
        k384.publicKey().verify(msg.asBytes(), &s384).unwrap()
        assert(k384.publicKey().verify(b"other", &s384).isErr())

        let k521 = ecdsa.PrivateKey<P521>.generate()
        let s521 = k521.sign(msg.asBytes())
        k521.publicKey().verify(msg.asBytes(), &s521).unwrap()
        assert(k521.publicKey().verify(b"other", &s521).isErr())
        round += 1
    }
}
