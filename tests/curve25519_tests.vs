package crypto_tests

import hex from "encoding/hex"
import { ErrorKind, Sha256, SignatureAlgorithm, Signer, Verifier } from "crypto"
import x25519 from "crypto/x25519"
import ed25519 from "crypto/ed25519"

func hexToVec(s: &string) -> Vec<uint8> {
    hex.decode(s).unwrap()
}

func hex32(s: &string) -> [uint8; 32] {
    let v = hex.decode(s).unwrap()
    var out: [uint8; 32] = [0; 32]
    var i: uint = 0
    while i < 32 { out[i] = v[i]; i += 1 }
    out
}

@test
func x25519Rfc7748Section6_1() {
    let alicePriv = x25519.PrivateKey.fromBytes(
        hexToVec("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a").asSlice()
    ).unwrap()
    let bobPriv = x25519.PrivateKey.fromBytes(
        hexToVec("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb").asSlice()
    ).unwrap()

    assertEq(hex.encode(&alicePriv.publicKey().toBytes()).asStr(),
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
    assertEq(hex.encode(&bobPriv.publicKey().toBytes()).asStr(),
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")

    let ssA = alicePriv.sharedSecret(&bobPriv.publicKey()).unwrap()
    let ssB = bobPriv.sharedSecret(&alicePriv.publicKey()).unwrap()
    assert(ssA == ssB)
    assertEq(hex.encode(ssA.exposeSecret()).asStr(),
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")

    // SharedSecret derives keys via HKDF.
    let k1 = ssA.deriveKey<Sha256>(b"salt", b"info", 32).unwrap()
    let k2 = ssB.deriveKey<Sha256>(b"salt", b"info", 32).unwrap()
    assert(k1 == k2)
}

@test
func x25519RejectsLowOrderAndBadLengths() {
    let privKey = x25519.PrivateKey.generate()
    let pubKey = privKey.publicKey()
    let peer = x25519.PrivateKey.generate()
    assert(privKey.sharedSecret(&peer.publicKey()).unwrap() == peer.sharedSecret(&pubKey).unwrap())

    // Low-order peer keys produce all-zero shared secret -> InvalidKey.
    let lowZero = x25519.PublicKey.fromBytes(&[0 as uint8; 32]).unwrap()
    assertEq(privKey.sharedSecret(&lowZero).unwrapErr().kind(), ErrorKind.InvalidKey)

    let lowOrder = x25519.PublicKey.fromBytes(
        hexToVec("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800").asSlice()
    ).unwrap()
    assertEq(privKey.sharedSecret(&lowOrder).unwrapErr().kind(), ErrorKind.InvalidKey)

    assertEq(x25519.PrivateKey.fromBytes(&[0; 31]).unwrapErr().kind(), ErrorKind.InvalidLength)
    assertEq(x25519.PublicKey.fromBytes(&[0; 33]).unwrapErr().kind(), ErrorKind.InvalidLength)
    assertEq(format("{:?}", privKey).asStr(), "x25519.PrivateKey(..)")
}

@test
func ed25519Rfc8032Vectors() {
    // Test 1: empty message
    let seed1 = hex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    let priv1 = ed25519.PrivateKey.fromSeed(&seed1)
    assertEq(hex.encode(&priv1.publicKey().toBytes()).asStr(),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    let sig1 = priv1.sign(b"")
    assertEq(hex.encode(&sig1.toBytes()).asStr(),
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b")
    priv1.publicKey().verify(b"", &sig1).unwrap()

    // Test 2: 1-byte message 0x72
    let seed2 = hex32("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
    let priv2 = ed25519.PrivateKey.fromSeed(&seed2)
    assertEq(hex.encode(&priv2.publicKey().toBytes()).asStr(),
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
    let sig2 = priv2.sign(&[0x72])
    assertEq(hex.encode(&sig2.toBytes()).asStr(),
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00")
    priv2.publicKey().verify(&[0x72], &sig2).unwrap()

    // Test 3: 2-byte message 0xaf82
    let seed3 = hex32("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
    let priv3 = ed25519.PrivateKey.fromSeed(&seed3)
    assertEq(hex.encode(&priv3.publicKey().toBytes()).asStr(),
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
    let sig3 = priv3.sign(&[0xaf, 0x82])
    assertEq(hex.encode(&sig3.toBytes()).asStr(),
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a")
    priv3.publicKey().verify(&[0xaf, 0x82], &sig3).unwrap()

    // Wrong message fails with VerificationFailed.
    assertEq(priv3.publicKey().verify(&[0xaf, 0x83], &sig3).unwrapErr().kind(),
        ErrorKind.VerificationFailed)
}

@test
func ed25519Zip215AndTraits() {
    // Non-canonical S == L must be rejected.
    let key = ed25519.PrivateKey.generate()
    let sig = key.sign(b"hello")
    var badSig = sig.toBytes()
    // Add L to S (or set S = L directly)
    let lBytes = hex32("edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010")
    var i: uint = 0
    while i < 32 { badSig[32 + i] = lBytes[i]; i += 1 }
    let parsedBad = ed25519.Signature.fromBytes(&badSig).unwrap()
    assertEq(key.publicKey().verify(b"hello", &parsedBad).unwrapErr().kind(),
        ErrorKind.VerificationFailed)

    // Off-curve public key is rejected by PublicKey.fromBytes.
    // y = 2 has (y^2 - 1)/(d*y^2 + 1) non-square on edwards25519.
    var offCurve: [uint8; 32] = [0; 32]
    offCurve[0] = 2
    assertEq(ed25519.PublicKey.fromBytes(&offCurve).unwrapErr().kind(), ErrorKind.InvalidKey)

    // ZIP 215 test vector: small-order A (identity with sign bit set) and
    // small-order R with S = 0 verifies under ZIP 215 cofactored rules!
    var smallA: [uint8; 32] = [0; 32]
    smallA[0] = 1
    smallA[31] = 0x80 // non-canonical identity (x = -0, y = 1)
    let pubSmall = ed25519.PublicKey.fromBytes(&smallA).unwrap()
    var smallSig: [uint8; 64] = [0; 64]
    smallSig[0] = 1 // R = identity, S = 0
    let sigSmall = ed25519.Signature.fromBytes(&smallSig).unwrap()
    pubSmall.verify(b"Zcash", &sigSmall).unwrap()

    // Signer and Verifier trait usage (including dyn Signer!).
    let signer: Box<dyn Signer> = Box.new(key)
    assertEq(signer.algorithm(), SignatureAlgorithm.Ed25519)
    let der = signer.publicKeyDer()
    assertEq(der.len(), 44)
    let rawSig = signer.sign(b"trait message").unwrap()
    let pubKey = ed25519.PublicKey.fromBytes(&der[12..44]).unwrap()
    assertEq(Verifier.algorithm(&pubKey), SignatureAlgorithm.Ed25519)
    Verifier.verify(&pubKey, b"trait message", rawSig.asSlice()).unwrap()
}
