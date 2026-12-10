package crypto_tests

import hex from "encoding/hex"
import { ErrorKind, Kem, MlKem768, MlKem1024, Sha256, X25519MlKem768 } from "crypto"
import mlkem from "crypto/mlkem"
import hybrid from "crypto/hybrid"

func makeSeed64() -> [uint8; 64] {
    var seed: [uint8; 64] = [0; 64]
    var i: uint = 0
    while i < 64 {
        seed[i] = ((i * 7 + 3) & 255) as uint8
        i += 1
    }
    seed
}

func runGenericKem<K: Kem>() {
    let privKey = K.generate()
    let pubKey = K.publicKey(&privKey)
    let pubBytes = K.publicKeyBytes(&pubKey)
    assertEq(pubBytes.len(), K.PUBLIC_KEY_LENGTH)
    let parsedPub = K.publicKeyFromBytes(pubBytes.asSlice()).unwrap()
    let (ssSender, ct) = K.encapsulate(&parsedPub)
    assertEq(ct.len(), K.CIPHERTEXT_LENGTH)
    assertEq(ssSender.len(), K.SHARED_SECRET_LENGTH)
    let ssReceiver = K.decapsulate(&privKey, ct.asSlice()).unwrap()
    assert(ssSender == ssReceiver)
}

@test
func mlkem768And1024CrossCheckedWithGo() {
    let seed = makeSeed64()

    // ML-KEM-768 keygen & encapsulation key hash matches Go 1.27 byte-for-byte.
    let dk768 = mlkem.PrivateKey<MlKem768>.fromSeed(&seed)
    let ek768 = dk768.publicKey()
    let ek768Bytes = ek768.toBytes()
    assertEq(ek768Bytes.len(), 1184)
    assertEq(Sha256.hash(ek768Bytes.asSlice()).toHex().asStr(),
        "206c5fecc20b8f890f6954a9f5cfbfa83bb649cd97efa8df5688f0fd8c8f8b5f")

    // Decapsulate Go 1.27's actual ML-KEM-768 ciphertext!
    let goCt = hex.decode("c1c91606193b053c2a4e96d856a0602c9eb97ada517c2be07386363d8d0e290e6a3931c7e6beaaae48b7a9f90128b51148439553b901743f23eedfe8fb5e2d6d4f51d21b6f8fc2ab1a77da2201225eaf9194bbeb5eb0bfb935498ada939d5e5da951f3a72e6cf6cd1b9d61dbd30689bfcf2e62157134a65898e88706359e8390ff308fffcee47c564d07263ba2eff6aab8186912ae1bc526b916ec5e078178a9781d2c801d0bf23c92c36dc3353d847efc74310acdd2ab75b838cec89c07a27f5e1dc8450f2b62941519c93dabf2ff658bb892eee71252686e8e38980b32bfc97be2ffbc6e196b3fe33ac0ac3b872531e05a8830cd26c4ec402f5926c52cf4e07c088e0415366a530ac4c19a74f80578be32a4a9fe0a53bb8124752e74894e3b60a8f59ceb20c35cea57f6ea31dbe05412fc3524839f63c47119fd75d8ac768ac0ce1355c1025f51a73c258d4abee6fb3e8573c6d94b847b275a9e2bf9f9d934b34e727565c4cbc8e80cb78759c1d014a7a71d5b40e46ae899ef7ded604bf751f2300400151ffd11040e77e16c5319ec31fdd5407eb92b9ef8b83aa684570973dd6079ee3ac8f89fbc17ffee244821fa7db3951b1a75ecfcd997acb50adce67a4415ac06a6127a8c6ab5329a3292f84e5762438c21f87498d6ab477067f6e9a505c9b54c3db0e527e0e7bf3a9685d1514f80ebf3a1fc1b39950813ff59c3b981abee379855ab4ba0bec556f6cd9c95319d878c843850de24b029faf007e2ed88449d1d21b829b880b19a91e559b79d728aab0a64e8be0b67d9c84263778d519b9f2fe8c46dee72594d73a339331416ebc6377e707e50bc5d981e3f4033aceb57e33b5d637b1736de2e09e89be72c837ef89e92b789c5bae54c37c3b087c866e0927ca6eceaee36d197dd408e813101fce3a26f4b6db5c4c4595022540a0aef23f4f4321670581072be187f35330248c44126851644e2c9f59439a3cf480e396c63911f92cc4055d5bd25064b4f9544b44fcede3db00da470cebb87bd8b471f4ad8138a569e6a346c137230531ae4690a7e8e1d776c6819d4ac0c0502eadce45bcab7391cfb4dae48733e2abae53b70f71cf834a2da99ea7ecb9e3abe6950203dcf6eae15110c30bc4391b7d900e67edc00296fa580413e630d4fdf47770e68ed27c776f15f12e160237f4c3c65c67a27c349e82d2c28a6281e948d0ce5d8da81b4e1035951d627ecee765f6e6343684e15d62e81ffd4a75cdcefd0358413be1ad68dd238213270cfe180ff22a7f87a81d66cfef0c17c99e005d3cbc58a40ea957e894cbfb18ae28dbb10ed6449ee7c9ca74c07a0050eb535791a04a8b6c020d66c6f205a198174a34aa6f390943cc183ea31e4e5f100764e443827accd1822340c2c864fd43864492fefdf9b9c0bd49108bc5ec552bc5aa53b92e346720d0ce11f7e988cfdf6576244fa195fa7f40a29e2968df934258aacc6f67370b1820374ebb9db522a06b1a32260f0a271dea7bffe6b8039fa7bec0d765c94ef711d4125").unwrap()
    let ssFromGo = dk768.decapsulate(goCt.asSlice()).unwrap()
    assertEq(hex.encode(ssFromGo.exposeSecret()).asStr(),
        "0e71d7b0aa4cc0c93e7bae00779d482476e845c336c6336c3c6ed9df138ca54d")

    // Implicit rejection on ML-KEM-768 matches Go 1.27 byte-for-byte.
    var badCt768: Vec<uint8> = vec[0; 1088]
    var i: uint = 0
    while i < 1088 { badCt768[i] = ((i * 13 + 1) & 255) as uint8; i += 1 }
    let rej768 = dk768.decapsulate(badCt768.asSlice()).unwrap()
    assertEq(hex.encode(rej768.exposeSecret()).asStr(),
        "75a0b70a67901093e89731c1963c2d4f7df7272c34caa4ce165c7eb32c792827")

    // ML-KEM-1024 keygen & implicit rejection matches Go 1.27 byte-for-byte.
    let dk1024 = mlkem.PrivateKey<MlKem1024>.fromSeed(&seed)
    let ek1024Bytes = dk1024.publicKey().toBytes()
    assertEq(ek1024Bytes.len(), 1568)
    assertEq(Sha256.hash(ek1024Bytes.asSlice()).toHex().asStr(),
        "71f4ab9675c0ec887309db0112b7399947cf5c08fdb1c235e9d3285ce35346c6")

    var badCt1024: Vec<uint8> = vec[0; 1568]
    i = 0
    while i < 1568 { badCt1024[i] = ((i * 13 + 1) & 255) as uint8; i += 1 }
    let rej1024 = dk1024.decapsulate(badCt1024.asSlice()).unwrap()
    assertEq(hex.encode(rej1024.exposeSecret()).asStr(),
        "5a1e1d7e51441dbf1d21c405fcb95f462937aef6d2f9a7acd0b3b4519ce2acb1")
}

@test
func mlkemRejectsNonCanonicalPublicKeyAndBadLength() {
    let dk = mlkem.PrivateKey<MlKem768>.generate()
    var ekBytes = dk.publicKey().toBytes()
    // Set first 12-bit coefficient to 0xfff = 4095 >= 3329 -> InvalidKey!
    ekBytes[0] = 0xff
    ekBytes[1] |= 0x0f
    assertEq(mlkem.PublicKey<MlKem768>.fromBytes(ekBytes.asSlice()).unwrapErr().kind(),
        ErrorKind.InvalidKey)

    // Wrong ciphertext length -> InvalidLength.
    assertEq(dk.decapsulate(&[0; 100]).unwrapErr().kind(), ErrorKind.InvalidLength)
}

@test
func kemTraitCoversMlKemAndHybrid() {
    runGenericKem<MlKem768>()
    runGenericKem<MlKem1024>()
    runGenericKem<X25519MlKem768>()

    // Hybrid rejects low-order X25519 component in public key.
    let hPriv = hybrid.PrivateKey<X25519MlKem768>.generate()
    var hPubBytes = hPriv.publicKey().toBytes()
    assertEq(hPubBytes.len(), 1216)
    var i: uint = 1184
    while i < 1216 { hPubBytes[i] = 0; i += 1 }
    assertEq(hybrid.PublicKey<X25519MlKem768>.fromBytes(hPubBytes.asSlice()).unwrapErr().kind(),
        ErrorKind.InvalidKey)
}
