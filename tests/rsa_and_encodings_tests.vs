package crypto_tests

import hex from "encoding/hex"
import {
    AnyPrivateKey, ErrorKind, P256, P384, P521, Sha256, Sha384, Sha512,
    SignatureAlgorithm, Signer, Verifier,
} from "crypto"
import rsa from "crypto/rsa"
import ed25519 from "crypto/ed25519"
import x25519 from "crypto/x25519"
import ecdsa from "crypto/ecdsa"
import ecdh from "crypto/ecdh"

const OPENSSL_RSA_P8_PEM: &static string =
    "-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQCeKu44Q/EmT2EX\n/htaidk3m2Vmcesev10OtE0yR2aK5YahlH2rH+Sp7KpeZagmmXUy3We9jx0RKJqT\n/9ry5klzGTTZcRTPKyWyT7gaIqkYWZv4dEFzEG7B8+wfZ36IzJ3dzZ4dY1pWKl5y\nHoaAvqSXrmDYl0PdIramo940BYvrjj3PhvCWNmcASl1AkX1ecuYCiki/ty6WUMQE\n1bkgBTgfjdOSjZHRcMT6jK/CUwaBTdSgzLnl3wFLUf5dLyIoVBfhZOaFzHcIblZ6\nKXWhICDBSjwxJY4sdXOWX5zRrjE1KcQUTR5ol/FT3ERJ1ixgbC7Wao87XS4DTX2i\nVe5jj3tPAgMBAAECggEAC6c1Eu8qiryJdkeSA1spplesIl6dSJAnzogJMf2ht/UO\nNMRod92rLrvRl4/c0i83O86lMImlRhjcPrA4lPHTkofWZXjX5CWVKuyFr2NDWxhr\nDeSe19frmR2cFXo+D90nemqGTjr+Ml//wl+uYDjrjoNZ/ksyxE2k8GUdX27TLsEX\n4y4v1zeCh4e/p+nOVdNJiXbMLZiDonaTsU9RAeIbeXX+w9RQHrwfAUOKZhCcbTHf\nj76NkdwWzmPpIko4ORMeveVj5RqbQu7EG2EJ1nAvKlA968N4tNt9dtL8xJEwEI8H\nkSrMiPZhjNr+SebQfL6qObiEzA7e8yfyxrFDu8FVlQKBgQDXgzrdvEUMCA6UB9nJ\nQRXMaG2tbGKDF7lff0WCk7DbRTNM4g67DF8HhXg17BffbI2IByxxI+yYIHspzIkl\niMmPbVG5t7yiAaKmdSLg0P2EnWH9F9WLtfxZeK9tbKczbMEdYzBuUUynUAYnwwoy\n9uqFBn/Ylzp1t4yJDfcdq6WS0wKBgQC74cdrjnPLXeiJfBRkr5va0JIP0BmD+Gqw\nlTQMz957yR/LzvNSxxI7JNWB/wB2KyK27Ct+heUe8Uar8TPxeUUkOJTDbk9vXIZx\negDezTfP1V18Cxv5OFn2jOWtC7GEunyGw6YuQuE5kRNQTgIqQ/zhRo8z1yFrp/wg\nrvvH1jXQFQKBgFWSL793T9s1H8S7UUhN5X/iPxpLHNp8gwheGpV8Ww7VbUcrwzmV\n8e2km1Sdx+TYz2Ghp43M+9ZznzO7mQEkTRP8DiU1xVp2V8TMYeruUJtlelDqM8pj\nmi1UdCN4rvMGTa+DgOlssokEh00mblhKHlhvejff5EB1fwG0X9iSHQ4tAoGAfeDu\noIRn1piLhRnJ/A+gR4G4arnNbpsQuFCu9+qJsLv2/rEgW5SfBVtPZXJ5V7Lc5lvj\nZDjHYuzaobbQS3gpt/Pkz+9nb0A5n2vTi3NJcokMwmAbFOYJeGO8Oi18eWYMqqoI\n/DO4/L3Th9lMIA8/LZv9tAjuDlgVV7yFWsWNdmUCgYBzv+LNnlYlGWk43OJAmu2C\ndLH4OL0yabmVXC7yzJ7SUW8tjWuwXoS5K4A/CpdxAXN34O3+rpmoTN+iJnAYUH/Z\nWC8pr3VU7D+ygG9aKFO+zeJQC8vVIuW3X4n97svvDadk67DlIFGB5Wbg7Vr+UD2r\nOd9cXvjw0CLrdCs2qgtzcA==\n-----END PRIVATE KEY-----\n"

const OPENSSL_RSA_P1_PEM: &static string =
    "-----BEGIN RSA PRIVATE KEY-----\nMIIEogIBAAKCAQEAniruOEPxJk9hF/4bWonZN5tlZnHrHr9dDrRNMkdmiuWGoZR9\nqx/kqeyqXmWoJpl1Mt1nvY8dESiak//a8uZJcxk02XEUzyslsk+4GiKpGFmb+HRB\ncxBuwfPsH2d+iMyd3c2eHWNaVipech6GgL6kl65g2JdD3SK2pqPeNAWL6449z4bw\nljZnAEpdQJF9XnLmAopIv7cullDEBNW5IAU4H43Tko2R0XDE+oyvwlMGgU3UoMy5\n5d8BS1H+XS8iKFQX4WTmhcx3CG5Weil1oSAgwUo8MSWOLHVzll+c0a4xNSnEFE0e\naJfxU9xESdYsYGwu1mqPO10uA019olXuY497TwIDAQABAoIBAAunNRLvKoq8iXZH\nkgNbKaZXrCJenUiQJ86ICTH9obf1DjTEaHfdqy670ZeP3NIvNzvOpTCJpUYY3D6w\nOJTx05KH1mV41+QllSrsha9jQ1sYaw3kntfX65kdnBV6Pg/dJ3pqhk46/jJf/8Jf\nrmA4646DWf5LMsRNpPBlHV9u0y7BF+MuL9c3goeHv6fpzlXTSYl2zC2Yg6J2k7FP\nUQHiG3l1/sPUUB68HwFDimYQnG0x34++jZHcFs5j6SJKODkTHr3lY+Uam0LuxBth\nCdZwLypQPevDeLTbfXbS/MSRMBCPB5EqzIj2YYza/knm0Hy+qjm4hMwO3vMn8sax\nQ7vBVZUCgYEA14M63bxFDAgOlAfZyUEVzGhtrWxigxe5X39FgpOw20UzTOIOuwxf\nB4V4NewX32yNiAcscSPsmCB7KcyJJYjJj21Rube8ogGipnUi4ND9hJ1h/RfVi7X8\nWXivbWynM2zBHWMwblFMp1AGJ8MKMvbqhQZ/2Jc6dbeMiQ33HaulktMCgYEAu+HH\na45zy13oiXwUZK+b2tCSD9AZg/hqsJU0DM/ee8kfy87zUscSOyTVgf8Adisituwr\nfoXlHvFGq/Ez8XlFJDiUw25Pb1yGcXoA3s03z9VdfAsb+ThZ9ozlrQuxhLp8hsOm\nLkLhOZETUE4CKkP84UaPM9cha6f8IK77x9Y10BUCgYBVki+/d0/bNR/Eu1FITeV/\n4j8aSxzafIMIXhqVfFsO1W1HK8M5lfHtpJtUncfk2M9hoaeNzPvWc58zu5kBJE0T\n/A4lNcVadlfEzGHq7lCbZXpQ6jPKY5otVHQjeK7zBk2vg4DpbLKJBIdNJm5YSh5Y\nb3o33+RAdX8BtF/Ykh0OLQKBgH3g7qCEZ9aYi4UZyfwPoEeBuGq5zW6bELhQrvfq\nibC79v6xIFuUnwVbT2VyeVey3OZb42Q4x2Ls2qG20Et4Kbfz5M/vZ29AOZ9r04tz\nSXKJDMJgGxTmCXhjvDotfHlmDKqqCPwzuPy904fZTCAPPy2b/bQI7g5YFVe8hVrF\njXZlAoGAc7/izZ5WJRlpONziQJrtgnSx+Di9Mmm5lVwu8sye0lFvLY1rsF6EuSuA\nPwqXcQFzd+Dt/q6ZqEzfoiZwGFB/2VgvKa91VOw/soBvWihTvs3iUAvL1SLlt1+J\n/e7L7w2nZOuw5SBRgeVm4O1a/lA9qznfXF748NAi63QrNqoLc3A=\n-----END RSA PRIVATE KEY-----\n"

const OPENSSL_RSA_PUB_PEM: &static string =
    "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAniruOEPxJk9hF/4bWonZ\nN5tlZnHrHr9dDrRNMkdmiuWGoZR9qx/kqeyqXmWoJpl1Mt1nvY8dESiak//a8uZJ\ncxk02XEUzyslsk+4GiKpGFmb+HRBcxBuwfPsH2d+iMyd3c2eHWNaVipech6GgL6k\nl65g2JdD3SK2pqPeNAWL6449z4bwljZnAEpdQJF9XnLmAopIv7cullDEBNW5IAU4\nH43Tko2R0XDE+oyvwlMGgU3UoMy55d8BS1H+XS8iKFQX4WTmhcx3CG5Weil1oSAg\nwUo8MSWOLHVzll+c0a4xNSnEFE0eaJfxU9xESdYsYGwu1mqPO10uA019olXuY497\nTwIDAQAB\n-----END PUBLIC KEY-----\n"

const OPENSSL_RSA_1024_PUB_PEM: &static string =
    "-----BEGIN PUBLIC KEY-----\nMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQC1Xm8SFhsomADXRx5WKLUjQQi7\ns+GF6t2HLiZzFILBCfEbPT+PM7OCi/M2SxDz0o8dP00WuaZg1xDjKy54fVw3oVAQ\ntJwEKl3Ql+o8SrTyl7nNqbipRrx/F+LryI147oOwp/zlwlXoftPNSmm1naM/uxg9\nOUZCuocyIAWc/1n6jQIDAQAB\n-----END PUBLIC KEY-----\n"

const OPENSSL_EC_SEC1_PEM: &static string =
    "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIMV+JPs85hHr5YhFTFUjU7raKc9OPU8efW+ZCdT9YOLkoAoGCCqGSM49\nAwEHoUQDQgAEmQRSzC9rRKiz6k/v1GrePJ95+8+StzhWQfOMhxcfEcM0eqkmebT7\ns+cVkYbOQPrvuTVoenbtNyRsvY5Wb0K8bA==\n-----END EC PRIVATE KEY-----\n"

const OPENSSL_EC_PUB_PEM: &static string =
    "-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEmQRSzC9rRKiz6k/v1GrePJ95+8+S\ntzhWQfOMhxcfEcM0eqkmebT7s+cVkYbOQPrvuTVoenbtNyRsvY5Wb0K8bA==\n-----END PUBLIC KEY-----\n"

const OPENSSL_ED_P8_PEM: &static string =
    "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEILs99BAhIqeLvfuOstgPdS203+b5XcUJyjjU2oYVyQeE\n-----END PRIVATE KEY-----\n"

const OPENSSL_ED_PUB_PEM: &static string =
    "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAX6Ux6t2T8JQbuuDY3k2Topev8VCKFT14lG67GVd4gwM=\n-----END PUBLIC KEY-----\n"

const OPENSSL_X_P8_PEM: &static string =
    "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VuBCIEIICeUwZPBLoM0ysWF+S35/x/XGEEYCt+dvK1XIXyLF9s\n-----END PRIVATE KEY-----\n"

const OPENSSL_X_PUB_PEM: &static string =
    "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VuAyEAceE0HEiHkxWSgD+mwHWnlMQyYrACu2sRXzHxfyR+PRM=\n-----END PUBLIC KEY-----\n"

@test
func rsaCrossCheckedWithOpenSsl() {
    let msg = b"cross-checked with OpenSSL 4.1.1"
    let privP8 = rsa.PrivateKey.fromPem(OPENSSL_RSA_P8_PEM).unwrap()
    let privP1 = rsa.PrivateKey.fromPem(OPENSSL_RSA_P1_PEM).unwrap()
    let pubKey = rsa.PublicKey.fromPem(OPENSSL_RSA_PUB_PEM).unwrap()
    assertEq(pubKey.bitLen(), 2048)
    assert(privP8.publicKey() == pubKey)
    assert(privP1.publicKey() == pubKey)

    // Verify OpenSSL's RSASSA-PKCS1-v1_5 SHA-256 signature.
    let sigPkcs1 = hex.decode("35bd9bc98ae4ecac28306943c4de21fdfdc6703be5dfd126db6edcb7b422abc12b6531a7bcdcbe2232bde1db05a1701702498d613f3a343ad9cc511e45c93895f909d452775167dc7ab542384f43be0203f61711c2e79cd28f9d2b6e033a02dd2740b142512bb1ccbf94c8af098d45321d1a24b0b8a68917a3f4234e4930c79b1cbcf722f0dd300f0a295c52af4b88797a0e1a9048dafb8343181d7a579afa9af1a93800d8e6ce2766dcd5f4feac95dde9d993fe6f56664120f9fa76b817fb20853de8a3c5863effeb5d9c4b3ef8a61a64d56faff8a9fccd7b659c4c82fb6aa05f1c7da6ac78b293a520941a27c837f799db68645d47c6096a598d42f5378bd2").unwrap()
    pubKey.verify(msg, sigPkcs1.asSlice(), rsa.Pkcs1v15<Sha256>.new()).unwrap()
    assertEq(pubKey.verify(b"wrong", sigPkcs1.asSlice(), rsa.Pkcs1v15<Sha256>.new()).unwrapErr().kind(),
        ErrorKind.VerificationFailed)

    // Verify OpenSSL's RSASSA-PSS SHA-256 signature.
    let sigPss = hex.decode("049605e109f944571370510792888bb68fb4cc759c5e1f9973f69505166c3c941e10d732000bb5742bfceca526e94002ef51730dd9d84770cf84c5a77e8266091c714e332933a318a1707bd11e83a3e5c929c38e1621381432f0bccbede8d990662a42da60c76f0bc6ad75c8b30783baea9ec4f1b34dad144439e7afa06b6c4ab4ab87bb23a26471159cf3d1290774b18d9b314a1f36e5871c10ae2746a0ebf0a10b075b935f5d6b9418c820a6944574bfd911a2389eb1874f954b6f47fda53cdce20f8b62f06454908375420f3dbb0f48c494db93b015a8e99318b320e2a96e6912a0f12a05003d21a3956fc8bf070256114ec21a3a1d33bc7d444114c0e768").unwrap()
    pubKey.verify(msg, sigPss.asSlice(), rsa.Pss<Sha256>.new()).unwrap()

    // Decrypt OpenSSL's RSAES-OAEP SHA-256 ciphertext!
    let oaepCt = hex.decode("3c52c7e7838e43b592da4de111de81531f9624f7798f4182ffc9a4c586e990807cb4923230aaa1baa6f74c4e1ccfc5ae883c36bb02d79527e14e405d63a4798b75c896bef9b1c569e7cad8f63d736c047f755ef220864a484f3f1f594f93251e89d028fefa9eb494b6ce6cc32d18cf5ee8eb56945d1b99fbda7c3cfc79de2e86599b0d7a029077d239c183d0a87117f7119e0b392e01200117b8d908734724eee0fb5cb309704450a428067e1132ac7af08e51483667e2b168650cf48596b474c3aa7193790a8e7991765b6444f6e7c1375130c11a01eaabea93ee97e00a8ba4cab512a13d27199edacfa21cac20b60390c63d3704016cadb10c9ebf15a6ab29").unwrap()
    let pt = privP8.decrypt(oaepCt.asSlice(), rsa.Oaep<Sha256>.new(), b"").unwrap()
    assertEq(pt, msg.toVec())

    // Our own PKCS#1 v1.5 signature is deterministic -> matches OpenSSL byte-for-byte!
    let ourPkcs1 = privP8.sign(msg, rsa.Pkcs1v15<Sha256>.new()).unwrap()
    assertEq(ourPkcs1, sigPkcs1)

    // Our own PSS (SHA-256/384/512) and OAEP with label round-trip.
    let ourPss384 = privP8.sign(msg, rsa.Pss<Sha384>.new()).unwrap()
    pubKey.verify(msg, ourPss384.asSlice(), rsa.Pss<Sha384>.new()).unwrap()
    let ourPkcs512 = privP8.sign(msg, rsa.Pkcs1v15<Sha512>.new()).unwrap()
    pubKey.verify(msg, ourPkcs512.asSlice(), rsa.Pkcs1v15<Sha512>.new()).unwrap()

    let ct2 = pubKey.encrypt(b"secret payload", rsa.Oaep<Sha256>.new(), b"my-label").unwrap()
    let pt2 = privP8.decrypt(ct2.asSlice(), rsa.Oaep<Sha256>.new(), b"my-label").unwrap()
    assertEq(pt2, b"secret payload".toVec())
    assertEq(privP8.decrypt(ct2.asSlice(), rsa.Oaep<Sha256>.new(), b"wrong-label").unwrapErr().kind(),
        ErrorKind.VerificationFailed)

    // Reject < 2048-bit RSA keys!
    assertEq(rsa.PublicKey.fromPem(OPENSSL_RSA_1024_PUB_PEM).unwrapErr().kind(), ErrorKind.InvalidKey)
    assertEq(rsa.PrivateKey.generate(1024).unwrapErr().kind(), ErrorKind.InvalidKey)

    // PEM round-trip writes PKCS#8 PRIVATE KEY and SPKI PUBLIC KEY.
    let exportedPem = privP8.toPem()
    assert(exportedPem.exposeSecret().startsWith("-----BEGIN PRIVATE KEY-----"))
    let reimported = rsa.PrivateKey.fromPem(exportedPem.exposeSecret()).unwrap()
    assert(reimported.publicKey() == pubKey)

    // `withPadding` gives `Verifier` and `Signer`.
    let verifier = pubKey.withPadding(rsa.Pss<Sha256>.new())
    assertEq(verifier.algorithm(), SignatureAlgorithm.RsaPssSha256)
    let signer: Box<dyn Signer> = Box.new(privP8.withPadding(rsa.Pss<Sha256>.new()))
    assertEq(signer.algorithm(), SignatureAlgorithm.RsaPssSha256)
    let s = signer.sign(b"via signer").unwrap()
    verifier.verify(b"via signer", s.asSlice()).unwrap()
}

@test
func keyEncodingsDerPemAndAnyPrivateKey() {
    // OpenSSL legacy EC PRIVATE KEY (P-256) + PUBLIC KEY
    let ecPriv = ecdsa.PrivateKey<P256>.fromPem(OPENSSL_EC_SEC1_PEM).unwrap()
    let ecPub = ecdsa.PublicKey<P256>.fromPem(OPENSSL_EC_PUB_PEM).unwrap()
    assert(ecPriv.publicKey() == ecPub)
    let ecPemOut = ecPriv.toPem()
    assert(ecPemOut.exposeSecret().startsWith("-----BEGIN PRIVATE KEY-----"))
    assert(ecdsa.PrivateKey<P256>.fromPem(ecPemOut.exposeSecret()).unwrap().publicKey() == ecPub)

    // ECDH P-384 and P-521 DER/PEM round-trip
    let dh384 = ecdh.PrivateKey<P384>.generate()
    assert(ecdh.PrivateKey<P384>.fromPem(dh384.toPem().exposeSecret()).unwrap().publicKey() == dh384.publicKey())
    assert(ecdh.PublicKey<P384>.fromPem(dh384.publicKey().toPem().asStr()).unwrap() == dh384.publicKey())
    let dh521 = ecdh.PrivateKey<P521>.generate()
    assert(ecdh.PrivateKey<P521>.fromPem(dh521.toPem().exposeSecret()).unwrap().publicKey() == dh521.publicKey())
    assert(ecdh.PublicKey<P521>.fromPem(dh521.publicKey().toPem().asStr()).unwrap() == dh521.publicKey())

    // OpenSSL Ed25519 PKCS#8 + SPKI
    let edPriv = ed25519.PrivateKey.fromPem(OPENSSL_ED_P8_PEM).unwrap()
    let edPub = ed25519.PublicKey.fromPem(OPENSSL_ED_PUB_PEM).unwrap()
    assert(edPriv.publicKey() == edPub)
    assert(ed25519.PrivateKey.fromPem(edPriv.toPem().exposeSecret()).unwrap().publicKey() == edPub)
    assert(ed25519.PublicKey.fromPem(edPub.toPem().asStr()).unwrap() == edPub)

    // OpenSSL X25519 PKCS#8 + SPKI
    let xPriv = x25519.PrivateKey.fromPem(OPENSSL_X_P8_PEM).unwrap()
    let xPub = x25519.PublicKey.fromPem(OPENSSL_X_PUB_PEM).unwrap()
    assert(xPriv.publicKey() == xPub)
    assert(x25519.PrivateKey.fromPem(xPriv.toPem().exposeSecret()).unwrap().publicKey() == xPub)
    assert(x25519.PublicKey.fromPem(xPub.toPem().asStr()).unwrap() == xPub)

    // AnyPrivateKey loads Ed25519, EC (legacy SEC 1), and RSA (PKCS#8 & legacy PKCS#1)
    let anyEd = AnyPrivateKey.fromPem(OPENSSL_ED_P8_PEM).unwrap()
    assertEq(anyEd.algorithm(), SignatureAlgorithm.Ed25519)
    let anyEdSig = anyEd.sign(b"any ed").unwrap()
    Verifier.verify(&edPub, b"any ed", anyEdSig.asSlice()).unwrap()

    let anyEc = AnyPrivateKey.fromPem(OPENSSL_EC_SEC1_PEM).unwrap()
    assertEq(anyEc.algorithm(), SignatureAlgorithm.EcdsaP256Sha256)
    let anyEcSig = anyEc.sign(b"any ec").unwrap()
    Verifier.verify(&ecPub, b"any ec", anyEcSig.asSlice()).unwrap()

    let anyRsa = AnyPrivateKey.fromPem(OPENSSL_RSA_P1_PEM).unwrap()
    assertEq(anyRsa.algorithm(), SignatureAlgorithm.RsaPssSha256)
    let rsaPub = rsa.PublicKey.fromPem(OPENSSL_RSA_PUB_PEM).unwrap()
    let anyRsaSig = anyRsa.sign(b"any rsa").unwrap()
    rsaPub.verify(b"any rsa", anyRsaSig.asSlice(), rsa.Pss<Sha256>.new()).unwrap()

    let anyRsaPkcs = AnyPrivateKey.fromPem(OPENSSL_RSA_P8_PEM).unwrap()
        .withAlgorithm(SignatureAlgorithm.RsaPkcs1Sha256).unwrap()
    let anyRsaPkcsSig = anyRsaPkcs.sign(b"any pkcs1").unwrap()
    rsaPub.verify(b"any pkcs1", anyRsaPkcsSig.asSlice(), rsa.Pkcs1v15<Sha256>.new()).unwrap()
}
