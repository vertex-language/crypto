package crypto_tests

import base64 from "encoding/base64"
import hex from "encoding/hex"
import task from "task"
import { ErrorKind, Sha256 } from "crypto"
import { Sha1 } from "crypto/insecure"
import password from "crypto/password"

@test
func pbkdf2Vectors() {
    // RFC 6070 PBKDF2-HMAC-SHA1
    let k1 = password.Pbkdf2<Sha1>.deriveKey(b"password", b"salt", 1, 20).unwrap()
    assertEq(hex.encode(k1.exposeSecret()).asStr(), "0c60c80f961f0e71f3a9b524af6012062fe037a6")
    let k2 = password.Pbkdf2<Sha1>.deriveKey(b"password", b"salt", 2, 20).unwrap()
    assertEq(hex.encode(k2.exposeSecret()).asStr(), "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957")
    let k3 = password.Pbkdf2<Sha1>.deriveKey(b"password", b"salt", 4096, 20).unwrap()
    assertEq(hex.encode(k3.exposeSecret()).asStr(), "4b007901b765489abead49d926f721d065a429c1")

    // OpenSSL 4.1.1 cross-check: PBKDF2-HMAC-SHA256, 4096 iterations
    let k256 = password.Pbkdf2<Sha256>.deriveKey(b"password", b"salt", 4096, 32).unwrap()
    assertEq(hex.encode(k256.exposeSecret()).asStr(),
        "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")
}

@test
func scryptRfc7914AndOpenSsl() {
    // RFC 7914 section 12 vector 1: N=16, r=1, p=1, "", ""
    let s1 = password.Scrypt.new(4, 1, 1).unwrap()
    let d1 = s1.deriveRaw(b"", b"", 64).unwrap()
    assertEq(hex.encode(d1.asSlice()).asStr(),
        "77d6576238657b203b19ca42c18a0497f16b4844e3074ae8dfdffa3fede21442fcd0069ded0948f8326a753a0fc81f17e8d3e0fb2e0d3628cf35e20c38d18906")

    // RFC 7914 section 12 vector 2: N=1024, r=8, p=16, "password", "NaCl"
    let s2 = password.Scrypt.new(10, 8, 16).unwrap()
    let d2 = s2.deriveRaw(b"password", b"NaCl", 64).unwrap()
    assertEq(hex.encode(d2.asSlice()).asStr(),
        "fdbabe1c9d3472007856e7190d01e9fe7c6ad7cbc8237830e77376634b3731622eaf30d92e22a3886ff109279d9830dac727afb94a83ee6d8360cbdfa2cc0640")

    // OpenSSL 4.1.1 cross-check: N=16384 (logN=14), r=8, p=1, "pleaseletmein", "SodiumChloride"
    let s3 = password.Scrypt.new(14, 8, 1).unwrap()
    let d3 = s3.deriveRaw(b"pleaseletmein", b"SodiumChloride", 64).unwrap()
    assertEq(hex.encode(d3.asSlice()).asStr(),
        "7023bdcb3afd7348461c06cd81fd38ebfda8fbba904f8e3ea9b543f6545da1f2d5432955613f0fcf62d49705242a9af9e61e85dc0d651e40dfcf017b45575887")

    // PHC scrypt verification via password.verifyBlocking
    let saltB64 = base64.encodeNoPad(b"SodiumChloride")
    let tagB64 = base64.encodeNoPad(&d3[0..32])
    let phc = format("$scrypt$ln=14,r=8,p=1${}${}", saltB64, tagB64)
    password.verifyBlocking(b"pleaseletmein", phc.asStr()).unwrap()
    assertEq(password.verifyBlocking(b"wrong", phc.asStr()).unwrapErr().kind(), ErrorKind.VerificationFailed)
    assert(password.needsRehash(phc.asStr()))
}

@test
func argon2idOpenSslVectorsAndPhc() {
    // OpenSSL 4.1.1 cross-check: multi-lane p=2, t=3, m=64 KiB
    let a1 = password.Argon2id.owasp().withMemory(64).withIterations(3).withParallelism(2)
    let out1 = a1.deriveRaw(b"hunter2", b"somesalt12345678").unwrap()
    assertEq(hex.encode(out1.asSlice()).asStr(),
        "82741d0f370cc497db9a73151f2d51a9deed3851f1c144a7084def97ce477926")

    // OpenSSL 4.1.1 cross-check: single-lane p=1, t=2, m=1024 KiB
    let a2 = password.Argon2id.owasp().withMemory(1024).withIterations(2).withParallelism(1)
    let out2 = a2.deriveRaw(b"hunter2", b"somesalt12345678").unwrap()
    assertEq(hex.encode(out2.asSlice()).asStr(),
        "4567b2083cf909ba5ea476cc4053bca091f4762573e63697333affaf61a63d80")

    // Low-cost PHC hash triggers needsRehash == true.
    let lowPhc = a2.hashBlocking(b"my-pass").unwrap()
    password.verifyBlocking(b"my-pass", lowPhc.asStr()).unwrap()
    assertEq(password.verifyBlocking(b"not-my-pass", lowPhc.asStr()).unwrapErr().kind(),
        ErrorKind.VerificationFailed)
    assert(password.needsRehash(lowPhc.asStr()))

    // Default OWASP hashBlocking + async verify via task.blockOn.
    let owaspHash = password.hashBlocking(b"correct horse battery staple")
    assert(owaspHash.asStr().startsWith("$argon2id$v=19$m=19456,t=2,p=1$"))
    assert(!password.needsRehash(owaspHash.asStr()))
    password.verifyBlocking(b"correct horse battery staple", owaspHash.asStr()).unwrap()

    let asyncRes = task.blockOn(async {
        password.verify(b"correct horse battery staple", owaspHash.asStr()).await
    })
    asyncRes.unwrap()
}

@test
func bcryptVerificationVectors() {
    // Official OpenBSD test vector: password "abcdefghijklmnopqrstuvwxyz", cost 6
    let v1 = "$2a$06$.rCVZVOThsIa97pEDOxvGuRRgzG64bvtJ0938xuqzv18d3ZpQhstC"
    password.verifyBlocking(b"abcdefghijklmnopqrstuvwxyz", v1).unwrap()
    assertEq(password.verifyBlocking(b"abcdefghijklmnopqrstuvwxya", v1).unwrapErr().kind(),
        ErrorKind.VerificationFailed)
    assert(password.needsRehash(v1))

    // Official OpenBSD vector for "a", cost 6 ($2a$, $2b$, $2y$)
    let vA = "$2a$06$m0CrhHm10qJ3lXRY.5zDGO3rS2KdeeWLuGmsfGlMfOxih58VYVfxe"
    password.verifyBlocking(b"a", vA).unwrap()
    assertEq(password.verifyBlocking(b"b", vA).unwrapErr().kind(), ErrorKind.VerificationFailed)

    let vB = "$2b$06$m0CrhHm10qJ3lXRY.5zDGO3rS2KdeeWLuGmsfGlMfOxih58VYVfxe"
    password.verifyBlocking(b"a", vB).unwrap()
    let vY = "$2y$06$m0CrhHm10qJ3lXRY.5zDGO3rS2KdeeWLuGmsfGlMfOxih58VYVfxe"
    password.verifyBlocking(b"a", vY).unwrap()
}
