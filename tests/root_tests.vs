package crypto_tests

import { BlockingWriter } from "io"
import { Hkdf, Sha256, Sha512, HashFunction, SecretBytes, SecretVec, SecretString, SignatureAlgorithm, SymmetricKey, ErrorKind } from "crypto"

@test
func secretsPrintOnlyTheirLength() {
    let fixed = SecretBytes<4>.new([1, 2, 3, 4])
    assertEq(format("{fixed:?}").asStr(), "SecretBytes(4 bytes)")
    let buffer = SecretVec.fromSlice(b"hunter2")
    assertEq(format("{buffer:?}").asStr(), "SecretVec(7 bytes)")
    let text = SecretString.new("-----BEGIN PRIVATE KEY-----".toString())
    assertEq(format("{text:?}").asStr(), "SecretString(27 bytes)")
    assertEq(text.exposeSecret(), "-----BEGIN PRIVATE KEY-----")
}

@test
func secretsCompareByContents() {
    assert(SecretBytes<2>.new([7, 9]) == SecretBytes<2>.new([7, 9]))
    assert(SecretBytes<2>.new([7, 9]) != SecretBytes<2>.new([7, 8]))
    assert(SecretVec.fromSlice(b"ab") == SecretVec.new(vec[97, 98]))
    assert(SecretVec.fromSlice(b"ab") != SecretVec.fromSlice(b"abc"))
}

@test
func generatedKeysAreFreshAndSized() {
    let a = SymmetricKey.generate(32).unwrap()
    let b = SymmetricKey.generate(32).unwrap()
    assertEq(a.len(), 32)
    assert(a != b)
    assertEq(SymmetricKey.generate(0).unwrapErr().kind(), ErrorKind.InvalidLength)
}

@test
func hashersAreBlockingWriters() {
    var hasher = Sha256.new()
    hasher.writeAllBlocking(b"hello ").unwrap()
    hasher.writeAllBlocking(b"world").unwrap()
    assert(hasher.finalize() == Sha256.hash(b"hello world"))
}

@test
func signatureAlgorithmCodePoints() {
    let all = [
        SignatureAlgorithm.Ed25519, SignatureAlgorithm.EcdsaP256Sha256, SignatureAlgorithm.EcdsaP384Sha384,
        SignatureAlgorithm.EcdsaP521Sha512, SignatureAlgorithm.RsaPkcs1Sha256, SignatureAlgorithm.RsaPkcs1Sha384,
        SignatureAlgorithm.RsaPkcs1Sha512, SignatureAlgorithm.RsaPssSha256, SignatureAlgorithm.RsaPssSha384,
        SignatureAlgorithm.RsaPssSha512,
    ]
    for alg in all.iter() {
        assertEq(SignatureAlgorithm.fromTlsCode(alg.tlsCode()), Some(*alg))
    }
    assertEq(SignatureAlgorithm.fromTlsCode(0x0807), Some(SignatureAlgorithm.Ed25519))
    assertEq(SignatureAlgorithm.fromTlsCode(0x0000), None)
    assertEq(format("{}", SignatureAlgorithm.RsaPssSha256).asStr(), "rsa_pss_rsae_sha256")
}

@test
func hkdfDeriveKeyMatchesExpand() {
    let key = Hkdf<Sha512>.deriveKey(b"input", b"salt", b"info", 42).unwrap()
    var out: [uint8; 42] = [0; 42]
    Hkdf<Sha512>.extract(b"salt", b"input").expand(b"info", &mut out).unwrap()
    assertEq(key.exposeSecret(), &out[..])
}
