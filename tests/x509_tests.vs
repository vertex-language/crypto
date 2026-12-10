package crypto_tests

import { Certificate, CertificateBuilder, ErrorKind, Purpose, VerifyOptions, verifyChain } from "crypto/x509"
import { AnyPublicKey, SignatureAlgorithm, Signer } from "crypto"
import { P256, P384 } from "crypto"
import ecdsa from "crypto/ecdsa"
import ed25519 from "crypto/ed25519"
import { IpAddress } from "net"

// Made with OpenSSL: an RSA CA issuing a P-256 leaf (one PKCS #1, one PSS
// signature), and a P-384 CA with pathlen 0 issuing an RSA client leaf.
// All valid from 1796894322 (2026-12-10) to 2401694322 (2046-02-08).
const RSA_CA_PEM: &static string =
    "-----BEGIN CERTIFICATE-----\nMIIDNjCCAh6gAwIBAgIUP2fwiWJuhW4Qig2hYzLHmgYGMFkwDQYJKoZIhvcNAQEL\nBQAwMzEUMBIGA1UECgwLVmVydGV4IFRlc3QxGzAZBgNVBAMMElZlcnRleCBUZXN0\nIFJTQSBDQTAeFw0yNjEyMTAwOTE4NDJaFw00NjEyMDUwOTE4NDJaMDMxFDASBgNV\nBAoMC1ZlcnRleCBUZXN0MRswGQYDVQQDDBJWZXJ0ZXggVGVzdCBSU0EgQ0EwggEi\nMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCVZfU13qd9/HJtRpCDRl6NUezM\nhm2Z1fMmuAHw2Zg0KNXGPzLWGfkNKlH3GaQ1HZQs03e09+9nTDLcKrxP3RkA6PVs\nwWP77wrUgUgXnkeHMXL7krxTByWYNP6u/eRaPNnUn3uELEWjWFW/VigN5H/yWyS3\ngTon8A8a3RWIyVBa6Ur+KLY7BmRNGZYEzXc+XpzRDkLR0UOYG/ZXAV6AbVs8EaR9\nuEA8KUr25MkmtecsjJJvJH39J/3vpNiSDbI7sLECpCIP70uGlittZWVq4asTOjMz\nmoFRZ4W/V/WTuWSrrvhM3WEoTiKJNEzwR2T18GFZYcmLLyVAZ2R7JJH5XTA9AgMB\nAAGjQjBAMB0GA1UdDgQWBBQ3iWQdpuh70P6j0KMvSaqF0SUFbjAPBgNVHRMBAf8E\nBTADAQH/MA4GA1UdDwEB/wQEAwIBBjANBgkqhkiG9w0BAQsFAAOCAQEAayKK8Gkb\nqlo0BLenuf3lbtwBG0ME+LuTD8njIzYwQ7aeRfTRfeIaDPoKGc8REObXlH4snCS0\nsv2pRt5MxSZqcEkUnCimBKyztjYPjh89uTln7Ro6+Yx+xSYU79y4j4i3uHu0mb1I\nTYr/YXRG2cdn2v7VaAnGq624SrfY1Q0gMDugomJKhZJz3GPcrJ30s8CCVyHQ8eDx\nlvSR3jm+8gypC6Iz3XTIV8NwHkUg/8Ov5DUBAeF9umAGDM2lq2jTXQcgEd/Z1dEa\ncOZH/A7D5Pr3v2nUvPmDvUiAtWnmksuV9RZwLaRQ/X5tmVzxd5VGayNNNVqn2VX6\n7t67GUNNrer+9g==\n-----END CERTIFICATE-----\n"

const EC_LEAF_PEM: &static string =
    "-----BEGIN CERTIFICATE-----\nMIICbjCCAVagAwIBAgIUet/c6Jdhe9YCYnUQuemBKnDdu5AwDQYJKoZIhvcNAQEL\nBQAwMzEUMBIGA1UECgwLVmVydGV4IFRlc3QxGzAZBgNVBAMMElZlcnRleCBUZXN0\nIFJTQSBDQTAeFw0yNjEyMTAwOTE4NDJaFw00NjAyMDgwOTE4NDJaMBcxFTATBgNV\nBAMMDGV4YW1wbGUudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABG1aK4qm\nJPCsrUKpt2SAC/icPUglHiSkVu58dMm48XkbAAlfWXGLkd9IFKFjeOcriBBhMsSA\nd+TClRsHJ7a/UpajYTBfMAkGA1UdEwQCMAAwDgYDVR0PAQH/BAQDAgeAMBMGA1Ud\nJQQMMAoGCCsGAQUFBwMBMC0GA1UdEQQmMCSCDGV4YW1wbGUudGVzdIIOKi5leGFt\ncGxlLnRlc3SHBH8AAAEwDQYJKoZIhvcNAQELBQADggEBABHdY2GQq+YNwYYPZ6c9\nO74/euzFcQuZT8YNP/mvmRxhKdyyRQWHqKdMlRCZXSskpMktzpDo4GggT4lMwhZq\nNixdWecmRflDcWsoyg27RxK4vELDQGGi+u+d00KcehsVFkqb9r4JXwe+Nd3V0rfB\neCtsXqwpLopUXjb6T4G4TACK38rMFAUImbFUnaflJKV+rHKU7yxeCao4YD8goPRY\nGjJd8JMub7jzOCOzchurRLkfDPV6M2nVO1KU5BDaXd54gP7xA7CSfUSAU1V9Lh6m\nyEJBhNCREDjqeTdE5/6F0lvnRIH80fUigfCtEQhhs4FNtERuYOkAXvoo7LKSfCAe\n6To=\n-----END CERTIFICATE-----\n"

const PSS_LEAF_PEM: &static string =
    "-----BEGIN CERTIFICATE-----\nMIIC1jCCAYqgAwIBAgIUet/c6Jdhe9YCYnUQuemBKnDdu5EwQQYJKoZIhvcNAQEK\nMDSgDzANBglghkgBZQMEAgEFAKEcMBoGCSqGSIb3DQEBCDANBglghkgBZQMEAgEF\nAKIDAgEgMDMxFDASBgNVBAoMC1ZlcnRleCBUZXN0MRswGQYDVQQDDBJWZXJ0ZXgg\nVGVzdCBSU0EgQ0EwHhcNMjYxMjEwMDkxODQ3WhcNNDYwMjA4MDkxODQ3WjAXMRUw\nEwYDVQQDDAxleGFtcGxlLnRlc3QwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARt\nWiuKpiTwrK1CqbdkgAv4nD1IJR4kpFbufHTJuPF5GwAJX1lxi5HfSBShY3jnK4gQ\nYTLEgHfkwpUbBye2v1KWo2EwXzAJBgNVHRMEAjAAMA4GA1UdDwEB/wQEAwIHgDAT\nBgNVHSUEDDAKBggrBgEFBQcDATAtBgNVHREEJjAkggxleGFtcGxlLnRlc3SCDiou\nZXhhbXBsZS50ZXN0hwR/AAABMEEGCSqGSIb3DQEBCjA0oA8wDQYJYIZIAWUDBAIB\nBQChHDAaBgkqhkiG9w0BAQgwDQYJYIZIAWUDBAIBBQCiAwIBIAOCAQEALAJjCDa+\n51yPkVteuH9JpcLZw4lAdVwEoN0td1Oz8E8a5jes5PblwYB5ywaBesOR2045LuJV\nsu1WEZZr8QUlc2sHcTX6/eTfxiifmFb5OFxRTu/2Yg1JnnpGvbS+nIpHJJ/AQJAN\noOn8HYpHGoaHmDTdQHYwjmCkwgI0ag4feI+fD1W7dbDRRf61vPLIENa8gGXssq8+\nST32okUIHt/BADOx3sdJ6Q/QegloN88wzz0RM8MwPrAi8Uus5DA6GvOC+pyuyS66\nl6DbB1wEUwpVMI01/GiaYORbYQNLt9EoKST3WyUwSBf6I1pTlVs8Mklk56Vl2sOE\nV94OlB02jgoOnA==\n-----END CERTIFICATE-----\n"

const EC_CA_PEM: &static string =
    "-----BEGIN CERTIFICATE-----\nMIIBvDCCAUKgAwIBAgIUbBZNbFEiVHWITkx59q/a2IrECtUwCgYIKoZIzj0EAwMw\nHDEaMBgGA1UEAwwRVmVydGV4IFRlc3QgRUMgQ0EwHhcNMjYxMjEwMDkxODQyWhcN\nNDYxMjA1MDkxODQyWjAcMRowGAYDVQQDDBFWZXJ0ZXggVGVzdCBFQyBDQTB2MBAG\nByqGSM49AgEGBSuBBAAiA2IABOHOyJkZxwqJ4dHuHyutAiM4fhNTbip3JZd4vY2d\nAnkIr01vA6KFcuGM+ERnP6FtPdzAKzGtiHGYKK6UlZylBpETUrxekMF5VI8sfMOT\nH/SjRkti6RXxziPr7Wq2R+gKWqNFMEMwHQYDVR0OBBYEFG9QnObnulN0HpdCpFI3\nOjMG2FMkMBIGA1UdEwEB/wQIMAYBAf8CAQAwDgYDVR0PAQH/BAQDAgIEMAoGCCqG\nSM49BAMDA2gAMGUCMQDBVxU4POATHSMpBca2gwgY6JLKsa3C+PPSebOr2+u2xB29\niz100ZgfxkUJ5mNJwtgCMDLsnG6m8Xkx13jYcSA/4GidAcip1PkfLz63UbrlW5x0\nMD4LzuFkeRziSc9R2Qsz+A==\n-----END CERTIFICATE-----\n"

const RSA_LEAF_PEM: &static string =
    "-----BEGIN CERTIFICATE-----\nMIICWDCCAd6gAwIBAgIUd/CcI6dApMefW15uHJuGZUbQ+SAwCgYIKoZIzj0EAwIw\nHDEaMBgGA1UEAwwRVmVydGV4IFRlc3QgRUMgQ0EwHhcNMjYxMjEwMDkxODQyWhcN\nNDYwMjA4MDkxODQyWjAbMRkwFwYDVQQDDBByc2EuZXhhbXBsZS50ZXN0MIIBIjAN\nBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2GQ2K2NkxWui6w6ldxpX89+Mcwpx\n9Kb+e/1o4dPJprQxZcPOabewhM1H6UrSC6TApAvB47HjybrgNUWSVMYi4obOuU6s\nr2OyJXCA4xXNrt0GMEfwERXQLnvFpv61FSj7o0e7ODuujG3/AhmsvDkxFiwVnnAh\nXOwQoPqZa+wiWtZGSqn+cKyDna8WyzHnCU2IZcNAyMVvaFErReUXPkDJY1OriYbM\nexpeSFM46cVi9eddXw+Yr4PEsEe3xWUL1A+A/5M2Zs4XGFHkwKFYVj0VUfJH7vak\ny/bG6KdIx1b8gL4SNYUAauf5NEj5ZLZ3gQQo/RMrwccmplvNltErGXM9zwIDAQAB\nozQwMjAbBgNVHREEFDASghByc2EuZXhhbXBsZS50ZXN0MBMGA1UdJQQMMAoGCCsG\nAQUFBwMCMAoGCCqGSM49BAMCA2gAMGUCMQC288ZxywtM+/Ixr4nYOKQe7BUGQRwp\nnaTUXRufyz7NeLb9U8A79ZwqyueCZOUhiIICMFT/8XM2cFVvLIs4QczyN2VBZO0c\n8qtYWJvGXIv0soS/Hrh4OqgYa4rIlfnvKehR0w==\n-----END CERTIFICATE-----\n"

const NOW: int64 = 1800000000

@test
func parsesOpenSslCertificates() {
    let ca = Certificate.fromPem(RSA_CA_PEM).unwrap()
    assertEq(ca.subject(), "O=Vertex Test, CN=Vertex Test RSA CA")
    assert(ca.isCa())
    assert(ca.isSelfIssued())
    assertEq(ca.publicKey().unwrap().rsaBits(), Some(2048))

    let leaf = Certificate.fromPem(EC_LEAF_PEM).unwrap()
    assertEq(leaf.subject(), "CN=example.test")
    assertEq(leaf.issuer(), "O=Vertex Test, CN=Vertex Test RSA CA")
    assertEq(leaf.commonName(), Some("example.test".toString()))
    assertEq(leaf.notBefore(), 1796894322)
    assertEq(leaf.notAfter(), 2401694322)
    assertEq(leaf.dnsNames().len(), 2)
    assertEq(leaf.ipAddresses().len(), 1)
    assert(!leaf.isCa())
    assert(leaf.publicKey().unwrap().supports(SignatureAlgorithm.EcdsaP256Sha256))
    leaf.checkSignatureFrom(&ca).unwrap()

    // PEM round trip.
    let again = Certificate.fromPem(&leaf.toPem()).unwrap()
    assert(again == leaf)
}

@test
func checksPssAndEcdsaSignatures() {
    let rsaCa = Certificate.fromPem(RSA_CA_PEM).unwrap()
    let pss = Certificate.fromPem(PSS_LEAF_PEM).unwrap()
    pss.checkSignatureFrom(&rsaCa).unwrap()

    let ecCa = Certificate.fromPem(EC_CA_PEM).unwrap()
    let rsaLeaf = Certificate.fromPem(RSA_LEAF_PEM).unwrap()
    rsaLeaf.checkSignatureFrom(&ecCa).unwrap()

    // Wrong issuer.
    assertEq(rsaLeaf.checkSignatureFrom(&rsaCa).unwrapErr().kind(), ErrorKind.BadSignature)
}

@test
func matchesNamesLikeRfc6125() {
    let leaf = Certificate.fromPem(EC_LEAF_PEM).unwrap()
    assert(leaf.matchesName("example.test"))
    assert(leaf.matchesName("EXAMPLE.test."))
    assert(leaf.matchesName("www.example.test"))
    assert(!leaf.matchesName("a.b.example.test"))
    assert(!leaf.matchesName("example.com"))
    assert(leaf.matchesName("127.0.0.1"))
    assert(!leaf.matchesName("127.0.0.2"))
}

@test
func verifiesChains() {
    let roots = Certificate.parsePem(&format("{RSA_CA_PEM}{EC_CA_PEM}")).unwrap()
    assertEq(roots.len(), 2)
    let leaf = Certificate.fromPem(EC_LEAF_PEM).unwrap()

    let opts = VerifyOptions.new(NOW).withName("www.example.test").withPurpose(Purpose.ServerAuth)
    let chain = verifyChain(&leaf, &[], roots.asSlice(), &opts).unwrap()
    assertEq(chain.len(), 2)
    assertEq(chain[1].subject(), "O=Vertex Test, CN=Vertex Test RSA CA")

    let wrongName = VerifyOptions.new(NOW).withName("other.test")
    assertEq(verifyChain(&leaf, &[], roots.asSlice(), &wrongName).unwrapErr().kind(), ErrorKind.NameMismatch)

    let clientUse = VerifyOptions.new(NOW).withPurpose(Purpose.ClientAuth)
    assertEq(verifyChain(&leaf, &[], roots.asSlice(), &clientUse).unwrapErr().kind(), ErrorKind.WrongUsage)

    assertEq(verifyChain(&leaf, &[], roots.asSlice(), &VerifyOptions.new(1700000000)).unwrapErr().kind(), ErrorKind.NotYetValid)
    assertEq(verifyChain(&leaf, &[], roots.asSlice(), &VerifyOptions.new(2500000000)).unwrapErr().kind(), ErrorKind.Expired)

    // Only the EC CA trusted: unknown issuer.
    let ecOnly = Certificate.parsePem(EC_CA_PEM).unwrap()
    assertEq(verifyChain(&leaf, &[], ecOnly.asSlice(), &VerifyOptions.new(NOW)).unwrapErr().kind(), ErrorKind.UnknownIssuer)

    // RSA client certificate under the P-384 CA.
    let client = Certificate.fromPem(RSA_LEAF_PEM).unwrap()
    let clientOpts = VerifyOptions.new(NOW).withPurpose(Purpose.ClientAuth)
    assertEq(verifyChain(&client, &[], roots.asSlice(), &clientOpts).unwrap().len(), 2)
}

@test
func issuesChainsThatVerify() {
    let rootKey = ecdsa.PrivateKey<P384>.generate()
    let root = CertificateBuilder.new("Builder Root").withOrganization("Vertex").asCa(None).selfSigned(&rootKey).unwrap()
    assert(root.isCa())
    assertEq(root.subject(), "O=Vertex, CN=Builder Root")

    let interKey = ecdsa.PrivateKey<P256>.generate()
    let inter = CertificateBuilder.new("Builder Intermediate").asCa(Some(0))
        .signedBy(interKey.publicKeyDer().asSlice(), &root, &rootKey).unwrap()

    let leafKey = ed25519.PrivateKey.generate()
    let leaf = CertificateBuilder.new("localhost")
        .addDnsName("localhost")
        .addIpAddress("::1".parse<IpAddress>().unwrap())
        .withPurpose(Purpose.ServerAuth)
        .signedBy(leafKey.publicKeyDer().asSlice(), &inter, &interKey).unwrap()

    let now = leaf.notBefore() + 60
    let opts = VerifyOptions.new(now).withName("localhost").withPurpose(Purpose.ServerAuth)
    let chain = verifyChain(&leaf, &[inter.clone()], &[root.clone()], &opts).unwrap()
    assertEq(chain.len(), 3)
    assert(leaf.matchesName("::1"))

    // pathlen 0 on the intermediate: it can't issue another CA.
    let subKey = ecdsa.PrivateKey<P256>.generate()
    let sub = CertificateBuilder.new("Too Deep").asCa(None)
        .signedBy(subKey.publicKeyDer().asSlice(), &inter, &interKey).unwrap()
    let deep = CertificateBuilder.new("deep").addDnsName("deep.test")
        .signedBy(leafKey.publicKeyDer().asSlice(), &sub, &subKey).unwrap()
    let err = verifyChain(&deep, &[inter.clone(), sub], &[root.clone()], &VerifyOptions.new(now)).unwrapErr()
    assertEq(err.kind(), ErrorKind.NotAuthorized)

    // A leaf can't issue: it isn't a CA.
    let fake = CertificateBuilder.new("fake").addDnsName("fake.test")
        .signedBy(subKey.publicKeyDer().asSlice(), &leaf, &leafKey).unwrap()
    let err2 = verifyChain(&fake, &[inter, leaf], &[root], &VerifyOptions.new(now)).unwrapErr()
    assertEq(err2.kind(), ErrorKind.NotAuthorized)
}

@test
func anyPublicKeyVerifiesEachScheme() {
    let ec = ecdsa.PrivateKey<P256>.generate()
    let key = AnyPublicKey.fromSpkiDer(ec.publicKeyDer().asSlice()).unwrap()
    let sig = Signer.sign(&ec, b"hello").unwrap()
    key.verify(SignatureAlgorithm.EcdsaP256Sha256, b"hello", sig.asSlice()).unwrap()
    assert(key.verify(SignatureAlgorithm.EcdsaP256Sha256, b"hellp", sig.asSlice()).isErr())
    assert(key.verify(SignatureAlgorithm.EcdsaP384Sha384, b"hello", sig.asSlice()).isErr())
    assert(key.verify(SignatureAlgorithm.Ed25519, b"hello", sig.asSlice()).isErr())

    let ed = ed25519.PrivateKey.generate()
    let edKey = AnyPublicKey.fromSpkiDer(ed.publicKeyDer().asSlice()).unwrap()
    let edSig = Signer.sign(&ed, b"msg").unwrap()
    edKey.verify(SignatureAlgorithm.Ed25519, b"msg", edSig.asSlice()).unwrap()
    assertEq(edKey.toSpkiDer(), ed.publicKeyDer())
}
