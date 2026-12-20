// Issuing certificates, for tests, private CAs and ACME.

package x509

import { IpAddress } from "net"
import random from "random"
import time from "time"
import {
    Signer, SignatureAlgorithm, derBitString, derIntPositive, derOctetString,
    derOid, derNull, derSequence, derWrap, Sha256, HashFunction,
} from "crypto"

/// Builds and signs a certificate.
///
/// ```vertex
/// let caKey = ecdsa.PrivateKey<P256>.generate()
/// let ca = CertificateBuilder.new("Test CA").asCa(None).selfSigned(&caKey)?
///
/// let leafKey = ecdsa.PrivateKey<P256>.generate()
/// let leaf = CertificateBuilder.new("localhost")
///     .addDnsName("localhost")
///     .withPurpose(Purpose.ServerAuth)
///     .signedBy(&leafKey.publicKeyDer(), &ca, &caKey)?
/// ```
///
/// By default a certificate is valid from an hour ago for 90 days, has a
/// random serial number, and is an end-entity certificate for any purpose.
/// Signing keys may be Ed25519, ECDSA or RSA PKCS #1 v1.5.
@derive(Clone)
public struct CertificateBuilder {
    commonName: string
    organization: Option<string>
    notBefore: Option<int64>
    notAfter: Option<int64>
    serial: Option<Vec<uint8>>
    dnsNames: Vec<string>
    ipAddresses: Vec<IpAddress>
    ca: bool
    pathLen: Option<uint>
    purpose: Purpose
}

implement CertificateBuilder {
    /// A certificate whose subject is `CN=<commonName>`.
    public func new(commonName: &string) -> CertificateBuilder {
        CertificateBuilder {
            commonName: string.from(commonName),
            organization: None,
            notBefore: None,
            notAfter: None,
            serial: None,
            dnsNames: Vec.new(),
            ipAddresses: Vec.new(),
            ca: false,
            pathLen: None,
            purpose: Purpose.Any,
        }
    }

    /// Adds `O=<organization>` to the subject.
    public func withOrganization(self, organization: &string) -> CertificateBuilder {
        var b = self
        b.organization = Some(string.from(organization))
        b
    }

    /// Sets the validity period, in seconds since the Unix epoch.
    public func withValidity(self, notBefore: int64, notAfter: int64) -> CertificateBuilder {
        var b = self
        b.notBefore = Some(notBefore)
        b.notAfter = Some(notAfter)
        b
    }

    /// Sets the serial number's big-endian bytes (at most 20).
    public func withSerial(self, serial: &[uint8]) -> CertificateBuilder {
        var b = self
        var v: Vec<uint8> = Vec.new()
        v.extendFromSlice(serial)
        b.serial = Some(v)
        b
    }

    /// Adds a DNS subject alternative name, such as `example.com` or
    /// `*.example.com`.
    public func addDnsName(self, name: &string) -> CertificateBuilder {
        var b = self
        b.dnsNames.push(string.from(name))
        b
    }

    /// Adds an IP subject alternative name.
    public func addIpAddress(self, ip: IpAddress) -> CertificateBuilder {
        var b = self
        b.ipAddresses.push(ip)
        b
    }

    /// Makes this a CA certificate, limited to `pathLen` intermediates
    /// below it if given.
    public func asCa(self, pathLen: Option<uint>) -> CertificateBuilder {
        var b = self
        b.ca = true
        b.pathLen = pathLen
        b
    }

    /// Limits an end-entity certificate to `purpose` with an extended key
    /// usage extension.
    public func withPurpose(self, purpose: Purpose) -> CertificateBuilder {
        var b = self
        b.purpose = purpose
        b
    }

    /// Signs the certificate with its own key.
    public func selfSigned<S: Signer>(&self, key: &S) raises Error -> Certificate {
        let subject = self.subjectName()
        self.sign(subject.asSlice(), key.publicKeyDer().asSlice(), subject.asSlice(), key)?
    }

    /// Signs a certificate for `subjectKey` (SubjectPublicKeyInfo DER, as
    /// `Signer.publicKeyDer` gives) with `issuer`'s key.
    public func signedBy<S: Signer>(&self, subjectKey: &[uint8], issuer: &Certificate, issuerKey: &S) raises Error -> Certificate {
        let subject = self.subjectName()
        self.sign(subject.asSlice(), subjectKey, issuer.subjectDer(), issuerKey)?
    }

    func subjectName(&self) -> Vec<uint8> {
        var rdns: Vec<uint8> = Vec.new()
        if let Some(org) = &self.organization {
            rdns.extendFromSlice(rdn(&[0x55, 0x04, 0x0a], org).asSlice())
        }
        rdns.extendFromSlice(rdn(&[0x55, 0x04, 0x03], &self.commonName).asSlice())
        derSequence(rdns.asSlice())
    }

    func sign<S: Signer>(&self, subject: &[uint8], spki: &[uint8], issuer: &[uint8], key: &S) raises Error -> Certificate {
        let alg = signatureAlgorithmDer(key.algorithm())?
        let now = nowSecs()
        let notBefore = self.notBefore.unwrapOr(now - 3600)
        let notAfter = self.notAfter.unwrapOr(now + 90 * 86400)
        let serial = match &self.serial {
            Some(s) => s.clone()
            None => {
                var s: [uint8; 16] = [0; 16]
                random.fill(&mut s)
                s[0] &= 0x7f
                s[0] |= 0x01
                var v: Vec<uint8> = Vec.new()
                v.extendFromSlice(&s)
                v
            }
        }

        var tbs: Vec<uint8> = Vec.new()
        tbs.extendFromSlice(derWrap(0xa0, derIntPositive(&[2]).asSlice()).asSlice())
        tbs.extendFromSlice(derIntPositive(serial.asSlice()).asSlice())
        tbs.extendFromSlice(alg.asSlice())
        tbs.extendFromSlice(issuer)
        var validity: Vec<uint8> = Vec.new()
        validity.extendFromSlice(encodeTime(notBefore).asSlice())
        validity.extendFromSlice(encodeTime(notAfter).asSlice())
        tbs.extendFromSlice(derSequence(validity.asSlice()).asSlice())
        tbs.extendFromSlice(subject)
        tbs.extendFromSlice(spki)
        tbs.extendFromSlice(derWrap(0xa3, derSequence(self.extensions(spki).asSlice()).asSlice()).asSlice())
        let tbsDer = derSequence(tbs.asSlice())

        let signature = try {
            key.sign(tbsDer.asSlice())?
        } except {
            raise Error.new(ErrorKind.BadSignature, "x509: signing the certificate failed")
        }
        var cert: Vec<uint8> = Vec.new()
        cert.extendFromSlice(tbsDer.asSlice())
        cert.extendFromSlice(alg.asSlice())
        cert.extendFromSlice(derBitString(signature.asSlice()).asSlice())
        Certificate.fromDer(derSequence(cert.asSlice()).asSlice())?
    }

    func extensions(&self, spki: &[uint8]) -> Vec<uint8> {
        var out: Vec<uint8> = Vec.new()
        // basicConstraints, critical.
        var bc: Vec<uint8> = Vec.new()
        if self.ca {
            bc.extendFromSlice(&[0x01, 0x01, 0xff])
            if let Some(n) = self.pathLen {
                bc.extendFromSlice(derIntPositive(&[n as uint8]).asSlice())
            }
        }
        out.extendFromSlice(extension(&OID_EXT_BASIC_CONSTRAINTS, true, derSequence(bc.asSlice()).asSlice()).asSlice())
        // keyUsage, critical: CAs sign certificates and CRLs, leaves sign
        // handshakes.
        let ku: Vec<uint8> = if self.ca { vec[0x03, 0x02, 0x01, 0x06] } else { vec[0x03, 0x02, 0x07, 0x80] }
        out.extendFromSlice(extension(&OID_EXT_KEY_USAGE, true, ku.asSlice()).asSlice())
        if !self.ca {
            let eku: Option<&[uint8]> = match self.purpose {
                Purpose.ServerAuth => Some(OID_EKU_SERVER_AUTH.asSlice())
                Purpose.ClientAuth => Some(OID_EKU_CLIENT_AUTH.asSlice())
                Purpose.Any => None
            }
            if let Some(oid) = eku {
                out.extendFromSlice(extension(&OID_EXT_EXT_KEY_USAGE, false, derSequence(derOid(oid).asSlice()).asSlice()).asSlice())
            }
        }
        if !self.dnsNames.isEmpty() || !self.ipAddresses.isEmpty() {
            var names: Vec<uint8> = Vec.new()
            for n in self.dnsNames.iter() {
                names.extendFromSlice(derWrap(0x82, n.asBytes()).asSlice())
            }
            for ip in self.ipAddresses.iter() {
                names.extendFromSlice(derWrap(0x87, ipBytes(ip).asSlice()).asSlice())
            }
            out.extendFromSlice(extension(&OID_EXT_SAN, false, derSequence(names.asSlice()).asSlice()).asSlice())
        }
        // subjectKeyIdentifier: the first 20 bytes of SHA-256 of the key.
        let digest = Sha256.hash(spki)
        out.extendFromSlice(extension(&OID_EXT_SKID, false, derOctetString(&digest.asBytes()[0..20]).asSlice()).asSlice())
        out
    }
}

func rdn(oid: &[uint8], value: &string) -> Vec<uint8> {
    var atv: Vec<uint8> = Vec.new()
    atv.extendFromSlice(derOid(oid).asSlice())
    atv.extendFromSlice(derWrap(0x0c, value.asBytes()).asSlice())
    derWrap(0x31, derSequence(atv.asSlice()).asSlice())
}

func extension(oid: &[uint8], critical: bool, value: &[uint8]) -> Vec<uint8> {
    var body: Vec<uint8> = Vec.new()
    body.extendFromSlice(derOid(oid).asSlice())
    if critical {
        body.extendFromSlice(&[0x01, 0x01, 0xff])
    }
    body.extendFromSlice(derOctetString(value).asSlice())
    derSequence(body.asSlice())
}

func signatureAlgorithmDer(alg: SignatureAlgorithm) raises Error -> Vec<uint8> {
    let unsupported = Error.new(ErrorKind.UnsupportedAlgorithm, "x509: can't issue with this signature algorithm")
    var body: Vec<uint8> = Vec.new()
    match alg {
        SignatureAlgorithm.Ed25519 => body.extendFromSlice(derOid(&OID_ED25519_SIG).asSlice())
        SignatureAlgorithm.EcdsaP256Sha256 => body.extendFromSlice(derOid(&OID_ECDSA_SHA256).asSlice())
        SignatureAlgorithm.EcdsaP384Sha384 => body.extendFromSlice(derOid(&OID_ECDSA_SHA384).asSlice())
        SignatureAlgorithm.EcdsaP521Sha512 => body.extendFromSlice(derOid(&OID_ECDSA_SHA512).asSlice())
        SignatureAlgorithm.RsaPkcs1Sha256 => {
            body.extendFromSlice(derOid(&OID_SHA256_RSA).asSlice())
            body.extendFromSlice(derNull().asSlice())
        }
        SignatureAlgorithm.RsaPkcs1Sha384 => {
            body.extendFromSlice(derOid(&OID_SHA384_RSA).asSlice())
            body.extendFromSlice(derNull().asSlice())
        }
        SignatureAlgorithm.RsaPkcs1Sha512 => {
            body.extendFromSlice(derOid(&OID_SHA512_RSA).asSlice())
            body.extendFromSlice(derNull().asSlice())
        }
        _ => raise unsupported
    }
    derSequence(body.asSlice())
}

/// UTCTime through 2049, GeneralizedTime after, as RFC 5280 asks.
internal func encodeTime(t: int64) -> Vec<uint8> {
    let days = if t >= 0 { t / 86400 } else { (t - 86399) / 86400 }
    let secs = t - days * 86400
    let (y, m, d) = civilFromDays(days)
    let text = if y >= 1950 && y < 2050 {
        format("{:02}{:02}{:02}{:02}{:02}{:02}Z", y % 100, m, d, secs / 3600, (secs / 60) % 60, secs % 60)
    } else {
        format("{:04}{:02}{:02}{:02}{:02}{:02}Z", y, m, d, secs / 3600, (secs / 60) % 60, secs % 60)
    }
    let tag: uint8 = if y >= 1950 && y < 2050 { 0x17 } else { 0x18 }
    derWrap(tag, text.asBytes())
}

func nowSecs() -> int64 {
    time.Timestamp.now().asSecs()
}
