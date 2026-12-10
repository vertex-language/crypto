/// X.509 certificates (RFC 5280): reading them from DER and PEM, checking
/// one's signature against its issuer, verifying whole chains to a trusted
/// root, matching names, and issuing certificates (for tests and private
/// CAs).
///
/// ```vertex
/// import { Certificate, VerifyOptions, Purpose, verifyChain } from "crypto/x509"
///
/// let chain = Certificate.parsePem(pemText)?
/// let roots = Certificate.parsePem(rootsPem)?
/// let options = VerifyOptions.new(now).withName("example.com").withPurpose(Purpose.ServerAuth)
/// verifyChain(&chain[0], &chain[1..], roots.asSlice(), &options)?
/// ```
///
/// Names are compared as RFC 6125 asks: DNS and IP subject alternative
/// names only, with no fallback to the Common Name.
package x509

import { Debug, Formatter, Result as FmtResult } from "fmt"
import { IpAddress, Ipv4Address, Ipv6Address } from "net"
import { fromUtf8 } from "str"
import {
    AnyPublicKey, DerReader, SignatureAlgorithm, Sha256, Sha384, Sha512, HashFunction,
    Result as CryptoResult, encodeHex, pemDecode, pemEncode, sliceToVec,
} from "crypto"

// Signature algorithm OIDs (value bytes).
internal const OID_SHA256_RSA: [uint8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]
internal const OID_SHA384_RSA: [uint8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c]
internal const OID_SHA512_RSA: [uint8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d]
internal const OID_RSA_PSS: [uint8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0a]
internal const OID_MGF1: [uint8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x08]
internal const OID_ECDSA_SHA256: [uint8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]
internal const OID_ECDSA_SHA384: [uint8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]
internal const OID_ECDSA_SHA512: [uint8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04]
internal const OID_ED25519_SIG: [uint8; 3] = [0x2b, 0x65, 0x70]
internal const OID_SHA256: [uint8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01]
internal const OID_SHA384: [uint8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02]
internal const OID_SHA512: [uint8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03]

// Extension OIDs.
internal const OID_EXT_BASIC_CONSTRAINTS: [uint8; 3] = [0x55, 0x1d, 0x13]
internal const OID_EXT_KEY_USAGE: [uint8; 3] = [0x55, 0x1d, 0x0f]
internal const OID_EXT_EXT_KEY_USAGE: [uint8; 3] = [0x55, 0x1d, 0x25]
internal const OID_EXT_SAN: [uint8; 3] = [0x55, 0x1d, 0x11]
internal const OID_EXT_NAME_CONSTRAINTS: [uint8; 3] = [0x55, 0x1d, 0x1e]
internal const OID_EXT_SKID: [uint8; 3] = [0x55, 0x1d, 0x0e]
internal const OID_EXT_AKID: [uint8; 3] = [0x55, 0x1d, 0x23]
internal const OID_EXT_CERT_POLICIES: [uint8; 3] = [0x55, 0x1d, 0x20]
internal const OID_EKU_ANY: [uint8; 4] = [0x55, 0x1d, 0x25, 0x00]
internal const OID_EKU_SERVER_AUTH: [uint8; 8] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]
internal const OID_EKU_CLIENT_AUTH: [uint8; 8] = [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]

// Key usage bits, numbered as in RFC 5280 (bit 0 is digitalSignature).
internal const KU_DIGITAL_SIGNATURE: uint16 = 1
internal const KU_KEY_CERT_SIGN: uint16 = 1 << 5
internal const KU_CRL_SIGN: uint16 = 1 << 6

/// How a certificate signature was made. `Rsa…` and `Ecdsa…` name the hash
/// separately, since X.509 (unlike TLS 1.3) lets a CA pair any hash with
/// any curve.
@derive(Clone, Copy, PartialEq, Eq, Debug)
internal enum CertSigAlg {
    RsaPkcs1Sha256
    RsaPkcs1Sha384
    RsaPkcs1Sha512
    RsaPssSha256
    RsaPssSha384
    RsaPssSha512
    EcdsaSha256
    EcdsaSha384
    EcdsaSha512
    Ed25519
    Unsupported
}

/// One attribute of a distinguished name, such as `CN=example.com`.
@derive(Clone)
internal struct NameAttribute {
    label: string
    value: string
}

/// What a certificate may be used for, from its extended key usage.
@derive(Clone, Copy, PartialEq, Eq, Debug)
public enum Purpose {
    /// A TLS server (`id-kp-serverAuth`).
    ServerAuth
    /// A TLS client (`id-kp-clientAuth`).
    ClientAuth
    /// Any use: extended key usage isn't checked.
    Any
}

/// One DNS or IP name constraint from a CA.
@derive(Clone)
internal enum Subtree {
    Dns(string)
    Ip { address: Vec<uint8>; mask: Vec<uint8> }
    Other
}

/// An X.509 certificate.
///
/// Reading one checks its structure, but not its signature or dates: that's
/// `verifyChain`'s job. Two certificates are equal when their DER is.
@derive(Clone)
public struct Certificate {
    der: Vec<uint8>
    version: uint64
    tbs: Vec<uint8>
    serial: Vec<uint8>
    sigAlg: CertSigAlg
    signature: Vec<uint8>
    issuerDer: Vec<uint8>
    issuer: Vec<NameAttribute>
    subjectDer: Vec<uint8>
    subject: Vec<NameAttribute>
    notBefore: int64
    notAfter: int64
    spki: Vec<uint8>
    publicKey: Option<AnyPublicKey>
    isCa: bool
    pathLen: Option<uint>
    keyUsage: Option<uint16>
    extKeyUsage: Option<Vec<Vec<uint8>>>
    dnsNames: Vec<string>
    ipAddresses: Vec<IpAddress>
    permitted: Vec<Subtree>
    excluded: Vec<Subtree>
    unknownCritical: bool
}

implement Certificate {
    /// Reads a certificate from DER.
    public func fromDer(der: &[uint8]) -> Result<Certificate> {
        match parseCertificate(der) {
            Ok(c) => Ok(c)
            Err(e) => Err(e)
        }
    }

    /// Reads the first `CERTIFICATE` block of a PEM text.
    public func fromPem(pem: &string) -> Result<Certificate> {
        var all = Certificate.parsePem(pem)?
        if all.isEmpty() {
            return Err(Error.new(ErrorKind.Malformed, "x509: no CERTIFICATE block in PEM"))
        }
        Ok(all.remove(0))
    }

    /// Reads every `CERTIFICATE` block of a PEM text, in order, such as a
    /// chain file or a root bundle. Other blocks (keys, parameters) are
    /// skipped.
    public func parsePem(pem: &string) -> Result<Vec<Certificate>> {
        var out: Vec<Certificate> = Vec.new()
        for block in pemBlocks(pem) {
            match pemDecode(block.asStr()) {
                Ok((label, der)) => {
                    if label.asStr() == "CERTIFICATE" {
                        out.push(Certificate.fromDer(der.asSlice())?)
                    }
                }
                Err(_) => return Err(Error.new(ErrorKind.Malformed, "x509: malformed PEM block"))
            }
        }
        Ok(out)
    }

    /// Like `parsePem`, but skips certificates this version can't read
    /// (an RSA key under 2048 bits, an unknown algorithm), as an OS root
    /// bundle has some of.
    public func parsePemLenient(pem: &string) -> Vec<Certificate> {
        var out: Vec<Certificate> = Vec.new()
        for block in pemBlocks(pem) {
            if let Ok((label, der)) = pemDecode(block.asStr()) {
                if label.asStr() == "CERTIFICATE" {
                    if let Ok(c) = Certificate.fromDer(der.asSlice()) {
                        if c.publicKey.isSome() {
                            out.push(c)
                        }
                    }
                }
            }
        }
        out
    }

    /// The certificate's DER encoding.
    public func toDer(&self) -> &[uint8] { self.der.asSlice() }

    /// The certificate as a `CERTIFICATE` PEM block.
    public func toPem(&self) -> string { pemEncode("CERTIFICATE", self.der.asSlice()) }

    /// The subject as text, such as `CN=example.com, O=Example`.
    public func subject(&self) -> string { formatName(&self.subject) }

    /// The issuer as text.
    public func issuer(&self) -> string { formatName(&self.issuer) }

    /// The subject's Common Name, if it has one. Not used to match names.
    public func commonName(&self) -> Option<string> {
        for a in self.subject.iter() {
            if a.label.asStr() == "CN" {
                return Some(a.value.clone())
            }
        }
        None
    }

    /// The subject's DER encoding, as issuer names are compared.
    public func subjectDer(&self) -> &[uint8] { self.subjectDer.asSlice() }

    /// The issuer's DER encoding.
    public func issuerDer(&self) -> &[uint8] { self.issuerDer.asSlice() }

    /// The serial number's big-endian bytes.
    public func serialNumber(&self) -> &[uint8] { self.serial.asSlice() }

    /// Start of the validity period, in seconds since the Unix epoch.
    public func notBefore(&self) -> int64 { self.notBefore }

    /// End of the validity period, in seconds since the Unix epoch.
    public func notAfter(&self) -> int64 { self.notAfter }

    /// The DNS names in the subject alternative name extension.
    public func dnsNames(&self) -> &[string] { self.dnsNames.asSlice() }

    /// The IP addresses in the subject alternative name extension.
    public func ipAddresses(&self) -> &[IpAddress] { self.ipAddresses.asSlice() }

    /// Whether basic constraints mark this as a CA.
    public func isCa(&self) -> bool { self.isCa }

    /// Whether the subject and issuer are the same name.
    public func isSelfIssued(&self) -> bool { self.subjectDer == self.issuerDer }

    /// The SubjectPublicKeyInfo DER.
    public func publicKeyDer(&self) -> &[uint8] { self.spki.asSlice() }

    /// The public key, or `UnsupportedAlgorithm` for a key type or size
    /// this version doesn't read.
    public func publicKey(&self) -> Result<&AnyPublicKey> {
        match &self.publicKey {
            Some(k) => Ok(k)
            None => Err(Error.new(ErrorKind.UnsupportedAlgorithm, "x509: unsupported public key"))
        }
    }

    /// Checks that `issuer`'s key signed this certificate. Doesn't check
    /// that `issuer` may issue: `verifyChain` does.
    public func checkSignatureFrom(&self, issuer: &Certificate) -> Result<()> {
        let key = issuer.publicKey()?
        checkSignature(key, self.sigAlg, self.tbs.asSlice(), self.signature.asSlice())
    }

    /// Whether the certificate is for `name`: a DNS name (with `*.`
    /// wildcards in the certificate matching one label) or an IP address
    /// literal, checked against the subject alternative names only.
    public func matchesName(&self, name: &string) -> bool {
        match name.parse<IpAddress>() {
            Ok(ip) => {
                for a in self.ipAddresses.iter() {
                    if *a == ip {
                        return true
                    }
                }
                false
            }
            Err(_) => {
                let wanted = trimDot(name).toAsciiLowercase()
                for pattern in self.dnsNames.iter() {
                    if dnsMatches(pattern.asStr(), wanted.asStr()) {
                        return true
                    }
                }
                false
            }
        }
    }
}

implement PartialEq for Certificate {
    func eq(&self, other: &Certificate) -> bool { self.der == other.der }
}

implement Eq for Certificate {}

implement Debug for Certificate {
    func fmt(&self, f: &mut Formatter) -> FmtResult {
        f.writeStr(format("Certificate({})", self.subject()).asStr())
    }
}

// ============================================================================
// Parsing
// ============================================================================

func malformed() -> Error { Error.malformed() }

internal func oidIs(oid: &[uint8], want: &[uint8]) -> bool {
    if oid.len() != want.len() {
        return false
    }
    var i: uint = 0
    while i < oid.len() {
        if oid[i] != want[i] {
            return false
        }
        i += 1
    }
    true
}

func lift<T>(r: CryptoResult<T>) -> Result<T> {
    match r {
        Ok(v) => Ok(v)
        Err(_) => Err(malformed())
    }
}

func parseCertificate(der: &[uint8]) -> Result<Certificate> {
    var top = DerReader.new(der)
    var cert = lift(top.readSequence())?
    lift(top.expectEnd())?
    let tbs = lift(cert.readRawTlv(0x30))?
    var sigAlgSeq = lift(cert.readSequence())?
    let sigAlg = parseSigAlg(&mut sigAlgSeq)?
    let signature = lift(cert.readBitString())?
    lift(cert.expectEnd())?

    var outer = DerReader.new(tbs)
    var t = lift(outer.readSequence())?
    // [0] EXPLICIT version; only v3 certificates have extensions, and v1
    // roots are still around.
    var version: uint64 = 0
    if let Some(v) = lift(t.readOptional(0xa0))? {
        var vr = DerReader.new(v)
        version = lift(vr.readSmallUint())?
    }
    if version > 2 {
        return Err(malformed())
    }
    let serial = lift(t.readTlv(0x02))?
    if serial.len() == 0 || serial.len() > 21 {
        return Err(malformed())
    }
    var innerAlg = lift(t.readSequence())?
    let innerSigAlg = parseSigAlg(&mut innerAlg)?
    if innerSigAlg != sigAlg {
        return Err(Error.new(ErrorKind.Malformed, "x509: signature algorithms disagree"))
    }
    let issuerDer = lift(t.readRawTlv(0x30))?
    let issuer = parseName(issuerDer)?
    var validity = lift(t.readSequence())?
    let notBefore = parseTime(&mut validity)?
    let notAfter = parseTime(&mut validity)?
    lift(validity.expectEnd())?
    let subjectDer = lift(t.readRawTlv(0x30))?
    let subject = parseName(subjectDer)?
    let spki = lift(t.readRawTlv(0x30))?
    let publicKey = match AnyPublicKey.fromSpkiDer(spki) {
        Ok(k) => Some(k)
        Err(_) => None
    }

    var c = Certificate {
        der: sliceToVec(der),
        version,
        tbs: sliceToVec(tbs),
        serial: sliceToVec(serial),
        sigAlg,
        signature: sliceToVec(signature),
        issuerDer: sliceToVec(issuerDer),
        issuer,
        subjectDer: sliceToVec(subjectDer),
        subject,
        notBefore,
        notAfter,
        spki: sliceToVec(spki),
        publicKey,
        isCa: false,
        pathLen: None,
        keyUsage: None,
        extKeyUsage: None,
        dnsNames: Vec.new(),
        ipAddresses: Vec.new(),
        permitted: Vec.new(),
        excluded: Vec.new(),
        unknownCritical: false,
    }

    // issuerUniqueID [1] and subjectUniqueID [2] are obsolete; skip them.
    let _ = lift(t.readOptional(0x81))?
    let _ = lift(t.readOptional(0x82))?
    if let Some(exts) = lift(t.readOptional(0xa3))? {
        if version != 2 {
            return Err(malformed())
        }
        parseExtensions(&mut c, exts)?
    }
    lift(t.expectEnd())?
    Ok(c)
}

func parseSigAlg(seq: &mut DerReader) -> Result<CertSigAlg> {
    let oid = lift(seq.readOid())?
    let alg = if oidIs(oid, &OID_SHA256_RSA) {
        CertSigAlg.RsaPkcs1Sha256
    } else if oidIs(oid, &OID_SHA384_RSA) {
        CertSigAlg.RsaPkcs1Sha384
    } else if oidIs(oid, &OID_SHA512_RSA) {
        CertSigAlg.RsaPkcs1Sha512
    } else if oidIs(oid, &OID_ECDSA_SHA256) {
        CertSigAlg.EcdsaSha256
    } else if oidIs(oid, &OID_ECDSA_SHA384) {
        CertSigAlg.EcdsaSha384
    } else if oidIs(oid, &OID_ECDSA_SHA512) {
        CertSigAlg.EcdsaSha512
    } else if oidIs(oid, &OID_ED25519_SIG) {
        CertSigAlg.Ed25519
    } else if oidIs(oid, &OID_RSA_PSS) {
        return parsePssParams(seq)
    } else {
        CertSigAlg.Unsupported
    }
    // The parameters: NULL or absent for RSA, absent for ECDSA and
    // Ed25519. Anything else is left unread on purpose for unknown
    // algorithms, and an error for known ones.
    match alg {
        CertSigAlg.Unsupported => {
            while !seq.isEmpty() {
                let _ = lift(seq.readAny())?
            }
        }
        CertSigAlg.RsaPkcs1Sha256 | CertSigAlg.RsaPkcs1Sha384 | CertSigAlg.RsaPkcs1Sha512 => {
            if !seq.isEmpty() {
                lift(seq.readNull())?
            }
        }
        _ => {}
    }
    lift(seq.expectEnd())?
    Ok(alg)
}

/// RSASSA-PSS-params: the hash, MGF1 with the same hash, and a salt as
/// long as the hash, which is all TLS and the web use.
func parsePssParams(seq: &mut DerReader) -> Result<CertSigAlg> {
    var params = lift(seq.readSequence())?
    lift(seq.expectEnd())?
    let hashOid = match lift(params.readOptional(0xa0))? {
        Some(body) => {
            var r = DerReader.new(body)
            var alg = lift(r.readSequence())?
            sliceToVec(lift(alg.readOid())?)
        }
        None => return Ok(CertSigAlg.Unsupported)
    }
    let mgf = match lift(params.readOptional(0xa1))? {
        Some(body) => sliceToVec(body)
        None => return Ok(CertSigAlg.Unsupported)
    }
    let salt = match lift(params.readOptional(0xa2))? {
        Some(body) => {
            var r = DerReader.new(body)
            lift(r.readSmallUint())?
        }
        None => 20
    }
    var mr = DerReader.new(mgf.asSlice())
    var mgfSeq = lift(mr.readSequence())?
    if !oidIs(lift(mgfSeq.readOid())?, &OID_MGF1) {
        return Ok(CertSigAlg.Unsupported)
    }
    var mgfHash = lift(mgfSeq.readSequence())?
    if !oidIs(lift(mgfHash.readOid())?, hashOid.asSlice()) {
        return Ok(CertSigAlg.Unsupported)
    }
    if oidIs(hashOid.asSlice(), &OID_SHA256) && salt == 32 {
        Ok(CertSigAlg.RsaPssSha256)
    } else if oidIs(hashOid.asSlice(), &OID_SHA384) && salt == 48 {
        Ok(CertSigAlg.RsaPssSha384)
    } else if oidIs(hashOid.asSlice(), &OID_SHA512) && salt == 64 {
        Ok(CertSigAlg.RsaPssSha512)
    } else {
        Ok(CertSigAlg.Unsupported)
    }
}

internal func checkSignature(key: &AnyPublicKey, alg: CertSigAlg, tbs: &[uint8], signature: &[uint8]) -> Result<()> {
    let bad = Error.new(ErrorKind.BadSignature, "x509: certificate signature doesn't verify")
    let ok = match alg {
        CertSigAlg.RsaPkcs1Sha256 => key.verify(SignatureAlgorithm.RsaPkcs1Sha256, tbs, signature).isOk()
        CertSigAlg.RsaPkcs1Sha384 => key.verify(SignatureAlgorithm.RsaPkcs1Sha384, tbs, signature).isOk()
        CertSigAlg.RsaPkcs1Sha512 => key.verify(SignatureAlgorithm.RsaPkcs1Sha512, tbs, signature).isOk()
        CertSigAlg.RsaPssSha256 => key.verify(SignatureAlgorithm.RsaPssSha256, tbs, signature).isOk()
        CertSigAlg.RsaPssSha384 => key.verify(SignatureAlgorithm.RsaPssSha384, tbs, signature).isOk()
        CertSigAlg.RsaPssSha512 => key.verify(SignatureAlgorithm.RsaPssSha512, tbs, signature).isOk()
        CertSigAlg.EcdsaSha256 => key.verifyEcdsaDigest(Sha256.hash(tbs).asBytes(), signature)
        CertSigAlg.EcdsaSha384 => key.verifyEcdsaDigest(Sha384.hash(tbs).asBytes(), signature)
        CertSigAlg.EcdsaSha512 => key.verifyEcdsaDigest(Sha512.hash(tbs).asBytes(), signature)
        CertSigAlg.Ed25519 => key.verify(SignatureAlgorithm.Ed25519, tbs, signature).isOk()
        CertSigAlg.Unsupported => {
            return Err(Error.new(ErrorKind.UnsupportedAlgorithm, "x509: unsupported signature algorithm"))
        }
    }
    if ok { Ok(()) } else { Err(bad) }
}

func parseExtensions(c: &mut Certificate, body: &[uint8]) -> Result<()> {
    var outer = DerReader.new(body)
    var list = lift(outer.readSequence())?
    lift(outer.expectEnd())?
    while !list.isEmpty() {
        var ext = lift(list.readSequence())?
        let oid = lift(ext.readOid())?
        let critical = if ext.peekTag() == Some(0x01) { lift(ext.readBool())? } else { false }
        let value = lift(ext.readOctetString())?
        lift(ext.expectEnd())?
        if oidIs(oid, &OID_EXT_BASIC_CONSTRAINTS) {
            var r = DerReader.new(value)
            var seq = lift(r.readSequence())?
            if seq.peekTag() == Some(0x01) {
                c.isCa = lift(seq.readBool())?
            }
            if seq.peekTag() == Some(0x02) {
                c.pathLen = Some(lift(seq.readSmallUint())? as uint)
            }
            lift(seq.expectEnd())?
        } else if oidIs(oid, &OID_EXT_KEY_USAGE) {
            var r = DerReader.new(value)
            let bits = lift(r.readTlv(0x03))?
            if bits.len() < 2 {
                return Err(malformed())
            }
            var usage: uint16 = 0
            var i: uint = 0
            while i < 16 && i / 8 + 1 < bits.len() {
                if (bits[1 + i / 8] >> (7 - (i % 8) as uint8)) & 1 == 1 {
                    usage |= 1 << (i as uint16)
                }
                i += 1
            }
            c.keyUsage = Some(usage)
        } else if oidIs(oid, &OID_EXT_EXT_KEY_USAGE) {
            var r = DerReader.new(value)
            var seq = lift(r.readSequence())?
            var purposes: Vec<Vec<uint8>> = Vec.new()
            while !seq.isEmpty() {
                purposes.push(sliceToVec(lift(seq.readOid())?))
            }
            c.extKeyUsage = Some(purposes)
        } else if oidIs(oid, &OID_EXT_SAN) {
            var r = DerReader.new(value)
            var seq = lift(r.readSequence())?
            while !seq.isEmpty() {
                let (tag, name) = lift(seq.readAny())?
                if tag == 0x82 {
                    match fromUtf8(name) {
                        Ok(s) => c.dnsNames.push(s.toAsciiLowercase())
                        Err(_) => return Err(malformed())
                    }
                } else if tag == 0x87 {
                    match ipFromBytes(name) {
                        Some(ip) => c.ipAddresses.push(ip)
                        None => return Err(malformed())
                    }
                }
            }
        } else if oidIs(oid, &OID_EXT_NAME_CONSTRAINTS) {
            var r = DerReader.new(value)
            var seq = lift(r.readSequence())?
            if let Some(p) = lift(seq.readOptional(0xa0))? {
                c.permitted = parseSubtrees(p)?
            }
            if let Some(x) = lift(seq.readOptional(0xa1))? {
                c.excluded = parseSubtrees(x)?
            }
        } else if oidIs(oid, &OID_EXT_SKID) || oidIs(oid, &OID_EXT_AKID) || oidIs(oid, &OID_EXT_CERT_POLICIES) {
            // Read for chain building by name; policies aren't enforced.
        } else if critical {
            c.unknownCritical = true
        }
    }
    Ok(())
}

func parseSubtrees(body: &[uint8]) -> Result<Vec<Subtree>> {
    var r = DerReader.new(body)
    var out: Vec<Subtree> = Vec.new()
    while !r.isEmpty() {
        var subtree = lift(r.readSequence())?
        let (tag, base) = lift(subtree.readAny())?
        if tag == 0x82 {
            match fromUtf8(base) {
                Ok(s) => out.push(Subtree.Dns(s.toAsciiLowercase()))
                Err(_) => return Err(malformed())
            }
        } else if tag == 0x87 && (base.len() == 8 || base.len() == 32) {
            let half = base.len() / 2
            out.push(Subtree.Ip { address: sliceToVec(&base[0..half]), mask: sliceToVec(&base[half..base.len()]) })
        } else {
            out.push(Subtree.Other)
        }
    }
    Ok(out)
}

internal func ipFromBytes(b: &[uint8]) -> Option<IpAddress> {
    if b.len() == 4 {
        Some(IpAddress.V4(Ipv4Address.new(b[0], b[1], b[2], b[3])))
    } else if b.len() == 16 {
        var o: [uint8; 16] = [0; 16]
        var i: uint = 0
        while i < 16 {
            o[i] = b[i]
            i += 1
        }
        Some(IpAddress.V6(Ipv6Address.from(o)))
    } else {
        None
    }
}

internal func ipBytes(ip: &IpAddress) -> Vec<uint8> {
    match ip {
        IpAddress.V4(v4) => sliceToVec(&v4.octets())
        IpAddress.V6(v6) => sliceToVec(&v6.octets())
    }
}

// ============================================================================
// Names
// ============================================================================

func attributeLabel(oid: &[uint8]) -> string {
    if oid.len() == 3 && oid[0] == 0x55 && oid[1] == 0x04 {
        let label = match oid[2] {
            0x03 => "CN"
            0x05 => "serialNumber"
            0x06 => "C"
            0x07 => "L"
            0x08 => "ST"
            0x09 => "street"
            0x0a => "O"
            0x0b => "OU"
            _ => ""
        }
        if label != "" {
            return label.toString()
        }
    }
    if oidIs(oid, &[0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19]) {
        return "DC".toString()
    }
    if oidIs(oid, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01]) {
        return "emailAddress".toString()
    }
    format("OID.{}", encodeHex(oid))
}

func parseName(der: &[uint8]) -> Result<Vec<NameAttribute>> {
    var top = DerReader.new(der)
    var rdns = lift(top.readSequence())?
    var out: Vec<NameAttribute> = Vec.new()
    while !rdns.isEmpty() {
        var set = DerReader.new(lift(rdns.readTlv(0x31))?)
        while !set.isEmpty() {
            var atv = lift(set.readSequence())?
            let oid = lift(atv.readOid())?
            let (tag, raw) = lift(atv.readAny())?
            let value = decodeDirectoryString(tag, raw)?
            out.push(NameAttribute { label: attributeLabel(oid), value })
        }
    }
    Ok(out)
}

func decodeDirectoryString(tag: uint8, raw: &[uint8]) -> Result<string> {
    match tag {
        // UTF8String, PrintableString, TeletexString (read as Latin-1-ish
        // bytes), IA5String, VisibleString
        0x0c | 0x13 | 0x16 | 0x1a => match fromUtf8(raw) {
            Ok(s) => Ok(s.toString())
            Err(_) => Err(malformed())
        }
        0x14 => Ok(string.fromUtf8Lossy(raw).intoOwned())
        // BMPString: UTF-16BE
        0x1e => {
            if raw.len() % 2 != 0 {
                return Err(malformed())
            }
            var units: Vec<uint16> = Vec.new()
            var i: uint = 0
            while i < raw.len() {
                units.push(((raw[i] as uint16) << 8) | (raw[i + 1] as uint16))
                i += 2
            }
            Ok(string.fromUtf16Lossy(units.asSlice()))
        }
        _ => Ok(format("#{}", encodeHex(raw)))
    }
}

func formatName(attrs: &Vec<NameAttribute>) -> string {
    var out = string.new()
    for a in attrs.iter() {
        if !out.isEmpty() {
            out.pushStr(", ")
        }
        out.pushStr(a.label.asStr())
        out.push('=')
        out.pushStr(a.value.asStr())
    }
    out
}

// ============================================================================
// Times
// ============================================================================

func parseTime(r: &mut DerReader) -> Result<int64> {
    let (tag, raw) = lift(r.readAny())?
    let text = match fromUtf8(raw) {
        Ok(s) => s
        Err(_) => return Err(malformed())
    }
    let b = text.asBytes()
    // UTCTime YYMMDDHHMMSSZ, GeneralizedTime YYYYMMDDHHMMSSZ: always UTC
    // and with seconds, as RFC 5280 requires.
    let (year, rest) = if tag == 0x17 && b.len() == 13 {
        let yy = digits(b, 0, 2)?
        (if yy < 50 { 2000 + yy } else { 1900 + yy }, 2)
    } else if tag == 0x18 && b.len() == 15 {
        (digits(b, 0, 4)?, 4)
    } else {
        return Err(malformed())
    }
    if b[b.len() - 1] != 0x5a {
        return Err(malformed())
    }
    let month = digits(b, rest, 2)?
    let day = digits(b, rest + 2, 2)?
    let hour = digits(b, rest + 4, 2)?
    let minute = digits(b, rest + 6, 2)?
    let second = digits(b, rest + 8, 2)?
    if month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 60 {
        return Err(malformed())
    }
    Ok(daysFromCivil(year, month, day) * 86400 + hour * 3600 + minute * 60 + second)
}

func digits(b: &[uint8], at: uint, n: uint) -> Result<int64> {
    var v: int64 = 0
    var i: uint = 0
    while i < n {
        let c = b[at + i]
        if c < 0x30 || c > 0x39 {
            return Err(malformed())
        }
        v = v * 10 + ((c - 0x30) as int64)
        i += 1
    }
    Ok(v)
}

/// Days from 1970-01-01 to the given date (proleptic Gregorian).
internal func daysFromCivil(year: int64, month: int64, day: int64) -> int64 {
    let y = if month <= 2 { year - 1 } else { year }
    let era = (if y >= 0 { y } else { y - 399 }) / 400
    let yoe = y - era * 400
    let mp = (month + 9) % 12
    let doy = (153 * mp + 2) / 5 + day - 1
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy
    era * 146097 + doe - 719468
}

/// The date for days since 1970-01-01: (year, month, day).
internal func civilFromDays(z0: int64) -> (int64, int64, int64) {
    let z = z0 + 719468
    let era = (if z >= 0 { z } else { z - 146096 }) / 146097
    let doe = z - era * 146097
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365
    let y = yoe + era * 400
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
    let mp = (5 * doy + 2) / 153
    let d = doy - (153 * mp + 2) / 5 + 1
    let m = if mp < 10 { mp + 3 } else { mp - 9 }
    (if m <= 2 { y + 1 } else { y }, m, d)
}

// ============================================================================
// DNS names
// ============================================================================

func trimDot(name: &string) -> string {
    if name.endsWith(".") {
        string.from(&name[0..name.len() - 1])
    } else {
        string.from(name)
    }
}

/// RFC 6125 matching: case-insensitive, and a wildcard only as the whole
/// leftmost label of a pattern with at least two more labels, matching
/// exactly one label.
internal func dnsMatches(pattern: &string, name: &string) -> bool {
    let p = trimDot(&pattern.toString()).toAsciiLowercase()
    if p.startsWith("*.") {
        let suffix = &p[1..p.len()]
        if suffix.split(".").count() < 3 {
            return false
        }
        match name.find(".") {
            Some(dot) => dot > 0 && name[dot..name.len()] == *suffix
            None => false
        }
    } else {
        p.asStr() == name
    }
}

/// Splits PEM text into one string per `-----BEGIN` block.
internal func pemBlocks(text: &string) -> Vec<string> {
    var out: Vec<string> = Vec.new()
    var rest: &string = text
    loop {
        match rest.find("-----BEGIN ") {
            Some(start) => {
                let from = &rest[start..rest.len()]
                match from.find("-----END ") {
                    Some(endAt) => {
                        let afterEnd = &from[endAt..from.len()]
                        // The END line runs to its closing dashes.
                        let close = match afterEnd[9..afterEnd.len()].find("-----") {
                            Some(i) => endAt + 9 + i + 5
                            None => from.len()
                        }
                        out.push(string.from(&from[0..close]))
                        rest = &from[close..from.len()]
                    }
                    None => return out
                }
            }
            None => return out
        }
    }
}
