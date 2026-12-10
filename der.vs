// Minimal strict ASN.1 DER reader/writer and PEM codec (module-internal).
//
// Enough for PKCS #8 (`PRIVATE KEY`), SubjectPublicKeyInfo (`PUBLIC KEY`),
// legacy PKCS #1 (`RSA PRIVATE KEY`) and SEC 1 (`EC PRIVATE KEY`), and the
// certificates `crypto/x509` reads.

package crypto

import base64 from "encoding/base64"

// Standard algorithm OID value bytes (without 0x06 tag and length).
internal const OID_RSA_ENCRYPTION: [uint8; 9] = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01]
internal const OID_EC_PUBLIC_KEY: [uint8; 7] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]
internal const OID_CURVE_P256: [uint8; 8] = [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]
internal const OID_CURVE_P384: [uint8; 5] = [0x2b, 0x81, 0x04, 0x00, 0x22]
internal const OID_CURVE_P521: [uint8; 5] = [0x2b, 0x81, 0x04, 0x00, 0x23]
internal const OID_X25519: [uint8; 3] = [0x2b, 0x65, 0x6e]
internal const OID_ED25519: [uint8; 3] = [0x2b, 0x65, 0x70]

// ============================================================================
// DER writer
// ============================================================================

internal func derWriteLength(out: &mut Vec<uint8>, len: uint) {
    if len < 128 {
        out.push(len as uint8)
    } else if len < 256 {
        out.push(0x81)
        out.push(len as uint8)
    } else if len < 65536 {
        out.push(0x82)
        out.push((len >> 8) as uint8)
        out.push((len & 0xff) as uint8)
    } else {
        out.push(0x83)
        out.push((len >> 16) as uint8)
        out.push(((len >> 8) & 0xff) as uint8)
        out.push((len & 0xff) as uint8)
    }
}

internal func derWrap(tag: uint8, body: &[uint8]) -> Vec<uint8> {
    var out = Vec.withCapacity(body.len() + 5)
    out.push(tag)
    derWriteLength(&mut out, body.len())
    out.extendFromSlice(body)
    out
}

internal func derSequence(body: &[uint8]) -> Vec<uint8> {
    derWrap(0x30, body)
}

internal func derOctetString(bytes: &[uint8]) -> Vec<uint8> {
    derWrap(0x04, bytes)
}

internal func derBitString(bytes: &[uint8]) -> Vec<uint8> {
    var body = Vec.withCapacity(bytes.len() + 1)
    body.push(0x00)
    body.extendFromSlice(bytes)
    derWrap(0x03, body.asSlice())
}

internal func derOid(oid: &[uint8]) -> Vec<uint8> {
    derWrap(0x06, oid)
}

internal func derNull() -> Vec<uint8> {
    vec[0x05, 0x00]
}

internal func derIntU64(v: uint64) -> Vec<uint8> {
    var buf: [uint8; 8] = [0; 8]
    storeBe64(&mut buf, 0, v)
    derIntPositive(&buf)
}

internal func derIntPositive(bigEndian: &[uint8]) -> Vec<uint8> {
    var start: uint = 0
    while start + 1 < bigEndian.len() && bigEndian[start] == 0 {
        start += 1
    }
    let slice = &bigEndian[start..bigEndian.len()]
    let needPad = slice.len() == 0 || (slice[0] & 0x80) != 0
    var body = Vec.withCapacity(slice.len() + 1)
    if needPad {
        body.push(0x00)
    }
    body.extendFromSlice(slice)
    derWrap(0x02, body.asSlice())
}

// ============================================================================
// Strict DER reader
// ============================================================================

internal struct DerReader<a> {
    data: &a [uint8]
    pos: uint
}

internal func derErr() -> Error {
    Error.new(ErrorKind.InvalidEncoding, "crypto: invalid DER encoding")
}

implement<a> DerReader<a> {
    internal func new(data: &a [uint8]) -> DerReader<a> {
        DerReader { data, pos: 0 }
    }

    internal func isEmpty(&self) -> bool {
        self.pos >= self.data.len()
    }

    internal func peekTag(&self) -> Option<uint8> {
        if self.pos < self.data.len() {
            Some(self.data[self.pos])
        } else {
            None
        }
    }

    internal func readTlv(&mut self, expectedTag: uint8) -> Result<&a [uint8]> {
        if self.pos >= self.data.len() || self.data[self.pos] != expectedTag {
            return Err(derErr())
        }
        self.pos += 1
        if self.pos >= self.data.len() {
            return Err(derErr())
        }
        let first = self.data[self.pos]
        self.pos += 1
        var len: uint = 0
        if (first & 0x80) == 0 {
            len = first as uint
        } else {
            let n = (first & 0x7f) as uint
            if n == 0 || n > 3 || self.pos + n > self.data.len() {
                return Err(derErr())
            }
            var i: uint = 0
            while i < n {
                len = (len << 8) | (self.data[self.pos + i] as uint)
                i += 1
            }
            self.pos += n
            // Enforce minimal length encoding.
            if len < 128 || (n == 2 && len < 256) || (n == 3 && len < 65536) {
                return Err(derErr())
            }
        }
        if self.pos + len > self.data.len() {
            return Err(derErr())
        }
        let slice = &self.data[self.pos..self.pos + len]
        self.pos += len
        Ok(slice)
    }

    internal func readSequence(&mut self) -> Result<DerReader<a>> {
        let body = self.readTlv(0x30)?
        Ok(DerReader.new(body))
    }

    internal func readOctetString(&mut self) -> Result<&a [uint8]> {
        self.readTlv(0x04)
    }

    internal func readBitString(&mut self) -> Result<&a [uint8]> {
        let body = self.readTlv(0x03)?
        if body.len() == 0 || body[0] != 0x00 {
            return Err(derErr())
        }
        Ok(&body[1..body.len()])
    }

    internal func readOid(&mut self) -> Result<&a [uint8]> {
        self.readTlv(0x06)
    }

    internal func readNull(&mut self) -> Result<()> {
        let body = self.readTlv(0x05)?
        if body.len() != 0 {
            return Err(derErr())
        }
        Ok(())
    }

    /// Reads a non-negative DER INTEGER as stripped big-endian magnitude bytes.
    internal func readNonNegativeInt(&mut self) -> Result<&a [uint8]> {
        let raw = self.readTlv(0x02)?
        if raw.len() == 0 || (raw[0] & 0x80) != 0 {
            return Err(derErr())
        }
        if raw.len() > 1 && raw[0] == 0x00 && (raw[1] & 0x80) == 0 {
            return Err(derErr())
        }
        if raw.len() > 1 && raw[0] == 0x00 {
            Ok(&raw[1..raw.len()])
        } else {
            Ok(raw)
        }
    }

    internal func readSmallUint(&mut self) -> Result<uint64> {
        let bytes = self.readNonNegativeInt()?
        if bytes.len() > 8 {
            return Err(derErr())
        }
        var v: uint64 = 0
        var i: uint = 0
        while i < bytes.len() {
            v = (v << 8) | (bytes[i] as uint64)
            i += 1
        }
        Ok(v)
    }

    internal func expectEnd(&self) -> Result<()> {
        if self.pos != self.data.len() {
            Err(derErr())
        } else {
            Ok(())
        }
    }

    /// Reads the next element whatever its tag, returning the tag and body.
    internal func readAny(&mut self) -> Result<(uint8, &a [uint8])> {
        match self.peekTag() {
            Some(tag) => {
                let body = self.readTlv(tag)?
                Ok((tag, body))
            }
            None => Err(derErr())
        }
    }

    /// Reads an element with `expectedTag`, returning its whole encoding
    /// (tag and length included), as a signature covers.
    internal func readRawTlv(&mut self, expectedTag: uint8) -> Result<&a [uint8]> {
        let start = self.pos
        let _ = self.readTlv(expectedTag)?
        Ok(&self.data[start..self.pos])
    }

    /// Reads an element with `tag` if it's next, else `None`.
    internal func readOptional(&mut self, tag: uint8) -> Result<Option<&a [uint8]>> {
        if self.peekTag() == Some(tag) {
            Ok(Some(self.readTlv(tag)?))
        } else {
            Ok(None)
        }
    }

    /// Reads a DER BOOLEAN.
    internal func readBool(&mut self) -> Result<bool> {
        let body = self.readTlv(0x01)?
        if body.len() != 1 || (body[0] != 0 && body[0] != 0xff) {
            return Err(derErr())
        }
        Ok(body[0] == 0xff)
    }
}

// ============================================================================
// PEM encoding and decoding (RFC 7468)
// ============================================================================

internal func pemEncode(label: &string, der: &[uint8]) -> string {
    let b64 = base64.encode(der)
    let b64Bytes = b64.asBytes()
    var out = format("-----BEGIN {}-----\n", label)
    var i: uint = 0
    while i < b64Bytes.len() {
        let end = if i + 64 < b64Bytes.len() { i + 64 } else { b64Bytes.len() }
        let line = &b64.asStr()[i..end]
        out.pushStr(line)
        out.pushStr("\n")
        i = end
    }
    out.pushStr(format("-----END {}-----\n", label).asStr())
    out
}

/// Decodes the first PEM block in `text`, returning `(label, derBytes)`.
internal func pemDecode(text: &string) -> Result<(string, Vec<uint8>)> {
    let beginPrefix = "-----BEGIN "
    let endPrefix = "-----END "
    let suffix = "-----"

    let bytes = text.asBytes()
    var lineStart: uint = 0
    var foundLabel: Option<string> = None
    var bodyB64 = String.new()
    var finished = false

    while lineStart <= bytes.len() {
        var lineEnd = lineStart
        while lineEnd < bytes.len() && bytes[lineEnd] != 10 {
            lineEnd += 1
        }
        var trimEnd = lineEnd
        if trimEnd > lineStart && bytes[trimEnd - 1] == 13 {
            trimEnd -= 1
        }
        let line = &text[lineStart..trimEnd]
        lineStart = lineEnd + 1

        match &foundLabel {
            None => {
                if line.startsWith(beginPrefix) && line.endsWith(suffix)
                    && line.len() > beginPrefix.len() + suffix.len()
                {
                    let label = &line[beginPrefix.len()..line.len() - suffix.len()]
                    foundLabel = Some(label.toString())
                }
            }
            Some(label) => {
                let expectedEnd = format("{}{}{}", endPrefix, label, suffix)
                if line == expectedEnd.asStr() {
                    finished = true
                    break
                }
                // Strip spaces/tabs inside base64 lines.
                let lb = line.asBytes()
                var k: uint = 0
                while k < lb.len() {
                    let ch = lb[k]
                    if ch != 32 && ch != 9 {
                        bodyB64.push(ch as char)
                    }
                    k += 1
                }
            }
        }
    }

    if !finished {
        return Err(Error.new(ErrorKind.InvalidEncoding, "crypto: invalid PEM block"))
    }
    let label = foundLabel.unwrap()
    let der = match base64.decode(bodyB64.asStr()) {
        Ok(d) => d
        Err(_) => return Err(Error.new(ErrorKind.InvalidEncoding, "crypto: invalid PEM base64"))
    }
    Ok((label, der))
}

// ============================================================================
// PKCS #8 / SPKI / Legacy EC helpers shared by key packages
// ============================================================================

internal func encodePkcs8Simple(oid: &[uint8], innerOctets: &[uint8]) -> Vec<uint8> {
    var algBody = derOid(oid)
    let algId = derSequence(algBody.asSlice())
    var seqBody = derIntU64(0)
    seqBody.extendFromSlice(algId.asSlice())
    let wrappedInner = derOctetString(innerOctets)
    let privKeyOctets = derOctetString(wrappedInner.asSlice())
    seqBody.extendFromSlice(privKeyOctets.asSlice())
    derSequence(seqBody.asSlice())
}

internal func decodePkcs8Simple(der: &[uint8], expectedOid: &[uint8], expectedLen: uint) -> Result<Vec<uint8>> {
    var top = DerReader.new(der)
    var seq = top.readSequence()?
    top.expectEnd()?
    let version = seq.readSmallUint()?
    if version != 0 && version != 1 {
        return Err(derErr())
    }
    var alg = seq.readSequence()?
    let oid = alg.readOid()?
    if oid != expectedOid {
        return Err(Error.new(ErrorKind.InvalidKey, "crypto: PKCS#8 OID mismatch"))
    }
    alg.expectEnd()?
    let outerOctets = seq.readOctetString()?
    var inner = DerReader.new(outerOctets)
    let keyBytes = inner.readOctetString()?
    inner.expectEnd()?
    if keyBytes.len() != expectedLen {
        return Err(Error.new(ErrorKind.InvalidLength, "crypto: invalid key length in PKCS#8"))
    }
    Ok(sliceToVec(keyBytes))
}

internal func encodeSpkiSimple(oid: &[uint8], keyBytes: &[uint8]) -> Vec<uint8> {
    let algId = derSequence(derOid(oid).asSlice())
    var body = algId
    body.extendFromSlice(derBitString(keyBytes).asSlice())
    derSequence(body.asSlice())
}

internal func decodeSpkiSimple(der: &[uint8], expectedOid: &[uint8], expectedLen: uint) -> Result<Vec<uint8>> {
    var top = DerReader.new(der)
    var seq = top.readSequence()?
    top.expectEnd()?
    var alg = seq.readSequence()?
    let oid = alg.readOid()?
    if oid != expectedOid {
        return Err(Error.new(ErrorKind.InvalidKey, "crypto: SPKI OID mismatch"))
    }
    alg.expectEnd()?
    let bits = seq.readBitString()?
    seq.expectEnd()?
    if bits.len() != expectedLen {
        return Err(Error.new(ErrorKind.InvalidLength, "crypto: invalid key length in SPKI"))
    }
    Ok(sliceToVec(bits))
}

internal func derCurveOidForFieldSize(fieldSize: uint) -> Vec<uint8> {
    if fieldSize == 32 {
        derOid(&OID_CURVE_P256)
    } else if fieldSize == 48 {
        derOid(&OID_CURVE_P384)
    } else {
        derOid(&OID_CURVE_P521)
    }
}

internal func fieldSizeForCurveOid(oid: &[uint8]) -> Option<uint> {
    if constantTimeEquals(oid, &OID_CURVE_P256) {
        Some(32)
    } else if constantTimeEquals(oid, &OID_CURVE_P384) {
        Some(48)
    } else if constantTimeEquals(oid, &OID_CURVE_P521) {
        Some(66)
    } else {
        None
    }
}

/// Encodes an EC private key as PKCS #8 DER (RFC 5915 inside RFC 5958).
internal func encodeEcPkcs8(fieldSize: uint, scalar: &[uint8], pubUncompressed: &[uint8]) -> Vec<uint8> {
    var algBody = derOid(&OID_EC_PUBLIC_KEY)
    algBody.extendFromSlice(derCurveOidForFieldSize(fieldSize).asSlice())
    let algId = derSequence(algBody.asSlice())

    // Inner ECPrivateKey: SEQUENCE { version(1), privateKey OCTET STRING, [1] publicKey BIT STRING }
    var ecBody = derIntU64(1)
    ecBody.extendFromSlice(derOctetString(scalar).asSlice())
    let pubBits = derBitString(pubUncompressed)
    ecBody.extendFromSlice(derWrap(0xa1, pubBits.asSlice()).asSlice())
    let ecDer = derSequence(ecBody.asSlice())

    var pkcs8Body = derIntU64(0)
    pkcs8Body.extendFromSlice(algId.asSlice())
    pkcs8Body.extendFromSlice(derOctetString(ecDer.asSlice()).asSlice())
    derSequence(pkcs8Body.asSlice())
}

/// Parses an EC private key from either PKCS #8 DER or legacy SEC 1 (`EC PRIVATE KEY`) DER.
/// Returns `(fieldSize, paddedScalar)`.
internal func decodeEcPrivateDer(der: &[uint8], expectedFieldSize: Option<uint>) -> Result<(uint, Vec<uint8>)> {
    var top = DerReader.new(der)
    var seq = top.readSequence()?
    top.expectEnd()?
    let version = seq.readSmallUint()?

    if version == 0 {
        // PKCS #8 PrivateKeyInfo
        var alg = seq.readSequence()?
        let algOid = alg.readOid()?
        if !constantTimeEquals(algOid, &OID_EC_PUBLIC_KEY) {
            return Err(Error.new(ErrorKind.InvalidKey, "crypto: not an EC PKCS#8 key"))
        }
        let curveOid = alg.readOid()?
        alg.expectEnd()?
        let fs = match fieldSizeForCurveOid(curveOid) {
            Some(s) => s
            None => return Err(Error.new(ErrorKind.Unsupported, "crypto: unsupported EC curve OID"))
        }
        match expectedFieldSize {
            Some(exp) => {
                if fs != exp {
                    return Err(Error.new(ErrorKind.InvalidKey, "crypto: EC curve mismatch"))
                }
            }
            None => {}
        }
        let innerBytes = seq.readOctetString()?
        let scalar = parseSec1EcBody(innerBytes, fs)?
        Ok((fs, scalar))
    } else if version == 1 {
        // Legacy SEC 1 ECPrivateKey: SEQUENCE { version(1), privateKey OCTET STRING, [0] curve OID optional, [1] pubkey optional }
        let rawScalar = seq.readOctetString()?
        var detectedFs = expectedFieldSize
        match seq.peekTag() {
            Some(0xa0) => {
                let paramBytes = seq.readTlv(0xa0)?
                var pr = DerReader.new(paramBytes)
                let oid = pr.readOid()?
                pr.expectEnd()?
                let fs = match fieldSizeForCurveOid(oid) {
                    Some(s) => s
                    None => return Err(Error.new(ErrorKind.Unsupported, "crypto: unsupported EC curve OID"))
                }
                match expectedFieldSize {
                    Some(exp) => {
                        if fs != exp {
                            return Err(Error.new(ErrorKind.InvalidKey, "crypto: EC curve mismatch"))
                        }
                    }
                    None => {}
                }
                detectedFs = Some(fs)
            }
            _ => {}
        }
        let fs = match detectedFs {
            Some(s) => s
            None => return Err(Error.new(ErrorKind.InvalidEncoding, "crypto: EC private key missing curve OID"))
        }
        if rawScalar.len() == 0 || rawScalar.len() > fs {
            return Err(Error.new(ErrorKind.InvalidLength, "crypto: invalid EC private scalar length"))
        }
        var padded: Vec<uint8> = vec[0; fs]
        copyInto(&mut padded[fs - rawScalar.len()..fs], rawScalar)
        if !nistValidateScalar(fs, padded.asSlice()) {
            zeroize(padded.asMutSlice())
            return Err(Error.new(ErrorKind.InvalidKey, "crypto: EC private scalar out of range"))
        }
        Ok((fs, padded))
    } else {
        Err(derErr())
    }
}

func parseSec1EcBody(innerDer: &[uint8], fs: uint) -> Result<Vec<uint8>> {
    var top = DerReader.new(innerDer)
    var seq = top.readSequence()?
    top.expectEnd()?
    let v = seq.readSmallUint()?
    if v != 1 {
        return Err(derErr())
    }
    let rawScalar = seq.readOctetString()?
    if rawScalar.len() == 0 || rawScalar.len() > fs {
        return Err(Error.new(ErrorKind.InvalidLength, "crypto: invalid EC private scalar length"))
    }
    var padded: Vec<uint8> = vec[0; fs]
    copyInto(&mut padded[fs - rawScalar.len()..fs], rawScalar)
    if !nistValidateScalar(fs, padded.asSlice()) {
        zeroize(padded.asMutSlice())
        return Err(Error.new(ErrorKind.InvalidKey, "crypto: EC private scalar out of range"))
    }
    Ok(padded)
}

internal func decodeEcSpki(der: &[uint8], expectedFieldSize: uint) -> Result<Vec<uint8>> {
    var top = DerReader.new(der)
    var seq = top.readSequence()?
    top.expectEnd()?
    var alg = seq.readSequence()?
    let algOid = alg.readOid()?
    if !constantTimeEquals(algOid, &OID_EC_PUBLIC_KEY) {
        return Err(Error.new(ErrorKind.InvalidKey, "crypto: not an EC SPKI key"))
    }
    let curveOid = alg.readOid()?
    alg.expectEnd()?
    match fieldSizeForCurveOid(curveOid) {
        Some(fs) => {
            if fs != expectedFieldSize {
                return Err(Error.new(ErrorKind.InvalidKey, "crypto: EC curve mismatch"))
            }
        }
        None => return Err(Error.new(ErrorKind.Unsupported, "crypto: unsupported EC curve OID"))
    }
    let point = seq.readBitString()?
    seq.expectEnd()?
    if !nistValidatePoint(expectedFieldSize, point) {
        return Err(Error.new(ErrorKind.InvalidKey, "crypto: invalid EC public key point"))
    }
    Ok(sliceToVec(point))
}
