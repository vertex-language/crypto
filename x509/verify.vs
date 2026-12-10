// Chain verification (RFC 5280 path validation, the parts the web uses).

package x509

import { IpAddress } from "net"

/// What `verifyChain` checks besides signatures.
@derive(Clone)
public struct VerifyOptions {
    now: int64
    name: Option<string>
    purpose: Purpose
    maxDepth: uint
}

implement VerifyOptions {
    /// Checks validity at `now` (seconds since the Unix epoch), for any
    /// name and purpose, through at most 8 intermediates.
    public func new(now: int64) -> VerifyOptions {
        VerifyOptions { now, name: None, purpose: Purpose.Any, maxDepth: 8 }
    }

    /// Also checks that the leaf is for `name`, a DNS name or IP literal.
    public func withName(self, name: &string) -> VerifyOptions {
        var o = self
        o.name = Some(string.from(name))
        o
    }

    /// Also checks that the chain allows `purpose`.
    public func withPurpose(self, purpose: Purpose) -> VerifyOptions {
        var o = self
        o.purpose = purpose
        o
    }

    /// Changes how many intermediates a chain may have.
    public func withMaxDepth(self, depth: uint) -> VerifyOptions {
        var o = self
        o.maxDepth = depth
        o
    }
}

/// Builds and checks a chain from `leaf` through `intermediates` (in any
/// order, extras ignored) to one of `roots`. Returns the chain, leaf first
/// and root last.
///
/// Roots are trusted as given: their own signatures and dates aren't
/// checked, as with every TLS library. When several chains exist, the
/// first that checks out wins; when none does, the error is from the
/// chain that got furthest.
public func verifyChain(
    leaf: &Certificate,
    intermediates: &[Certificate],
    roots: &[Certificate],
    options: &VerifyOptions,
) -> Result<Vec<Certificate>> {
    checkLeaf(leaf, options)?
    var path: Vec<Certificate> = Vec.new()
    path.push(leaf.clone())
    // A leaf that is itself a trust anchor (a pinned self-signed
    // certificate) needs no chain.
    for r in roots.iter() {
        if r == leaf {
            return Ok(path)
        }
    }
    var best = Error.new(ErrorKind.UnknownIssuer, "x509: certificate signed by unknown authority")
    var bestDepth: uint = 0
    if extend(&mut path, intermediates, roots, options, &mut best, &mut bestDepth) {
        Ok(path)
    } else {
        Err(best)
    }
}

func checkLeaf(leaf: &Certificate, options: &VerifyOptions) -> Result<()> {
    checkCommon(leaf, options)?
    if let Some(name) = &options.name {
        if !leaf.matchesName(name.asStr()) {
            return Err(Error.new(ErrorKind.NameMismatch, "x509: certificate is not valid for the requested name"))
        }
    }
    if !allowsPurpose(leaf, options.purpose) {
        return Err(Error.new(ErrorKind.WrongUsage, "x509: certificate's extended key usage doesn't allow this use"))
    }
    Ok(())
}

func checkCommon(c: &Certificate, options: &VerifyOptions) -> Result<()> {
    if c.unknownCritical {
        return Err(Error.new(ErrorKind.UnsupportedExtension, "x509: unhandled critical extension"))
    }
    if options.now < c.notBefore {
        return Err(Error.new(ErrorKind.NotYetValid, "x509: certificate is not valid yet"))
    }
    if options.now > c.notAfter {
        return Err(Error.new(ErrorKind.Expired, "x509: certificate has expired"))
    }
    if c.publicKey.isNone() {
        return Err(Error.new(ErrorKind.UnsupportedAlgorithm, "x509: unsupported public key"))
    }
    Ok(())
}

func allowsPurpose(c: &Certificate, purpose: Purpose) -> bool {
    match &c.extKeyUsage {
        None => true
        Some(list) => {
            let want: &[uint8] = match purpose {
                Purpose.ServerAuth => &OID_EKU_SERVER_AUTH
                Purpose.ClientAuth => &OID_EKU_CLIENT_AUTH
                Purpose.Any => return true
            }
            for oid in list.iter() {
                if oidIs(oid.asSlice(), want) || oidIs(oid.asSlice(), &OID_EKU_ANY) {
                    return true
                }
            }
            false
        }
    }
}

/// Tries to finish the chain above `path`'s last certificate. On success
/// `path` holds the whole chain.
func extend(
    path: &mut Vec<Certificate>,
    intermediates: &[Certificate],
    roots: &[Certificate],
    options: &VerifyOptions,
    best: &mut Error,
    bestDepth: &mut uint,
) -> bool {
    let child = path[path.len() - 1].clone()
    // Roots first: the shortest chain wins.
    for r in roots.iter() {
        if r.subjectDer == child.issuerDer {
            match checkIssuer(&child, r, path, options, true) {
                Ok(()) => {
                    path.push(r.clone())
                    return true
                }
                Err(e) => note(best, bestDepth, path.len(), e)
            }
        }
    }
    if path.len() > options.maxDepth {
        return false
    }
    for c in intermediates.iter() {
        if c.subjectDer != child.issuerDer || contains(path, c) {
            continue
        }
        match checkIssuer(&child, c, path, options, false) {
            Ok(()) => {
                path.push(c.clone())
                if extend(path, intermediates, roots, options, best, bestDepth) {
                    return true
                }
                let _ = path.pop()
            }
            Err(e) => note(best, bestDepth, path.len(), e)
        }
    }
    false
}

func note(best: &mut Error, bestDepth: &mut uint, depth: uint, e: Error) {
    // A same-named certificate whose key didn't sign this one isn't its
    // issuer: report the issuer as unknown, as Go and browsers do.
    if e.kind() == ErrorKind.BadSignature {
        return
    }
    if depth >= *bestDepth {
        *best = e
        *bestDepth = depth
    }
}

func contains(path: &Vec<Certificate>, c: &Certificate) -> bool {
    for p in path.iter() {
        if p == c {
            return true
        }
    }
    false
}

/// Whether `issuer` may have issued `child`, and did.
func checkIssuer(child: &Certificate, issuer: &Certificate, path: &Vec<Certificate>, options: &VerifyOptions, isRoot: bool) -> Result<()> {
    if !isRoot {
        checkCommon(issuer, options)?
    }
    // Version 1 roots predate basic constraints; trust them as CAs.
    let mayIssue = issuer.isCa || (isRoot && issuer.version == 0)
    if !mayIssue {
        return Err(Error.new(ErrorKind.NotAuthorized, "x509: issuer is not a CA"))
    }
    if let Some(usage) = issuer.keyUsage {
        if usage & KU_KEY_CERT_SIGN == 0 {
            return Err(Error.new(ErrorKind.NotAuthorized, "x509: issuer's key usage doesn't allow signing certificates"))
        }
    }
    if let Some(limit) = issuer.pathLen {
        // Intermediates between this issuer and the leaf, not counting
        // self-issued ones.
        var below: uint = 0
        var i: uint = 1
        while i < path.len() {
            if !path[i].isSelfIssued() {
                below += 1
            }
            i += 1
        }
        if below > limit {
            return Err(Error.new(ErrorKind.NotAuthorized, "x509: issuer's path length constraint exceeded"))
        }
    }
    if !allowsPurpose(issuer, options.purpose) {
        return Err(Error.new(ErrorKind.WrongUsage, "x509: issuer's extended key usage doesn't allow this use"))
    }
    checkNameConstraints(issuer, &path[0])?
    match child.checkSignatureFrom(issuer) {
        Ok(()) => Ok(())
        Err(e) => Err(e)
    }
}

/// Applies `issuer`'s DNS and IP name constraints to the leaf's names.
func checkNameConstraints(issuer: &Certificate, leaf: &Certificate) -> Result<()> {
    if issuer.permitted.isEmpty() && issuer.excluded.isEmpty() {
        return Ok(())
    }
    let denied = Error.new(ErrorKind.NotAuthorized, "x509: a name constraint excludes the certificate's name")
    for name in leaf.dnsNames.iter() {
        if subtreesHaveDns(&issuer.excluded, name.asStr(), false) || !subtreesHaveDns(&issuer.permitted, name.asStr(), true) {
            return Err(denied)
        }
    }
    for ip in leaf.ipAddresses.iter() {
        if subtreesHaveIp(&issuer.excluded, ip, false) || !subtreesHaveIp(&issuer.permitted, ip, true) {
            return Err(denied)
        }
    }
    Ok(())
}

/// Whether a DNS subtree in `trees` covers `name`. With no DNS subtrees at
/// all, the answer is `ifNone` (permitted lists only constrain their own
/// name type).
func subtreesHaveDns(trees: &Vec<Subtree>, name: &string, ifNone: bool) -> bool {
    var any = false
    for t in trees.iter() {
        if let Subtree.Dns(base) = t {
            any = true
            if dnsWithin(name, base.asStr()) {
                return true
            }
        }
    }
    if any { false } else { ifNone }
}

func dnsWithin(name: &string, base: &string) -> bool {
    let b = if base.startsWith(".") { string.from(&base[1..base.len()]) } else { string.from(base) }
    if b.isEmpty() {
        return true
    }
    // A wildcard name is within the base when its suffix is.
    let n = if name.startsWith("*.") { string.from(&name[2..name.len()]) } else { string.from(name) }
    if n == b {
        return true
    }
    n.len() > b.len() && n.endsWith(b.asStr()) && n.asBytes()[n.len() - b.len() - 1] == 0x2e
}

func subtreesHaveIp(trees: &Vec<Subtree>, ip: &IpAddress, ifNone: bool) -> bool {
    let bytes = ipBytes(ip)
    var any = false
    for t in trees.iter() {
        if let Subtree.Ip { address, mask } = t {
            any = true
            if address.len() == bytes.len() {
                var ok = true
                var i: uint = 0
                while i < bytes.len() {
                    if bytes[i] & mask[i] != address[i] & mask[i] {
                        ok = false
                    }
                    i += 1
                }
                if ok {
                    return true
                }
            }
        }
    }
    if any { false } else { ifNone }
}
