// `x509.Error`, `x509.ErrorKind` and `x509.Result`.

package x509

import { Debug, Display, Formatter, Error as FmtError } from "fmt"
import { Error as CoreError } from "error"
import { Result as CoreResult } from "result"
import crypto from "crypto"

/// Why a certificate couldn't be read or trusted.
@derive(Clone, Copy, PartialEq, Eq, Debug)
public enum ErrorKind {
    /// The DER or PEM is malformed.
    Malformed
    /// No chain leads to a trusted root.
    UnknownIssuer
    /// A certificate in the chain has expired.
    Expired
    /// A certificate in the chain isn't valid yet.
    NotYetValid
    /// The leaf certificate isn't for the name asked about.
    NameMismatch
    /// A signature in the chain doesn't check out.
    BadSignature
    /// An issuer isn't allowed to issue: not a CA, its path length or key
    /// usage forbids it, or a name constraint excludes the leaf.
    NotAuthorized
    /// The leaf's extended key usage doesn't allow the use asked about.
    WrongUsage
    /// A signature or key algorithm this version doesn't read (SHA-1 and
    /// RSA keys under 2048 bits included).
    UnsupportedAlgorithm
    /// A critical extension this version doesn't understand.
    UnsupportedExtension
}

/// An error from reading or verifying a certificate. Messages are fixed
/// text.
@derive(Clone, Copy, PartialEq, Eq)
public struct Error {
    kind: ErrorKind
    message: &static string
}

/// `Result` with `x509.Error`.
public type Result<T> = CoreResult<T, Error>

implement Error {
    internal func new(kind: ErrorKind, message: &static string) -> Error {
        Error { kind, message }
    }

    internal func malformed() -> Error {
        Error.new(ErrorKind.Malformed, "x509: malformed certificate")
    }

    public func kind(&self) -> ErrorKind { self.kind }
    public func message(&self) -> &static string { self.message }
}

implement Display for Error {
    func fmt(&self, f: &mut Formatter) raises FmtError {
        f.writeStr(self.message)?
    }
}

implement Debug for Error {
    func fmt(&self, f: &mut Formatter) raises FmtError {
        f.debugStruct("Error")
            .field("kind", &self.kind)
            .field("message", &self.message)
            .finish()?
    }
}

implement CoreError for Error {}

/// An error of `crypto`'s DER, PEM and key readers: the certificate is
/// malformed.
implement From<crypto.Error> for Error {
    func from(_: crypto.Error) -> Error { Error.malformed() }
}
