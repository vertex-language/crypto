// `crypto.Error`, `crypto.ErrorKind` and `crypto.Result`.

package crypto

import { Debug, Display, Formatter, Error as FmtError } from "fmt"
import { Error as CoreError } from "error"
import { Result as CoreResult } from "result"

/// What went wrong. Every error is one of these; messages are fixed text.
@derive(Clone, Copy, PartialEq, Eq, Debug)
public enum ErrorKind {
    /// A key is malformed, on the wrong curve, too small or of low order.
    InvalidKey
    /// A key, nonce, signature or output buffer has the wrong size.
    InvalidLength
    /// Bad DER, PEM or hex.
    InvalidEncoding
    /// A signature, MAC tag or AEAD tag didn't check out.
    VerificationFailed
    /// An algorithm or format this version can't handle.
    Unsupported
}

/// An error from a `crypto` operation.
///
/// The message is always a fixed string, never formatted from input, so an
/// error can't carry key bytes or plaintext.
@derive(Clone, Copy, PartialEq, Eq)
public struct Error {
    kind: ErrorKind
    message: &static string
}

/// `Result<T, crypto.Error>`.
public type Result<T> = CoreResult<T, Error>

implement Error {
    internal func new(kind: ErrorKind, message: &static string) -> Error {
        Error { kind, message }
    }

    internal func verificationFailed() -> Error {
        Error.new(ErrorKind.VerificationFailed, "crypto: verification failed")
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
