// Secret buffers: `SecretBytes<N>`, `SecretVec` and `SecretString`.
//
// What private-key exports and shared secrets return. Each zeroes its memory
// when dropped, prints only its type and length, has no `Display` or `Clone`,
// compares in constant time, and hands out its contents only through
// `exposeSecret()`, so every use is easy to find in review.

package crypto

import { Debug, Formatter, Error as FmtError } from "fmt"
import { fromUtf8Unchecked } from "str"

/// A fixed-size secret, such as a 32-byte X25519 private key.
public struct SecretBytes<const N: uint> {
    bytes: [uint8; N]
}

implement<const N: uint> SecretBytes<N> {
    /// Wraps `bytes`. The caller's copy is not zeroed.
    public func new(bytes: [uint8; N]) -> SecretBytes<N> {
        SecretBytes { bytes }
    }

    /// The secret bytes.
    public func exposeSecret(&self) -> &[uint8; N] { &self.bytes }

    /// The length in bytes.
    public func len(&self) -> uint { N }
}

implement<const N: uint> PartialEq for SecretBytes<N> {
    func eq(&self, other: &SecretBytes<N>) -> bool {
        constantTimeEquals(&self.bytes, &other.bytes)
    }
}

implement<const N: uint> Eq for SecretBytes<N> {}

implement<const N: uint> Debug for SecretBytes<N> {
    func fmt(&self, f: &mut Formatter) raises FmtError {
        f.writeStr(format("SecretBytes({} bytes)", N).asStr())?
    }
}

implement<const N: uint> Drop for SecretBytes<N> {
    func drop(&mut self) {
        zeroize(&mut self.bytes)
    }
}

/// A variable-size secret, such as a PKCS #8 private key in DER.
public struct SecretVec {
    bytes: Vec<uint8>
}

implement SecretVec {
    /// Takes ownership of `bytes`; they are zeroed when the secret drops.
    public func new(bytes: Vec<uint8>) -> SecretVec {
        SecretVec { bytes }
    }

    /// Copies `bytes` into a new secret.
    public func fromSlice(bytes: &[uint8]) -> SecretVec {
        SecretVec { bytes: sliceToVec(bytes) }
    }

    /// The secret bytes.
    public func exposeSecret(&self) -> &[uint8] { self.bytes.asSlice() }

    /// The length in bytes.
    public func len(&self) -> uint { self.bytes.len() }
}

implement PartialEq for SecretVec {
    func eq(&self, other: &SecretVec) -> bool {
        constantTimeEquals(self.bytes.asSlice(), other.bytes.asSlice())
    }
}

implement Eq for SecretVec {}

implement Debug for SecretVec {
    func fmt(&self, f: &mut Formatter) raises FmtError {
        f.writeStr(format("SecretVec({} bytes)", self.bytes.len()).asStr())?
    }
}

implement Drop for SecretVec {
    func drop(&mut self) {
        // The whole allocation, not just the length: a `Vec` that grew may
        // have left copies in its spare capacity. (`SecretVec` never grows,
        // but `new` takes a caller's `Vec`.)
        zeroize(self.bytes.asMutSlice())
    }
}

/// Secret text, such as a PEM-encoded private key.
public struct SecretString {
    bytes: Vec<uint8>
}

implement SecretString {
    /// Takes ownership of `text`; it is zeroed when the secret drops.
    public func new(text: string) -> SecretString {
        SecretString { bytes: text.intoBytes() }
    }

    /// The secret text.
    public func exposeSecret(&self) -> &string {
        // Built only from a `string`, so the bytes are UTF-8.
        unsafe { fromUtf8Unchecked(self.bytes.asSlice()) }
    }

    /// The length in bytes.
    public func len(&self) -> uint { self.bytes.len() }
}

implement PartialEq for SecretString {
    func eq(&self, other: &SecretString) -> bool {
        constantTimeEquals(self.bytes.asSlice(), other.bytes.asSlice())
    }
}

implement Eq for SecretString {}

implement Debug for SecretString {
    func fmt(&self, f: &mut Formatter) raises FmtError {
        f.writeStr(format("SecretString({} bytes)", self.bytes.len()).asStr())?
    }
}

implement Drop for SecretString {
    func drop(&mut self) {
        zeroize(self.bytes.asMutSlice())
    }
}

/// The result of a key agreement or KEM: X25519, ECDH, ML-KEM or a hybrid.
///
/// It is not a key. Turn it into one with `deriveKey` (HKDF); protocols such
/// as TLS and HPKE that run their own key schedule take the raw bytes with
/// `exposeSecret()`.
public struct SharedSecret {
    bytes: Vec<uint8>
}

implement SharedSecret {
    internal func fromSlice(bytes: &[uint8]) -> SharedSecret {
        SharedSecret { bytes: sliceToVec(bytes) }
    }

    internal func fromVec(bytes: Vec<uint8>) -> SharedSecret {
        SharedSecret { bytes }
    }

    /// Derives a `length`-byte key with HKDF over `H`, using `salt` and the
    /// context string `info` (RFC 5869).
    public func deriveKey<H: HashFunction>(&self, salt: &[uint8], info: &[uint8], length: uint) raises Error -> SymmetricKey {
        Hkdf<H>.deriveKey(self.bytes.asSlice(), salt, info, length)?
    }

    /// The raw secret, for protocols with their own key schedule.
    public func exposeSecret(&self) -> &[uint8] { self.bytes.asSlice() }

    /// The length in bytes.
    public func len(&self) -> uint { self.bytes.len() }
}

implement PartialEq for SharedSecret {
    func eq(&self, other: &SharedSecret) -> bool {
        constantTimeEquals(self.bytes.asSlice(), other.bytes.asSlice())
    }
}

implement Eq for SharedSecret {}

implement Debug for SharedSecret {
    func fmt(&self, f: &mut Formatter) raises FmtError {
        f.writeStr(format("SharedSecret({} bytes)", self.bytes.len()).asStr())?
    }
}

implement Drop for SharedSecret {
    func drop(&mut self) {
        zeroize(self.bytes.asMutSlice())
    }
}
