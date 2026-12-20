// HKDF (RFC 5869): extract-then-expand key derivation over HMAC.

package crypto

import { Debug, Formatter, Error as FmtError } from "fmt"

/// HKDF with the hash `H`. Holds the pseudorandom key.
///
/// ```vertex
/// // One call, what apps use:
/// let key = Hkdf<Sha256>.deriveKey(shared, salt, b"app v1 encryption", 32)?
///
/// // Two steps, what TLS 1.3's key schedule uses:
/// let hkdf = Hkdf<Sha256>.extract(salt, inputKey)
/// var trafficKey: [uint8; 16] = [0; 16]
/// hkdf.expand(info, &mut trafficKey)?
/// ```
///
/// Never feed HKDF a password: use `crypto/password`.
public struct Hkdf<H: HashFunction> {
    mac: Hmac<H>
}

implement<H: HashFunction> Hkdf<H> {
    /// HKDF-Extract: mixes `inputKey` (a shared secret, not a password) and
    /// an optional `salt` into a pseudorandom key.
    public func extract(salt: &[uint8], inputKey: &[uint8]) -> Hkdf<H> {
        let prk = Hmac<H>.sign(salt, inputKey)
        Hkdf { mac: Hmac<H>.new(prk.asBytes()) }
    }

    /// Starts from a pseudorandom key made earlier, as TLS 1.3 does when it
    /// chains secrets. It must be at least `H.OUTPUT_LENGTH` bytes.
    public func fromPseudorandomKey(prk: &[uint8]) raises Error -> Hkdf<H> {
        if prk.len() < H.OUTPUT_LENGTH {
            raise Error.new(ErrorKind.InvalidLength, "crypto: HKDF pseudorandom key is too short")
        }
        Hkdf { mac: Hmac<H>.new(prk) }
    }

    /// HKDF-Expand: fills `output` with key material bound to `info`.
    /// Fails only when `output` is longer than `255 * H.OUTPUT_LENGTH`.
    public func expand(&self, info: &[uint8], output: &mut [uint8]) raises Error {
        if output.len() > 255 * H.OUTPUT_LENGTH {
            raise Error.new(ErrorKind.InvalidLength, "crypto: HKDF output is too long")
        }
        var previous: [uint8; 64] = [0; 64]
        var previousLength: uint = 0
        var counter: uint8 = 1
        var position: uint = 0
        while position < output.len() {
            var mac = self.mac.clone()
            mac.update(&previous[0..previousLength])
            mac.update(info)
            let counterByte: [uint8; 1] = [counter]
            mac.update(&counterByte)
            let block = mac.finalize()
            let bytes = block.asBytes()
            var i: uint = 0
            while i < bytes.len() && position < output.len() {
                output[position] = bytes[i]
                previous[i] = bytes[i]
                position += 1
                i += 1
            }
            previousLength = bytes.len()
            counter = counter.wrappingAdd(1)
        }
        zeroize(&mut previous)
    }

    /// Extract and expand in one call, returning a `length`-byte key.
    public func deriveKey(inputKey: &[uint8], salt: &[uint8], info: &[uint8], length: uint) raises Error -> SymmetricKey {
        if length == 0 {
            raise Error.new(ErrorKind.InvalidLength, "crypto: empty key")
        }
        let hkdf = Hkdf<H>.extract(salt, inputKey)
        var bytes: Vec<uint8> = vec[0; length]
        hkdf.expand(info, bytes.asMutSlice())?
        SymmetricKey.fromBytes(SecretVec.new(bytes).exposeSecret())?
    }
}

implement<H: HashFunction> Clone for Hkdf<H> {
    func clone(&self) -> Hkdf<H> { Hkdf { mac: self.mac.clone() } }
}

implement<H: HashFunction> Debug for Hkdf<H> {
    func fmt(&self, f: &mut Formatter) raises FmtError { f.writeStr("Hkdf(..)")? }
}
