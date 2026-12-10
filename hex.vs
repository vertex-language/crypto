// Hex for digests and tags: std's encoder, and a decoder into a fixed
// buffer that reports crypto's error kinds.

package crypto

import hex from "encoding/hex"

internal func encodeHex(bytes: &[uint8]) -> string {
    hex.encode(bytes)
}

internal func hexValue(c: uint8) -> Option<uint8> {
    if c >= 48 && c <= 57 { return Some(c - 48) }        // 0-9
    if c >= 97 && c <= 102 { return Some(c - 87) }       // a-f
    if c >= 65 && c <= 70 { return Some(c - 55) }        // A-F
    None
}

/// Decodes hex into `out`, which must be exactly half as long as `text`.
internal func decodeHexInto(text: &string, out: &mut [uint8]) -> Result<()> {
    let bytes = text.asBytes()
    if bytes.len() != out.len() * 2 {
        return Err(Error.new(ErrorKind.InvalidLength, "crypto: hex has the wrong length"))
    }
    var i: uint = 0
    while i < out.len() {
        let high = hexValue(bytes[2 * i])
        let low = hexValue(bytes[2 * i + 1])
        match (high, low) {
            (Some(h), Some(l)) => { out[i] = (h << 4) | l }
            _ => return Err(Error.new(ErrorKind.InvalidEncoding, "crypto: invalid hex digit"))
        }
        i += 1
    }
    Ok(())
}
