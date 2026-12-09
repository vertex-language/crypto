// Lowercase hex, for digests and tags (a private copy until std's
// `encoding/hex` lands).

package crypto

const HEX_DIGITS: &static [uint8] = b"0123456789abcdef"

internal func encodeHex(bytes: &[uint8]) -> string {
    var out = String.withCapacity(bytes.len() * 2)
    var i: uint = 0
    while i < bytes.len() {
        let b = bytes[i]
        out.push(HEX_DIGITS[(b >> 4) as uint] as char)
        out.push(HEX_DIGITS[(b & 15) as uint] as char)
        i += 1
    }
    out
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
