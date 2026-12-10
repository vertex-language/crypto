// Broken hashes, for old protocols only: `Sha1` and `Md5`.
//
// Both have practical collision attacks. Use them only where a protocol
// fixes them and collisions don't matter: the WebSocket handshake
// (`Sec-WebSocket-Accept` is SHA-1), TOTP and HOTP (HMAC-SHA1), Git object
// names, checksums of old downloads. For anything new use `crypto.Sha256`
// or `crypto.Sha3_256`.
//
// HMAC over either is still sound (`Hmac<Sha1>` for TOTP).

package insecure
