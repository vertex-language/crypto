// Authenticated encryption: `sealBox` with a random nonce, then AES-256-GCM
// with associated data, and what happens when a byte is changed.
//
//     vertex run ./examples/seal
package main

import { Aes256Gcm, SymmetricKey, sealBox, unbox } from "crypto"
import "crypto"
import "random"

func main() -> Result<(), crypto.Error> {
    let key = SymmetricKey.generate(32)?

    let sealed = sealBox(&key, b"top secret payload")?
    let opened = unbox(&key, sealed.asSlice())?
    println("sealBox: {} bytes sealed, opened {:?}", sealed.len(), string.fromUtf8(opened.asSlice().toVec()).unwrap())

    let aead = Aes256Gcm.fromKey(&key)?
    var nonce: [uint8; 12] = [0; 12]
    random.fill(&mut nonce)
    var ciphertext = aead.seal(&nonce, b"secret message", b"header v1")
    let plain = aead.open(&nonce, ciphertext.asSlice(), b"header v1")?
    println("aes-256-gcm: opened {:?}", string.fromUtf8(plain.asSlice().toVec()).unwrap())

    // Any change to the ciphertext or the associated data fails to open.
    ciphertext[0] ^= 1
    match aead.open(&nonce, ciphertext.asSlice(), b"header v1") {
        Ok(_) => println("tampered ciphertext opened (unexpected)")
        Err(e) => println("tampered ciphertext: {e}")
    }
    Ok(())
}
