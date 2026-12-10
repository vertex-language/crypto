// Key agreement: two X25519 keys reach the same secret, derive a session key
// from it, and the same with the post-quantum hybrid X25519MLKEM768.
//
//     vertex run ./examples/exchange
package main

import "crypto"
import { Sha256, X25519MlKem768 } from "crypto"
import x25519 from "crypto/x25519"
import hybrid from "crypto/hybrid"

func main() -> Result<(), crypto.Error> {
    let alice = x25519.PrivateKey.generate()
    let bob = x25519.PrivateKey.generate()
    let aliceSecret = alice.sharedSecret(&bob.publicKey())?
    let bobSecret = bob.sharedSecret(&alice.publicKey())?
    let aliceKey = aliceSecret.deriveKey<Sha256>(b"salt", b"session key", 32)?
    let bobKey = bobSecret.deriveKey<Sha256>(b"salt", b"session key", 32)?
    println("x25519: both sides derived the same key: {}", aliceKey == bobKey)

    let receiver = hybrid.PrivateKey<X25519MlKem768>.generate()
    let (senderSecret, ciphertext) = receiver.publicKey().encapsulate()
    let receiverSecret = receiver.decapsulate(ciphertext.asSlice())?
    println("x25519mlkem768: {} byte ciphertext, same secret: {}", ciphertext.len(), senderSecret == receiverSecret)
    Ok(())
}
