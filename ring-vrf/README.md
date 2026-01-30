# Ring-VRF

Claude put together this Ring-VRF example. This is a demo of Verifiable Random Functions.

The actual crates used are a bit tenuous as they aren't properly published etc, and so if this example stops working in the future I wouldn't be surprised, though I've tried to avoid this.

There are two demos here; `thin_vrf_example` looks at the VRF side of things but not the "ring" side. `ring_vrf_example` looks also at the "ring" side of things.

## "Thin" VRF

This is about producing pseudorandom output given some input that can later be verified to have been produced from that input.

The idea here is that you can do the following:

1. Create a keypair for myself.
2. Create a message consisting of some arbitrary input and a "domain".
   - The domain might be the app you're working in for instance. It means that an identical message in two different domains leads to different output.
   - The domain is essentially just appended to the message bytes with relevant separators.
3. This message + secret part of the keypair can be converted to a pseudorandom output number (via an "input-output" type).
   - This number is always the same each time you use the same message + key.
   - This number can't be predicted by others.
   - This is our "random function" bit of VRF; we turned some message + keypair into a random output.
4. We can also sign this "input-output" type given a "transcript" (like domain; just some arbitrary context) to produce a signature. Somebody else can take the public key + input + signature + transcript and verify that it produces the same pseudorandom value. This is the "Verifiable" part of VRF.

TL;DR: Somebody can produce a pseudorandom output and signature given some input. Somebody else can then verify that this random output did indeed come from the given input and public key. "domain" and "transcript" valeus are added in the process to give context; changing either changes the output/signature, preventing replay attacks for instance.

## Ring VRF

The idea here is similar to the above; somebody can produce verifiable randomness given some input. Now though, we do not know exactly which user created the input; only that some user in a set ("ring") produced it.

1. Create a keypair for myself.
2. Create a "ring" or array of public keys of which my public key is added (at an index known only to me).
3. Create a KZG (Kate-Zaverucha-Goldberg) setup. This is some tool that allows proving things about this ring.
   - In production, this needs initialising from a secret value that is discarded afterwards. Things like "Ethereum's KZG Ceremony" aggregate a load of secret keys to build the KZG, and as long as at least one of those is properly discarded then we are safe.
4. From this KZG, we create:
   - A "prover", which can be created with the ring, and index of our key in the ring, and is used to help create signatures.
   - A "verifier", which can be created with the ring, and is used to verify signatures.
5. Now with this setup, we can create a message containing arbitrary input and "domain" as in the simple example.
6. We can now sign this message given a transcript and our secret key (as in the simple example), but _also_ the "prover", which connects the signature to the ring. Others can verify that the message produces the same pseudorandom output (when in the same domain + transcript) given the kzg + ring public keys + transcript + input + signature.
   - Verification takes the ring of public keys instead of just our onw, and this KZG thing, but is otherwise the same as in the simple example.
   - Verification proves that the message can be turned into the given pseudorandom output given _one_ of the keys in the ring, but doesn't tell you which one.

TL;DR Somebody in a list of public keys can produce a pseudorandom output and signature given some input. Somebody else can then verify that this random output did indeed come from the given input and one of the public keys in a ring. "domain" and "transcript" valeus are added in the process to give context; changing either changes the output/signature, preventing replay attacks for instance.