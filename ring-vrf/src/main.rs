//! RingVRF Demo
//!
//! This example demonstrates the usage of RingVRF, a Verifiable Random Function
//! that supports ring signatures for anonymous membership proofs.

use std::iter;

use ark_std::UniformRand;
use bandersnatch_vrfs::{
    bandersnatch::SWAffine as Jubjub,
    ring, IntoVrfInput, Message, RingProver, RingVerifier, RingVrfSignature, SecretKey,
    ThinVrfSignature,
};

fn main() {
    println!("=== RingVRF Demo ===\n");

    thin_vrf_example();
    ring_vrf_example();
}

/// Demonstrates the Thin VRF: a simple VRF without ring anonymity.
///
/// Thin VRF provides verifiable randomness where the signer's public key
/// is known to the verifier.
fn thin_vrf_example() {
    println!("--- Thin VRF Example ---\n");

    // Step 1: Generate a secret key from a seed
    let seed = [42u8; 32];
    let secret = SecretKey::from_seed(&seed);
    let public = secret.to_public();

    println!("Generated keypair from seed");
    println!("  Public key: {:?}\n", public);

    // Step 2: Create a VRF input from a domain and message
    let input = Message {
        domain: b"example-domain",
        message: b"Hello, RingVRF!",
    }
    .into_vrf_input();

    println!("Created VRF input from message");

    // Step 3: Compute the VRF input-output pair
    let io = secret.vrf_inout(input.clone());

    println!("Computed VRF output (pre-output): {:?}\n", io.preoutput);

    // Step 4: Sign with Thin VRF
    let transcript: &[u8] = b"thin-vrf-transcript";
    let signature: ThinVrfSignature<1> = secret.sign_thin_vrf(transcript, &[io.clone()]);

    println!("Created Thin VRF signature");

    // Step 5: Verify the signature
    let result = public.verify_thin_vrf(transcript, iter::once(input), &signature);

    match result {
        Ok(verified_ios) => {
            println!("Signature verified successfully!");
            println!(
                "  Output matches: {}",
                verified_ios[0].preoutput == io.preoutput
            );
        }
        Err(e) => {
            println!("Signature verification failed: {:?}", e);
        }
    }

    println!();
}

/// Demonstrates Ring VRF: anonymous VRF with ring signature.
///
/// Ring VRF allows a signer to prove they are a member of a set (ring)
/// without revealing which member they are, while still producing
/// verifiable randomness.
fn ring_vrf_example() {
    println!("--- Ring VRF Example ---\n");

    // Step 1: Generate our secret key
    let secret = SecretKey::from_seed(&[1u8; 32]);
    let public = secret.to_public();

    println!("Generated our keypair");

    // Step 2: Set up the ring (group of public keys)
    // In a real application, this would be a set of actual public keys
    let ring_size = 8;
    let our_index = 3; // Our position in the ring

    println!("Setting up ring with {} members (we are at index {})", ring_size, our_index);

    // Generate random public keys for other ring members
    let mut rng = ark_std::test_rng();
    let mut ring_pks: Vec<Jubjub> = (0..ring_size)
        .map(|_| Jubjub::rand(&mut rng))
        .collect();

    // Insert our public key at our index
    ring_pks[our_index] = public.0.into();

    // Step 3: Initialize KZG setup for ring proofs
    // Note: In production, use a proper trusted setup, not testing_kzg_setup
    println!("Initializing KZG parameters (this may take a moment)...");
    let kzg = ring::KZG::testing_kzg_setup([0u8; 32], 2u32.pow(10));

    // Step 4: Create prover and verifier from the ring
    let prover_key = kzg.prover_key(ring_pks.clone());
    let ring_prover = kzg.init_ring_prover(prover_key, our_index);

    let verifier_key = kzg.verifier_key(ring_pks);
    let ring_verifier = kzg.init_ring_verifier(verifier_key);

    println!("Ring prover and verifier initialized\n");

    // Step 5: Create VRF input and compute output
    let input = Message {
        domain: b"ring-vrf-domain",
        message: b"Anonymous verifiable randomness",
    }
    .into_vrf_input();

    let io = secret.vrf_inout(input.clone());

    println!("VRF pre-output: {:?}\n", io.preoutput);

    // Step 6: Create Ring VRF signature
    println!("Creating Ring VRF signature...");
    let transcript: &[u8] = b"ring-vrf-transcript";

    let signature: RingVrfSignature<1> = RingProver {
        ring_prover: &ring_prover,
        secret: &secret,
    }
    .sign_ring_vrf(transcript, &[io.clone()]);

    println!("Ring VRF signature created");

    // Step 7: Verify the ring signature
    // Note: The verifier only needs the ring commitment, not individual public keys
    let result =
        RingVerifier(&ring_verifier).verify_ring_vrf(transcript, iter::once(input), &signature);

    match result {
        Ok(verified_ios) => {
            println!("Ring signature verified successfully!");
            println!(
                "  Output matches: {}",
                verified_ios[0].preoutput == io.preoutput
            );
            println!("\nThe verifier confirmed:");
            println!("  1. The signer is a member of the ring");
            println!("  2. The VRF output is correctly computed");
            println!("  3. But cannot determine WHICH member signed!");
        }
        Err(e) => {
            println!("Ring signature verification failed: {:?}", e);
        }
    }

    println!();
}
