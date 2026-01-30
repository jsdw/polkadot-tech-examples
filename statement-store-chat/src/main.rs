mod statement_store;

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use hkdf::Hkdf;
use p256::{ecdh::EphemeralSecret, PublicKey};
use parity_scale_codec::{Decode, Encode};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use std::io::{self, BufRead, Write};
use std::time::{SystemTime, UNIX_EPOCH};
use subxt_signer::sr25519::Keypair;
use clap::Parser;

// Local imports
use statement_store::{Statement, StatementStoreRpcClient};

// A generic error type
type Error = Box<dyn std::error::Error + Send + Sync>;

/// URL to some node which has a statement store available:
const SUBSTRATE_WS_URL: &str = "wss://substrate-dev-a.novasama-tech.org/759002a8-3ddb-4fb4-859e-6de72510f09a";

#[derive(Parser, Debug)]
#[command(name = "statement-store-chat", about = "Statement store chat example")]
struct Args {
    /// The user to run as.
    #[arg(long)]
    user: String,
    /// The WebSocket RPC node URL to connect to.
    #[arg(long)]
    url: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    let args = Args::parse();
    
    // URL to connect to.
    let url = args.url
        .or_else(|| std::env::var("SUBSTRATE_WS_URL").ok())
        .unwrap_or_else(|| SUBSTRATE_WS_URL.to_string());

    // Our user name.
    let name = args.user;
    eprintln!("Username: {name}");

    // Message priority. A u32 iterator incremented on each use.
    let mut priority = 0u32..;

    // Keypair for ECDH key exchange. We do this to obtain a
    // shared secret which we can use to encrypt/decrypt chat messages.
    let ecdh_private = EphemeralSecret::random(&mut OsRng);
    let ecdh_public = PublicKey::from(&ecdh_private).to_sec1_bytes().to_vec();

    // Keypair for signing statements (this is the account used on the blockchain).
    // On the test node it allowed any random AccountId, but eventually it will require
    // account IDs that have some DOTs already, or some PoP identity.
    let keypair = {
        let mut secret_key = [0u8; 32];
        rand::Rng::fill(&mut OsRng, &mut secret_key);

        Keypair::from_secret_key(secret_key)
            .map_err(|_e| "Failed to create keypair from secret key")?
    };

    // Connect to an RPC node which has a Statement Store.
    let rpc_client =  StatementStoreRpcClient::connect(&url).await?;

    // Create a unique handshake topic; this is shared between users and is used to 
    // locate the handshake messages between them.
    let handshake_topic: [u8; 32] = {
        let mut hasher = Sha256::new();
        hasher.update(b"chat-handshake-demo");
        hasher.finalize().into()
    };

    // Now, we need to exchange keys with the other user once they connect.
    let handshake_statement = {
        let mut statement = Statement::new();

        // Set priority. Newer statements have higher prio than 
        // older, so that they are kept around longer.
        statement.set_priority(priority.next().unwrap());

        // Use a random channel. Only one message per (accounbt,channel)
        // is allowed, so just change it each time to allow multiple messages
        // to be sent.
        let mut channel = [0u8; 32];
        rand::Rng::fill(&mut OsRng, &mut channel);
        statement.set_channel(channel);

        // Both chat users agree on this value. It's used to retrieve messages
        // when making the RPC call, so needs to be the same on both sides.
        statement.set_topic(handshake_topic);

        // Build handshake data.
        statement.set_data(HandshakeData {
            name: name.to_string(),
            ecdh_public_key: ecdh_public.clone(),
            timestamp: now()
        }.encode());

        // Sign the statement with our keypair.
        statement.sign(&keypair);

        statement
    };

    // Submit the handshake to the statement store
    rpc_client.submit(&handshake_statement).await?;

    // Now, we wait for a handshake from the other user, so that we can compute
    // our shared secret which enables tus to encrypt future messages. We just poll
    // until we see a statement from them.
    let handshake_start = now();
    let (peer_name, peer_ecdh_public) = loop {
        // Poll for new statements on the network.
        let statements = rpc_client.broadcasts_statement(&[handshake_topic]).await?;

        // See if any of these are the handshake data we are waiting for.
        let mut best_timestamp: u64 = 0;
        let mut peer_details = None;
        for bytes in statements {
            let stmt = Statement::decode(&mut &*bytes)?;
            let Some(data) = stmt.data() else { continue };
            let Ok(handshake) = HandshakeData::decode(&mut &*data) else { continue };

            if handshake.name != name 
                && handshake.timestamp > handshake_start - 20_000
                && handshake.timestamp > best_timestamp 
            {
                best_timestamp = handshake.timestamp;
                peer_details = Some((handshake.name, handshake.ecdh_public_key));
            }
        }

        // Did we find a handshake?
        if let Some(peer_details) = peer_details {
            break peer_details;
        }

        // No! Wait a bit before polling again
        tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;
        eprint!(".");
        io::stdout().flush()?;
    };

    // Now that we have the peers ecdh public key and our own, we can compute
    // a shared secret and use this to encrypt messages
    let encryption_key = {
        let peer_public = PublicKey::from_sec1_bytes(&peer_ecdh_public)?;

        // Both us and the other chat user will end up with the same secret here. AFAIU,
        // this may not be uniformly random, and so...
        let shared_secret = ecdh_private.diffie_hellman(&peer_public);

        // ..we use an HKDF to emit some uniformly random looking data from it,
        // which may be an important property for an actual encryption key):
        let hkdf = Hkdf::<Sha256>::new(
            None, // No salt here.
            shared_secret.raw_secret_bytes(),
        );

        // fill the bytes we need from this HKDF, and we get back out encryption key.
        // Both us and the other chat user will have this now.
        let mut encryption_key = [0u8; 32];
        hkdf.expand(b"p2p-messaging-encryption-key", &mut encryption_key).unwrap();
        encryption_key
    };

    // We'll also generate a shared session topic. This will be the topic ID we use for
    // sending and receiving messages, and it's unique given our random ecdh public keys.
    // Both us and the other user need to agree on this, hence we sort keys.
    let session_topic: [u8; 32] = {
        let mut hasher = Sha256::new();
        if ecdh_public < peer_ecdh_public {
            hasher.update(&ecdh_public);
            hasher.update(&peer_ecdh_public);
        } else {
            hasher.update(&peer_ecdh_public);
            hasher.update(&ecdh_public);
        }
        hasher.finalize().into()
    };

    // Now, we will poll for messages on this session topic, while also allowing
    // input to send messages to the user other.
    
    // Task to receive messages from the other user.
    let (from_peer_tx, mut from_peer_rx) = tokio::sync::mpsc::channel::<String>(100);
    tokio::spawn({
        let public_key_bytes = keypair.public_key().0;
        let rpc_client = rpc_client.clone();
        
        async move {
            let mut last_seen_priority = 0;
            loop {
                let statements = rpc_client
                    .posted_statement(&[session_topic], &session_topic)
                    .await
                    .unwrap_or_default();

                for bytes in statements {
                    // Extract information from the statement, moving on if we can't find it:
                    let Ok(stmt) = Statement::decode(&mut &*bytes) else { continue };
                    let Some(priority) = stmt.priority() else { continue };
                    let Some(encrypted_message) = stmt.data() else { continue };
                    let Some(signer) = stmt.sr25519_signer() else { continue };

                    // Ignore messages from ourselves (ie signed with our keypair):
                    if signer == &public_key_bytes {
                        continue
                    }
                    // Ignore messages we've already seen:
                    if priority <= last_seen_priority {
                        continue;
                    }
                    last_seen_priority = priority;

                    // Decrypt the message, ignoring on fail.
                    let Ok(message) = decrypt_message(encrypted_message, encryption_key) else { continue };

                    // Emit the message we received:
                    if let Err(_e) = from_peer_tx.send(message).await {
                        break
                    }
                }

                tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;
            }
        }
    });

    // Task to send messages to the other user
    let (to_peer_tx, mut to_peer_rx) = tokio::sync::mpsc::channel::<String>(100);
    tokio::spawn({
        let rpc_client = rpc_client.clone();

        async move {
            loop {
                let Some(message) = to_peer_rx.recv().await else { break };
                let encrypted = encrypt_message(&message, encryption_key);

                let mut statement = Statement::new();

                // session topic is our "decryption key" identifier
                statement.set_decryption_key(session_topic);
                statement.set_priority(priority.next().unwrap());

                // Use a random channel to avoid one message per channel.
                let mut channel = [0u8; 32];
                rand::Rng::fill(&mut OsRng, &mut channel);
                statement.set_channel(channel);

                // Set session ID as topic
                statement.set_topic(session_topic);

                // Set encrypted data
                statement.set_data(encrypted);

                // Sign the statement
                statement.sign(&keypair);

                // Submit it
                let _ = rpc_client.submit(&statement).await;
            }
        }
    });

    // Blocking task to consume our input from stdin.
    let (input_tx, mut input_rx) = tokio::sync::mpsc::channel::<String>(100);
    std::thread::spawn(move || {
        let stdin = io::stdin();
        for line in stdin.lock().lines() {
            if let Ok(line) = line {
                if input_tx.blocking_send(line).is_err() {
                    break;
                }
            }
        }
    });

    // And finally, a quick loop to bring these tasks together.
    print!("{name}: ");
    io::stdout().flush()?;
    loop {
        tokio::select! {
            // Message from peer; print it
            Some(message_from_peer) = from_peer_rx.recv() => {
                // Clear current line and print peer message
                print!("\r\x1b[K");
                println!("{peer_name}: {message_from_peer}");
                print!("{name}: ");
                io::stdout().flush()?;
            },
            // Input from ourselves; submit it
            Some(input_from_us) = input_rx.recv() => {
                to_peer_tx.send(input_from_us).await?;
                print!("{name}: ");
                io::stdout().flush()?;
            }
        }
    }
}

/// The format of our handshake data. We'll scale-encode/decode it.
#[derive(Clone, Debug, Encode, Decode)]
struct HandshakeData {
    name: String,
    timestamp: u64,
    ecdh_public_key: Vec<u8>,
}

/// Encrypt a message given some encryption key
fn encrypt_message(message: &str, encryption_key: [u8; 32]) -> Vec<u8> {
    let cipher = Aes256Gcm::new_from_slice(&encryption_key).expect("Invalid key length");

    // Generate random nonce
    let mut iv = [0u8; 12];
    rand::Rng::fill(&mut OsRng, &mut iv);
    let nonce = Nonce::from_slice(&iv);

    // Encrypt the message
    let ciphertext = cipher.encrypt(nonce, message.as_bytes())
        .expect("Encryption failed");

    // Concat nonce and message and return
    let mut result = Vec::new();
    result.extend_from_slice(&iv);
    result.extend_from_slice(&ciphertext);
    result
}

/// Decrypt a message given some encryption key
fn decrypt_message(encrypted: &[u8], encryption_key: [u8; 32]) -> Result<String, Error> {
    let cipher = Aes256Gcm::new_from_slice(&encryption_key).expect("Invalid key length");

    let iv = &encrypted[0..12];
    let ciphertext = &encrypted[12..];

    let nonce = Nonce::from_slice(iv);
    let message = cipher.decrypt(nonce, ciphertext).map_err(|_| "Encryption failed")?;
    let s = str::from_utf8(&message)?;

    Ok(s.to_owned())
}

/// Return the current unix time as u64 milliseconds
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}