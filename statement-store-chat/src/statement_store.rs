//! This file defines the shape of statements.
//! See sp-statement-store for these types. I implemented them
//! here myself to avoid the dependencies and make the example
//! as self contained / independent as possible.

use subxt_signer::sr25519::Keypair;
use parity_scale_codec::{Encode, Decode};
use subxt_rpcs::client::{RpcClient, rpc_params};

/// Client for interacting with Statement Store via RPC. This just calls
/// the RPC methods with the correct parameters and decodes the response. 
#[derive(Debug, Clone)]
pub struct StatementStoreRpcClient {
    rpc: RpcClient,
}

impl StatementStoreRpcClient {
    pub async fn connect(url: &str) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let rpc = RpcClient::from_url(url).await?;
        Ok(StatementStoreRpcClient { rpc })
    }

    /// Submit a statement to the store
    pub async fn submit(&self, statement: &Statement) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
        let encoded = statement.encode();
        let hex_encoded = format!("0x{}", hex::encode(&encoded));

        let params = rpc_params![hex_encoded];
        let result: serde_json::Value = self.rpc
            .request("statement_submit", params)
            .await?;

        Ok(format!("{:?}", result))
    }

    /// Get posted statements matching topics and decryption key
    pub async fn posted_statement(
        &self,
        topics: &[[u8; 32]],
        decryption_key: &[u8; 32],
    ) -> Result<Vec<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
        let topics_arrays: Vec<Vec<u8>> = topics.iter()
            .map(|t| t.to_vec())
            .collect();
        let dest_array: Vec<u8> = decryption_key.to_vec();

        let params = rpc_params![topics_arrays, dest_array];
        let result: Result<Vec<String>, _> = self.rpc
            .request("statement_postedStatement", params)
            .await;

        let result = result.unwrap_or_default();

        let statements: Vec<Vec<u8>> = result.iter()
            .filter_map(|s: &String| {
                let s = s.strip_prefix("0x").unwrap_or(s);
                hex::decode(s).ok()
            })
            .collect();

        Ok(statements)
    }

    /// Get broadcast statements matching topics (for statements WITHOUT decryptionKey)
    pub async fn broadcasts_statement(&self, topics: &[[u8; 32]]) -> Result<Vec<Vec<u8>>, Box<dyn std::error::Error + Send + Sync>> {
        let topics_arrays: Vec<Vec<u8>> = topics.iter()
            .map(|t| t.to_vec())
            .collect();

        let params = rpc_params![topics_arrays];
        let result: Result<Vec<String>, _> = self.rpc
            .request("statement_broadcastsStatement", params)
            .await;

        let result = result.unwrap_or_default();

        let statements: Vec<Vec<u8>> = result.iter()
            .filter_map(|s: &String| {
                let s = s.strip_prefix("0x").unwrap_or(s);
                hex::decode(s).ok()
            })
            .collect();

        Ok(statements)
    }
}

/// A statement
#[derive(Clone, Debug, Decode)]
pub struct Statement {
	fields: Vec<Field>,
}

// Some barebones convenience methods to help build our statements:
impl Statement {
    pub fn new() -> Self {
        Statement { fields: Vec::new() }
    }

    pub fn data(&self) -> Option<&[u8]> {
        self.fields.iter().find_map(|field| {
            match field {
                Field::Data(bytes) => Some(&**bytes),
                _ => None
            }
        })
    }

    pub fn priority(&self) -> Option<u32> {
        self.fields.iter().find_map(|f| {
            match f {
                Field::Priority(val) => Some(*val),
                _ => None,
            }
        })
    }

    pub fn sr25519_signer(&self) -> Option<&[u8; 32]> {
        self.fields.iter().find_map(|f| {
            match f {
                Field::AuthenticityProof(Proof::Sr25519 { signer, .. }) => Some(signer),
                _ => None,
            }
        })
    }

    // Sign and set the proof field, replacing any existing proof field.
    pub fn sign(&mut self, keypair: &Keypair) {
        let to_sign = self.encode_for_signing();
        let signature = keypair.sign(&to_sign);
        let public_key: [u8; 32] = keypair.public_key().0;

        let proof = Proof::Sr25519 {
            signature: signature.0,
            signer: public_key,
        };
        self.set_proof(proof);
    }

    pub fn set_data(&mut self, data: Vec<u8>) {
        self.fields.retain(|f| !matches!(f, Field::Data(_)));
        self.fields.push(Field::Data(data));
    }

    pub fn set_priority(&mut self, priority: u32) {
        self.fields.retain(|f| !matches!(f, Field::Priority(_)));
        self.fields.push(Field::Priority(priority));
    }

    pub fn set_channel(&mut self, channel: Channel) {
        self.fields.retain(|f| !matches!(f, Field::Channel(_)));
        self.fields.push(Field::Channel(channel));
    }

    pub fn set_decryption_key(&mut self, key: [u8; 32]) {
        self.fields.retain(|f| !matches!(f, Field::DecryptionKey(_)));
        self.fields.push(Field::DecryptionKey(key));
    }

    pub fn set_proof(&mut self, proof: Proof) {
        self.fields.retain(|f| !matches!(f, Field::AuthenticityProof(_)));
        self.fields.push(Field::AuthenticityProof(proof));
    }

    pub fn set_topic(&mut self, topic: Topic) {
        // Find the next available topic slot
        let topic_count = self.fields.iter().filter(|f| matches!(f,
            Field::Topic1(_) | Field::Topic2(_) | Field::Topic3(_) | Field::Topic4(_)
        )).count();

        match topic_count {
            0 => self.fields.push(Field::Topic1(topic)),
            1 => self.fields.push(Field::Topic2(topic)),
            2 => self.fields.push(Field::Topic3(topic)),
            3 => self.fields.push(Field::Topic4(topic)),
            _ => panic!("Maximum 4 topics allowed"),
        }
    }

    /// Encode statement for signing.
    ///
    /// Signatures do _not_ include the compact encoded length of fields, or
    /// any existing proof (since we'll overwrite it anyway).
    fn encode_for_signing(&self) -> Vec<u8> {
        // Remove proof field if one is present
        let mut fields: Vec<_> = self.fields.iter()
            .filter(|f| !matches!(f, Field::AuthenticityProof(_)))
            .cloned()
            .collect();

        // Sort by discriminant value
        fields.sort_by_key(Field::discriminant);

        // Encode fields WITHOUT the compact length prefix
        let mut encoded = Vec::new();
        for field in &fields {
            field.encode_to(&mut encoded);
        }
        encoded
    }
}

impl parity_scale_codec::Encode for Statement {
    fn encode(&self) -> Vec<u8> {
        // To encode the statement, we sort the fields by their discriminant
        // and then encode the resulting Vec.
        let mut sorted_fields = self.fields.clone();
        sorted_fields.sort_by_key(Field::discriminant);
        sorted_fields.encode()
    }
}

/// Statement topic.
pub type Topic = [u8; 32];
/// Decryption key identifier.
pub type DecryptionKey = [u8; 32];
/// Block hash.
pub type BlockHash = [u8; 32];
/// Account id
pub type AccountId = [u8; 32];
/// Statement channel.
pub type Channel = [u8; 32];

/// Statement attributes. Each statement is a list of 0 or more fields. Fields may only appear once
/// and in the order declared here.
#[derive(Clone, Debug, Encode, Decode,)]
#[repr(u8)]
pub enum Field {
	/// Statement proof.
	AuthenticityProof(Proof) = 0,
	/// An identifier for the key that `Data` field may be decrypted with.
	DecryptionKey(DecryptionKey) = 1,
	/// Priority when competing with other messages from the same sender.
	Priority(u32) = 2,
	/// Account channel to use. Only one message per `(account, channel)` pair is allowed.
	Channel(Channel) = 3,
	/// First statement topic.
	Topic1(Topic) = 4,
	/// Second statement topic.
	Topic2(Topic) = 5,
	/// Third statement topic.
	Topic3(Topic) = 6,
	/// Fourth statement topic.
	Topic4(Topic) = 7,
	/// Additional data.
	Data(Vec<u8>) = 8,
}

impl Field {
    /// Taken from the std::mem::discriminant docs. Returns the discriminant u8.
    fn discriminant(&self) -> u8 {
        // SAFETY: Because `Self` is marked `repr(u8)`, its layout is a `repr(C)` `union`
        // between `repr(C)` structs, each of which has the `u8` discriminant as its first
        // field, so we can read the discriminant without offsetting the pointer.
        unsafe { *<*const Field>::from(self).cast::<u8>() }
    }
}

/// Statement proof.
#[derive(Clone, Debug, Encode, Decode)]
#[repr(u8)]
pub enum Proof {
	/// Sr25519 Signature.
	Sr25519 {
		/// Signature.
		signature: [u8; 64],
		/// Public key.
		signer: [u8; 32],
	},
	/// Ed25519 Signature.
	Ed25519 {
		/// Signature.
		signature: [u8; 64],
		/// Public key.
		signer: [u8; 32],
	},
	/// Secp256k1 Signature.
	Secp256k1Ecdsa {
		/// Signature.
		signature: [u8; 65],
		/// Public key.
		signer: [u8; 33],
	},
	/// On-chain event proof.
	OnChain {
		/// Account identifier associated with the event.
		who: AccountId,
		/// Hash of block that contains the event.
		block_hash: BlockHash,
		/// Index of the event in the event list.
		event_index: u64,
	},
}