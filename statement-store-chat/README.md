# Statement Store chat

This example demonstrates how Statement Store could be used to handle encrypted chat between two users.

Statement Store is an ephemeral decentralised store of small chunks of data called statements. Primarily, statements consist of:
- A signature, to verify that it was created by some AccountId. It's expected that this AccountId will have to own some DOTs to gain some storage capacity (allowance) in the statement store, otherwise DoS attacks are trivial. 
- Arbitrary data (There will be some fairly low limit to the size of this, ie in kb).
- Up to 4 topics (users obtaining statements can filter to look for only those matching topics they are interested in).
- A "channel". Only one statement may exist per `(AccountId, channel)` pair, so using the same channel allows statements to be updated easily.
- A priority. Higher priority statements are kept in favour of lower priority ones when the users allowance is reached.
- A decryption key. Optional, and some indicator of who is able to decode the statement (ie a public key). Users can search for statements matching a specific decryption key as well as specific topics. This corresponds to `dest` in the RPCs.

The statement store API, at present, is a set of JSON-RPC methods which look like:

- `statement_broadcastsStatement(topics: Vec<Topic>)`: Return all statements which match all of the given topics (a topic is just an arbitrary 32 byte identifier).
- `statement_broadcasts(topics: Vec<Topic>)`: Return just the _data_ contained in all statements which match all of the given topics (a topic is just an arbitrary 32 byte identifier).
- `statement_postedStatement(topics: Vec<Topic>, dest: [u8; 32])`: Return all statements matching the topics provided and the dest (AKA decryption key) given.
- `statement_posted(topics: Vec<Topic>, dest: [u8; 32])`: Return just the _data_ contained in all statements matching the topics provided and the dest (AKA decryption key) given.
- `statement_submit(statement: Statement)`: Submit an encoded statement.
- `statement_remove(statement_hash: [u8; 32])`: Remove a statement with the given hash.

(There are a couple of others, but the above are most relevant)

## Chat

To use the Statement store for chat, we are basically submitting and polling for statements to send and receive data from the other user.

If we want encrypted chat, we need to first establish a shared secret between two users. One way to do this is performing an ECDH handshake, whereby we exchange public keys and from this can generate a shared secret key.

Once we have done this handshake we can encrypt messages that the other user can decrypt. We basically poll for incoming messages, using a hash of the shared secret as our "dest" / "decryption key" to fetch only the specific statements for this chat session. At the same time we read from stdin and encrypt/send the input on to the other user on this same dest.