# SecureDrop Protocol architecture

For an overview of the SecureDrop Protocol, see Berra et al. (2026), ["The
SecureDrop Protocol: End-to-End Encrypted Whistleblowing for All"][berra-2026],
including:

- Design goals
  - Security requirements
  - Adversary model
  - Use cases
- Related work
- Protocol design ([v0.3]): see the current [specification]
- Security analyses
- Implementation
  - Benchmarks
  - Deployment considerations
- References
- Ethical considerations

The rest of this document outlines design considerations and open questions that
are not reflected in this publication.

## Assumptions

- **This is a cryptographic protocol agnostic to the underlying transport.**
  In this proof-of-concept implementation, the server exposes a REST API; all
  parties communicate with the server via HTTP over Tor. A production
  implementation may use HTTP and/or WebSockets over Tor.

- **Message expiry/deletion will occur on a fuzzy interval.**
  The protocol will expire messages on the server at a fuzzy interval `MESSAGE_EXPIRY_MEAN` +/- `MESSAGE_EXPIRY_HALF_WIDTH` (see [config](./protocol.md#config)). For e.g. 37 +- 7 days (with 1 day epochs) would guarantee message availability for a minimum of 30 days. The goal of fuzzy-interval message expiry is to avoid writing precise metadata to disk about when a message was submitted, which would be implied by a fixed expiry time.
  Client-side (local) message deletion will be supported for journalists. Note this is not an anti-forensic measure, because some indicator will be retained in order to avoid re-downloading it.
  Detecting messages a client has already seen (i.e., preventing replay of the same protocol-level ciphertext) is an application-level responsibility on the journalist side (and not possible on the stateless source side).

- **Messaging an arbitrary subset of journalists will not be supported.**
  Journalists will be able to send group messages to all other journalists enrolled at their newsroom. Neither journalists nor sources will
  have individual messaging or arbitrary group messaging capabilities exposed to
  them via the UI.
  (The message delivery behaviour if a particular journalist has no short-lived key bundle for the current epoch has yet to be finalized.)

- **The server OS and filesystem will minimize metadata.** OS implementation-level
  specifications are not part of the protocol, but it is assumed that file creation/deletion operations will not be logged to disk, and options will be explored for minimizing timestamps and other metadata at the filesystem level.

## Additional considerations for the threat model

Freedom of the Press Foundation (FPF) is the entity responsible for maintaining SecureDrop. FPF can offer additional services, such as dedicated support. While the project is open source, its components (SecureDrop releases, Onion Rulesets submitted upstream to Tor Browser) are signed with signing keys controlled by FPF. Despite this, SecureDrop is and will remain completely usable without any FPF involvement or knowledge. See [issue #522](https://github.com/freedomofpress/securedrop-protocol/issues/522).

- Is generally trusted
- Is based in the US
- Might get compromised technically
- Might get compromised legally
- Develops all the components and signs them
- May enroll newsrooms

## Limitations and Discussion

### Behavioral analysis

Both source and journalist traffic would go through the Tor network, but they might perform different actions (such as uploading short-lived keys). Mitigations, such as sending decoy traffic or introducing randomness between requests, must be implemented in the client.

### Short-lived key exhaustion

A known problem with this protocol is short-lived key unavailability due to infrequent journalist activity. Alerting mechanisms can be scheduled periodically to ensure the journalist refreshes their short-lived keys before their bundles expire.

Each short-lived key has a validity window of size `EPOCH` configured by the protocol and shared by all parties. The validity window is specified in `EPOCH`s anchored to Unix time so that the `n`th `EPOCH` valid window indicates the time period `[n * EPOCH, (n+1) * EPOCH)`.

Anchored epochs ensure that each journalist's key's validity windows are equivalent, preventing any metadata leakage that may link a journalist's activity with their key validity time.

Servers MUST accept valid key bundles with future epochs up to the `REPLENISHMENT` window. The `EPOCH` limits the effect of a short-lived key's compromise (for forward secrecy); compromising one bundle exposes all messages sent to that bundle's keys during the `EPOCH` window. The `REPLENISHMENT` window allows a journalist to stage short-lived keys in advance. A compromised long-lived journalist signing key may control keys in this window until the compromise is detected and the server revokes any existing short-lived keys.

### Stale short-lived keys (malicious server)

Attempts by a malicious server to serve stale short-lived keys can be detected. Clients MUST validate the signature over key bundle and validate the bundle's epoch is current before message submission. Journalists can routinely query the server for short-lived keys and heuristically test if the server is being dishonest as well.

### Synchronization

Forward secrecy and the security of the short-lived keys relies on clock synchronization between the server, journalist, and client. Each party depends on clock time:

- The journalist decides how to generate and upload short-lived key bundles
- The server verifies the bundle's epoch and decides when to serve bundles and remove expired bundles
- The sender (source or journalist) verifies the bundle's epoch before using it

The protocol may fail if the clocks disagree or near a boundary. Clients and servers MUST use the clock skew values defined in [config](./protocol.md#config) to verify bundle validity.

To avoid attacks by a malicious server, this protocol does not provide a mechanism for a server to configure a client's skew value, which could make expired bundles pass validation. Clients MUST use the protocol's `SKEW_c` value (see [config](./protocol.md#config)).

### Decoy traffic

One mitigation for behavioural analysis is the introduction of decoy traffic, which is readily compatible with this protocol. Since all messages and all submissions are structurally indistinguishable from a server perspective, as are all fetching operations, and there is no state or cookies involved between requests, any party on the internet could produce decoy traffic on any instance. Newsrooms, journalists or even FPF could produce all the required traffic just from a single machine.

### Denial of service

Without traditional accounts, it might be easy to flood the service with [too many messages][MAX_MESSAGES] or fetch requests that would be heavy on the server CPU. Depending on the individual _Newsroom_'s previous issues and threat model, classic rate-limiting techniques such as proof of work or captchas (even though we truly dislike them) could mitigate the issue.

Once the server database contains `MAX_MESSAGES` messages, it will reject further submissions. Thus, a flood of messages can also deny service to legitimate senders. Deployments can alert administrators when the number of stored messages reaches a threshold well below `MAX_MESSAGES` so that admins can intervene. Admins can for example have all journalists fetch their messages and then reset the message store.

By analogy to the [key-exhaustion DoS vector][key exhaustion], one mitigation for this problem is the use of synchronized rounds. This is not an option for this protocol, as discussed in "Related Work" (§3) of [Berra et al. (2026)][berra-2026].

### Message Observability

The public `RequestMessages` endpoint must prevent a sender from observing whether a receiver has retrieved a particular message.

Implementors must ensure that:

- The server does not delete or mutate a message when a receiver successfully solves a challenge (no state change).
- The challenge list is regenerated with fresh randomness for each request.
- The server does not expose retrieval-dependent or message-dependent timing, logging, or status information.

The protocol uses a fixed nonce for challenge encryption because shared keys are constructed to be ephemeral. The key pair is derived from DH shares from the receiver fetch key and the ephemeral sender and server scalars. If a malicious sender reuses their DH scalar when constructing messages and the server uses a single scalar per-request, the derived key will be identical and the attacker may recover the plaintext message ID. Per-message scalars `r_k` MUST be used when using a fixed nonce for challenge encryption for message ID confidentiality.

This provides fetch-result **unobservability**: a sender cannot determine from the public API whether a receiver solved a challenge or retrieved a message.

### Challenge Unlinkability

Even with the measures in [Message Observability](#message-observability), a sender may still be able to recognize some of its messages in a challenge response.

If the server uses a single scalar `r` to blind each challenge in `RequestMessages`, a malicious sender can submit algebraically related group elements for the challenges. For example, if two messages submitted use `X_1 = [2]G` and `X_2 = [4]G`, then the corresponding challenges satisfy `Q_1 = [r]X_1` and `Q_2 = [r]X_2 = [2]Q_1`.

After receiving the challenge list, the sender can identify which challenge entries correspond to its own messages.

Using independent per-message scalars `r_k` prevents this relationship except
with negligible probability. Per-message `r_k` therefore provides stronger
challenge-to-message unlinkability. This does not, by itself, reveal whether a message was fetched, as long as the server exposes no retrieval-dependent state change or timing side channel.

### DH Group-validation assumptions

Implementations must validate all untrusted group-element encodings and ensure
that every accepted public element belongs to the intended prime-order group used for the fetch challenges. This prevents small-subgroup and invalid-curve attacks and is required for the security of the challenge-response operations and the confidentiality of the fetch key.

### Minimize logging

To minimize logging, and mix traffic better, it could be reasonable to make all endpoints the same and POST only and remove all GET parameters. An alternative solution could be to implement the full protocol over WebSockets.

### Revocation

Revocation is a spicy topic. For short-lived keys, we expect key expiration to be a sufficient measure. The server also stores future short-lived keys up to an epoch determined by the `REPLENISHMENT` window (see [config](./protocol.md#config)). If a journalist's future short-lived keys are compromised (independently of the long-term keys), the server must immediately remove all stored short-lived keys associated with the journalist.

Journalists can monitor server behavior to ensure that the future short-lived keys are properly revoked and only fresh, valid keys are served by observing the `RequestKeys` endpoint. Key transparency can also provide assurance of non-equivocation and freshness.

<!-- TODO(#32): refer to key transparency -->

For long-term keys, it will be necessary to implement the infrastructure to support journalist de-enrollment and newsroom key rotation. For example, FPF could routinely publish a revocation list and host Newsroom revocation lists as well; however, a key design constraint is to ensure that the entire SecureDrop system can be set up [autonomously]see [issue #522](https://github.com/freedomofpress/securedrop-protocol/issues/522), and can function even without FPF's direct involvement.

A good existing protocol for serving the revocation would be OCSP stapling served back directly by the SecureDrop server, so that clients (both sources and journalists) do not have to perform external requests. Otherwise we could find a way to (ab)use the current internet revocation infrastructure and build on top of that.

### Protocol versioning

The protocol [version](./protocol.md#version) is never transmitted in cleartext. Senders always encrypt with the latest version pinned in the client software, and receivers accept messages with versions in `SUPPORTED_VERSIONS`. Clients are kept up to date through regular updates.

#### Downgrade prevention

A downgrade attack causes a sender to encrypt or a receiver to accept a message under an older version. The protocol prevents this by:

- Version pinning and ciphertext binding: A sender always encrypts with the latest pinned `VERSION` in their software and commits to it within the `info` parameter of both the SD-PKE metadata ciphertext and the SD-APKE ciphertext. The SD-PKE metadata ciphertext is unauthenticated, meaning anyone can create a metadata ciphertext that decrypts under a downgraded version. If this happens, an honest SD-APKE ciphertext will fail decryption because the receiver will construct a mismatching `info`, and the receiver does not retry with another version.
- Version bound keys: A server cannot downgrade an updated sender by serving keys from stale versions in the roster entries or key bundles. The long-term keys and bundles are signed over the version and senders verify signatures and ensure that they match the pinned `VERSION`. This guarantees freshness of the journalist keys; keys signed under an older version fail verification.
- Recipient version checks: Receivers only attempt decryption with versions in the pinned `SUPPORTED_VERSIONS`, so a message at any other version fails to decrypt and is discarded. A journalist decrypts each message using the version of the bundle it was encrypted to, so a malicious sender cannot choose a version that differs from the uploaded bundle. Sources use the key set whose fetch key solved the challenge, and then must trial decrypt the metadata ciphertext for each version in `SUPPORTED_VERSIONS`, newest first, accepting replies at the first version that decrypts. This is because a reply's version is not always the same version as the source key set, since a journalist always encrypts at their own `VERSION`.

However, downgrade prevention is limited by:

- Outdated software: An out of date client software will have a stale version, so a malicious server may still serve old versions. This is only possible for up to `REPLENISHMENT` epochs, assuming that journalists have up-to-date software and upload bundles with the latest version.
- Revoked versions: A version revoked due to cryptographic weakness may affect confidentiality of messages already sent and stored on the server. Journalist and source keys must be rotated, and sources may not be linkable after the rotation.
- If a message reply is on the server with an old version, it is impossible to distinguish whether it happened before or after a version bump that happens within the message expiry. Receivers accept replies at any version in `SUPPORTED_VERSIONS`.

#### Version rollouts

The [protocol](./protocol.md) describes the client and server behavior in terms of the pinned `VERSION` and `SUPPORTED_VERSIONS` configuration. The following describes the process of a version rollout, using a bump from version $1$ to $2$ as an example:

1. Add the new version $2$ to `SUPPORTED_VERSIONS` to allow for new journalists' keys.
   1. FPF builds and releases new client and server software with the new `SUPPORTED_VERSIONS = [1, 2]`.
   2. Updated journalists re-sign their existing long-term encryption keys (or new ones, if the version changes their types) with their existing verification key and generate and sign new key bundles with the new version, allowing the server to store the next versions' keys.
   3. Senders still encrypt with the current `VERSION`.
   4. If the version bump changes key types, sources MAY choose to send a message at the current `VERSION` that contains their new public keys derived with the new version. This links their identity across the update and allows replies to the new versioned keys.
2. Set `VERSION` to the new version and allow clients to update.
   1. FPF distributes new client and server code with updated `VERSION`.
   2. Updated senders MUST encrypt at the latest pinned `VERSION`. If the new version's encryption algorithm is incompatible with the keys from the source's latest message, a journalist MUST wait for a message from the source at the new version.
   3. Receivers accept messages in both `SUPPORTED_VERSIONS`. Sources receiving messages solve message fetching challenges with keys from all versions in `SUPPORTED_VERSIONS`. The fetch key that solved the challenge selects the source's key set that was used to address the source. This may differ from the version that was used to construct the message encryption, so the source MUST try to decrypt the metadata ciphertext with each version in `SUPPORTED_VERSIONS`, newest first.
3. Once messages at the previous version are no longer retained on the server, remove it from `SUPPORTED_VERSIONS`.
   1. FPF distributes software with the old version removed from `SUPPORTED_VERSIONS`.
   2. The server MUST delete roster entries and bundles with the previous version, and receivers MUST discard messages at versions no longer present in `SUPPORTED_VERSIONS`.

If a version is revoked due to cryptographic weakness, perform all three rollout steps at the same time, and re-enroll all journalists by rotating long-term keys and performing manual verification. Clients will fail to send messages until journalists have generated and updated new keys since they MUST send to keys at the pinned `VERSION`, and sources MUST NOT link their new keys to their previous keys, in case their previous keys are compromised.

### More hardening

This protocol can be hardened further in specific parts, such as:

- rotating fetching keys regularly on the journalist side

These details are left for internal team evaluation and production implementation constraints.

## Notes on other components

- **Keys**: When referring to keys, either symmetric or asymmetric, depending on the context, the key storage backend (i.e.: the media device) may eventually vary. Long term keys in particular can be stored on Hardware Security Modules or Smart Cards, and signing keys might also be a combination of multiple keys with special requirements (e.g., 3 out of 5 signers)
- **Server**: Besides the initial setup, all the connections to the server have to happen through the Tor Hidden Service Protocol. However, we can expect that a powerful attacker can find the server location and provider (through financial records, legal orders, de-anonymization attacks, logs of the setup phase).
- **Trust(ed) parties**: When referring to "trust" and "trusted" parties, the term "trust" is meant in a technical sense (as used in https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-133r2.pdf), and not the social sense (as used in https://www.pewresearch.org/topic/news-habits-media/media-society/media-attitudes/trust-in-media/).

## Areas for further discussion

The following are areas of ongoing discussion/development or may be addressed by the application rather than the protocol level.

- **Key-fetch**: timing of key-fetch request (avoid timing information about partial/incomplete protocol runs). See also key exhaustion above.
- **Plaintext message structure**: specifically, application-level "metadata" (which could include non-cryptographic information such as key identifiers, or any other information encrypted along with the message plaintext and transmitted to the recipient) remains to be specified.
- **Message-fetch batching**: for now, one fetch request corresponds to one message_id, and multiple ids are not fetched at once.
- **Key lifetimes**: The lifetime of the journalist fetching key and journalist DH-AKEM reply key are still to be discussed.

[MAX_MESSAGES]: https://github.com/freedomofpress/securedrop-protocol/blob/d512528f42760f7ccb5205291ba11a377333cc0e/README.md?plain=1#L29
[berra-2026]: https://eprint.iacr.org/2026/1484
[key exhaustion]: #short-lived-key-exhaustion
[specification]: ./protocol.md
[v0.3]: ./protocol.md#03
