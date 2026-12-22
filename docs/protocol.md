<!-- Style sheet for this document:

- Headings: sentence case; add to the table of contents

- Code spans for references to identifiers in code blocks and other literal
  identifiers

- LaTeX spans for references to identifiers in formal definitions (except in
  footnotes; just use code style)

- Names of schemes, algorithms, etc. can just be ordinary nouns: "the SD-APKE
  ciphertext", "a journalist's fetching key", HPKE, ML-KEM-768, etc.

NB.  We expect changes proposed to this document to be of human authorship.  LLM
(e.g. Copilot) review is recommended as a kind of spell-check/type-check before
substantive review of changes.  However, just like static analysis in code
review, automated review is NEVER a substitute for thoughtful human
consideration.

-->

# SecureDrop Protocol specification

| Version |
| ------- |
| 0.4     |

> [!NOTE]
> The key words MUST, MUST NOT, REQUIRED, SHALL, SHALL NOT, SHOULD, SHOULD NOT,
> RECOMMENDED, MAY, and OPTIONAL in this document are to be interpreted as
> described in [RFC 2119].

> [!NOTE]
> This protocol is under active development.

## Table of contents

- [Overview]
  - [Introduction]
  - [Sequence diagram]
- [API]
- [Version]
- [Keys]
  - [Objects]
  - [Key hierarchy]
  - [Key setup steps]
- [Messaging protocol]
  - [Notation]
  - [Message encryption (SD-APKE)][SD-APKE]
  - [Metadata encryption (SD-PKE)][SD-PKE]
  - [Messaging protocol steps]
  - [Message formats]
- [Config]
- [Known limitations]
- [Status of post-quantum readiness]
- [Glossary] <!-- don't list subsections for glossary terms -->
- [Appendix]
  - [Building blocks: formal definitions]
  - [Domain separators]
- [Changelog]

## Overview

### Introduction

SecureDrop Protocol is a first-contact messaging protocol between anonymous users (sources) and non-anonymous users (journalists) with a shared affiliation (newsroom).
The design is largely motivated by the requirement that sources avoid local persistent state, for plausible deniability.

This specification describes:

- Each party (source, journalist, newsroom, FPF) and their [setup][key setup steps]
- Message encryption, retrieval, and decryption
- What type of security and confidentiality properties are provided
- What encryption algorithms and parameters are used

Throughout, the terms **source**, **journalist** and **newsroom** are used.
These may be understood to mean: the anonymous users who initiate conversations (sources); the non-anonymous users who receive and reply to messages (journalists); and the public organization that manages the system and authorizes allowed journalists (newsroom).

The terms **sender** and **recipient** are also used, more abstractly, to refer to a user's role at a given point in the protocol's execution: when a source writes to a journalist, they are a sender, and when they receive a reply, they are a recipient, and vice-versa.

The protocol has:

- A limited, stateless, _unauthenticated_ public [API] (`RequestKeys`, `SendMessage`, `RequestMessages`, `GetMessage`) used by all parties for message sending and retrieval
- A limited, authenticated administrator API, used by newsrooms to enroll and unenroll journalists
- A limited, authenticated journalist API, used to replenish their message encryption keys

One of the system's goals is to consider real-world deployment scenarios and their risks.
The choice of an unauthenticated API avoids a server-side "users" database.

#### Design constraints

- Prioritize the safety/anonymity of the source
- Do not require sources to use any specific software or download any applications to communicate; they should be able to use Tor Browser, visit a URL like `newsorg.securedrop.tor.onion`, and begin messaging
- Be maintainable: Use well-known encryption primitives and existing cryptography libraries
- Be readily deployable: Use a single-server design, and consider realistic threat models with respect to cloud deployments.
- Deployed either autonomously or vetted by FPF. The current specification describes an FPF-endorsed instance. Future work will specify independent deployments whose trust starts at the newsroom verification key. See [issue #522](https://github.com/freedomofpress/securedrop-protocol/issues/522).

For further context, see Berra et al. (2026), ["The SecureDrop Protocol: End-to-End Encrypted Whistleblowing for All"][berra-2026] and our [research] page.

### Sequence diagram

This diagram provides a high-level visual depiction of SecureDrop Protocol.

```mermaid
sequenceDiagram

actor Source

box News Organization
participant Server as Newsroom<br>(Server)
actor Journalist
participant Newsroom as Newsroom<br>(Signing)
end

participant FPF

activate FPF
Note over FPF: 1. FPF signing setup

activate Newsroom
Note over Newsroom, FPF: 2. Newsroom signing setup
deactivate FPF

activate Server
loop Each of m journalists
activate Journalist
Note over Journalist, Newsroom: 3.1. (offline) Journalist initial key setup
Note over Server, Journalist: 3.1. Journalist enrollment
deactivate Newsroom

Note over Journalist, Server: 3.2. Setup and periodic replenishment<br>of n signed key bundles
end

activate Source
Note over Source, Server: 4. Source fetches welcome bundle<br>and derives keys
alt Source → Journalist
Note over Source, Server: 5. Sender fetches keys for m journalists<br>and verifies their authenticity
Note over Source, Server: 6. Sender submits a message<br>(m copies)
Note over Server, Journalist: 7. Receiver fetches and decrypts messages
else Journalist → Source
Note over Journalist, Server: 5. Sender fetches keys for m journalists<br>and verifies their authenticity
Note over Server, Journalist: 6. Sender submits a message<br>(m copies, reply case)
Note over Source, Server: 7. Receiver fetches and decrypts messages
end
deactivate Source
deactivate Journalist
deactivate Server
```

## API

The public API consists of four requests. All are unauthenticated and stateless. Request and response [objects] are defined below.

| Request                  | Sent by                    | Server response                                                             | Described in               |
| ------------------------ | -------------------------- | --------------------------------------------------------------------------- | -------------------------- |
| `RequestKeys()`          | Sender, Receiver           | (`WelcomeBundle` and `Roster`)                                              | [Step 4], [Step 5]         |
| `SendMessage(C_S, X, Z)` | Sender, once per recipient | Stores the ciphertexts and message delivery hint, or rejects the submission | [Step 6]                   |
| `RequestMessages()`      | Receiver                   | `MAX_MESSAGES` challenges $challs$                                          | [Step 7][message-fetching] |
| `GetMessage(cid)`        | Receiver                   | The ciphertext tuple $C_S$ stored under message ID $cid$                    | [Step 7][message-fetching] |

The authenticated administrator and journalist APIs are described in [step 3.1], [step 3.2] and [step 3.3].

## Version

The protocol is defined with a single integer version that identifies the cryptographic suite and wire and encoding formats. This includes

- Breaking changes in the wire and encoding formats of any message
- The cryptographic suite used for the SD-PKE and SD-APKE ciphertexts.

A version can either be updated to a newer version, or revoked. Revoking a version can occur (1) if there is a security critical issue in parsing, format, padding or other issue or (2) if there is a weakness in the cryptographic primitives. If a version is revoked because of cryptographic weakness, messages encrypted with that version MUST be discarded and both long-term and short-lived keys MUST be rotated (see [rotation][step 3.3] for journalists and [source key derivation][step 4] for sources).

The version is never transmitted in cleartext: it is encoded as a [`Version`][objects] and bound to every message through the HPKE `info` parameter of both the [SD-PKE] and [SD-APKE] ciphertexts. We assume that client software is synchronized through regular updates and the server and client software pins `VERSION` and `SUPPORTED_VERSIONS` (see [config]). `SUPPORTED_VERSIONS` includes the current `VERSION` and previous versions to allow successful encryption and decryption of messages still on the server during a version update. Journalists' long-term encryption keys and source keys are regenerated only if the version change their types. Since a journalist's verification key stays the same, the newsroom does not require manual verification. For details on a rotation procedure, see [version rollouts](./README.md#version-rollouts).

- Journalists MUST sign long-term keys and key bundles under each version in `SUPPORTED_VERSIONS`. Journalists MUST retain key pairs for each version in `SUPPORTED_VERSIONS`.
- The server accepts roster entries and bundles at any `SUPPORTED_VERSIONS` (to allow for transitions in version rollout), and MUST delete any keys for other versions.
- Senders MUST encrypt with the pinned `VERSION` and MUST only encrypt to journalist keys signed under `VERSION`. Sources MUST send their keys derived with `VERSION`.
- When replying, a journalist encrypts with its pinned `VERSION` to the source keys from the source's most recent message (which may be derived for another version). A known limitation is if those keys are incompatible with `VERSION`, then the journalist cannot reply until the source sends a message at `VERSION`.
- Because a reply's version may differ from the version of the source's keys that were replied to, a source MUST trial decrypt for each version in `SUPPORTED_VERSIONS` (see [decrypt messages](#receiver-decrypt-message)).
- Receivers MUST discard messages whose version is not in `SUPPORTED_VERSIONS`.

See [Protocol versioning](./README.md#protocol-versioning) for version rollouts and security considerations.

## Keys

Protocol participants (sources, journalists) have separate keys for message encryption, metadata encryption and message fetching.
Journalists also have signing keys and long-term message authentication keys, and generate a pool of usable message/metadata keys.
The newsroom and FPF have signing keys to confer trust on journalists and newsrooms respectively.

### Key hierarchy

<!-- as of b1e4d41 -->

Throughout this document, keys are notated as $component_{owner}^{scheme}$, where:

- $`component \in \{sk, pk, vk\}`$ for private ($sk$) or public ($pk$ or $vk$) components
- $`owner \in \{FPF, NR, J, S\}`$ for FPF, newsroom $NR$, journalist $J$, or source $S$
- $`scheme \in \{fetch, sig, APKE, PKE\}`$ for:
  - $fetch$ for [message-fetching keys][message-fetching]
  - $sig$ for Ed25519 signatures
  - $APKE = \text{SD-APKE}$ ($APKE_E$ if short-term) for [message encryption keys][SD-APKE]
  - $PKE = \text{SD-PKE}$ ($PKE_E$ if short-term) for [metadata encryption keys][SD-PKE]

FPF keys:

| Private Key      | Public Key       | Purpose | Lifetime  | Algorithm | Signed by | Bundled in |
| ---------------- | ---------------- | ------- | --------- | --------- | --------- | ---------- |
| $sk_{FPF}^{sig}$ | $vk_{FPF}^{sig}$ | Signing | Long-term | Ed25519   |           |            |

Newsroom keys:

| Private Key     | Public Key      | Purpose | Lifetime  | Algorithm | Signed by        | Bundled in       |
| --------------- | --------------- | ------- | --------- | --------- | ---------------- | ---------------- |
| $sk_{NR}^{sig}$ | $vk_{NR}^{sig}$ | Signing | Long-term | Ed25519   | $sk_{FPF}^{sig}$ | [Welcome bundle] |

Journalist keys:

| Private Key         | Public Key          | Purpose       | Lifetime    | Algorithm                                     | Signed by       | Bundled in          |
| ------------------- | ------------------- | ------------- | ----------- | --------------------------------------------- | --------------- | ------------------- |
| $sk_J^{sig}$        | $vk_J^{sig}$        | Signing       | Long-term   | Ed25519                                       | $sk_{NR}^{sig}$ | [Roster]            |
| $sk_J^{fetch}$      | $pk_J^{fetch}$      | Fetching      | TBD[^6]     | ristretto255                                  | $sk_J^{sig}$    | [Roster]            |
| $sk_J^{APKE}$       | $pk_J^{APKE}$       | Message (out) | Long-term   | DHKEM(X25519, HKDF-SHA256) + ML-KEM-768 [^13] | $sk_J^{sig}$    | [Roster]            |
| $sk_{J,i}^{APKE_E}$ | $pk_{J,i}^{APKE_E}$ | Message (in)  | Short-lived | DHKEM(X25519, HKDF-SHA256) + ML-KEM-768 [^13] | $sk_J^{sig}$    | [Signed key bundle] |
| $sk_{J,i}^{PKE_E}$  | $pk_{J,i}^{PKE_E}$  | Metadata (in) | Short-lived | X-Wing(X25519, ML-KEM-768)                    | $sk_J^{sig}$    | [Signed key bundle] |

Source keys:

| Private Key    | Public Key     | Purpose  | Lifetime      | Algorithm                                     | Signed by | Bundled in   |
| -------------- | -------------- | -------- | ------------- | --------------------------------------------- | --------- | ------------ |
| $sk_S^{fetch}$ | $pk_S^{fetch}$ | Fetching | Permanent[^7] | ristretto255                                  |           |              |
| $sk_S^{APKE}$  | $pk_S^{APKE}$  | Message  | Permanent[^7] | DHKEM(X25519, HKDF-SHA256) + ML-KEM-768 [^13] |           | [Key bundle] |
| $sk_S^{PKE}$   | $pk_S^{PKE}$   | Metadata | Permanent[^7] | X-Wing(X25519, ML-KEM-768)                    |           | [Key bundle] |

[^6]: **TODO:** https://github.com/freedomofpress/securedrop-protocol/blob/a0252a8ee7a6e4051c65e4e0c06b63d6ce921110/docs/wip-protocol-0.3.md?plain=1#L87

### Objects

The common key objects are defined below.

```
opaque VerificationKey[32];  /* Ed25519 */
opaque FetchPublicKey[32];  /* ristretto255 */
opaque PKEPublicKey[1216];  /* SD-PKE: X-Wing */
opaque DHAKEMPublicKey[32];
opaque MLKEM768PublicKey[1184];
struct {
  DHAKEMPublicKey dhakem_pk;
  MLKEM768PublicKey mlkem768_pk;
} APKEPublicKey;  /* SD-APKE */

opaque Signature[64];  /* Ed25519 */

uint32 Epoch;

uint16 Version;  /* see "Version" */
```

#### Welcome bundle

The newsroom instance's identity, FPF's endorsement over it, and optionally the newsroom rotation information.

```
struct {
  VerificationKey vk;  /* vk_{NR}^{sig} */
  Signature fpf_sig;  /* σ_FPF^NR */
  optional<Rotation> rot;  /* optional<T> is defined in "Message Formats" */
} WelcomeBundle;

struct {
  VerificationKey prev_vk;  /* vk_{NR,prev}^{sig} */
  Epoch end;  /* e_{end} */
  Signature fpf_rot_sig;  /* σ_FPF^rot */
} Rotation;
```

The specification uses the symbol $`wb`$.

#### Roster

The roster lists journalists currently or previously [enrolled][step 3.1] by the newsroom with their long-term keys, status, and, for only active journalists, their current signed [key bundle].

```
enum {
  active(1),
  expired(2),
  revoked(3),
} JournalistStatus;

struct {
  Version version;  /* version under which journalist_sig and bundle are signed */
  VerificationKey vk;  /* vk_J^{sig} */
  FetchPublicKey fetch_pk;  /* pk_J^{fetch} */
  APKEPublicKey apke_pk;  /* pk_J^{APKE} */
  JournalistStatus status;  /* status_J */
  Signature newsroom_sig;  /* σ_NR^J */
  Signature journalist_sig;  /* σ_J */
  optional<SignedKeyBundle> bundle;  /* bundle_J; optional<T> is defined in "Message Formats" */
} RosterEntry;

enum {
  ok(0),
  unavailable(1),
} RosterAvailability;

struct {
  RosterAvailability availability;
  RosterEntry entries<0..2^32-1>;
} Roster;
```

If `availability` is `unavailable`, the server MUST omit the `bundle` from every `RosterEntry`.

Each roster entry is specific to one version in `SUPPORTED_VERSIONS` (see [version]). A journalist MUST have at most one entry per version, and an enrolled journalist MUST have an active entry for each version in `SUPPORTED_VERSIONS` that they have uploaded long-term keys. Expired (scheduled rotation or unenrollment) or revoked (lost or compromised) journalists MUST also be present while $`\text{Epoch}(t) \leq e + \text{MESSAGE\_RETENTION}`$, where $t$ is the current time and $e$ is the epoch of their last status change (see [config]). The server records the latest status change epoch for each entry; it is not serialized.

The `version` field covers the journalist signature over the long-term keys `journalist_sig` and the short-lived keys `bundle`. The newsroom signature over the journalist covers $vk_J^{sig}$ and status, so all entries for the same journalist long-term key MUST have the same status.

In the specification, a roster entry is written as $`(version, vk_J^{sig}, pk_J^{fetch}, pk_J^{APKE}, status_J, \sigma_{NR}^J, \sigma_J, bundle_J)`$. Let $`roster_{active} \subseteq roster`$ be the set of entries where $`status_J = \texttt{active}`$ and $`version = \texttt{VERSION}`$. Entries at other versions are verified but excluded from $`roster_{active}`$.

#### Signed key bundle

A journalist's [key bundle] and epoch, signed under their long-term signing key.

```
struct {
  Signature sig;  /* σ_{J,i} */
  APKEPublicKey apke_pk;  /* pk_{J,i}^{APKE_E} */
  PKEPublicKey pke_pk;  /* pk_{J,i}^{PKE_E} */
  Epoch epoch;  /* e_{J,i} */
} SignedKeyBundle;  /* 64 + (32 + 1184) + 1216 + 4 = 2500 bytes */
```

A signed key bundle is signed under the `version` of the roster entry that contains it (see [step 3.2]).

### Key setup steps

#### Protocol Step 1: FPF signing setup

FPF (Freedom of the Press Foundation) serves as the root of trust for the
SecureDrop ecosystem.[^2] FPF generates a long-term signing keypair whose
verification key is pinned into client and server software. This key is used to
sign newsroom verification keys, establishing a chain of trust: FPF signs
newsrooms, and newsrooms sign journalists.

| FPF                                                               |
| ----------------------------------------------------------------- |
| $`(sk_{FPF}^{sig}, vk_{FPF}^{sig}) \gets^{\$} \text{SIG.KGen}()`$ |

The server, the journalist client, and the source client MUST be built with
FPF's verification key $vk_{FPF}^{sig}$ pinned.

##### FPF key rotation

Because the FPF verification key $vk_{FPF}^{sig}$ is pinned in software, it is
rotated via software releases. Software MAY pin more than one FPF verification
key, and MUST accept a newsroom signature $\sigma_{FPF}^{NR}$ if it verifies
under any pinned key. A scheduled rotation proceeds as follows:

1. FPF generates a new keypair and releases software that pins both the old and
   the new verification keys.
2. Once that release is deployed, FPF re-executes [step 2] for each
   newsroom, signing $vk_{NR}^{sig}$ and $`\text{server\_id}`$ with the new key. Each newsroom replaces
   $\sigma_{FPF}^{NR}$ in its [welcome bundle].
3. Once all onboarded newsrooms serve the new signature, FPF releases software that pins
   only the new verification key and destroys the old signing key.

If $sk_{FPF}^{sig}$ is compromised, FPF MUST NOT wait for newsrooms to be re-signed
before releasing software without the old verification key.

#### Protocol Step 2: Newsroom signing setup

Each newsroom that operates a SecureDrop instance generates its own signing
keypair. The newsroom sends its verification key and [server ID](#server-id) to FPF, which manually verifies
it (out of band) and signs it.[^2] The resulting signature $\sigma_{FPF}^{NR}$ allows
anyone holding FPF's pinned verification key to verify that this newsroom is
legitimate.

Given:

|       | FPF              |
| ----- | ---------------- |
| Holds | $vk_{FPF}^{sig}$ |
|       | $sk_{FPF}^{sig}$ |

Then:

| Newsroom                                                        |                                                      | FPF                                                                                                                               |
| --------------------------------------------------------------- | ---------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------- |
| $`(sk_{NR}^{sig}, vk_{NR}^{sig}) \gets^{\$} \text{SIG.KGen}()`$ |                                                      |                                                                                                                                   |
|                                                                 | $`\longrightarrow vk_{NR}^{sig}, \text{server\_id}`$ | Verify manually                                                                                                                   |
|                                                                 |                                                      | $`\sigma_{FPF}^{NR} \gets^{\$} \text{SIG.Sign}(sk_{FPF}^{sig}, \texttt{fpf-sig-nr} \Vert vk_{NR}^{sig} \Vert \text{server\_id})`$ |
|                                                                 | $`\sigma_{FPF}^{NR} \longleftarrow`$                 |                                                                                                                                   |

The server MUST be deployed with the newsroom's verification key $vk_{NR}^{sig}$
pinned. The server MUST include the signature $\sigma_{FPF}^{NR}$ in the [welcome bundle].

##### Address Binding

$`\sigma_{FPF}^{NR}`$ binds the verification key to the [server ID]. This prevents another instance from replaying the newsroom's welcome bundle, and prevents an instance holding a leaked newsroom signing key from using it to enroll fake journalists. (Since sources send messages to all enrolled journalists, subsequent messages would be delivered to the fake journalists and violate the intended message confidentiality). If a newsroom moves to a new address, or the onion address format changes, it MUST repeat [step 2] with the new address. See [known limitations] for limitations on $`\sigma_{FPF}^{NR}`$ expiration.

##### Newsroom ID

The 32-byte newsroom ID is $`NR = \text{SHA-256}(\texttt{securedrop-nr-v1} \Vert vk_{NR}^{sig})`$ where $vk_{NR}^{sig}$ is the 32-byte public key encoding of the newsroom verification key. This value is computed directly by the server and clients and never sent over the wire. Its uniqueness binds messages, challenges, and source keys to a single newsroom instance to prevent cross-instance replay and linking. FPF's signature over $vk_{NR}^{sig}$ provides implicit authenticity over the newsroom ID.

##### Newsroom key rotation

A newsroom rotates its signing key by re-executing [step 2] with a new keypair.
FPF MUST manually verify the new $vk_{NR}^{sig}$ as if it were an initial enrollment and
issues a new $\sigma_{FPF}^{NR}$. The old key does not authenticate the new one,
so the same procedure is required for scheduled rotation, loss, and compromise.

For a scheduled rotation, FPF SHOULD also issue a rotation signature $\sigma_{FPF}^{rot}$ over the verification keys and the end of the rotation period. See [scheduled newsroom key rotation](#scheduled-newsroom-key-rotation). FPF MUST NOT issue $\sigma_{FPF}^{rot}$ after a loss or compromise. A newsroom MUST NOT perform a scheduled rotation during a rotation period.

The newsroom MUST re-sign every [roster] entry under the new key, preserving
each entry's status. The server MUST replace $vk_{NR}^{sig}$, $\sigma_{FPF}^{NR}$, and every $\sigma_{NR}^{J}$ in a single update, such that
each [roster] verifies under exactly one newsroom key. Journalist keys and their short-lived bundles are unchanged. The newsroom MUST immediately destroy any remaining copies of the previous signing key.

Rotation will change the [newsroom ID] $NR$, so sources will derive new keys. After a compromise, this makes source identities unlinkable across the rotation (e.g. if a compromised newsroom inserted a spurious journalist and tracked source public keys). Source identities before and after a scheduled rotation may optionally be linked with an application-level message that binds their new key to their previous key. See [fetch and decrypt flow] for how $NR_{prev}$ is used during a rotation period.

###### Scheduled newsroom key rotation

The newsroom provides FPF a rotation period length $`e_{rot} = \text{MESSAGE\_RETENTION}`$, after which every message under the previous $NR$ will expire. FPF MUST verify that $`e_{rot} \leq \text{MESSAGE\_EXPIRY\_MEAN} + 5`$ and then issue a rotation signature over the verification keys and an end epoch computed at time $t$ with $`e_{end} = \text{Epoch}(t) + e_{rot} + \text{ROTATION\_DEPLOY\_BUFFER}`$ (see [config]). The newsroom MUST begin serving the new key within $`\text{ROTATION\_DEPLOY\_BUFFER}`$ epochs of FPF issuing $\sigma_{FPF}^{rot}$. The rotation signature is computed with

$`\sigma_{FPF}^{rot} = \text{SIG.Sign}(sk_{FPF}^{sig}, \texttt{fpf-sig-rot} \Vert vk_{NR,prev}^{sig} \Vert vk_{NR}^{sig} \Vert e_{end})`$

where $e_{end}$ is encoded as an [`Epoch`][objects].

The newsroom SHOULD include the `rot` field in the [welcome bundle] until the end of epoch $e_{end}$ to allow source and message continuity. A rotation after a loss or compromise ends any rotation period; the server MUST not include the `rot` field after.

#### Protocol Step 3: Journalist setup

##### 3.1. Journalist initial key setup

<!-- Figure 2 as of b1e4d41 -->

Each journalist generates three long-term keypairs: a signing keypair, an SD-APKE keypair for message encryption (outgoing), and a fetching keypair. Journalists MUST NOT reuse long-term keys across instances. The journalist signs their SD-APKE and fetching public keys with their new signing key and sends the public keys to the newsroom along with the signature and verification key.

The newsroom manually verifies the journalist's verification key (out of band),
then signs it with active status using the newsroom signing key to produce $\sigma_{NR}^{J}$. The
newsroom then verifies the journalist's signature over their public keys. If the signature is
valid, the server stores the journalist's public keys and signatures, and the journalist is considered enrolled and active.

The journalist signs their long-term keys, and the server verifies and stores them, once for each $`version \in \texttt{SUPPORTED\_VERSIONS}`$ (see [version]).

Given:

|       | Newsroom        |
| ----- | --------------- |
| Holds | $vk_{NR}^{sig}$ |
|       | $sk_{NR}^{sig}$ |

Then:

| Journalist                                                                                                              |                                                                                | Newsroom                                                                                                                                            |
| ----------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| $`(sk_J^{sig}, vk_J^{sig}) \gets^{\$} \text{SIG.KGen}()`$                                                               |                                                                                |                                                                                                                                                     |
| $`(sk_J^{APKE}, pk_J^{APKE}) \gets^{\$} \text{SD-APKE.KGen}()`$                                                         |                                                                                |                                                                                                                                                     |
| $`(sk_J^{fetch}, pk_J^{fetch}) \gets^{\$} \text{Ristretto255.KGen}()`$[^8]                                              |                                                                                |                                                                                                                                                     |
| $`\sigma_J \gets^{\$} \text{SIG.Sign}(sk_J^{sig}, \texttt{j-sig-ltk} \Vert version \Vert (pk_J^{APKE}, pk_J^{fetch}))`$ |                                                                                |                                                                                                                                                     |
|                                                                                                                         | $`\longrightarrow (version, vk_J^{sig}, \sigma_J, pk_J^{APKE}, pk_J^{fetch})`$ |                                                                                                                                                     |
|                                                                                                                         |                                                                                | Verify $vk_J^{sig}$ manually, then store $`(vk_J^{sig}, \texttt{active})`$ for $J$                                                                  |
|                                                                                                                         |                                                                                | $`\sigma_{NR}^{J} \gets^{\$} \text{SIG.Sign}(sk_{NR}^{sig}, \texttt{nr-sig} \Vert vk_J^{sig} \Vert \texttt{active})`$                               |
|                                                                                                                         |                                                                                | $`b \gets \text{SIG.Vfy}(vk_J^{sig}, \texttt{j-sig-ltk} \Vert version \Vert (pk_J^{APKE}, pk_J^{fetch}), \sigma_J)`$                                |
|                                                                                                                         |                                                                                | If $`b = 1 \land version \in \texttt{SUPPORTED\_VERSIONS}`$: Store $`(version, \sigma_J, pk_J^{APKE}, pk_J^{fetch})`$ and $\sigma_{NR}^{J}$ for $J$ |

##### 3.2. Setup and periodic replenishment of $n$ signed key bundles

<!-- Figure 3(a) as of b1e4d41 -->

Following [enrollment][step 3.1], each journalist $J$ MUST generate
a pool of [signed key bundles][signed key bundle]. Each signed key bundle is valid for a single epoch. They are not consumed after serving; the server will serve the same epoch key for the entire valid duration preventing key exhaustion. The impact of a short-lived key compromise is limited to the epoch, allowing for a notion of forward secrecy. Epochs are anchored to Unix time so that epoch $`e`$ covers the time interval $`[e \cdot \text{EPOCH}, (e + 1) \cdot \text{EPOCH})`$ where `EPOCH` is a fixed protocol constant in seconds (see [config]).

Short-term keys also require the protocol configuration constants:

- `REPLENISHMENT`: the number of future epochs for which a journalist can upload a bundle in advance
- `SKEW_nr`: the maximum clock difference from the journalist's clock that the server tolerates, in seconds

At enrollment and each periodic replenishment at time `t`, a journalist SHOULD generate one bundle for each epoch in the range $`[e_{current} = \text{Epoch}(t), e_{max} = \text{Epoch}(t) + \text{REPLENISHMENT}]`$ where $`\text{Epoch}(t) = \lfloor t / \text{EPOCH} \rfloor`$.

The bundle payload consists of
a freshly generated short-lived SD-APKE (message) public key and short-lived SD-PKE (metadata) public key, for which the journalist locally retains the complete keypair, and the validity epoch `e`. A signature over the payload with the journalist's long-term signing key is included in the bundle.

<!-- Specify keypair retention based on [fuzzy message expiry](https://github.com/freedomofpress/securedrop-protocol/issues/293) -->

When receiving a signed key bundle for a journalist at time `t`, the server MUST:

- Verify that the bundle's version is in `SUPPORTED_VERSIONS`
- Verify that the journalist's long-term keys are stored for that version ([step 3.1])
- Verify the signature over the version and payload
- Compute the current epoch $`e_{current} = \text{Epoch}(t)`$ and the latest allowable epoch $`e_{max} = \text{Epoch}(t + \text{SKEW}_{nr}) + \text{REPLENISHMENT}`$
- Verify the bundle's epoch is within the inclusive range $`[e_{current}, e_{max}]`$
- Ensure that a bundle for journalist at epoch $`e`$ and the same version is not already stored

If these conditions hold, the server stores the signed key bundle for the given epoch $`e`$. Signatures MUST be checked before the bundle epoch to ensure the server never acts on unauthenticated data. Only one journalist bundle for each epoch must be stored; storing multiple without deletion serves no additional benefit on forward secrecy. The server does not need to subtract `SKEW_nr` from the acceptable range's lower bound, since a bundle with an expired epoch will never be served. Servers MAY respond to journalists with a summary of which bundles were accepted.

These keys are used by other participants to address messages to the journalist. For a short-lived keypair valid in epoch $`e`$, a journalist MUST retain it through epoch $`e + \text{MESSAGE\_RETENTION}`$ and MUST delete it once $`\text{Epoch}(t) > e + \text{MESSAGE\_RETENTION}`$ for forward secrecy (see [config]).

For each key bundle $i$ and each $`version \in \texttt{SUPPORTED\_VERSIONS}`$:[^11]

| Journalist                                                                                                                                          |                                                                                           | Server                                                                                                                                                                                         |
| --------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| $`(sk_{J,i}^{APKE_E}, pk_{J,i}^{APKE_E}) \gets^{\$} \text{SD-APKE.KGen}()`$                                                                         |                                                                                           |                                                                                                                                                                                                |
| $`(sk_{J,i}^{PKE_E}, pk_{J,i}^{PKE_E}) \gets^{\$} \text{SD-PKE.KGen}()`$                                                                            |                                                                                           |                                                                                                                                                                                                |
| $`\sigma_{J,i} \gets^{\$} \text{SIG.Sign}(sk_J^{sig}, \texttt{j-sig-stk} \Vert version \Vert (pk_{J,i}^{APKE_E}, pk_{J,i}^{PKE_E}) \Vert e_{J,i})`$ |                                                                                           |                                                                                                                                                                                                |
|                                                                                                                                                     | $`\longrightarrow (version, \sigma_{J,i}, pk_{J,i}^{APKE_E}, pk_{J,i}^{PKE_E}, e_{J,i})`$ |                                                                                                                                                                                                |
|                                                                                                                                                     |                                                                                           | $`b \gets \text{SIG.Vfy}(vk_J^{sig}, \texttt{j-sig-stk} \Vert version \Vert (pk_{J,i}^{APKE_E}, pk_{J,i}^{PKE_E}) \Vert e_{J,i}, \sigma_{J,i})`$                                               |
|                                                                                                                                                     |                                                                                           | If $`b = 1 \land version \in \texttt{SUPPORTED\_VERSIONS} \land e_{current} \le e_{J,i} \le e_{max}`$: Store $`(version, \sigma_{J,i}, pk_{J,i}^{APKE_E}, pk_{J,i}^{PKE_E}, e_{J,i})`$ for $J$ |

##### 3.3. Journalist long-term key rotation and unenrollment

A journalist rotates their long-term keys by re-executing the initial
[enrollment][step 3.1]. After the newsroom manually verifies the journalist's
new verification key and the signature over the new long-term keys, the newsroom
MUST compute a new signature for the fresh key with active status and re-sign the old $vk_J^{sig}$ with the updated status. Expired status corresponds to a scheduled change and revoked status for loss or compromise.

On unenrollment, the newsroom MUST re-sign the existing entry to the corresponding status (expired or revoked).

In case an expired key is revealed to be compromised, the newsroom MUST re-sign the entry to revoked status. The newsroom MUST NOT re-sign expired or revoked keys to an active status or re-sign revoked keys to expired status; this indicates server misbehavior.

<!-- TODO(#32): KT can detect server misbehavior of disallowed key status changes -->

The server SHOULD remove expired and revoked entries from the roster once the retention window in [roster] passes.

The server MUST remove stored short-lived bundles associated with the journalist's previous or expired verification key. Journalists SHOULD upload new bundles associated with their new long-term signing key after enrollment. Messages encrypted to the previous bundles may still be stored on the server, so journalists MAY retain prior bundle keypairs until the message expiry time removes all associated messages on the server.

#### Protocol Step 4: Source key setup

Before deriving keys, a source MUST fetch the [welcome bundle] and verify it as specified in [step 5] to compute the $NR$ from the verified $vk_{NR}^{sig}$ (see [newsroom id]).

To begin each session, a source MUST enter (on their first visit) or reenter
(on a subsequent visit) a $passphrase$ encoded as a 12-word [BIP39] mnemonic.
The mnemonic encodes 128 bits of entropy plus a 4-bit checksum carried in the
trailing bits of the final word, which checks for single-word typos. The
application SHOULD verify the checksum before passing $passphrase$ to the
key-derivation procedure specified below.

The 16-byte BIP39 entropy is used directly as the master key $mk$. From $mk$,
four private keys are derived using a domain-separated KDF,
instantiated as [HKDF-SHA256][RFC 5869] with $mk$ as the input keying material,
the fixed ASCII application-specific salt `securedrop-source-v1` as
the `salt` parameter, the per-key label below concatenated with $NR$ (see [newsroom id]), and an
output length of $n$ bits as required by each consumer:

- 256 bits for $sk_S^{APKE}(\text{DH})$ and $sk_S^{PKE}$
- 512 bits for $sk_S^{fetch}$ and $sk_S^{APKE}(\text{ML-KEM})$

All source keys are long-term, fully determined by the passphrase, and unlinkable across different newsrooms. If a routine version update impacts key types, then the source MUST compute keys for the previous version in order to fetch messages encrypted with the previous version that remain on the server.

| Source                                                                                                                                      |
| ------------------------------------------------------------------------------------------------------------------------------------------- |
| $`wb, \_ \gets \texttt{RequestKeys}()`$; verify per [step 5]                                                                                |
| $`NR \gets \text{SHA-256}(\texttt{securedrop-nr-v1} \Vert vk_{NR}^{sig})`$                                                                  |
| $`mk \gets \text{BIP39.Entropy}(passphrase)`$                                                                                               |
| $`sk_S^{fetch} \gets \text{KDF}(mk, \texttt{sourcefetchkey} \Vert NR)`$                                                                     |
| $`sk_S^{APKE}(\text{DH}) \gets \text{KDF}(mk, \texttt{sourceAPKEkey-dh} \Vert NR)`$                                                         |
| $`sk_S^{APKE}(\text{ML-KEM}) \gets \text{KDF}(mk, \texttt{sourceAPKEkey-mlkem} \Vert NR)`$                                                  |
| $`sk_S^{PKE} \gets \text{KDF}(mk, \texttt{sourcePKEkey} \Vert NR)`$                                                                         |
| If $NR_{prev}$ exists, compute $sk_{S,prev}^{fetch}, sk_{S,prev}^{APKE}, sk_{S,prev}^{PKE}$                                                 |
| For each $`v \in \texttt{SUPPORTED\_VERSIONS} \setminus \{\texttt{VERSION}\}`$, compute $sk_{S,v}^{fetch}, sk_{S,v}^{APKE}, sk_{S,v}^{PKE}$ |

$\text{BIP39.Entropy}()$ parses the mnemonic and returns the 16-byte entropy, or
returns $\bot$ if the checksum fails to verify.

The BIP39 wordlist is static; a source's mnemonic remains valid indefinitely.
BIP39 also defines wordlists for nine other languages; implementations MAY
support any. Note that $mk$ is a 128-bit symmetric secret and is not threatened by quantum
attack (see [NIST IR 8547][nist-ir-8547] §4.1.3).

Note that $sk_S^{APKE}$ is a key tuple: SD-APKE requires separate DH-AKEM and ML-KEM-768
components, each derived independently using its own `info` label.

As with the journalist, $`(sk_S^{fetch}, pk_S^{fetch})`$ key generation uses the ristretto255 prime order group [RFC 9496].

## Messaging protocol

The sending party begins the messaging protocol by fetching and verifying journalist keys.
They then compose a message that is encrypted individually to each journalist, separately encrypt information required for message decryption ("metadata") and message delivery, and upload these to the server.

The protocol composes two modes of [Hybrid Public-Key Encryption (RFC 9180)][RFC 9180]:

- For message encryption, SD-APKE wraps HPKE `mode_auth_psk`, following listing
  17 of Alwen et al. (2023), ["The Pre-Shared Key Modes of HPKE"][alwen-2023].
- For metadata encryption, SD-PKE is an instantiation of [HPKE
  `mode_base`][RFC 9180 §5.1.1].

To check for messages, a recipient runs a challenge-based fetching protocol.

### Notation

<!-- Section 4 as of b1e4d41 -->

> [!NOTE]
> In the listings that follow, mathematical syntax uses `-` for the empty
> string, while Python pseudocode uses `None`. In tuples, `_` denotes a value we
> don't care about for the current operation.

| Scheme               | Function                                                                               | Use                                                                                                                                                                                                                       |
| -------------------- | -------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
|                      | $`k \gets \text{KDF}(ik, params)`$                                                     | Derive a key from input key $ik$ and $params$                                                                                                                                                                             |
| `SIG`                | Signature scheme                                                                       |                                                                                                                                                                                                                           |
|                      | $`(sk, vk) \gets^{\$} \text{KGen}()`$                                                  | Generate keys                                                                                                                                                                                                             |
|                      | $`\sigma \gets^{\$} \text{Sign}(sk, \text{len}(tag) \Vert tag \Vert m)`$               | Sign a preimage[^12] $m$ with tag $tag$ using a signing key $sk$                                                                                                                                                          |
|                      | $`b \in \{0, 1\} \gets \text{Vfy}(vk, \text{len}(tag) \Vert tag \Vert m, \sigma)`$     | Verify signature $\sigma$ over a preimage[^12] $m$ with tag $tag$ using a verification key $vk$                                                                                                                           |
| `AEAD`               | Nonce-based authenticated encryption with associated data                              |                                                                                                                                                                                                                           |
|                      | $`c \gets \text{Enc}(k, nonce, ad, m)`$                                                | Encrypt a message $m$ using a key $k$, a nonce $nonce$, and associated data $ad$                                                                                                                                          |
|                      | $`m \gets \text{Dec}(k, nonce, ad, c)`$                                                | Decrypt a ciphertext $c$; rest as above                                                                                                                                                                                   |
| [`SD-PKE`][SD-PKE]   | [Public-key encryption][SD-PKE]                                                        |                                                                                                                                                                                                                           |
|                      | $`(sk, pk) \gets^{\$} \text{KGen}()`$                                                  | Generate keys                                                                                                                                                                                                             |
|                      | $`c \gets^{\$} \text{Enc}(pk, m, ad, info)`$                                           | Encrypt a message $m$ to a recipient's public key $pk$, associated data $ad$, and $info$                                                                                                                                  |
|                      | $`m \gets \text{Dec}(sk, c, ad, info)`$                                                | Decrypt a ciphertext $c$ using a recipient's private key $sk$; rest as above                                                                                                                                              |
| [`SD-APKE`][SD-APKE] | [Authenticated public-key encryption][SD-APKE]                                         |                                                                                                                                                                                                                           |
|                      | $`(sk, pk) \gets^{\$} \text{KGen}()`$                                                  | Generate keys                                                                                                                                                                                                             |
|                      | $`c = ((c_1, c'), c_2) \gets^{\$} \text{AuthEnc}(sk, pk, m, ad, version, info\_incl)`$ | Encrypt a message $m$ to a recipient's public key $pk$ using private key $sk$, associated data $ad$, $version$, and $`info\_incl`$                                                                                        |
|                      | $`m \gets \text{AuthDec}(sk, pk, c, ad, version, info\_incl)`$                         | Decrypt a ciphertext $c$ using a recipient's private key $sk$ and a sender's public key $pk$; rest as above                                                                                                               |
| `Ristretto255`       | $`(sk, pk) \gets^{\$} \text{KGen}()`$                                                  | Generate a ristretto255 Diffie–Hellman keypair by sampling $`x \gets^{\$} \mathbb{F}_\ell`$, the ristretto255 scalar field, and computing $`pk = x \cdot B`$, where $`B \in \mathbb{G}_{\mathrm{R255}}`$ is the basepoint |
|                      | $`K \gets \text{DH}(sk, pk')`$                                                         | Perform a Diffie–Hellman agreement between two ristretto255 keys, where $`K = sk \cdot pk' = sk' \cdot pk \in \mathbb{G}_{\mathrm{R255}}`$                                                                                |

All ristretto255 public keys and DH shares, including $pk^{fetch}$, $X$, $Z$, and $Q_k$, MUST be decoded per [RFC 9496], and the identity element MUST be rejected.

### Message encryption (SD-APKE)

SD-APKE is message encryption using Hybrid Public Key Encryption with an authenticated KEM ($\text{AKEM}$), plus a post-quantum KEM ($`\text{KEM}_{PQ}`$) used to provide the [ML-KEM shared secret] as input into the key schedule.
Its components are described below.
Because it combines two constructions, the SD-APKE encryption key is a tuple of the $\text{AKEM}$ key and the $\text{KEM}_{PQ}$ key. See [SD-APKE `AuthEnc`/`AuthDec` `KGen()`][sd-apke-authenc] for details.

#### SD-APKE `AuthEnc`/`AuthDec`

$\text{SD-APKE}[\text{KEM}_{PQ}, \text{AKEM}, \text{AEAD}]$ is constructed with:

- $\text{KEM}_{PQ} =$ ML-KEM-768
- HPKE's [single-shot `SealAuthPSK()` and `OpenAuthPSK()` APIs][RFC 9180 §6.1]; see also [Appendix: pskAPKE][pskAPKE]

via a wrapper function that connects them.

HPKE's `SealAuthPSK()`/`OpenAuthPSK()` use:

- $\text{AKEM}$, a [(DH-based) Authenticated KEM][RFC 9180 §4.1] with $\text{DHKEM}(\text{Group}, \text{KDF})$ = ([X25519][RFC 9180 §7.1], [HKDF-SHA256][RFC 9180 §7.1]); see also [Appendix: AKEM][AKEM]
- $\text{KS} =$ HPKE's [`KeySchedule()`][RFC 9180 §5.1] with [HKDF-SHA256][RFC 9180 §7.2]
- $\text{AEAD} =$ ChaCha20Poly1305

Senders and receivers MUST also possess a ristretto255 fetching keypair $(sk^{fetch}, pk^{fetch})$, and have access to the other party's public fetching key, $pk^{fetch}$, as they do with message keys.

| Syntax                                                                                                                                                                  | Description                                                                                                                                 |
| ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| $`(sk_S^{APKE}, pk_S^{APKE}) \gets^{\$} \text{KGen}()`$                                                                                                                 | Generate keys                                                                                                                               |
| $`((c_1, c'), c_2) \gets^{\$} \text{AuthEnc}(sk_S^{APKE} = (sk_S^{AKEM}, sk_S^{PQ}), pk_R^{APKE} = (pk_R^{AKEM}, pk_R^{PQ}), m, ad, version, info\_incl=pk_R^{fetch})`$ | Encrypt a message $m$ with associated data $ad$, including $version$ and $pk_R^{fetch}$ as part of the additional authenticated information |
| $`m \gets \text{AuthDec}(sk_R^{APKE} = (sk_R^{AKEM}, sk_R^{PQ}), pk_S^{APKE} = (pk_S^{AKEM}, pk_S^{PQ}), ((c_1, c'), c_2), ad, version, info\_incl=pk_R^{fetch})`$      | Decrypt a message $m$ with associated data $ad$, including $version$ and $pk_R^{fetch}$ as part of the additional authenticated information |

Concretely:

```python
PSK_ID = "SD-pskAPKE"
VERSION = 1  # senders always encrypt with the pinned version

def KGen():
    (sk1, pk1) = AKEM.KGen()
    (sk2, pk2) = KEM_PQ.KGen()
    sk = (sk1, sk2)
    pk = (pk1, pk2)
    return (sk, pk)

def AuthEnc(
        sk=(skS1, skS2),  # NB. invalid Python syntax for parity with the mathematical signature
        pk=(pkR1, pkR2),
        m, ad, version=VERSION, info_incl=pkR_fetch): # Sender commits to recipient fetch pubkey here
    pkS = (skS1.public(), skS2.public())
    (c2, K2) = KEM_PQ.Encap(pkR=pkR2)
    # `info` parameter binds all of: version, c2, 'info_incl' (pkR_fetch), and pkS to encryption context
    info_param = u16_be(version) + c2 + info_incl + pkS
    (c1, cp) = HPKE.SealAuthPSK(skS=skS1, pkR=pkR1, psk=K2, psk_id=PSK_ID, m=m, ad=ad, info=info_param)  # where cp = c'
    return ((c1, cp), c2)

def AuthDec(
        sk=(skR1, skR2),  # NB. invalid Python syntax for parity with the mathematical signature
        pk=(pkS1, pkS2),
        c1, cp, c2,  # where cp = c' in ((c1, cp), c2)
        ad, version, info_incl=pkR_fetch):  # version under which the SD-PKE ciphertext decrypted
    K2 = KEM_PQ.Decap(skR=skR2, enc=c2)

    # Reconstruct info parameter
    info_reconstructed = u16_be(version) + c2 + info_incl + pk  # version + c2 + pkR_fetch + pkS
    m = HPKE.OpenAuthPSK(pkS=pkS1, skR=skR1, psk=K2, psk_id=PSK_ID, c1=c1, cp=cp, ad=ad, info=info_reconstructed)
    return m
```

##### HPKE `info` parameter

The `info` parameter commits to information not otherwise bound to the [authenticated encrypted ciphertext][RFC 9180 §8.1.2]. The sender supplies `pkR_fetch` (recipient's fetch public key) to the `AuthEnc` wrapper function, but the final `info` parameter passed to `HPKE.SealAuthPSK` includes: the [version], as a fixed-width prefix; `c2` (the [ML-KEM ciphertext]); `pkS` (sender's SD-APKE public key); and `pkR_fetch`.

This `info` parameter MUST NOT be transmitted with the ciphertext by the underlying AEAD, since it includes cleartext public keys, which are identifying.
Conformant implementations of HPKE pass the `info` parameter to [`KeySchedule()`][RFC 9180 §5.1] but do not transmit it with the ciphertext.

The receiver reconstructs the `info` parameter using: the version under which the [SD-PKE ciphertext][metadata ciphertext] decrypted; `c2` (transmitted in encrypted message payload); `pkS` (by decrypting the [SD-PKE ciphertext][metadata ciphertext]), and `pkR_fetch` (not transmitted, receiver knows their own key).

HPKE decryption will fail unless sender and receiver use the same values for all these components. Because the version is a fixed-width prefix, it also determines the lengths of the components that follow it, so the encoding of `info` is unambiguous across versions.

This `info` parameter is greater than 64 bytes. Implementors MUST ensure that the HPKE implementation and the underlying AEAD support a sufficiently long `info` parameter, or implement a modification to the protocol that hashes the concatenated values to the supported `info` length.

**Why this `info` parameter?** Via the `info` parameter (and the associated data `ad` for the newsroom ID), the sender binds material to the SD-APKE ciphertext:

| Component                                  | Purpose                                                       | How transmitted                                                                            | Where authenticated                              | Authentication prevents?                   |
| ------------------------------------------ | ------------------------------------------------------------- | ------------------------------------------------------------------------------------------ | ------------------------------------------------ | ------------------------------------------ |
| [Version]                                  | Select key schedule and formats                               | Not transmitted; also bound in the SD-PKE `info`                                           | **Commit to in `info`**                          | Version confusion and downgrade            |
| Sender $pk_S^{PKE}$, sender $pk_S^{fetch}$ | Attach to receive replies                                     | Inside SD-APKE (authenticated)                                                             | Transmitted inside PQ/T authenticated ciphertext | Key-swapping                               |
| Sender $pk_S^{APKE}$                       | Sender authentication                                         | Inside SD-PKE ct (SD-APKE.DH-AKEM via underlying AEAD, SD-APKE.MLKEM **unauthenticated.**) | **Commit to in `info`**                          | Forged sender                              |
| Receiver fetch pubkey                      | Send to intended recipient                                    | Not transmitted, but DH share used in message hint                                         | **Commit to in `info`**                          | Ciphertext relay/hint swap by impersonator |
| [ML-KEM ciphertext] (`c2`)                 | Receiver runs `Decap()` to recover the [ML-KEM shared secret] | Transmitted in message envelope (unauthenticated)                                          | **Commit to in `info`**                          | [Re-encaps attacks][re-encaps]             |
| Newsroom ID $NR$                           | Bind to the newsroom instance                                 | Not transmitted, computed from $vk_{NR}^{sig}$                                             | **Pass as AEAD `ad`**                            | Cross-instance ciphertext replay           |

> [!NOTE]
> Although the DH-AKEM portion of `pkS` is already implicitly authenticated by its use in the [DH-AKEM construction][RFC 9180 §4.1], the entire `pkS` is attached for clarity, parity with formal verification methods that treat the combined key as an opaque type, and ease of future drop-in replacement if a suitable PQ-authenticated construction to replace SD-APKE emerges.

### Metadata encryption (SD-PKE)

<!-- Figure 6 as of b1e4d41 -->

$\text{SD-PKE}[\text{KEM}_H, \text{AEAD}, \text{KS}]$ instantiates [HPKE
`mode_base`][RFC 9180 §5.1.1] with:

- $\text{KEM}_H =$ X-Wing
- $\text{AEAD} =$ ChaCha20Poly1305
- $\text{KS} =$ HPKE's [`KeySchedule()`][RFC 9180 §5.1] with [HKDF-SHA256][RFC 9180 §7.2]

| Syntax                                                      | Description                                                  |
| ----------------------------------------------------------- | ------------------------------------------------------------ |
| $`(sk_S^{PKE}, pk_S^{PKE}) \gets^{\$} \text{KGen}()`$       | Generate keys                                                |
| $`(c, c') \gets^{\$} \text{Enc}(pk_R^{PKE}, m, aad, info)`$ | Encrypt a message $m$ via HPKE in [`mode_base`][RFC 9180 §5] |
| $`m \gets \text{Dec}(sk_R^{PKE}, (c, c'), aad, info)`$      | Decrypt a message $m$ via HPKE in [`mode_base`][RFC 9180 §5] |

Concretely, using HPKE's [single-shot APIs][RFC 9180 §6.1]:

```python
def KGen():
    (skS, pkS) = KEM_H.KGen()
    return (skS, pkS)

def Enc(pkR, m, aad, info):
    c, cp = HPKE.SealBase(pkR=pkR, info=info, aad=aad, pt=m)  # where cp = c'
    return (c, cp)

def Dec(skR, (c, cp), aad, info):  # where cp = c' in (c, cp)
    m = HPKE.OpenBase(enc=c, skR=skR, info=info, aad=aad, ct=cp)
    return m
```

The sender passes its pinned `VERSION`, encoded as a [`Version`][objects], as the `info` parameter, and an empty `aad`. The receiver passes the version it is trying (see [step 7][message-fetching]). A ciphertext therefore only decrypts under the version it was encrypted for.

### Messaging protocol steps

Sources and journalists use different [setup steps][key setup steps] to manage their encryption keys.
By contrast, messaging protocol steps are
_role-agnostic_ and _turn-specific_. Except where otherwise noted, sources and
journalists execute the same fetching step (5), sending step (6), and receiving
step (7), in any order.

Only a source can initiate a conversation. In other words, a source is always
the first sender.

#### Protocol Step 5: Sender fetches keys and verifies their authenticity

<!-- Figure 3(b) as of b1e4d41 -->

The server answers a sender's `RequestKeys` request with:

1. The [welcome bundle].
2. The [roster], including a valid short-lived [signed key bundle] for each active journalist. See [Short-lived key exhaustion](./README.md#short-lived-key-exhaustion).

At time $`t`$, the server MUST only serve bundles whose epoch equals $`\text{Epoch}(t)`$. It SHOULD delete expired bundles whose epoch is less than $`\text{Epoch}(t)`$. It MAY serve the same bundle to multiple senders during its valid epoch.

If the server's $database$ cannot store one message per active journalist in the [roster] without exceeding `MAX_MESSAGES`, the server MUST set `availability` to `unavailable` and omit all signed key bundles in each `RosterEntry` from `RequestKeys` (see [roster]). It still serves the [roster], which receivers need in [step 7][message-fetching]. A sender learns that the server is at capacity prior to composing a message, rather than having it rejected at submission time. A sender (source or journalist) who receives no key bundles SHOULD NOT submit a message.

A sender MUST verify the welcome bundle and roster from the same response before use and MUST NOT combine either with one cached from an earlier response. It MUST verify according to [sender: verify keys](#sender-verify-keys). Aborts indicate server misbehavior.

Given:

|                               | Anyone                                                |
| ----------------------------- | ----------------------------------------------------- |
| Pinned in client              | $vk_{FPF}^{sig}$                                      |
| Pinned in client              | `VERSION`, `SUPPORTED_VERSIONS`                       |
| From `RequestKeys`            | $vk_{NR}^{sig}$, $\sigma_{FPF}^{NR}$                  |
| From `RequestKeys` (optional) | $vk_{NR,prev}^{sig}$, $e_{end}$, $\sigma_{FPF}^{rot}$ |
| Computed by client            | $`\text{server\_id}`$                                 |
| Computed by client            | $NR$                                                  |
| Computed by client (optional) | $NR_{prev}$                                           |

If more than one FPF verification key is pinned (see [FPF key rotation]), the
check against $vk_{FPF}^{sig}$ below passes if it succeeds under any pinned key.

The client computes $`\text{server\_id}`$ from the host it connects to and computes $NR$ from the verified $vk_{NR}^{sig}$. It MUST NOT accept a $`\text{server\_id}`$ or $NR$ from the server.

During a scheduled rotation, a client MUST also compute the previous newsroom ID $NR_{prev}$ after verifying $\sigma_{FPF}^{rot}$ and $e_{end}$. This is only used to derive old source keys and for trial ciphertext decryption.

Then at each party's current time `t`:

| Sender                                            |                                   | Server                                            |
| ------------------------------------------------- | --------------------------------- | ------------------------------------------------- |
|                                                   | $\longrightarrow$ `RequestKeys()` |                                                   |
|                                                   |                                   | [Select keys](#server-select-keys) $`wb, roster`$ |
|                                                   | $`wb, roster \longleftarrow`$     |                                                   |
| [Verify keys](#sender-verify-keys) $`wb, roster`$ |                                   |                                                   |

##### Server: select keys

On `RequestKeys`, the server:

1. $`wb \gets (vk_{NR}^{sig}, \sigma_{FPF}^{NR}, rot)`$ where $rot = \bot$ outside a [newsroom key rotation](#newsroom-key-rotation)
2. Set $`roster.entries \gets \emptyset`$, then for all journalists $J$ and each $`version \in \texttt{SUPPORTED\_VERSIONS}`$ for which $J$ has stored long-term keys:
   1. If $status_J = \texttt{active}$, set $bundle_J$ to the key bundle with epoch $`e = \text{Epoch}(t)`$ signed under $version$ else $bundle_J \gets \bot$
   2. $`roster.entries \gets roster.entries \cup \{(version, vk_J^{sig}, pk_J^{fetch}, pk_J^{APKE}, status_J, \sigma_{NR}^J, \sigma_J, bundle_J)\}`$
3. If $`\lvert database \rvert + \lvert roster_{active} \rvert \gt \text{MAX\_MESSAGES}`$: sets $`roster.availability \gets \texttt{unavailable}`$ and $`bundle_J \gets \bot`$ for every entry
4. Else sets $`roster.availability \gets \texttt{ok}`$
5. Sends $`wb, roster`$ to the sender

**Key unavailability**: If $`bundle_J = (pk_{J,i}^{APKE_E}, pk_{J,i}^{PKE_E}, e = \text{Epoch}(t)), \sigma_{J,i}`$ is unavailable for $`J`$ at time $`t`$, $`bundle_J \gets \bot`$ (no "key of last resort" approach).

##### Sender: verify keys

On receiving $`wb, roster`$, the sender:

1. If $`\text{SIG.Vfy}(vk_{FPF}^{sig}, \texttt{fpf-sig-nr} \Vert vk_{NR}^{sig} \Vert \text{server\_id}, \sigma_{FPF}^{NR}) = 0`$: abort
2. If $`wb.rot \neq \bot`$ and $`\text{SIG.Vfy}(vk_{FPF}^{sig}, \texttt{fpf-sig-rot} \Vert vk_{NR,prev}^{sig} \Vert vk_{NR}^{sig} \Vert e_{end}, \sigma_{FPF}^{rot}) = 0`$: abort
3. If $`wb.rot \neq \bot`$ and $`\text{Epoch}(t - \text{SKEW}_c) > e_{end}`$: set $`vk_{NR,prev}^{sig} \gets \bot`$
4. $`seen \gets \emptyset`$
5. $`\forall (version, vk_J^{sig}, pk_J^{fetch}, pk_J^{APKE}, status_J, \sigma_{NR}^J, \sigma_J, bundle_J) \in roster`$:
   1. If $`\text{SIG.Vfy}(vk_{NR}^{sig}, \texttt{nr-sig} \Vert vk_J^{sig} \Vert status_J, \sigma_{NR}^{J}) = 0`$: abort
   2. If $`\text{SIG.Vfy}(vk_J^{sig}, \texttt{j-sig-ltk} \Vert version \Vert (pk_J^{APKE}, pk_J^{fetch}), \sigma_J) = 0`$: abort
   3. If $`(vk_J^{sig}, version) \in seen`$: abort. Else $`seen \gets seen \cup \{(vk_J^{sig}, version)\}`$
   4. If there exists another entry with $vk_J^{sig}$ and a status not equal to $status_J$: abort
   5. If $`bundle_J \neq \bot`$:
      1. If $`status_J \neq \texttt{active}`$ or $`roster.availability = \texttt{unavailable}`$: abort
      2. Let $`(\sigma_{J,i}, pk_{J,i}^{APKE_E}, pk_{J,i}^{PKE_E}, e_{J,i}) \gets bundle_J`$
      3. If $`\text{SIG.Vfy}(vk_J^{sig}, \texttt{j-sig-stk} \Vert version \Vert (pk_{J,i}^{APKE_E}, pk_{J,i}^{PKE_E}) \Vert e_{J,i}, \sigma_{J,i}) = 0`$: abort
      4. If $`\lnot(\text{Epoch}(t - \text{SKEW}_c) \le e_{J,i} \le \text{Epoch}(t + \text{SKEW}_c))`$: abort
6. Senders only use entries in $`roster_{active}`$, that is, active entries at `VERSION` (see [roster]). Entries at other versions are not used for sending.

#### Protocol Step 6: Sender submits a message

<!-- Figure 3(c) as of b1e4d41 -->

For each recipient, a sender produces a message ciphertext (SD-APKE ciphertext), a metadata ciphertext (SD-PKE ciphertext), and a message delivery hint.

A sender knows their own keys, the newsroom's verification key $vk_{NR}^{sig}$, the verified $roster$ they previously [fetched] containing active journalists' short-lived keys. The epoch of the short-lived MUST be valid at the time the sender submits the message.

The sender MUST use the current [newsroom id] $NR$ as the SD-APKE associated data.

In addition, in the **reply case,** if the sender is a journalist replying to a
source, they also already know their recipient's keys without further
verification.
In this case, they substitute the source's long-term keys
for their own in the recipient list, and address the remaining slots to all other
enrolled journalists.

##### Message ciphertext (SD-APKE ciphertext)

The SD-APKE ciphertext is sender authenticated using classical DH-AKEM implicit authentication, and provides hybrid (post-quantum/traditional) message encryption by including the [ML-KEM shared secret] $K_2$ in the encryption context using [HPKE `mode_auth_psk`][RFC 9180 §5.1.4].
Despite the HPKE mode's name, the [ML-KEM shared secret] is not a true 'pre-shared' key, and functions more like a [KEM combiner][kem-combiners].
Our terminology follows Alwen et al. (2023), ["The Pre-Shared Key Modes of HPKE"][alwen-2023].
The [ML-KEM shared secret] itself provides receiver authentication, but not sender authentication, due to the way it is [constructed][pskAPKE].

The SD-APKE ciphertext carries a [structured plaintext message][message formats].
Sources MUST include their long-term fetching and SD-PKE public keys in this plaintext in order to receive replies, since otherwise recipients cannot know all public key material required to reply to them.
Since recipients always retrieve fresh public keys before responding to a journalist, long-term keys included by journalists inside the structured plaintext message are ignored by recipients during decryption. Journalists SHOULD therefore include placeholder values, including a non-identity fetching key generated using the hash-to-group seed `securedrop-protocol-placeholder-v1` (see [domain separators]).
Journalists MUST always produce both the same size SD-APKE ciphertext (see [ciphertext](#apke-message-ciphertext)) and the same size structured plaintext message as sources.

**One-time drop mode extension**: An extension implementation MAY omit the sender's fetching and SD-PKE keys from the plaintext message, offering improved deniability (no possibility for pending ciphertexts) but forgoing the sender's ability to receive replies.
If this mode is implemented, the structured plaintext message length, or the ciphertext length, MUST NOT be shorter than a plaintext or ciphertext that includes reply keys.

##### Metadata ciphertext (SD-PKE ciphertext)

Because decrypting the SD-APKE ciphertext requires the recipient to know the sender's long-term SD-APKE public key, an SD-PKE ciphertext (metadata ciphertext) delivers this SD-APKE public key, encrypted to the recipient's SD-PKE key, thus keeping the sender's identity hidden from the server, as described in HPKE's metadata protection guidance ([RFC 9180 §9.9]).

The SD-PKE (metadata) ciphertext is unauthenticated, so its contents MUST be committed to in the SD-APKE ciphertext's encryption context.
This is satisfied by the use of implicit authenticated encryption plus the `info` parameter, as described above.

The SD-PKE ciphertext MUST provide hybrid post-quantum/traditional confidentiality.

##### Message delivery hint

The sender also computes a hint from the recipient's fetching key: a fresh
ephemeral DH public key $X = g^x$ and a Diffie–Hellman share $Z =
(pk_R^{fetch})^x$. This lets the recipient privately scan for their messages in
step 7 without disclosing their identity to the server. The server stores the two
ciphertexts and hint under a randomly generated message ID.

The server MUST reject a `SendMessage` submission if $X$ or $Z$ is the identity element: otherwise, any recipient could open the resulting challenge, allowing broadcast messages.

The final message payload to the server includes: the message ciphertext, made up of the [DH-AKEM encapsulated key] $c_1$, its [AEAD ciphertext] $c'$, and the [ML-KEM ciphertext] $c_2$; the metadata ciphertext, made up of the [X-Wing ciphertext] $c$ and its [AEAD ciphertext] $c'$; and the two components of the message delivery hint.

|                                                        | All senders         | Reply case     |
| ------------------------------------------------------ | ------------------- | -------------- |
| From `RequestKeys`                                     | $vk_{NR}^{sig}$     |                |
| Holds                                                  | $sk^{APKE}$         |                |
|                                                        | $sk^{PKE}$          |                |
|                                                        | $sk^{fetch}$        |                |
| [Fetched][fetched] for all $J$                         | $pk_{J,i}^{APKE_E}$ |                |
|                                                        | $pk_{J,i}^{PKE_E}$  |                |
|                                                        | $pk_J^{fetch}$      |                |
|                                                        | $pk_J^{APKE}$       |                |
| [Decrypted] from a previous message sent by source $R$ |                     | $pk_R^{APKE}$  |
|                                                        |                     | $pk_R^{PKE}$   |
|                                                        |                     | $pk_R^{fetch}$ |

Then, for some message $m$, and $`\mu = \text{MESSAGE\_EXPIRY\_MEAN}, w = \text{MESSAGE\_EXPIRY\_HALF\_WIDTH}`$:

| Sender                                         |                                                     | Server                                           |
| ---------------------------------------------- | --------------------------------------------------- | ------------------------------------------------ |
| [Encrypt message](#sender-encrypt-message) $m$ |                                                     |                                                  |
|                                                | $`\longrightarrow \texttt{SendMessage}(C_S, X, Z)`$ |                                                  |
|                                                |                                                     | [Store message](#server-receipt) $`(C_S, X, Z)`$ |

##### Sender: encrypt message

For message $m$, the sender:

1. $`rcpts \gets \{(pk_{J,i}^{APKE_E}, pk_{J,i}^{PKE_E}, pk_J^{fetch}) : (\_, vk_J^{sig}, pk_J^{fetch}, \_, \_, \_, \_, bundle_J) \in roster_{active}, bundle_J \neq \bot, bundle_J = (\_, pk_{J,i}^{APKE_E}, pk_{J,i}^{PKE_E}, \_) \}`$
2. **Reply case:** A journalist $J$ replaces their own entry, holding key bundle $i$, with the key bundle and fetching key of the source $R$ to whom they are replying:
   1. $`rcpts \gets rcpts \setminus \{(pk_{J,i}^{APKE_E}, pk_{J,i}^{PKE_E}, pk_J^{fetch})\}`$
   2. $`rcpts \gets rcpts \cup \{(pk_R^{APKE}, pk_R^{PKE}, pk_R^{fetch})\}`$
3. $`\forall (pk_{R,i}^{APKE}, pk_{R,i}^{PKE}, pk_R^{fetch}) \in rcpts`$:
   1. $`pt \gets \text{Pad}(pk_S^{fetch} \Vert pk_S^{PKE} \Vert m)`$
   2. $`ct^{APKE} \gets \text{SD-APKE.AuthEnc}(sk_S^{APKE}, pk_{R,i}^{APKE}, pt, NR, \texttt{VERSION}, pk_R^{fetch})`$ (see note)
   3. $`ct^{PKE} \gets \text{SD-PKE.Enc}(pk_{R,i}^{PKE}, pk_S^{APKE}, -, \texttt{VERSION})`$
   4. $`C_S \gets (ct^{APKE}, ct^{PKE})`$
   5. $`(x, X) \gets^{\$} \text{Ristretto255.KGen}()`$[^8]
   6. $`Z \gets \text{Ristretto255.DH}(x, pk_R^{fetch})`$
   7. Sends $`\texttt{SendMessage}(C_S, X, Z)`$ to the server

> [!NOTE]
> $\text{SD-APKE.AuthEnc}()$ passes an `info` parameter to the underlying AEAD comprised of `VERSION`, the [ML-KEM ciphertext] $c_2$, $`pk_R^{fetch}`$, and $`pk_S^{APKE}`$. See [HPKE info parameter].

> [!NOTE]
> In the reply case, the keys of the source $R$ to whom the journalist is replying may be derived at a different version than the journalist's `VERSION` in case the version changes key types. The journalist still encrypts with `VERSION`. If the keys are incompatible with the new version, then the journalist must abort and wait until a new message is sent from the source at the updated `VERSION`.

#### Server receipt

The server MUST reject a `SendMessage` submission if its $database$ has reached `MAX_MESSAGES` messages.

> [!NOTE]
> Rejecting submissions reveals that the server is at `MAX_MESSAGES`, and returning $`roster.availability = \texttt{unavailable}`$ in [step 5][fetched] reveals that it is within one message per active journalist of `MAX_MESSAGES`. This is accepted because the alternative, silently accepting and dropping submissions, could result in loss of a legitimate source message.
>
> The check in [step 5][fetched] does not reserve capacity: senders who request keys concurrently may each be served key bundles when capacity is not available for all their messages. This may lead to a case
> in which the server rejects the later submissions, possibly after storing only some of a sender's per-recipient ciphertexts.
> This is accepted because concurrent submissions near `MAX_MESSAGES` are expected to be rare, the sender learns of the rejection, and storing messages beyond `MAX_MESSAGES` would leave them unable to be returned in the fixed-size response in [step 7][message-fetching].

Upon receipt of the message ciphertext, metadata ciphertext, and message delivery hint, the server MUST generate:

- A message ID uniformly at random
- An expiry epoch for fuzzy deletion

The server computes the expiry epoch $`e_{exp} = \text{Epoch}(t) + r`$ by taking the epoch of the current time $t$ plus a random offset epoch $r$. The value $r$ is sampled from the discrete uniform distribution centered at `MESSAGE_EXPIRY_MEAN` with half width `MESSAGE_EXPIRY_HALF_WIDTH` (see [config]). Quantizing to epochs limits precision of the stored value and allows the server to run a scheduled job at that granularity. The server MUST delete a message once the current epoch passes the expiration epoch. The server MUST NOT store the submission time $t$.

On $`\texttt{SendMessage}(C_S, X, Z)`$, the server:

1. If `MAX_MESSAGES` stored: reject
2. $`id \gets^{\$} \{0,1\}^{il}`$ for length $il$
3. $`r \gets^{\$} \{\mu - w, \dots, \mu + w\}`$
4. $`e_{exp} \gets \text{Epoch}(t) + r`$
5. Store $(id, C_S, X, Z, e_{exp})$ in $database$

#### Protocol Step 7: Receiver fetches and decrypts messages

<!-- Figure 3(d) as of b1e4d41 -->

The server will run a challenge-response protocol using the hint generated by the sender on message submission. This ensures that

- An external adversary does not obtain ciphertexts that may leak message content on future user compromise by only delivering ciphertexts to their intended recipients (with high probability).
- An honest server does not learn which client a message was intended for (unlinkability) by preventing an association between a recipient's public key and the ciphertext on the server.
- Avoids observing the volume or pattern of ciphertexts held by the server over time.

##### Challenge encryption

Challenge encryption protects each message ID using a symmetric key derived from a domain-separated KDF instantiated as [HKDF-SHA256][RFC 5869] with

- The canonical ristretto255 encoding of the shared three party DH secret constructed from the message’s delivery hint and a fresh per-message DH share as the input key material
- The fixed ASCII application-specific salt `securedrop-challenge-v1` as the `salt` parameter
- The [newsroom id] at the `info` parameter
- An output length `n` for the underlying AEAD keying material

The server uses the KDF derived key to encrypt the message ID with AEAD, and sets the resulting ciphertext data as `eid_k`.

The server returns a fixed number of challenge pairs with the encryption ID and DH share `(eid_k, Q_k)`. If fewer messages are available, the server generates decoy challenge pairs up to `MAX_MESSAGES` to ensure that the response size does not reveal how many messages are stored on the server. Decoy challenge pairs are computed like real challenge pairs from an all zero message ID and fake challenge hints so that real and decoys are indistinguishable to clients and take the same time to compute. The fake challenge hints MUST be generated independently using a CSPRNG[^15]. The challenge pairs are sorted lexicographically by their encrypted ID on each request to prevent linkability or detection of the decoy challenges; encrypted IDs are indistinguishable from a uniform distribution since keys are generated with ephemeral shares.

##### Fetch and decrypt flow

A receiver knows their own keys, the newsroom's verification key $vk_{NR}^{sig}$, and
the verified $roster$ they previously [fetched].

|                                  | Source                                                                                                      | Journalist                  |
| -------------------------------- | ----------------------------------------------------------------------------------------------------------- | --------------------------- |
| From $wb$ ([fetched])            | $vk_{NR}^{sig}$                                                                                             | $vk_{NR}^{sig}$             |
| From $wb$ ([fetched]) (optional) | $vk_{NR,prev}^{sig}$                                                                                        | $vk_{NR,prev}^{sig}$        |
| Holds                            | $pk_R^{APKE}$                                                                                               | $pk_{R,i}^{APKE} \forall i$ |
|                                  | $pk_R^{PKE}$                                                                                                | $pk_{R,i}^{PKE} \forall i$  |
|                                  | $pk_R^{fetch}$                                                                                              | $pk_R^{fetch}$              |
|                                  | $sk_R^{APKE}$                                                                                               | $sk_{R,i}^{APKE} \forall i$ |
|                                  | $sk_R^{PKE}$                                                                                                | $sk_{R,i}^{PKE} \forall i$  |
|                                  | $sk_R^{fetch}$                                                                                              | $sk_R^{fetch}$              |
| Holds (rotation period)          | $sk_{R,prev}^{fetch}, pk_{R,prev}^{fetch}, sk_{R,prev}^{PKE}, sk_{R,prev}^{APKE}$                           |                             |
| Holds (version transition)       | $sk_{R,v}^{fetch}, pk_{R,v}^{fetch}, sk_{R,v}^{PKE}, sk_{R,v}^{APKE}$ for each $v \in$ `SUPPORTED_VERSIONS` |                             |
| Fetched ([RequestKeys][fetched]) | $roster$                                                                                                    | $roster$                    |

Let $`N \gets (NR)`$ and $SK \gets (sk_R^{fetch})$. If the receiver computed $NR_{prev}$ in [step 5], set $`N \gets (NR,NR_{prev})`$ and, for a source, $SK \gets (sk_R^{fetch}, sk_{R,prev}^{fetch})$. A source will also extend $SK$ with $(sk_{R,v}^{fetch})$ for all additional versions $v$ in `SUPPORTED_VERSIONS`.

| Server                                                  |                                                | Receiver                                                       |
| ------------------------------------------------------- | ---------------------------------------------- | -------------------------------------------------------------- |
|                                                         | $\longleftarrow$ `RequestMessages()`           |                                                                |
| [Build challenges](#server-build-challenges) $`challs`$ |                                                |                                                                |
|                                                         | $`\longrightarrow challs`$                     |                                                                |
|                                                         |                                                | [Solve challenges](#receiver-solve-challenges) to select $cid$ |
|                                                         | $`\longleftarrow \texttt{GetMessage}(cid)`$    |                                                                |
|                                                         | $`\longrightarrow C_{S_k}`$ where $id_k = cid$ |                                                                |
|                                                         |                                                | [Decrypt message](#receiver-decrypt-message) $C_{S_k}$         |
|                                                         |                                                | If undelivered messages remain: repeat from `RequestMessages`  |

###### Server: build challenges

On `RequestMessages`, the server:

1. Samples a fake challenge hint: $`\tilde{x}, \tilde{z} \gets^{\$} \mathbb{Z}_\ell`$ and $`\tilde{X}, \tilde{Z} \gets (g^{\tilde{x}}, g^{\tilde{z}})`$[^15]
2. Sets $`challs \gets \emptyset`$
3. $`\forall k \in [0, \text{MAX\_MESSAGES} - 1]`$[^1]:
   1. If $`C_k = (id_k, C_{S_k}, X_k, Z_k, e_{exp_k}) \in database`$, uses the stored $`(id_k, X_k, Z_k)`$. Otherwise sets $`(id_k, X_k, Z_k) \gets (0^{il}, \tilde{X}, \tilde{Z})`$
   2. $`r_k \gets^{\$} \mathbb{Z}_\ell`$[^3]
   3. $`Q_k \gets X_k^{r_k}`$
   4. $`idk_k \gets \text{KDF}(Z_k^{r_k}, NR)`$
   5. $`eid_k \gets \text{AEAD.Enc}(idk_k, 0^{nl}, -, id_k)`$ for length $nl$[^14]
   6. $`challs \gets challs \cup \{(eid_k, Q_k)\}`$
4. $`challs \gets sort_{eid_k}(challs)`$
5. Sends $challs$ to the receiver

###### Receiver: solve challenges

The receiver initializes $`fetched \gets \emptyset`$ before its first `RequestMessages`. On receiving $challs$, the receiver:

1. Sets $`cids \gets \emptyset`$
2. $`\forall k \in [0, |challs| - 1]`$:
   1. $`(eid_k, Q_k) \gets challs[k]`$
   2. $`\forall sk \in SK`$:
      1. $`tk_k \gets \text{KDF}(Q_k^{sk}, NR)`$
      2. $`res_k \gets \text{AEAD.Dec}(tk_k, 0^{nl}, -, eid_k)`$ for length $nl$
      3. If $res_k \neq \bot$: $`cids \gets cids \cup \{(res_k, sk)\}`$. break
3. $`tofetch \gets \{(c, sk) \in cids : c \notin fetched\}`$
4. If $`tofetch \neq \emptyset`$: sets $`(cid, sk_{cid}) \gets tofetch[0]`$ and sends $`\texttt{GetMessage}(cid)`$ to the server

###### Receiver: decrypt message

On receiving $`C_{S_k}`$ in response to `GetMessage`, the receiver:

1. $`(ct^{APKE}, ct^{PKE}) \gets C_{S_k}`$
   - If source: select the key set $`(sk_R^{PKE}, sk_R^{APKE}, pk_R^{fetch})`$ derived with the same $NR$ and version $v$ as $`sk_{cid}`$.
2. Recovers the sender's SD-APKE public key and the message version from the metadata ciphertext:
   - If source, then $`\forall v' \in \texttt{SUPPORTED\_VERSIONS}`$ in descending order:
     1. $`pk_S^{APKE} \gets \text{SD-PKE.Dec}(sk_R^{PKE}, ct^{PKE}, -, v')`$
     2. If $pk_S^{APKE} \neq \bot$: $`version \gets v'`$. break
   - If journalist, then $\forall i$ key bundles, where $version_i$ is the version bundle $i$ was signed under:
     1. $`sk_R^{PKE} \gets sk_{R,i}^{PKE}`$
     2. $`sk_R^{APKE} \gets sk_{R,i}^{APKE}`$
     3. $`pk_S^{APKE} \gets \text{SD-PKE.Dec}(sk_R^{PKE}, ct^{PKE}, -, version_i)`$
     4. If $pk_S^{APKE} \neq \bot$: $`version \gets version_i`$. break
3. If $pk_S^{APKE} = \bot$, jump to step 9
4. Set $pt \gets \bot$, and $`\forall n \in N`$:
   1. $`pt \gets \text{SD-APKE.AuthDec}(sk_R^{APKE}, pk_S^{APKE}, ct^{APKE}, n, version, pk_R^{fetch})`$ (see note)
   2. If $pt \neq \bot$: break
5. If $pt = \bot$, jump to step 9. The receiver MUST NOT retry step 2 with another version.
6. $`pk_S^{fetch} \Vert pk_S^{PKE} \Vert m \gets \text{Unpad}(pt)`$
7. If $`\exists (\_, \_, \_, pk_S^{APKE}, \texttt{revoked}, \_, \_, \_) \in roster`$: discard message, jump to step 9
8. If source: if $`(\_, \_, \_, pk_S^{APKE}, \_, \_, \_, \_) \notin roster`$, discard message, jump to step 9
9. $`fetched \gets fetched \cup \{cid\}`$
10. If $`\{(c, sk) \in tofetch : c \neq cid\} \neq \emptyset`$: repeat from `RequestMessages`

> [!NOTE]
> $\text{SD-APKE.AuthDec}()$ reconstructs the `info` parameter used by the sender by concatenating $version$, the [ML-KEM ciphertext] $c_2$, decrypted $`pk_S^{APKE}`$, and the receiver's own $`pk_R^{fetch}`$. See [info parameter][hpke info parameter].

[^14]: A zero-filled nonce does not affect the security of the AEAD encryption because the shared key is ephemeral.

Implementors MUST mitigate timing attacks via the API that could leak the number of ciphertexts on the server, for example by ensuring that `RequestMessages` is constant-time at the server.

[^3]: Implementors SHOULD use a fresh scalar $`r_k`$ for each challenge for [challenge unlinkability](README.md#challenge-unlinkability).

### Message formats

The following wire formats are specified in [TLS presentation language][RFC 9846 §3]. Per [§3.1][RFC 9846 §3.1], multi-byte values are big-endian.

Implementors MUST implement robust message-parsing and are expected to gracefully handle malformed plaintext and ciphertext messages, both at the server and on the client. In particular, the formats defined here are complete and MUST be parsed strictly. For example, unless otherwise specified, undefined enum values MUST be rejected.

#### Conventions

In addition to the key, signature, and epoch types defined in the
["Objects"][objects] section, the following constants and types are useful to
define once, to avoid confusing or circular references at the format level.

```
ENVELOPE_LEN = 100_000  /* per "Config" */
PT_LEN = ENVELOPE_LEN - 3552  /* APKE/PKE overhead + ristretto points X and Z */
MAX_CONTENT_LEN = PT_LEN - 4  /* length prefix */
MAX_MESSAGE_LEN = MAX_CONTENT_LEN - 1248  /* SenderKeys prefix */

opaque MLKEM768Ciphertext[1088];
opaque XWingCiphertext[1120];

opaque AEADTag[16];
opaque MessageId[16];
opaque RistrettoPoint[32];
```

**Optional values** follow [RFC 9420 §2.1.1]:

> An optional value is encoded with a presence-signaling octet, followed by the
> value itself if present. When decoding, a presence octet with a value other than
> 0 or 1 MUST be rejected as malformed.

```
struct {
  uint8 present;
  select (present) {
    case 0: struct{};
    case 1: T value;
  };
} optional<T>;
```

**`len(type)`** denotes the length in bytes of `type`. For example, `len(AEADTag) = 16`.

#### Plaintexts

##### SD-APKE (message) plaintext

```
struct {
  FetchPublicKey fetch_pk;
  PKEPublicKey pke_pk;
} SenderKeys;

struct {
  SenderKeys sender_keys;
  opaque padded_body[MAX_MESSAGE_LEN];
} MessageContent;

struct {
  uint32 content_len;  /* where len(SenderKeys) ≤ content_len ≤ MAX_CONTENT_LEN */
  MessageContent content;
} MessagePlaintext;
```

After successful parsing and decryption of the [SD-APKE ciphertext](#apke-message-ciphertext), the recipient MUST check that the messages are properly length prefixed and zero-padded:

1. Check that `content_len` is in the allowed range.
2. Calculate the padding offset (`4 + content_len`) and check that all subsequent bytes of the `MessagePlaintext` are zero.

If either step fails, the recipient MUST discard the plaintext.

##### SD-PKE (metadata) plaintext

```
struct {
  APKEPublicKey sender_apke_pk;
} MetadataPlaintext;
```

#### Ciphertexts

##### APKE (message) ciphertext

Encrypting the SD-APKE (message) plaintext yields the [ML-KEM ciphertext] `c2`, the [DH-AKEM encapsulated key] `c1`, and the [AEAD ciphertext] `cp`:

```
struct {
  MLKEM768Ciphertext c2;
  DHAKEMPublicKey c1;
  opaque cp[PT_LEN + len(AEADTag)];
} MessageCiphertext;
```

##### PKE (metadata) ciphertext

Encrypting the SD-PKE (metadata) plaintext yields the [X-Wing ciphertext] `c` and the [AEAD ciphertext] `cp`:

```
struct {
  XWingCiphertext c;
  opaque cp[len(MetadataPlaintext) + len(AEADTag)];
} MetadataCiphertext;
```

#### Encrypted envelope (message payload)

```
struct {
  MessageCiphertext message_ct;
  MetadataCiphertext metadata_ct;
  RistrettoPoint X;
  RistrettoPoint Z;
} EncryptedEnvelope;
```

#### Message storage on server

Message tuples:

```
struct {
  MessageId id_k;
  EncryptedEnvelope envelope;
  Epoch expiry_epoch;  /* not yet implemented */
} StoredMessage;
```

#### Challenge format

```
struct {
  opaque id[len(MessageId)];  /* ChaCha20-Poly1305 encryption of the message ID */
  AEADTag tag;
} Eid_k;

struct {
  Eid_k eid_k;
  RistrettoPoint Q_k;
} Challenge;
```

#### Server ID

The server ID is the ASCII encoding of the 62-character [v3 `onion_address`](https://spec.torproject.org/rend-spec/encoding-onion-addresses.html) consisting of 56 lowercase base32 characters followed by `.onion`.

## Config

The following values are part of the protocol configuration:

| Variable                    | Value                                                            | Components                 | Description                                                                                                                                                                                                                                                                                                                                                                                 |
| --------------------------- | ---------------------------------------------------------------- | -------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EPOCH`                     | `86400 sec` (1 day)                                              | server, source, journalist | The length, in seconds, of an epoch for which a bundle is valid.                                                                                                                                                                                                                                                                                                                            |
| `REPLENISHMENT`             | `14 epochs` (2 weeks)                                            | server, journalist         | The number of future epochs for which a journalist can upload a bundle.                                                                                                                                                                                                                                                                                                                     |
| `SKEW_nr`                   | `300 sec` (5 minutes)                                            | server                     | The length, in seconds, of allowable clock skew between server and journalist when accepting uploaded bundles.                                                                                                                                                                                                                                                                              |
| `SKEW_c`                    | `3600 sec` (1 hour)                                              | source, journalist         | The length, in seconds, of allowable clock skew between a sender and server when checking bundle validity.                                                                                                                                                                                                                                                                                  |
| `MAX_MESSAGES`              | `500`                                                            | server                     | The maximum number of messages the server can store, equal to the number of challenges the server sends to each party when they try to fetch messages.                                                                                                                                                                                                                                      |
| `MESSAGE_EXPIRY_MEAN`       | `37 epochs`                                                      | server                     | The mean epoch offset added to the message submission epoch to obtain the expiry epoch. Deletion occurs after the expiry epoch ends.                                                                                                                                                                                                                                                        |
| `MESSAGE_EXPIRY_HALF_WIDTH` | `1-5 epochs`                                                     | server, journalist         | A region-specific value ranging from 1 to 5 epochs. Used as the half-width of the uniform distribution around `MESSAGE_EXPIRY_MEAN` for the message's expiration epoch. Must be strictly less than `MESSAGE_EXPIRY_MEAN`. Configuration depends on the regional anonymity set size; it will be larger when anonymity sets are small to prevent traffic correlation with message expiration. |
| `MESSAGE_RETENTION`         | `MESSAGE_EXPIRY_MEAN + MESSAGE_EXPIRY_HALF_WIDTH` (38–42 epochs) | server, journalist         | Derived. The maximum number of epochs that a message may be stored after submission.                                                                                                                                                                                                                                                                                                        |
| `ENVELOPE_LEN`              | `100,000 bytes`                                                  | source, journalist, server | The fixed size of an encrypted envelope (message payload), holding the metadata and message ciphertext and fetch hints.                                                                                                                                                                                                                                                                     |
| `ROTATION_DEPLOY_BUFFER`    | `7 epochs`                                                       | FPF, server                | Epochs between FPF issuing a rotation signature and the newsroom serving the new key. Used to calculate the rotation period.                                                                                                                                                                                                                                                                |
| `VERSION`                   | integer, e.g. `1`                                                | server, source, journalist | The current version of the protocol, used for sending and signing. See [version].                                                                                                                                                                                                                                                                                                           |
| `SUPPORTED_VERSIONS`        | integer list, e.g. `[1, 2]`                                      | server, source, journalist | The supported versions to accept roster entries, key bundles, and messages at. Includes `VERSION`. See [version].                                                                                                                                                                                                                                                                           |

The value for `SKEW_c` is larger than the server's `SKEW_nr` to handle source connections via Tor.

<!-- TODO(#493): Determine configuration guidelines for MESSAGE_EXPIRY_HALF_WIDTH -->

## Known limitations

- The protocol does not currently include a specification for transferring attachments.
- The signature $\sigma_{FPF}^{NR}$ over a rotated-out key does not expire and cannot be revoked, so rotation does not by itself prevent the holder of a compromised newsroom key from presenting a valid welcome bundle. Likewise, $\sigma_{FPF}^{rot}$ remains valid until $e_{end}$ even if the new key is compromised during the rotation period.
- The signature $\sigma_{FPF}^{NR}$ covers a given [server ID](./protocol.md#server-id) (Tor onion address) and does not expire and cannot be revoked. So whoever currently operates an onion service with a given server ID (that is, whoever holds its private key) could present an old signature for it.
- After a newsroom verification key loss or compromise, there is no rotation period. Sources cannot fetch or decrypt messages addressed to their previous keys, and sources are not linked across the rotation.
- The protocol is not designed for scalability. There is a maximum number of messages that can be held by the server, constrained by the number of per-request challenges that the server can reasonably perform during message-fetching without unacceptable latency for users, particularly over Tor. See benchmarks for more information.
- The use of HPKE's implicit authentication for message sending means that the protocol is vulnerable to [key compromise impersonation][RFC 9180 §9.1.1].
- The protocol currently offers quantum-resistant message encryption, but not quantum-resistant message authentication or message-fetching.
  See [status of post-quantum readiness].
- A malicious server may omit journalist entries from the roster, or replay a journalist's earlier signed roster entry after revocation or unenrollment. Freshness is addressed in [issue #32](https://github.com/freedomofpress/securedrop-protocol/issues/32).
- After a version revocation from a cryptographic weakness, source keys are rederived without a transition period and cannot be linked across the version update.

## Status of post-quantum readiness

This table summarizes, for each component of the protocol, which security
properties hold against an adversary with a cryptographically-relevant quantum
computer. For the formal analysis, see the "PQ" column of Table 1 in
[Berra et al. (2026)][berra-2026-table-1], which assumes that no cryptographic
keys are revealed.

| Component           | Property                                 | Status                                                           | Mechanism in this specification                                                                                                                                                                                                                   | Path forward                                                                                                                                                                                                                                                                                                                                        |
| ------------------- | ---------------------------------------- | ---------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Message ciphertext  | Confidentiality                          | Hybrid PQ/T                                                      | [SD-APKE] mixes the [ML-KEM shared secret] into the HPKE key schedule as the `psk`, alongside DHKEM(X25519) ([message ciphertext]).                                                                                                               |                                                                                                                                                                                                                                                                                                                                                     |
| Message ciphertext  | Sender authentication                    | Classical only                                                   | [SD-APKE] authenticates the sender implicitly with DH-AKEM over X25519; the ML-KEM part of $pk_S^{APKE}$ is not authenticated by it ([HPKE `info` parameter][hpke info parameter]). See also key compromise impersonation in [known limitations]. | Open research question. The full $pk_S^{APKE}$ is already bound in `info` to ease a drop-in replacement once a suitable PQ-authenticated construction exists.                                                                                                                                                                                       |
| Message ciphertext  | Receiver authentication                  | Hybrid PQ/T for the key exchange; classical for key distribution | The [ML-KEM shared secret] provides receiver authentication ([message ciphertext]). Senders learn which keys belong to which journalist only through Ed25519 signatures ([step 5][fetched]).                                                      | Follows the signing keys.                                                                                                                                                                                                                                                                                                                           |
| Metadata ciphertext | Confidentiality of the sender's identity | Hybrid PQ/T                                                      | The [SD-PKE] ciphertext that hides the sender's identity from the server uses X-Wing(X25519, ML-KEM-768) ([metadata ciphertext]).                                                                                                                 |                                                                                                                                                                                                                                                                                                                                                     |
| Message fetching    | Unlinkability (recipient anonymity)      | Classical only                                                   | Fetching keys, delivery hints and challenges use ristretto255 Diffie-Hellman ([step 7][message-fetching]).                                                                                                                                        | A post-quantum primitive with a commutative property like Diffie-Hellman's would work for the delivery hints and challenges used to retrieve message IDs. Private information retrieval (PIR) could provide a post-quantum way to retrieve message IDs, fetch message contents, or both ([Berra et al. (2026), Appendix F][berra-2026-appendix-f]). |
| Signing keys        | Authentication                           | Classical only                                                   | FPF, newsroom and journalist signing keys are Ed25519 ([key hierarchy]).                                                                                                                                                                          | Not yet specified.                                                                                                                                                                                                                                                                                                                                  |

The source's passphrase-derived master key $mk$ is a 128-bit symmetric secret and
is not threatened by quantum attack ([step 4]).

## Glossary

### AEAD ciphertext

$c'$ (`cp` in pseudocode): the output of HPKE's AEAD encryption of a plaintext, including the authentication tag. [SD-APKE] `AuthEnc` and [SD-PKE] `Enc` each produce one, so $c'$ refers to the AEAD ciphertext of whichever scheme is being described. It is sent as part of the SD-APKE or SD-PKE ciphertext.

### DH-AKEM encapsulated key

$c_1$ (`c1` in pseudocode): the output of DH-AKEM encapsulation in [SD-APKE `AuthEnc`][sd-apke-authenc]. It is a one-time X25519 public key generated for this encapsulation, which the receiver combines with $sk_R^{AKEM}$ and the sender's $pk_S^{AKEM}$ to recover the DH-AKEM shared secret. It is sent as part of the SD-APKE ciphertext.

### Key bundle

A user's [SD-APKE] message key and [SD-PKE] metadata key. Sources' and
journalists' key bundles have different lifetimes (see ["Key
hierarchy"][key hierarchy]):

- A journalist's short-lived key bundles are generated during their
  initial setup and then periodically refreshed (see [step 3.2]) and [served to a sender][fetched]. A bundle is valid for exactly one epoch.

- A source's permanent key bundle is derived from their passphrase and [newsroom id] (see [step
  4]) and included in each message they send to journalists.

### ML-KEM ciphertext

$c_2$ (`c2` in pseudocode): the ciphertext output by ML-KEM-768 encapsulation to the receiver's $pk_R^{PQ}$ in [SD-APKE `AuthEnc`][sd-apke-authenc]. It is sent as part of the SD-APKE ciphertext and committed to in the [HPKE `info` parameter][hpke info parameter].

### ML-KEM shared secret

$K_2$ (`K2` in pseudocode): the shared secret output by ML-KEM-768 encapsulation, together with the [ML-KEM ciphertext] $c_2$, in [SD-APKE `AuthEnc`][sd-apke-authenc]. The receiver recovers it by decapsulating $c_2$ with $sk_R^{PQ}$. It is passed to HPKE as the `psk` of `mode_auth_psk` and is never transmitted.

### X-Wing ciphertext

$c$ (`c` in pseudocode): the ciphertext output by X-Wing encapsulation to the receiver's $pk_R^{PKE}$ in [SD-PKE] `Enc`. It is distinct from the [ML-KEM ciphertext] $c_2$ of [SD-APKE]. It is sent as part of the SD-PKE ciphertext.

## Appendix

### Building blocks: formal definitions

The following definitions are provided in ["The SecureDrop Protocol: End-to-End
Encrypted Whistleblowing for All"][berra-2026].
Implementors of this specification can rely on HPKE APIs without needing to implement the underlying constructions, but definitions are included for cross-referencing purposes.

#### AKEM: authenticated KEM

<!-- Definition A.9 as of b1e4d41 -->

> Part of: [SecureDrop APKE][SD-APKE].

$\text{AKEM}$ instantiates the [DH-based KEM][RFC 9180 §4.1]
$\text{DHKEM}(\text{Group}, \text{KDF})$ with:

- $\text{Group} =$ [X25519][RFC 9180 §7.1]
- $\text{KDF} =$ [HKDF-SHA256][RFC 9180 §7.1]

| Syntax                                                           | Description                                                                                                                                                              |
| ---------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| $`(sk_S^{AKEM}, pk_S^{AKEM}) \gets^{\$} \text{KGen}()`$          | Generate keys; for DH-AKEM, $(sk, pk) = (x, \text{DH}(g, x)) = (x, g^x)$                                                                                                 |
| $`(c, K) \gets^{\$} \text{AuthEncap}(sk_S^{AKEM}, pk_R^{AKEM})`$ | Encapsulate a ciphertext $c$ and a shared secret $K$ using a sender's private key $sk_S$ and a receiver's public key $pk_R$; for DH-AKEM, $(c, K) = (pkE, K) = (g^x, K)$ |
| $`K \gets \text{AuthDecap}(sk_R^{AKEM}, pk_S^{AKEM}, c)`$        | Decapsulate a shared secret $K$ using a receiver's private key $sk_R$, a sender's public key $pk_S$, and a ciphertext $c$; for DH-AKEM, $c = pkE$                        |

Concretely, these functions are used as specified in [RFC 9180 §4.1].

#### pskAPKE: pre-shared-key authenticated PKE

<!-- Figure 4 as of b1e4d41 -->

> Part of: [SecureDrop APKE][SD-APKE].

$\text{pskAPKE}[\text{AKEM}, \text{KS}, \text{AEAD}]$ instantiates [HPKE
`mode_auth_psk`][RFC 9180 §5.1.4] with:

- $\text{AKEM}$ as above
- $\text{KS} =$ HPKE's [`KeySchedule()`][RFC 9180 §5.1] with [HKDF-SHA256][RFC 9180 §7.2]
- $\text{AEAD} =$ ChaCha20Poly1305

| Syntax                                                                              | Description                                                                                           |
| ----------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- |
| $`(c_1, c') \gets^{\$} \text{pskAEnc}(sk_S^{AKEM}, pk_R^{AKEM}, psk, m, ad, info)`$ | Encrypt a message $m$ with associated data $ad$ and $info$ via HPKE in [`mode_auth_psk`][RFC 9180 §5] |
| $`m \gets \text{pskADec}(pk_S^{AKEM}, sk_R^{AKEM}, psk, (c_1, c'), ad, info)`$      | Decrypt a message $m$ with associated data $ad$ and $info$ via HPKE in [`mode_auth_psk`][RFC 9180 §5] |

Concretely, using HPKE's [single-shot APIs][RFC 9180 §6.1]:

```python
PSK_ID = "SD-pskAPKE"

def pskAEnc(skS, pkR, psk, m, ad, info):
    c1, cp = HPKE.SealAuthPSK(pkR=pkR, info=info, aad=ad, pt=m, psk=psk, psk_id=PSK_ID, skS=skS)  # where cp = c'
    return (c1, cp)

def pskADec(pkS, skR, psk, c1, cp, ad, info):  # where cp = c' in (c1, cp)
    m = HPKE.OpenAuthPSK(enc=c1, skR=skR, info=info, aad=ad, ct=cp, psk=psk, psk_id=PSK_ID, pkS=pkS)
    return m
```

### Domain separators

This table lists the fixed values this specification uses to separate the
inputs of one use of a primitive from another. A signature tag is prepended to
the signed preimage as `len(tag) || tag || m`.[^12] All values except the
newsroom ID are fixed ASCII strings.

| Value                                | Kind               | Purpose                                                                      | Specified in                                                        |
| ------------------------------------ | ------------------ | ---------------------------------------------------------------------------- | ------------------------------------------------------------------- |
| `fpf-sig-nr`                         | Signature tag      | FPF signs the newsroom's verification key and server ID                      | [Step 2][step 2]                                                    |
| `fpf-sig-rot`                        | Signature tag      | FPF binds the previous and new newsroom key with the rotation end epoch      | [Scheduled newsroom key rotation](#scheduled-newsroom-key-rotation) |
| `nr-sig`                             | Signature tag      | Newsroom signs a journalist's verification key and status                    | [Step 3.1][step 3.1]                                                |
| `j-sig-ltk`                          | Signature tag      | Journalist signs their long-term SD-APKE and fetching keys under a [version] | [Step 3.1][step 3.1]                                                |
| `j-sig-stk`                          | Signature tag      | Journalist signs a key bundle under a [version]                              | [Step 3.2][step 3.2]                                                |
| `securedrop-source-v1`               | HKDF salt          | Derives the source's keys from the master key $mk$                           | [Step 4][step 4]                                                    |
| `sourcefetchkey`                     | HKDF `info`        | Source's fetching key $sk_S^{fetch}$                                         | [Step 4][step 4]                                                    |
| `sourceAPKEkey-dh`                   | HKDF `info`        | DH part of the source's SD-APKE key                                          | [Step 4][step 4]                                                    |
| `sourceAPKEkey-mlkem`                | HKDF `info`        | ML-KEM part of the source's SD-APKE key                                      | [Step 4][step 4]                                                    |
| `sourcePKEkey`                       | HKDF `info`        | Source's SD-PKE key $sk_S^{PKE}$                                             | [Step 4][step 4]                                                    |
| `SD-pskAPKE`                         | HPKE `psk_id`      | Identifies the [ML-KEM shared secret] used as the HPKE `psk`                 | [pskAPKE]                                                           |
| `securedrop-challenge-v1`            | HKDF salt          | Derives the key that encrypts a message ID in a challenge                    | [Challenge encryption][challenge encryption]                        |
| `securedrop-nr-v1`                   | SHA-256 prefix     | Derives the newsroom ID                                                      | [Newsroom ID][newsroom id]                                          |
| Newsroom ID                          | HKDF `info`        | Binds challenge keys to the newsroom (varies per newsroom)                   | [Challenge encryption][challenge encryption]                        |
| `securedrop-protocol-placeholder-v1` | Hash-to-group seed | Placeholder fetching key in journalist messages                              | [Step 6][step 6]                                                    |

The placeholder seed is hashed with SHA-512 and mapped to a ristretto255 point,
which journalists should use as the fetching key in the structured plaintext
message (see [Step 6][step 6]).

## Changelog

Beginning with v1, the protocol may adopt [semantic versioning]. For now,
versions like `0.x` reflect coarse-grained [milestones] of the protocol's
development, with finer-grained changes reflected in individual Git commits.
All changes SHOULD be considered breaking.

### [0.1]

Initial proof of concept.

### [0.2]

As analyzed in Maier (2025), ["A Formal Analysis of the SecureDrop
Protocol"][maier-2025], using modified $`\text{HPKE}^{pq}_{auth}`$.

### [0.3]

As formalized in Berra et al. (2026), ["The SecureDrop Protocol: End-to-End
Encrypted Whistleblowing for All"][berra-2026], using standard HPKE modes
`mode_base` and `mode_auth_psk`.

### 0.4

<!--
## Footnotes

It's okay if order and even numbering here gets out of sync.  Markdown will
render them numbered by reference order, so it's okay to keep this list in
insertion order.
-->

[^1]: See ["Configuration"][v0.1-config].

[^2]: See [`draft-pki.md`][draft-pki] for further considerations.

[^7]: The source's keys are considered "permanent" because they are derived
    deterministically from the source's passphrase, which cannot be changed.

[^8]: `Z_ℓ` (ristretto255 scalar field).

<!-- In protocol manuscript, $\mathcal{E}_H \subset \mathbb{Z}$ per Definition 4 of Alwen et al.
    (2020), ["Analyzing the HPKE Standard"][alwen-2020]. -->

[^11]: `i` is zero-indexed for idiomatic implementation.

[^12]: We refer to the "preimage" and the "preimage tag" given as input to the
    signature scheme in order to avoid confusion with "messages" in the sense of
    the overall messaging protocol. The notation `tag || m` is encoded as
    `len(tag) || tag || m`, where `tag` is the variable-length tag
    as ASCII bytes, `len(tag)` is the length of the tag encoded as a
    single byte, and `m` is the preimage bytes. Tags MUST contain only ASCII
    characters and MUST be at most 255 bytes. A version is always encoded as a 2-byte big endian [`Version`][objects] immediately after the tag.

[^13]: The [SD-APKE] key used for message encryption/decryption is composed of a classical and a quantum-resistant key.

[^15]: $\tilde{X}$ and $\tilde{Z}$ MUST be independently sampled to match the distribution of public DH keys that the client sends on submission. Under the DDH assumption, the decoy pairs are indistinguishable from real client hints. A fresh $r_k$ per message keeps each decoy independent. If a scalar relation is found between the two, e.g. $`\tilde{X}^s = \tilde{Z}`$, then anyone can open decoy challenges by computing the shared key $`\tilde{Z}^{r_k} = \tilde{X}^{s * r_k} = Q_k^{s}`$.

<!-- Internal links -->

[aead ciphertext]: #aead-ciphertext
[AKEM]: #akem-authenticated-kem
[api]: #api
[appendix]: #appendix
[building blocks: formal definitions]: #building-blocks-formal-definitions
[challenge encryption]: #challenge-encryption
[changelog]: #changelog
[dh-akem encapsulated key]: #dh-akem-encapsulated-key
[decrypted]: #protocol-step-7-receiver-fetches-and-decrypts-messages
[domain separators]: #domain-separators
[draft-pki]: ./draft-pki.md
[fetched]: #protocol-step-5-sender-fetches-keys-and-verifies-their-authenticity
[fetch and decrypt flow]: #fetch-and-decrypt-flow
[fpf key rotation]: #fpf-key-rotation
[glossary]: #glossary
[hpke info parameter]: #hpke-info-parameter
[introduction]: #introduction
[key bundle]: #key-bundle
[key hierarchy]: #key-hierarchy
[key setup steps]: #key-setup-steps
[keys]: #keys
[known limitations]: #known-limitations
[message formats]: #message-formats
[message-fetching]: #protocol-step-7-receiver-fetches-and-decrypts-messages
[messaging protocol]: #messaging-protocol
[messaging protocol steps]: #messaging-protocol-steps
[ml-kem ciphertext]: #ml-kem-ciphertext
[ml-kem shared secret]: #ml-kem-shared-secret
[metadata ciphertext]: #metadata-ciphertext-sd-pke-ciphertext
[newsroom id]: #newsroom-id
[notation]: #notation
[objects]: #objects
[overview]: #overview
[pskAPKE]: #pskapke-pre-shared-key-authenticated-pke
[roster]: #roster
[SD-APKE]: #message-encryption-sd-apke
[sd-apke-authenc]: #sd-apke-authencauthdec
[SD-PKE]: #metadata-encryption-sd-pke
[server ID]: #server-id
[sequence diagram]: #sequence-diagram
[signed key bundle]: #signed-key-bundle
[step 2]: #protocol-step-2-newsroom-signing-setup
[step 3.1]: #31-journalist-initial-key-setup
[step 3.2]: #32-setup-and-periodic-replenishment-of-n-signed-key-bundles
[step 3.3]: #33-journalist-long-term-key-rotation-and-unenrollment
[step 4]: #protocol-step-4-source-key-setup
[step 5]: #protocol-step-5-sender-fetches-keys-and-verifies-their-authenticity
[step 6]: #protocol-step-6-sender-submits-a-message
[welcome bundle]: #welcome-bundle
[x-wing ciphertext]: #x-wing-ciphertext
[config]: #config
[version]: #version
[message ciphertext]: #message-ciphertext-sd-apke-ciphertext
[message delivery hint]: #message-delivery-hint
[status of post-quantum readiness]: #status-of-post-quantum-readiness

<!-- External links -->

[0.1]: https://github.com/freedomofpress/securedrop-protocol/blob/v0.1/README.md#parties
[0.2]: https://github.com/freedomofpress/securedrop-protocol/blob/9e6c165673c03e9821725f72b3df4d8292b8cabf/docs/protocol.md
[0.3]: https://github.com/freedomofpress/securedrop-protocol/blob/v0.3/docs/protocol.md
[alwen-2020]: https://eprint.iacr.org/2020/1499
[alwen-2023]: https://eprint.iacr.org/2023/1480
[berra-2026]: https://eprint.iacr.org/2026/1484
[berra-2026-appendix-f]: https://eprint.iacr.org/2026/1484.pdf#page=25
[berra-2026-table-1]: https://eprint.iacr.org/2026/1484.pdf#page=8
[BIP39]: https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki
[kem-combiners]: https://datatracker.ietf.org/doc/draft-ounsworth-cfrg-kem-combiners/
[maier-2025]: https://github.com/lumaier/securedrop-formalanalysis/tree/fd0daf0ce90144e12956032abf1817e18cec48e0
[milestones]: https://github.com/freedomofpress/securedrop-protocol/milestones
[nist-ir-8547]: https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8547.ipd.pdf
[re-encaps]: https://durumcrustulum.com/2024/02/24/how-to-hold-kems/#re-encapsulation-attacks
[research]: https://securedrop.org/research
[RFC 2119]: https://datatracker.ietf.org/doc/html/rfc2119
[RFC 5869]: https://datatracker.ietf.org/doc/html/rfc5869
[RFC 9180]: https://datatracker.ietf.org/doc/html/rfc9180
[RFC 9180 §4.1]: https://datatracker.ietf.org/doc/html/rfc9180#name-dh-based-kem-dhkem
[RFC 9180 §5]: https://datatracker.ietf.org/doc/html/rfc9180#name-hybrid-public-key-encryptio
[RFC 9180 §5.1]: https://datatracker.ietf.org/doc/html/rfc9180#name-creating-the-encryption-con
[RFC 9180 §5.1.1]: https://datatracker.ietf.org/doc/html/rfc9180#name-encryption-to-a-public-key
[RFC 9180 §5.1.4]: https://datatracker.ietf.org/doc/html/rfc9180#name-authentication-using-both-a
[RFC 9180 §6.1]: https://datatracker.ietf.org/doc/html/rfc9180#section-6.1
[RFC 9180 §7.1]: https://datatracker.ietf.org/doc/html/rfc9180#name-key-encapsulation-mechanism
[RFC 9180 §7.2]: https://datatracker.ietf.org/doc/html/rfc9180#name-key-derivation-functions-kd
[RFC 9180 §8.1.2]: https://www.rfc-editor.org/info/rfc9180/#section-8.1-2
[RFC 9180 §9.1.1]: https://datatracker.ietf.org/doc/html/rfc9180#section-9.1.1
[RFC 9180 §9.9]: https://datatracker.ietf.org/doc/html/rfc9180#name-metadata-protection
[RFC 9496]: https://datatracker.ietf.org/doc/html/rfc9496
[RFC 9846 §3]: https://datatracker.ietf.org/doc/html/rfc9846#name-presentation-language
[RFC 9846 §3.1]: https://datatracker.ietf.org/doc/html/rfc9846#name-basic-block-size
[RFC 9420 §2.1.1]: https://datatracker.ietf.org/doc/html/rfc9420#name-optional-value
[semantic versioning]: https://semver.org
[v0.1-config]: https://github.com/freedomofpress/securedrop-protocol/blob/d512528f42760f7ccb5205291ba11a377333cc0e/README.md?plain=1#L29
