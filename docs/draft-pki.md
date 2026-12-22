# PKI for SecureDrop: problem statement

> [!NOTE]
> This document is a draft for future work. It does not describe the current
> implementation.

## PKI: the status quo

The [specification] sketches the following PKI scheme for use with the
SecureDrop Protocol:

| The party... | ...has the private key... | ...with the public key... | ...with the signature[^1]... | ...so that...                                                |
| ------------ | ------------------------- | ------------------------- | ---------------------------- | ------------------------------------------------------------ |
| FPF          | $sk_{FPF}^{sig}$          | $vk_{FPF}^{sig}$          | $\bot$                       |                                                              |
| Newsroom     | $sk_{NR}^{sig}$           | $vk_{NR}^{sig}$           | $\sigma_{FPF}^{NR}$          | FPF can attest to an instance's legitimacy.[^2]              |
| Journalist   | $sk_J^{sig}$              | $vk_J^{sig}$              | $\sigma_{NR}^{J}$            | a source can verify a journalist's enrollment.               |
| Journalist   | $sk_J^{fetch}$            | $pk_J^{fetch}$            | $\sigma_J$                   | the server can verify a journalist's fetching key.           |
| Journalist   | $sk_J^{APKE}$             | $pk_J^{APKE}$             | $\sigma_J$                   | a source can verify a journalist's long-term message key.    |
| Journalist   | $sk_{J,i}^{APKE_E}$       | $pk_{J,i}^{APKE_E}$       | $\sigma_{J,i}$               | a source can verify a journalist's per-message key.          |
| Journalist   | $sk_{J,i}^{PKE_E}$        | $pk_{J,i}^{PKE_E}$        | $\sigma_{J,i}$               | a source can verify a journalist's per-message metadata key. |

@mmaker described the need for

> A section dedicated to how keys should be handled [that] will help preventing
> errors in deployments. For example, the FPF could implement canaries to alert
> users of potential compromises; Newsrooms should adhere to a minimal set of
> rules of key rotation and identity validation for journalists, and
> accountability that they still possess the key from time to time.[^3]

@lsd-cat captured other considerations in [#32] and [#54].

The PKI approach has obvious precedent, and its advantages are well understood.
However, it has the disadvantage of making FPF both a bottleneck (operationally)
and a target (for attacks). Consider our current deployment of
[`freedomofpress/securedrop-https-everywhere-ruleset`][sdher]. FPF can _delay_
an update of (e.g.) `nytimes.securedrop.tor.onion` →
`ej3kv4ebuugcmuwxctx5ic7zxh73rnxt42soi3tdneu2c2em55thufqd.onion`, and a
_compromise_ of FPF could result in a corrupted ruleset with
`nytimes.securedrop.tor.onion` → _somewhere else_. But FPF can't do anything to
get in the way of
`ej3kv4ebuugcmuwxctx5ic7zxh73rnxt42soi3tdneu2c2em55thufqd.onion` itself.

In this PKI scheme, by contrast, an operational or security failure at FPF could
lead to (e.g.) all SecureDrop instances being flagged as corrupted or
nonfunctional, just like your favorite CA-based failure mode.

## Key transparency

Orthogonal to (that is, with or without) any PKI, the SecureDrop Protocol could
be deployed using key transparency. The IETF's Key Transparency Working Group
gives these goals for a key-transparency system:

> - Allow an end-user to search and download the public keys of themselves or
>   for other end-users; and enable a process for updating their public key with the
>   authentication service of the communication service provider
> - Allow end-users to verify on an ongoing basis that they have a globally
>   consistent view of which public keys have been associated with which accounts,
>   including their own.
> - Allow end-users to perform this verification of a globally consistent view
>   via an out-of-band mechanism for small groups, or use an anonymous check with
>   the communication service provider in-band for larger groups.[^4]

The advantages of key transparency (KT) are:

1. **Orthogonality:** KT could be deployed either in addition to or instead of PKI.

2. **Path-independence:** KT could be deployed at any time, again either
   supplementing or replacing existing PKI.

3. **Self- and mutual verification** as described above. Put another way, the
   responsibility for KT could be shared among FPF, organizations with SecureDrops,
   and even partner organizations. For example, a KT failure is a de facto
   "canary" of the sort described by @mmaker above.

The disadvantages of KT are:

1. **Novelty:** KT is under active research, development and standardization,
   and its security guarantees are still being proven.

2. **Operational implications:** KT is another service to run, with new failure
   modes to reason about and manage.

### Key transparency for SecureDrop Protocol

In SecureDrop Protocol, key transparency would allow monitoring and auditing of the distribution and changes (rotation, revocation) in journalist public keys. A successful key transparency ecosystem enables clients to trust public keys provided by the server and determine freshness at an epoch with signed timestamps. Monitoring enables detection of misbehaving servers and unauthorized key additions.

The transparency log should include:

1. Roster state: The collection of journalists, their long-term keys, and their status (active, expired, revoked).
2. Short-lived keys: The short-lived key bundles for a given epoch.

Changes in the roster state involve journalist enrollment, disenrollment, and revocation. These events MUST be signed by the newsroom key. Logging these events prevents journalist availability attacks (malicious omission of journalists) and the use of compromised long-term keys to create spurious journalists. Misuse indicates compromise of the newsroom key.

Changes in the short-lived keys for an epoch impact forward secrecy; short-lived keys are signed by long-term keys and verified by clients. Logging short-lived bundles prevents split-view attacks, and can be used to detect if a journalist's long-term key is compromised. Logging a new entry every epoch guarantees a per-epoch log entry that allows a client to verify freshness of the epoch when combined with monitoring that the log was append-only and that the epochs are monotonically increasing.

### Design

Log entries will be signed with the offline newsroom key (for the roster state changes) or a delegated online newsroom key (short-lived keys). The online key handles predictable, automated state changes per epoch, and is signed by the offline newsroom key. Log entry data MUST be stored and the server MUST expose an endpoint `getLogEntry` to get the log entry; monitors and clients require inspecting the log entries themselves.

Short-lived key bundles change state at given `epoch`s (1 day). Signing and uploading new short-lived log entries, proof generation, and witness co-signing occur at epoch intervals. For a given epoch, the delegated online newsroom key ($ONR$) signs the following log entry:

$`\sigma_{ONR}^{epoch} ← \text{SIG.Sign}(
sk_{ONR}^{sig},
\texttt{nr-sig-epoch} \Vert \textt{NR} \Vert epoch \Vert
H(roster) \Vert H(signed_key_bundles_for_epoch))
`$

This binds the signed key bundles at the given epoch to the newsroom $NR$, the epoch, and the current roster state. Monitors can detect if a compromised online newsroom key uses an older roster hash to bring back a compromised journalist long-term key. Preventing this in a stateless client would require a non-membership proof, which is deferred to future work. Monitors check that every epoch update entry roster’s hash equals the latest roster state.

When the roster state changes, the newsroom key signs:

$`\sigma_{NR}^{roster} ← \text{SIG.Sign}(
sk_{NR}^{sig},
\texttt{nr-sig-roster} \Vert \textt{NR} \Vert epoch \Vert
H(roster) \Vert vk_{ONR}^{sig})
`$

which binds the roster state to the newsroom and epoch, and attests over the roster hash and the online newsroom key. Rotation of the online newsroom key requires posting a new roster state update.

#### Witnesses

Witnesses check that the log is append-only and cosign the tree head. Leaf data is never checked, so they cannot check invariants in the log entry data. Content checks are handled by monitors.

These should be operationally independent of the newsroom, the log operator, and FPF. Clients can enforce a k/n cosignature policy to minimize availability risk.

#### Monitors

Monitors fetch each new log entry and the leaf data, perform verification, and create alerts if needed. Monitors can perform specific roles and duties depending on whether they act on behalf of journalists to detect use of journalist keys, newsroom admins to detect newsroom misbheavior, or general third parties (including FPF) to detect general properties.

##### Journalist

##### Newsroom Admin

##### Third Parties

#### Clients

The server MUST staple consistency proofs and signatures to the `RequestKeys` endpoint which will contain:

1. Welcome Bundle
2. A list of RosterEntries
3. A newsroom signed log entry attesting to the roster state and the online newsroom key (ONR)
4. The ONR signed log entry attesting to the short-lived keys for the given epoch.
5. Log verification data: cosigned tree heads and inclusion proofs for all log entries

When a client receives a `RequestKeys` response, clients MUST verify:

1. Cosigned tree head satisfies witness policy
2. Cosignature timestamp is within `FRESHNESS` of current time (e.g. 1 epoch)
3. Verify signatures on all log entry data
4. Verify inclusion proofs for all log entries verify against the tree head
5. The epoch entry’s epoch is equal to $`\text{Epoch}(t)`$ (within skew)
6. The roster digest served in `RequestKeys` equals the log entries' roster digest
7. The bundles served in `RequestKeys` equal the ONR signed log entry's bundle.
8. Proceed with key and bundle verification.

### Considerations

[^1]: See the ["Key Hierarchy"][key-hierarchy] and ["Building
    Blocks"][building-blocks] sections of `docs/protocol.md` for the notation used
    here.

[key-hierarchy]: protocol.md#key-hierarchy
[building-blocks]: protocol.md#building-blocks-formal-definitions

[^2]: One reviewer has suggested including a countersignature
    $\sigma_{NR}^{FPF}$.

[^3]: https://github.com/freedomofpress/securedrop-poc/files/14903819/securedrop.report.pdf

[^4]: https://datatracker.ietf.org/wg/keytrans/about/

[#32]: https://github.com/freedomofpress/securedrop-protocol/issues/32
[#54]: https://github.com/freedomofpress/securedrop-protocol/issues/54
[sdher]: https://github.com/freedomofpress/securedrop-https-everywhere-ruleset
[specification]: protocol.md
