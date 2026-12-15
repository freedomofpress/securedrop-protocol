# Demo

There are three demo crates in the `securedrop-protocol` subfolder, one for the source side (`source-cli`), one for the journalist side (`journalist-cli`), and one for the demo server (`demo-server`). In the flow that follows, it is assumed that the binaries are on the path, so prefix with `cargo run --bin BINARY_NAME --` if they are not in your environment.

> [!WARNING]
> These crates exist to exercise the protocol end to end. They are not a secure or production-ready SecureDrop deployment - only run them against localhost with test data.

> [!NOTE]
> The demo server holds journalists, key bundles, and messages in memory only. After restart, repeat the demo flow from journalist enrollment (using `journalist-cli enroll --force`), but the initial newsroom setup and `journalist-cli init` does not need to be redone.

## Initial setup - enrolling a newsroom

We only need to do this once:

```
$ demo-server fpf init
$ demo-server fpf show-vk  # this gets you the FPF verifying key FPF_VK to use in later steps
$ demo-server newsroom init
$ demo-server newsroom show-vk  # this gets you the newsroom verifying key NR_VK
$ demo-server fpf sign-newsroom <NR_VK>  # this gets us a signature SIG from FPF
$ demo-server newsroom set-fpf-sig <SIG> --fpf-vk <FPF_VK>  # this persists them
```

## Demo flow

Once you've set up the newsroom, you can start the server:

```
$ demo-server newsroom start
```

You'll want to enroll at least one journalist and ensure they have ephemeral bundles:

```
$ journalist-cli init
$ journalist-cli enroll
$ journalist-cli replenish --count 10
```

Generate a source identity:

```
$ source-cli generate
```

This gives you a passphrase.

You can set that passphrase as `SOURCE_PASSPHRASE` (or it'll ask you in the CLI):

```
$ export SOURCE_PASSPHRASE="blah my source passphrase here"
$ source-cli submit -m "hello hello" --fpf-vk <FPF_VK>
Submitted to 1 journalist(s) at http://127.0.0.1:8000.

Message ID: a31008f9-3ada-4570-a327-2be264b3e228
```

It's a bit awkward to provide the FPF verifying key, but in a "real" client we would pin this.

Journalists can fetch and display messages via:

```
$ journalist-cli fetch
1 new message(s); 1 in inbox.

[a31008f9-3ada-4570-a327-2be264b3e228]
hello hello
```

Similarly, one can reply via `journalist-cli reply` given the message ID, and sources can read replies via `source-cli fetch`:

```
$ journalist-cli reply --message-id a31008f9-3ada-4570-a327-2be264b3e228 -m "hi back"
$ source-cli fetch --fpf-vk <FPF_VK>
```
