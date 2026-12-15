# Demo

There are three demo crates in the `securedrop-protocol` subfolder, one for the source side (`source-cli`), one for the journalist side (`journalist-cli`), and one for the demo server (`demo-server`). In the flow that follows, it is assumed that the binaries are on the path, so prefix with `cargo run --bin BINARY_NAME --` if they are not in your environment.

> [!WARNING]
> These crates exist to exercise the protocol end to end. They are not a secure or production-ready SecureDrop deployment - only run them against localhost with test data.

> [!NOTE]
> The demo server holds journalists, key bundles, and messages in memory only. After restart, repeat the demo flow from journalist enrollment (using `journalist-cli enroll --force`), but the initial newsroom setup and `journalist-cli init` does not need to be redone.

## Initial setup - enrolling a newsroom

We only need to do this once:

```bash
demo-server fpf init
export FPF_VK=$(demo-server fpf show-vk | tee /dev/stderr)  # get the FPF verifying key FPF_VK to use in later steps
demo-server newsroom init
export NR_VK=$(demo-server newsroom show-vk | tee /dev/stderr)  # get the newsroom verifying key NR_VK
export SIG=$(demo-server fpf sign-newsroom ${NR_VK})  # get a signature SIG from FPF
demo-server newsroom set-fpf-sig ${SIG} --fpf-vk ${FPF_VK}  # this persists them
```

The FPF verifying key and newsroom verifying key are saved locally.

## Demo flow

Once you've set up the newsroom, you can start the server:

```bash
demo-server newsroom start
```

You'll want to enroll at least one journalist and ensure they have ephemeral bundles:

```bash
journalist-cli init
journalist-cli enroll
journalist-cli replenish --count 10
```

Generate a source identity:

```bash
source-cli generate
```

This gives you a passphrase.

You can set that passphrase as `SOURCE_PASSPHRASE` (or it'll ask you in the CLI):

```bash
export SOURCE_PASSPHRASE="better mushroom oblige stomach rose sense peanut supreme glory slender icon edit"
source-cli submit -m "hello hello" --fpf-vk ${FPF_VK}
# Submitted to 1 journalist(s) at http://127.0.0.1:8000.
```

```text
Message ID: a31008f9-3ada-4570-a327-2be264b3e228
```

It's a bit awkward to provide the FPF verifying key, but in a "real" client we would pin this.

Journalists can fetch and display messages via:

```bash
journalist-cli fetch
# 1 new message(s); 1 in inbox.

# [a31008f9-3ada-4570-a327-2be264b3e228]
# hello hello
```

Similarly, one can reply via `journalist-cli reply` given the message ID `MSG_ID`, and sources can read replies via `source-cli fetch`:

```bash
journalist-cli reply --message-id ${MSG_ID} -m "hi back"
source-cli fetch --fpf-vk ${FPF_VK}
```
