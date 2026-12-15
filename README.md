# SecureDrop Protocol

|                                   | Version               |
| --------------------------------- | --------------------- |
| [Proof-of-concept implementation] | 0.4 ([documentation]) |
| [Specification]                   | 0.4 ([changelog])     |
| [Tamarin models]                  | 0.3                   |

A peer-reviewed formalization of this project's goals, threat model, and
security properties can be found in Berra et al. (2026), ["The SecureDrop
Protocol: End-to-End Encrypted Whistleblowing for All"][eprint].

[changelog]: ./docs/protocol.md#changelog
[documentation]: https://freedomofpress.github.io/securedrop-protocol/securedrop_protocol_minimal/
[Proof-of-concept implementation]: https://github.com/freedomofpress/securedrop-protocol/tree/main/securedrop-protocol/protocol-minimal
[specification]: ./docs/protocol.md
[Tamarin models]: https://github.com/freedomofpress/securedrop-protocol-models

<!-- After this preamble, all subsequent links are defined at the bottom of this file. -->

## Status

> [!WARNING]
> This repository contains proof-of-concept code and is not intended for production use. The protocol details are not yet finalized.

**July 2026:** ["The SecureDrop Protocol: End-to-End Encrypted Whistleblowing
for All"][eprint] is forthcoming in ACM CCS 2026. This work, with Felix Linker,
Luca Maier, Kenneth G. Paterson, and Shannon Veitch, led to [version 0.3][v0.3]
of the specification.

**January 2025:** A formal analysis was performed by [Luca Maier][lumaier] in
["A Formal Analysis of the SecureDrop Protocol"][lumaier-thesis], supervised by
David Basin, Felix Linker, and Shannon Veitch in the Information Security Group
at ETH Zürich. This work led to [version 0.2][v0.2] of the specification.

**May 2024:** [Version 0.1][v0.1] of a [proof-of-concept
implementation][v0.1-tag] was [announced publicly][sd-introducing].

**December 2023:** [A preliminary cryptographic audit][mmaker-audit] was
performed by [Michele Orrù][mmaker].

**January 2023:** Proof-of-concept implementation work with [Shielder] began.

## Background

<!-- Update <https://securedrop.org/research> when you update this list. -->

To better understand the context of this research and the previous steps that led to it, read the following blog posts:

- [Part 1: Future directions for SecureDrop][sd-future]
- [Part 2: Anatomy of a whistleblowing system][sd-anatomy]
- [Part 3: How to research your own cryptography and survive][sd-how-to]
- [Part 4: Introducing SecureDrop Protocol][sd-introducing]

## Setup instructions

Install the Rust toolchain. Use `make help` from the project root to see available make targets, e.g. to install lint tools, run formatting checks, or build crates.

Lint tools are installed in the `lint-tools` directory to avoid interfering with the user's system dependencies; cargo will suggest adding the directory to your $PATH, but that's not required.

### Demo

See [the demo walkthrough](./docs/demo.md) for how to run the demo server, journalist client, and source client end to end.

### Dependencies/Supply Chain

The project uses [`cargo vet`](https://mozilla.github.io/cargo-vet/) and [`cargo deny`](https://embarkstudios.github.io/cargo-deny/) for different forms of dependency auditing.

See [Auditing Rust Dependencies](https://developers.securedrop.org/en/latest/dependency_updates.html#auditing-rust-dependencies) in the SecureDrop Developer Documentation for more information about how SecureDrop uses `cargo vet`.

See [`deny.toml`](./securedrop-protocol/deny.toml) for the `cargo deny` policy configuration.

### Verification via hax and F\*

The `make hax` and auxiliary workflows in `securedrop-protocol/protocol-minimal`
require:

- the Rust nightly toolchain
- an [installation][hax-install] of the hax toolchain of the version returned by
  `make hax-lib-version`; and
- an `fstar.exe` binary on your `$PATH` of the version defined in
  [`versions.env`].

See `make help` in `securedrop-protocol/protocol-minimal` for specific workflow
commands.

#### In a hax container

To keep the hax toolchain in sync, you may find it easier to set up a Dockerized
hax installation for commands that take `CONTAINER=1`. These instructions have
been tested in a VM with 8 GB of RAM and yield a container image of about 15 GB.

```bash
# Clone repositories:
cd ~
git clone https://github.com/freedomofpress/securedrop-protocol
git clone https://github.com/cryspen/hax

# Query Cargo for the hax version we need to build:
cd ~/securedrop-protocol/securedrop-protocol/protocol-minimal
HAX_VER=$(make hax-lib-version)
echo $HAX_VER  # e.g., "0.3.7"

# Build the Docker image:
cd ~/hax
git checkout cargo-hax-v${HAX_VER}
docker build -f .docker/Dockerfile . -t hax:${HAX_VER}  # or podman ...

# Test it:
cd ~/securedrop-protocol/securedrop-protocol/protocol-minimal
make compat-hax  # or DOCKER=podman ...
echo $?  # 0 if successful
```

### Benchmarking

The benchmarks were performed on an Apple MacBook Air M4 to assess the protocol's performance on typical consumer hardware. All source code and the Makefile are located in the `securedrop-protocol` subfolder.

Operations should be benchmarked in the environment in which they are expected to run:

- Source operations in WebAssembly in a browser (see `securedrop-protocol-bench`), since the source production client is browser-based.
- Server operations in native Rust (see the benchmarks in `securedrop-protocol-minimal`), since the server runs natively.

#### Getting started with `securedrop-protocol-bench`

**Dependencies** (install via Homebrew unless noted):

- the Rust stable toolchain (via rustup)
- Node ≥ 22
- GCC (required for Rust compilation)
- Firefox
- Chrome

Run a quick sanity‑check with a few iterations:

```bash
make quick-bench
```

Run the full benchmark suite:

```bash
make bench
```

Two benchmark types are implemented: iterative benchmarks and sweep benchmarks. The iterative benchmark measures three core protocol operations:

- **encrypt** – encrypt a payload
- **decrypt** – decrypt using a single key bundle
- **solve** – solve a single challenge

These operations provide the baseline for the iterative and configurable protocol functions. For example, a _Journalist decrypt_ repeatedly calls the decrypt primitive for all currently active Journalist key bundles, while a _retrieve_ runs the solve function on every challenge returned by the server.

Sweep benchmarks evaluate client performance as configurable system parameters grows. One sweep measures the journalist‑decrypt function while increasing the number of active key bundles; the other measures the retrieve operation as the maximum number of system messages grows. As expected, runtimes scale roughly linearly, but WebAssembly optimisations can become significant when the number of iterations grows and the startup cost is amortised.

Results are saved in the `out` directory in both JSON and CSV formats. By default each benchmark iteration uses a fresh browser profile. The underlying Node script also supports a mode that runs without restarting the browser, looping over the WebAssembly functions. This mode yields extremely fast numbers in some cases because of optimisations and predictions that would not occur in real‑world usage, and therefore can produce misleading results.

##### Charts

A TikZ chart of the iterative benchmark can be generated with the `chart.js` script. After running the benchmark at least once, note the folder shown in the output, for example `out/20260112-222635/`. Then execute:

```bash
node chart.js out/20260112-222635/all_samples.csv
```

The script prints the TikZ code for the chart to the console, which you can copy into a LaTeX document.

#### Debugging wasm and benchmarking code

[`wasm-bindgen`] exposes Rust objects and functions in JavaScript in the benchmarking code. If troubleshooting, ensure you are using the same version of the wasm-bindgen cli as is specified in Cargo.toml (`wasm-bindgen -V`).

`wasm-bindgen` requires wrapper classes for Rust objects to marshall in and out of JavaScript. If any structs or function signatures that are being used in `www/index.html` (rendering benchmarks) are changed, the corresponding wrapper structs, annotated with `#[wasm_bindgen]`, will need to change accordingly.

If the wasm-compiled Rust code panics, the browser may display a fairly generic/unhelpful message with limited information (for example, `{"error":"unreachable executed"}`). Add the [`console_error_panic_hook`] crate and use the `console_error_panic_hook::set_once();` method in a common codepath annotated by `#[wasm-bindgen]` in order to log further information to the browser console. You will also need to temporarily adjust Cargo.toml:

```
[profile.release]
panic = "unwind"

[profile.dev]
panic = "unwind"
```

You may also need to follow the console_error_panic_hook docs to increase the stacktrace lines printed by your browser.

<!-- Body links should be defined here, sorted alphabetically. -->

[`console_error_panic_hook`]: https://crates.io/crates/console_error_panic_hook
[`wasm-bindgen`]: https://crates.io/crates/wasm-bindgen
[Shielder]: https://www.shielder.com/
[eprint]: https://eprint.iacr.org/2026/1484
[hax-install]: https://github.com/cryspen/hax/#installation
[lumaier]: https://github.com/lumaier
[lumaier-thesis]: https://doi.org/10.3929/ethz-b-000718325
[mmaker]: https://github.com/mmaker
[mmaker-audit]: https://github.com/freedomofpress/securedrop-protocol/issues/36
[sd-anatomy]: https://securedrop.org/news/anatomy-of-a-whistleblowing-system/
[sd-future]: https://securedrop.org/news/future-directions-for-securedrop/
[sd-how-to]: https://securedrop.org/news/how-to-research-your-own-cryptography-and-survive/
[sd-introducing]: https://securedrop.org/news/introducing-securedrop-protocol/
[`versions.env`]: https://github.com/freedomofpress/securedrop-protocol/blob/main/securedrop-protocol/protocol-minimal/versions.env
[v0.1]: ./docs/protocol.md#01
[v0.1-tag]: https://github.com/freedomofpress/securedrop-protocol/releases/tag/v0.1
[v0.2]: ./docs/protocol.md#02
[v0.3]: ./docs/protocol.md#03
