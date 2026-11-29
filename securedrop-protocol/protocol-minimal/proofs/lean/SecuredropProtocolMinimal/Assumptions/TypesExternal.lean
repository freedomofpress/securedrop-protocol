-- [securedrop_protocol_minimal]: external types.
-- Seeded by hax from Extraction/TypesExternal_Template.lean: fill the holes.
-- hax never modifies this file; after re-extraction, compare it against the
-- regenerated template to see what changed.
module
public import Aeneas
public import CoreModels
@[expose] public section
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open RustM ControlFlow Error
open Std.Do
set_option linter.dupNamespace false
set_option linter.hashCommand false
set_option linter.unusedVariables false
set_option linter.style.whitespace false
set_option linter.style.setOption false
set_option linter.style.longLine false
set_option linter.internalConstructors false

/- You can set the `maxHeartbeats` value with the `-max-heartbeats` CLI option -/
set_option maxHeartbeats 1000000

/- You can set the `maxRecDepth` value with the `-max-recdepth` CLI option -/
set_option maxRecDepth 2048

/-- [anyhow::Error]
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/anyhow-1.0.104/src/lib.rs', lines 390:0-390:16
    Name pattern: [anyhow::Error]
    Visibility: public -/
@[rust_type "anyhow::Error"]
axiom anyhow.Error : Type

/-- [hpke_rs::HpkePublicKey]
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-0.8.0/src/lib.rs', lines 213:0-213:24
    Name pattern: [hpke_rs::HpkePublicKey]
    Visibility: public -/
@[rust_type "hpke_rs::HpkePublicKey"]
axiom hpke_rs.HpkePublicKey : Type

/-- [hpke_rs::HpkePrivateKey]
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-0.8.0/src/lib.rs', lines 230:0-230:25
    Name pattern: [hpke_rs::HpkePrivateKey]
    Visibility: public -/
@[rust_type "hpke_rs::HpkePrivateKey"]
axiom hpke_rs.HpkePrivateKey : Type

/-- [hpke_rs::Hpke]
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-0.8.0/src/lib.rs', lines 494:0-494:45
    Name pattern: [hpke_rs::Hpke]
    Visibility: public -/
@[rust_type "hpke_rs::Hpke"]
axiom hpke_rs.Hpke (Crypto : Type _) (Clause0_HpkePrng : Type _)
  (Clause0_Clause3_Clause0_Error : Type _) : Type

/-- [hpke_rs_libcrux::HpkeLibcrux]
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 48:0-48:43
    Name pattern: [hpke_rs_libcrux::HpkeLibcrux]
    Visibility: public -/
@[rust_type "hpke_rs_libcrux::HpkeLibcrux"]
axiom hpke_rs_libcrux.HpkeLibcrux (R : Type _) : Type

/-- [hpke_rs_libcrux::HpkeLibcruxPrng]
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 67:0-67:26
    Name pattern: [hpke_rs_libcrux::HpkeLibcruxPrng]
    Visibility: public -/
@[rust_type "hpke_rs_libcrux::HpkeLibcruxPrng"]
axiom hpke_rs_libcrux.HpkeLibcruxPrng : Type

/-- [libcrux_ml_kem::types::MlKemPrivateKey]
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-ml-kem-0.0.11/src/types.rs', lines 5:8-7:9; this code is generated from a macro invocation at: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-ml-kem-0.0.11/src/types.rs', lines 139:0-139:62
    Name pattern: [libcrux_ml_kem::types::MlKemPrivateKey]
    Visibility: public -/
@[rust_type "libcrux_ml_kem::types::MlKemPrivateKey"]
axiom libcrux_ml_kem.types.MlKemPrivateKey (SIZE : Std.Usize) : Type

/-- [libcrux_ml_kem::types::MlKemPublicKey]
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-ml-kem-0.0.11/src/types.rs', lines 5:8-7:9; this code is generated from a macro invocation at: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-ml-kem-0.0.11/src/types.rs', lines 140:0-140:60
    Name pattern: [libcrux_ml_kem::types::MlKemPublicKey]
    Visibility: public -/
@[rust_type "libcrux_ml_kem::types::MlKemPublicKey"]
axiom libcrux_ml_kem.types.MlKemPublicKey (SIZE : Std.Usize) : Type

/-- [libcrux_ml_kem::types::MlKemKeyPair]
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-ml-kem-0.0.11/src/types.rs', lines 267:0-267:84
    Name pattern: [libcrux_ml_kem::types::MlKemKeyPair]
    Visibility: public -/
@[rust_type "libcrux_ml_kem::types::MlKemKeyPair"]
axiom libcrux_ml_kem.types.MlKemKeyPair (PRIVATE_KEY_SIZE : Std.Usize)
  (PUBLIC_KEY_SIZE : Std.Usize) : Type

/-- [securedrop_protocol_minimal::primitives::provider::ristretto255::Point]
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 45:4-45:44 -/
axiom primitives.provider.ristretto255.Point : Type

/-- [securedrop_protocol_minimal::primitives::provider::ristretto255::Scalar]
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 50:4-50:42 -/
axiom primitives.provider.ristretto255.Scalar : Type

