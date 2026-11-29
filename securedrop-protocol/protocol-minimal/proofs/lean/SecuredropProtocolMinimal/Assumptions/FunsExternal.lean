-- [securedrop_protocol_minimal]: external functions.
-- Seeded by hax from Extraction/FunsExternal_Template.lean: fill the holes.
-- hax never modifies this file; after re-extraction, compare it against the
-- regenerated template to see what changed.
module
public import Aeneas
public import CoreModels
public import SecuredropProtocolMinimal.Extraction.Types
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

set_option linter.style.nameCheck false

-- FIXME: CoreModels assumes a lifetime-free `Formatter` for
-- `{Debug,Display}::fmt`, so we have to do (e.g.):
--
--  -    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter ×
--  -    (core.fmt.Formatter → core.fmt.Formatter))
--  +    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- FIXME: No `format!` in CoreModels v0.3.41. -/
axiom CoreModels.core.fmt.Arguments.from_str : Str → RustM CoreModels.core.fmt.Arguments
axiom CoreModels.core.fmt.rt.Argument.new_debug {T : Type} :
  CoreModels.core.fmt.Debug T → T → RustM CoreModels.core.fmt.rt.Argument
axiom CoreModels.core.fmt.rt.Argument.new_display {T : Type} :
  CoreModels.core.fmt.Display T → T → RustM CoreModels.core.fmt.rt.Argument
axiom alloc.fmt.format : CoreModels.core.fmt.Arguments → RustM String
axiom alloc.string.String.Insts.CoreFmtDebug : CoreModels.core.fmt.Debug String
axiom alloc.string.String.Insts.CoreFmtDisplay : CoreModels.core.fmt.Display String
open securedrop_protocol_minimal

/-- [anyhow::error::{anyhow::Error}::msg]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/anyhow-1.0.104/src/error.rs', lines 77:4-79:51
    Name pattern: [anyhow::error::{anyhow::Error}::msg]
    Visibility: public -/
@[rust_fun "anyhow::error::{anyhow::Error}::msg"]
axiom anyhow.error.Error.msg
  {M : Type _} (corefmtDisplayInst : core.fmt.Display M) (corefmtDebugInst :
  core.fmt.Debug M) :
  M → RustM anyhow.Error

/-- [anyhow::error::{impl core::fmt::Debug for anyhow::Error}::fmt]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/anyhow-1.0.104/src/error.rs', lines 708:4-708:64
    Name pattern: [anyhow::error::{core::fmt::Debug<anyhow::Error>}::fmt]
    Visibility: public -/
@[rust_fun "anyhow::error::{core::fmt::Debug<anyhow::Error>}::fmt"]
axiom anyhow.Error.Insts.CoreFmtDebug.fmt
  :
  anyhow.Error → core.fmt.Formatter → RustM ((core.result.Result Unit
    core.fmt.Error) × core.fmt.Formatter)

/-- [anyhow::__private::format_err]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/anyhow-1.0.104/src/lib.rs', lines 684:4-684:47
    Name pattern: [anyhow::__private::format_err]
    Visibility: public -/
@[rust_fun "anyhow::__private::format_err"]
axiom anyhow.__private.format_err : core.fmt.Arguments → RustM anyhow.Error

/-- [anyhow::__private::must_use]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/anyhow-1.0.104/src/lib.rs', lines 698:4-698:42
    Name pattern: [anyhow::__private::must_use]
    Visibility: public -/
@[rust_fun "anyhow::__private::must_use"]
axiom anyhow.__private.must_use : anyhow.Error → RustM anyhow.Error

/-- [hpke_rs::{hpke_rs::Hpke<Crypto, Clause0_HpkePrng, Clause0_Clause3_Clause0_Error>}::new_with_rng]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-0.8.0/src/lib.rs', lines 609:4-615:13
    Name pattern: [hpke_rs::{hpke_rs::Hpke<@Crypto, @Clause0_HpkePrng, @Clause0_Clause3_Clause0_Error>}::new_with_rng]
    Visibility: public -/
@[rust_fun
  "hpke_rs::{hpke_rs::Hpke<@Crypto, @Clause0_HpkePrng, @Clause0_Clause3_Clause0_Error>}::new_with_rng"]
axiom hpke_rs.Hpke.new_with_rng
  {Crypto : Type _} {Clause0_HpkePrng : Type _} {Clause0_Clause3_Clause0_Error
  : Type _} (hpke_rs_cryptoHpkeCryptoInst : hpke_rs_crypto.HpkeCrypto Crypto
  Clause0_HpkePrng Clause0_Clause3_Clause0_Error) :
  hpke_rs.Mode → hpke_rs_crypto.types.KemAlgorithm →
    hpke_rs_crypto.types.KdfAlgorithm → hpke_rs_crypto.types.AeadAlgorithm
    → Clause0_HpkePrng → RustM (hpke_rs.Hpke Crypto Clause0_HpkePrng
    Clause0_Clause3_Clause0_Error)

/-- [hpke_rs::{hpke_rs::Hpke<Crypto, Clause0_HpkePrng, Clause0_Clause3_Clause0_Error>}::seal]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-0.8.0/src/lib.rs', lines 724:4-733:60
    Name pattern: [hpke_rs::{hpke_rs::Hpke<@Crypto, @Clause0_HpkePrng, @Clause0_Clause3_Clause0_Error>}::seal]
    Visibility: public -/
@[rust_fun
  "hpke_rs::{hpke_rs::Hpke<@Crypto, @Clause0_HpkePrng, @Clause0_Clause3_Clause0_Error>}::seal"]
axiom hpke_rs.Hpke.seal
  {Crypto : Type _} {Clause0_HpkePrng : Type _} {Clause0_Clause3_Clause0_Error
  : Type _} (hpke_rs_cryptoHpkeCryptoInst : hpke_rs_crypto.HpkeCrypto Crypto
  Clause0_HpkePrng Clause0_Clause3_Clause0_Error) :
  hpke_rs.Hpke Crypto Clause0_HpkePrng Clause0_Clause3_Clause0_Error →
    hpke_rs.HpkePublicKey → Slice Std.U8 → Slice Std.U8 → Slice Std.U8
    → core.option.Option (Slice Std.U8) → core.option.Option (Slice Std.U8)
    → core.option.Option hpke_rs.HpkePrivateKey → RustM
    ((core.result.Result ((alloc.vec.Vec Std.U8) × (alloc.vec.Vec Std.U8))
    hpke_rs.HpkeError) × (hpke_rs.Hpke Crypto Clause0_HpkePrng
    Clause0_Clause3_Clause0_Error))

/-- [hpke_rs::{impl core::convert::From<alloc::vec::Vec<u8>> for hpke_rs::HpkePrivateKey}::from]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-0.8.0/src/lib.rs', lines 1077:4-1077:31
    Name pattern: [hpke_rs::{core::convert::From<hpke_rs::HpkePrivateKey, alloc::vec::Vec<u8>>}::from]
    Visibility: public -/
@[rust_fun
  "hpke_rs::{core::convert::From<hpke_rs::HpkePrivateKey, alloc::vec::Vec<u8>>}::from"]
axiom hpke_rs.HpkePrivateKey.Insts.CoreConvertFromVecU8.from
  : alloc.vec.Vec Std.U8 → RustM hpke_rs.HpkePrivateKey

/-- [hpke_rs::{impl core::convert::From<alloc::vec::Vec<u8>> for hpke_rs::HpkePublicKey}::from]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-0.8.0/src/lib.rs', lines 1128:4-1128:31
    Name pattern: [hpke_rs::{core::convert::From<hpke_rs::HpkePublicKey, alloc::vec::Vec<u8>>}::from]
    Visibility: public -/
@[rust_fun
  "hpke_rs::{core::convert::From<hpke_rs::HpkePublicKey, alloc::vec::Vec<u8>>}::from"]
axiom hpke_rs.HpkePublicKey.Insts.CoreConvertFromVecU8.from
  : alloc.vec.Vec Std.U8 → RustM hpke_rs.HpkePublicKey

/-- [hpke_rs_crypto::error::{impl core::fmt::Debug for hpke_rs_crypto::error::Error}::fmt]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-crypto-0.8.0/src/error.rs', lines 9:9-9:14
    Name pattern: [hpke_rs_crypto::error::{core::fmt::Debug<hpke_rs_crypto::error::Error>}::fmt]
    Visibility: public -/
@[rust_fun
  "hpke_rs_crypto::error::{core::fmt::Debug<hpke_rs_crypto::error::Error>}::fmt"]
axiom hpke_rs_crypto.error.Error.Insts.CoreFmtDebug.fmt
  :
  hpke_rs_crypto.error.Error → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [hpke_rs_crypto::error::{impl core::fmt::Display for hpke_rs_crypto::error::Error}::fmt]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-crypto-0.8.0/src/error.rs', lines 55:4-55:72
    Name pattern: [hpke_rs_crypto::error::{core::fmt::Display<hpke_rs_crypto::error::Error>}::fmt]
    Visibility: public -/
@[rust_fun
  "hpke_rs_crypto::error::{core::fmt::Display<hpke_rs_crypto::error::Error>}::fmt"]
axiom hpke_rs_crypto.error.Error.Insts.CoreFmtDisplay.fmt
  :
  hpke_rs_crypto.error.Error → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [hpke_rs_libcrux::{impl core::fmt::Debug for hpke_rs_libcrux::HpkeLibcrux<R>}::fmt]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 54:4-54:72
    Name pattern: [hpke_rs_libcrux::{core::fmt::Debug<hpke_rs_libcrux::HpkeLibcrux<@R>>}::fmt]
    Visibility: public -/
@[rust_fun
  "hpke_rs_libcrux::{core::fmt::Debug<hpke_rs_libcrux::HpkeLibcrux<@R>>}::fmt"]
axiom hpke_rs_libcrux.HpkeLibcrux.Insts.CoreFmtDebug.fmt
  {R : Type _} :
  hpke_rs_libcrux.HpkeLibcrux R → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [hpke_rs_libcrux::{hpke_rs_libcrux::HpkeLibcruxPrng}::try_from_seed]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 109:4-109:63
    Name pattern: [hpke_rs_libcrux::{hpke_rs_libcrux::HpkeLibcruxPrng}::try_from_seed]
    Visibility: public -/
@[rust_fun
  "hpke_rs_libcrux::{hpke_rs_libcrux::HpkeLibcruxPrng}::try_from_seed"]
axiom hpke_rs_libcrux.HpkeLibcruxPrng.try_from_seed
  :
  Array Std.U8 32#usize → RustM (core.result.Result
    hpke_rs_libcrux.HpkeLibcruxPrng hpke_rs_crypto.error.Error)

/-- [hpke_rs_libcrux::{impl rand_core::TryRng<hpke_rs_crypto::error::Error> for hpke_rs_libcrux::HpkeLibcruxPrng}::try_fill_bytes]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 150:4-150:75
    Name pattern: [hpke_rs_libcrux::{rand_core::TryRng<hpke_rs_libcrux::HpkeLibcruxPrng, hpke_rs_crypto::error::Error>}::try_fill_bytes]
    Visibility: public -/
@[rust_fun
  "hpke_rs_libcrux::{rand_core::TryRng<hpke_rs_libcrux::HpkeLibcruxPrng, hpke_rs_crypto::error::Error>}::try_fill_bytes"]
axiom hpke_rs_libcrux.HpkeLibcruxPrng.Insts.Rand_coreTryRngError.try_fill_bytes
  :
  hpke_rs_libcrux.HpkeLibcruxPrng → Slice Std.U8 → RustM
    ((core.result.Result Unit hpke_rs_crypto.error.Error) ×
    hpke_rs_libcrux.HpkeLibcruxPrng × (Slice Std.U8))

/-- [hpke_rs_libcrux::{impl rand_core::TryRng<hpke_rs_crypto::error::Error> for hpke_rs_libcrux::HpkeLibcruxPrng}::try_next_u64]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 144:4-144:58
    Name pattern: [hpke_rs_libcrux::{rand_core::TryRng<hpke_rs_libcrux::HpkeLibcruxPrng, hpke_rs_crypto::error::Error>}::try_next_u64]
    Visibility: public -/
@[rust_fun
  "hpke_rs_libcrux::{rand_core::TryRng<hpke_rs_libcrux::HpkeLibcruxPrng, hpke_rs_crypto::error::Error>}::try_next_u64"]
axiom hpke_rs_libcrux.HpkeLibcruxPrng.Insts.Rand_coreTryRngError.try_next_u64
  :
  hpke_rs_libcrux.HpkeLibcruxPrng → RustM ((core.result.Result Std.U64
    hpke_rs_crypto.error.Error) × hpke_rs_libcrux.HpkeLibcruxPrng)

/-- [hpke_rs_libcrux::{impl rand_core::TryRng<hpke_rs_crypto::error::Error> for hpke_rs_libcrux::HpkeLibcruxPrng}::try_next_u32]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 138:4-138:58
    Name pattern: [hpke_rs_libcrux::{rand_core::TryRng<hpke_rs_libcrux::HpkeLibcruxPrng, hpke_rs_crypto::error::Error>}::try_next_u32]
    Visibility: public -/
@[rust_fun
  "hpke_rs_libcrux::{rand_core::TryRng<hpke_rs_libcrux::HpkeLibcruxPrng, hpke_rs_crypto::error::Error>}::try_next_u32"]
axiom hpke_rs_libcrux.HpkeLibcruxPrng.Insts.Rand_coreTryRngError.try_next_u32
  :
  hpke_rs_libcrux.HpkeLibcruxPrng → RustM ((core.result.Result Std.U32
    hpke_rs_crypto.error.Error) × hpke_rs_libcrux.HpkeLibcruxPrng)

/-- [hpke_rs_libcrux::{impl hpke_rs_crypto::HpkeCrypto<R, Clause0_Clause0_Error> for hpke_rs_libcrux::HpkeLibcrux<R>}::supports_aead]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 564:4-564:62
    Name pattern: [hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::supports_aead]
    Visibility: public -/
@[rust_fun
  "hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::supports_aead"]
axiom hpke_rs_libcrux.HpkeLibcrux.Insts.Hpke_rs_cryptoHpkeCrypto.supports_aead
  {R : Type _} {Clause0_Clause0_Error : Type _} (rand_coreTryCryptoRngInst :
  rand_core.TryCryptoRng R Clause0_Clause0_Error) :
  hpke_rs_crypto.types.AeadAlgorithm → RustM (core.result.Result Unit
    hpke_rs_crypto.error.Error)

/-- [hpke_rs_libcrux::{impl hpke_rs_crypto::HpkeCrypto<R, Clause0_Clause0_Error> for hpke_rs_libcrux::HpkeLibcrux<R>}::supports_kem]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 541:4-541:59
    Name pattern: [hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::supports_kem]
    Visibility: public -/
@[rust_fun
  "hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::supports_kem"]
axiom hpke_rs_libcrux.HpkeLibcrux.Insts.Hpke_rs_cryptoHpkeCrypto.supports_kem
  {R : Type _} {Clause0_Clause0_Error : Type _} (rand_coreTryCryptoRngInst :
  rand_core.TryCryptoRng R Clause0_Clause0_Error) :
  hpke_rs_crypto.types.KemAlgorithm → RustM (core.result.Result Unit
    hpke_rs_crypto.error.Error)

/-- [hpke_rs_libcrux::{impl hpke_rs_crypto::HpkeCrypto<R, Clause0_Clause0_Error> for hpke_rs_libcrux::HpkeLibcrux<R>}::supports_kdf]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 522:4-522:59
    Name pattern: [hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::supports_kdf]
    Visibility: public -/
@[rust_fun
  "hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::supports_kdf"]
axiom hpke_rs_libcrux.HpkeLibcrux.Insts.Hpke_rs_cryptoHpkeCrypto.supports_kdf
  {R : Type _} {Clause0_Clause0_Error : Type _} (rand_coreTryCryptoRngInst :
  rand_core.TryCryptoRng R Clause0_Clause0_Error) :
  hpke_rs_crypto.types.KdfAlgorithm → RustM (core.result.Result Unit
    hpke_rs_crypto.error.Error)

/-- [hpke_rs_libcrux::{impl hpke_rs_crypto::HpkeCrypto<R, Clause0_Clause0_Error> for hpke_rs_libcrux::HpkeLibcrux<R>}::aead_open]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 476:4-482:31
    Name pattern: [hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::aead_open]
    Visibility: public -/
@[rust_fun
  "hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::aead_open"]
axiom hpke_rs_libcrux.HpkeLibcrux.Insts.Hpke_rs_cryptoHpkeCrypto.aead_open
  {R : Type _} {Clause0_Clause0_Error : Type _} (rand_coreTryCryptoRngInst :
  rand_core.TryCryptoRng R Clause0_Clause0_Error) :
  hpke_rs_crypto.types.AeadAlgorithm → Slice Std.U8 → Slice Std.U8 →
    Slice Std.U8 → Slice Std.U8 → RustM (core.result.Result (alloc.vec.Vec
    Std.U8) hpke_rs_crypto.error.Error)

/-- [hpke_rs_libcrux::{impl hpke_rs_crypto::HpkeCrypto<R, Clause0_Clause0_Error> for hpke_rs_libcrux::HpkeLibcrux<R>}::aead_seal]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 442:4-448:31
    Name pattern: [hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::aead_seal]
    Visibility: public -/
@[rust_fun
  "hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::aead_seal"]
axiom hpke_rs_libcrux.HpkeLibcrux.Insts.Hpke_rs_cryptoHpkeCrypto.aead_seal
  {R : Type _} {Clause0_Clause0_Error : Type _} (rand_coreTryCryptoRngInst :
  rand_core.TryCryptoRng R Clause0_Clause0_Error) :
  hpke_rs_crypto.types.AeadAlgorithm → Slice Std.U8 → Slice Std.U8 →
    Slice Std.U8 → Slice Std.U8 → RustM (core.result.Result (alloc.vec.Vec
    Std.U8) hpke_rs_crypto.error.Error)

/-- [hpke_rs_libcrux::{impl hpke_rs_crypto::HpkeCrypto<R, Clause0_Clause0_Error> for hpke_rs_libcrux::HpkeLibcrux<R>}::dh_validate_sk]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 426:4-426:77
    Name pattern: [hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::dh_validate_sk]
    Visibility: public -/
@[rust_fun
  "hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::dh_validate_sk"]
axiom hpke_rs_libcrux.HpkeLibcrux.Insts.Hpke_rs_cryptoHpkeCrypto.dh_validate_sk
  {R : Type _} {Clause0_Clause0_Error : Type _} (rand_coreTryCryptoRngInst :
  rand_core.TryCryptoRng R Clause0_Clause0_Error) :
  hpke_rs_crypto.types.KemAlgorithm → Slice Std.U8 → RustM
    (core.result.Result (alloc.vec.Vec Std.U8) hpke_rs_crypto.error.Error)

/-- [hpke_rs_libcrux::{impl hpke_rs_crypto::HpkeCrypto<R, Clause0_Clause0_Error> for hpke_rs_libcrux::HpkeLibcrux<R>}::kem_decaps]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 385:4-385:86
    Name pattern: [hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::kem_decaps]
    Visibility: public -/
@[rust_fun
  "hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::kem_decaps"]
axiom hpke_rs_libcrux.HpkeLibcrux.Insts.Hpke_rs_cryptoHpkeCrypto.kem_decaps
  {R : Type _} {Clause0_Clause0_Error : Type _} (rand_coreTryCryptoRngInst :
  rand_core.TryCryptoRng R Clause0_Clause0_Error) :
  hpke_rs_crypto.types.KemAlgorithm → Slice Std.U8 → Slice Std.U8 → RustM
    (core.result.Result (alloc.vec.Vec Std.U8) hpke_rs_crypto.error.Error)

/-- [hpke_rs_libcrux::{impl hpke_rs_crypto::HpkeCrypto<R, Clause0_Clause0_Error> for hpke_rs_libcrux::HpkeLibcrux<R>}::kem_encaps_derand]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 364:4-368:42
    Name pattern: [hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::kem_encaps_derand]
    Visibility: public -/
@[rust_fun
  "hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::kem_encaps_derand"]
axiom
  hpke_rs_libcrux.HpkeLibcrux.Insts.Hpke_rs_cryptoHpkeCrypto.kem_encaps_derand
  {R : Type _} {Clause0_Clause0_Error : Type _} (rand_coreTryCryptoRngInst :
  rand_core.TryCryptoRng R Clause0_Clause0_Error) :
  hpke_rs_crypto.types.KemAlgorithm → Slice Std.U8 → Slice Std.U8 → RustM
    (core.result.Result ((alloc.vec.Vec Std.U8) × (alloc.vec.Vec Std.U8))
    hpke_rs_crypto.error.Error)

/-- [hpke_rs_libcrux::{impl hpke_rs_crypto::HpkeCrypto<R, Clause0_Clause0_Error> for hpke_rs_libcrux::HpkeLibcrux<R>}::kem_encaps]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 335:4-339:42
    Name pattern: [hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::kem_encaps]
    Visibility: public -/
@[rust_fun
  "hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::kem_encaps"]
axiom hpke_rs_libcrux.HpkeLibcrux.Insts.Hpke_rs_cryptoHpkeCrypto.kem_encaps
  {R : Type _} {Clause0_Clause0_Error : Type _} (rand_coreTryCryptoRngInst :
  rand_core.TryCryptoRng R Clause0_Clause0_Error) :
  hpke_rs_crypto.types.KemAlgorithm → Slice Std.U8 → R → RustM
    ((core.result.Result ((alloc.vec.Vec Std.U8) × (alloc.vec.Vec Std.U8))
    hpke_rs_crypto.error.Error) × R)

/-- [hpke_rs_libcrux::{impl hpke_rs_crypto::HpkeCrypto<R, Clause0_Clause0_Error> for hpke_rs_libcrux::HpkeLibcrux<R>}::kem_key_gen_derand]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 301:4-301:94
    Name pattern: [hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::kem_key_gen_derand]
    Visibility: public -/
@[rust_fun
  "hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::kem_key_gen_derand"]
axiom
  hpke_rs_libcrux.HpkeLibcrux.Insts.Hpke_rs_cryptoHpkeCrypto.kem_key_gen_derand
  {R : Type _} {Clause0_Clause0_Error : Type _} (rand_coreTryCryptoRngInst :
  rand_core.TryCryptoRng R Clause0_Clause0_Error) :
  hpke_rs_crypto.types.KemAlgorithm → Slice Std.U8 → RustM
    (core.result.Result ((alloc.vec.Vec Std.U8) × (alloc.vec.Vec Std.U8))
    hpke_rs_crypto.error.Error)

/-- [hpke_rs_libcrux::{impl hpke_rs_crypto::HpkeCrypto<R, Clause0_Clause0_Error> for hpke_rs_libcrux::HpkeLibcrux<R>}::kem_key_gen]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 251:4-254:42
    Name pattern: [hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::kem_key_gen]
    Visibility: public -/
@[rust_fun
  "hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::kem_key_gen"]
axiom hpke_rs_libcrux.HpkeLibcrux.Insts.Hpke_rs_cryptoHpkeCrypto.kem_key_gen
  {R : Type _} {Clause0_Clause0_Error : Type _} (rand_coreTryCryptoRngInst :
  rand_core.TryCryptoRng R Clause0_Clause0_Error) :
  hpke_rs_crypto.types.KemAlgorithm → R → RustM ((core.result.Result
    ((alloc.vec.Vec Std.U8) × (alloc.vec.Vec Std.U8))
    hpke_rs_crypto.error.Error) × R)

/-- [hpke_rs_libcrux::{impl hpke_rs_crypto::HpkeCrypto<R, Clause0_Clause0_Error> for hpke_rs_libcrux::HpkeLibcrux<R>}::secret_to_public]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 233:4-233:79
    Name pattern: [hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::secret_to_public]
    Visibility: public -/
@[rust_fun
  "hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::secret_to_public"]
axiom
  hpke_rs_libcrux.HpkeLibcrux.Insts.Hpke_rs_cryptoHpkeCrypto.secret_to_public
  {R : Type _} {Clause0_Clause0_Error : Type _} (rand_coreTryCryptoRngInst :
  rand_core.TryCryptoRng R Clause0_Clause0_Error) :
  hpke_rs_crypto.types.KemAlgorithm → Slice Std.U8 → RustM
    (core.result.Result (alloc.vec.Vec Std.U8) hpke_rs_crypto.error.Error)

/-- [hpke_rs_libcrux::{impl hpke_rs_crypto::HpkeCrypto<R, Clause0_Clause0_Error> for hpke_rs_libcrux::HpkeLibcrux<R>}::dh]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 201:4-201:76
    Name pattern: [hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::dh]
    Visibility: public -/
@[rust_fun
  "hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::dh"]
axiom hpke_rs_libcrux.HpkeLibcrux.Insts.Hpke_rs_cryptoHpkeCrypto.dh
  {R : Type _} {Clause0_Clause0_Error : Type _} (rand_coreTryCryptoRngInst :
  rand_core.TryCryptoRng R Clause0_Clause0_Error) :
  hpke_rs_crypto.types.KemAlgorithm → Slice Std.U8 → Slice Std.U8 → RustM
    (core.result.Result (alloc.vec.Vec Std.U8) hpke_rs_crypto.error.Error)

/-- [hpke_rs_libcrux::{impl hpke_rs_crypto::HpkeCrypto<R, Clause0_Clause0_Error> for hpke_rs_libcrux::HpkeLibcrux<R>}::kdf_derive]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 195:4-195:95
    Name pattern: [hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::kdf_derive]
    Visibility: public -/
@[rust_fun
  "hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::kdf_derive"]
axiom hpke_rs_libcrux.HpkeLibcrux.Insts.Hpke_rs_cryptoHpkeCrypto.kdf_derive
  {R : Type _} {Clause0_Clause0_Error : Type _} (rand_coreTryCryptoRngInst :
  rand_core.TryCryptoRng R Clause0_Clause0_Error) :
  hpke_rs_crypto.types.SingleStageKdfAlgorithm → Slice Std.U8 → Std.Usize
    → RustM (core.result.Result (alloc.vec.Vec Std.U8)
    hpke_rs_crypto.error.Error)

/-- [hpke_rs_libcrux::{impl hpke_rs_crypto::HpkeCrypto<R, Clause0_Clause0_Error> for hpke_rs_libcrux::HpkeLibcrux<R>}::kdf_expand]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 182:4-187:31
    Name pattern: [hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::kdf_expand]
    Visibility: public -/
@[rust_fun
  "hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::kdf_expand"]
axiom hpke_rs_libcrux.HpkeLibcrux.Insts.Hpke_rs_cryptoHpkeCrypto.kdf_expand
  {R : Type _} {Clause0_Clause0_Error : Type _} (rand_coreTryCryptoRngInst :
  rand_core.TryCryptoRng R Clause0_Clause0_Error) :
  hpke_rs_crypto.types.TwoStageKdfAlgorithm → Slice Std.U8 → Slice Std.U8
    → Std.Usize → RustM (core.result.Result (alloc.vec.Vec Std.U8)
    hpke_rs_crypto.error.Error)

/-- [hpke_rs_libcrux::{impl hpke_rs_crypto::HpkeCrypto<R, Clause0_Clause0_Error> for hpke_rs_libcrux::HpkeLibcrux<R>}::kdf_extract]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 174:4-174:96
    Name pattern: [hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::kdf_extract]
    Visibility: public -/
@[rust_fun
  "hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::kdf_extract"]
axiom hpke_rs_libcrux.HpkeLibcrux.Insts.Hpke_rs_cryptoHpkeCrypto.kdf_extract
  {R : Type _} {Clause0_Clause0_Error : Type _} (rand_coreTryCryptoRngInst :
  rand_core.TryCryptoRng R Clause0_Clause0_Error) :
  hpke_rs_crypto.types.TwoStageKdfAlgorithm → Slice Std.U8 → Slice Std.U8
    → RustM (core.result.Result (alloc.vec.Vec Std.U8)
    hpke_rs_crypto.error.Error)

/-- [hpke_rs_libcrux::{impl hpke_rs_crypto::HpkeCrypto<R, Clause0_Clause0_Error> for hpke_rs_libcrux::HpkeLibcrux<R>}::name]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/hpke-rs-libcrux-0.8.0/src/lib.rs', lines 170:4-170:23
    Name pattern: [hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::name]
    Visibility: public -/
@[rust_fun
  "hpke_rs_libcrux::{hpke_rs_crypto::HpkeCrypto<hpke_rs_libcrux::HpkeLibcrux<@R>, @R, @Clause0_Clause0_Error>}::name"]
axiom hpke_rs_libcrux.HpkeLibcrux.Insts.Hpke_rs_cryptoHpkeCrypto.name
  {R : Type _} {Clause0_Clause0_Error : Type _} (rand_coreTryCryptoRngInst :
  rand_core.TryCryptoRng R Clause0_Clause0_Error) :
  RustM alloc.string.String

/-- [libcrux_chacha20poly1305::KEY_LEN]
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-chacha20poly1305-0.0.10/src/lib.rs', lines 86:0-86:24
    Name pattern: [libcrux_chacha20poly1305::KEY_LEN]
    Visibility: public -/
@[rust_const "libcrux_chacha20poly1305::KEY_LEN"]
axiom libcrux_chacha20poly1305.KEY_LEN : RustM Std.Usize

/-- [libcrux_chacha20poly1305::TAG_LEN]
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-chacha20poly1305-0.0.10/src/lib.rs', lines 89:0-89:24
    Name pattern: [libcrux_chacha20poly1305::TAG_LEN]
    Visibility: public -/
@[rust_const "libcrux_chacha20poly1305::TAG_LEN"]
axiom libcrux_chacha20poly1305.TAG_LEN : RustM Std.Usize

/-- [libcrux_chacha20poly1305::NONCE_LEN]
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-chacha20poly1305-0.0.10/src/lib.rs', lines 92:0-92:26
    Name pattern: [libcrux_chacha20poly1305::NONCE_LEN]
    Visibility: public -/
@[rust_const "libcrux_chacha20poly1305::NONCE_LEN"]
axiom libcrux_chacha20poly1305.NONCE_LEN : RustM Std.Usize

/-- [libcrux_chacha20poly1305::{impl core::fmt::Debug for libcrux_chacha20poly1305::AeadError}::fmt]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-chacha20poly1305-0.0.10/src/lib.rs', lines 111:9-111:14
    Name pattern: [libcrux_chacha20poly1305::{core::fmt::Debug<libcrux_chacha20poly1305::AeadError>}::fmt]
    Visibility: public -/
@[rust_fun
  "libcrux_chacha20poly1305::{core::fmt::Debug<libcrux_chacha20poly1305::AeadError>}::fmt"]
axiom libcrux_chacha20poly1305.AeadError.Insts.CoreFmtDebug.fmt
  :
  libcrux_chacha20poly1305.AeadError → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [libcrux_curve25519::DK_LEN]
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-curve25519-0.0.9/src/lib.rs', lines 13:0-13:23
    Name pattern: [libcrux_curve25519::DK_LEN]
    Visibility: public -/
@[rust_const "libcrux_curve25519::DK_LEN"]
axiom libcrux_curve25519.DK_LEN : RustM Std.Usize

/-- [libcrux_curve25519::EK_LEN]
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-curve25519-0.0.9/src/lib.rs', lines 16:0-16:23
    Name pattern: [libcrux_curve25519::EK_LEN]
    Visibility: public -/
@[rust_const "libcrux_curve25519::EK_LEN"]
axiom libcrux_curve25519.EK_LEN : RustM Std.Usize

/-- [libcrux_curve25519::SS_LEN]
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-curve25519-0.0.9/src/lib.rs', lines 19:0-19:23
    Name pattern: [libcrux_curve25519::SS_LEN]
    Visibility: public -/
@[rust_const "libcrux_curve25519::SS_LEN"]
axiom libcrux_curve25519.SS_LEN : RustM Std.Usize

/-- [libcrux_kem::{impl core::fmt::Debug for libcrux_kem::Error}::fmt]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-kem-0.0.10/src/kem.rs', lines 116:9-116:14
    Name pattern: [libcrux_kem::{core::fmt::Debug<libcrux_kem::Error>}::fmt]
    Visibility: public -/
@[rust_fun "libcrux_kem::{core::fmt::Debug<libcrux_kem::Error>}::fmt"]
axiom libcrux_kem.Error.Insts.CoreFmtDebug.fmt
  :
  libcrux_kem.Error → core.fmt.Formatter → RustM ((core.result.Result Unit
    core.fmt.Error) × core.fmt.Formatter)

/-- [libcrux_kem::{libcrux_kem::PrivateKey}::encode]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-kem-0.0.10/src/kem.rs', lines 402:4-402:35
    Name pattern: [libcrux_kem::{libcrux_kem::PrivateKey}::encode]
    Visibility: public -/
@[rust_fun "libcrux_kem::{libcrux_kem::PrivateKey}::encode"]
axiom libcrux_kem.PrivateKey.encode
  : libcrux_kem.PrivateKey → RustM (alloc.vec.Vec Std.U8)

/-- [libcrux_kem::{libcrux_kem::PublicKey}::encode]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-kem-0.0.10/src/kem.rs', lines 602:4-602:35
    Name pattern: [libcrux_kem::{libcrux_kem::PublicKey}::encode]
    Visibility: public -/
@[rust_fun "libcrux_kem::{libcrux_kem::PublicKey}::encode"]
axiom libcrux_kem.PublicKey.encode
  : libcrux_kem.PublicKey → RustM (alloc.vec.Vec Std.U8)

/-- [libcrux_kem::key_gen]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-kem-0.0.10/src/kem.rs', lines 776:0-779:43
    Name pattern: [libcrux_kem::key_gen]
    Visibility: public -/
@[rust_fun "libcrux_kem::key_gen"]
axiom libcrux_kem.key_gen
  {T0 : Type _} {Clause0_Clause0_Error : Type _} (rand_coreTryCryptoRngInst :
  rand_core.TryCryptoRng T0 Clause0_Clause0_Error) :
  libcrux_kem.Algorithm → T0 → RustM ((core.result.Result
    (libcrux_kem.PrivateKey × libcrux_kem.PublicKey) libcrux_kem.Error) × T0)

/-- [libcrux_kem::key_gen_derand]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-kem-0.0.10/src/kem.rs', lines 839:0-839:92
    Name pattern: [libcrux_kem::key_gen_derand]
    Visibility: public -/
@[rust_fun "libcrux_kem::key_gen_derand"]
axiom libcrux_kem.key_gen_derand
  :
  libcrux_kem.Algorithm → Slice Std.U8 → RustM (core.result.Result
    (libcrux_kem.PrivateKey × libcrux_kem.PublicKey) libcrux_kem.Error)

/-- [libcrux_ml_kem::mlkem768::generate_key_pair]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-ml-kem-0.0.11/src/mlkem768.rs', lines 465:0-465:87
    Name pattern: [libcrux_ml_kem::mlkem768::generate_key_pair]
    Visibility: public -/
@[rust_fun "libcrux_ml_kem::mlkem768::generate_key_pair"]
axiom libcrux_ml_kem.mlkem768.generate_key_pair
  :
  Array Std.U8 64#usize → RustM (libcrux_ml_kem.types.MlKemKeyPair 2400#usize
    1184#usize)

/-- [libcrux_ml_kem::types::{libcrux_ml_kem::types::MlKemPrivateKey<SIZE>}::as_slice]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-ml-kem-0.0.11/src/types.rs', lines 60:12-60:49; this code is generated from a macro invocation at: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-ml-kem-0.0.11/src/types.rs', lines 139:0-139:62
    Name pattern: [libcrux_ml_kem::types::{libcrux_ml_kem::types::MlKemPrivateKey<@SIZE>}::as_slice]
    Visibility: public -/
@[rust_fun
  "libcrux_ml_kem::types::{libcrux_ml_kem::types::MlKemPrivateKey<@SIZE>}::as_slice"]
axiom libcrux_ml_kem.types.MlKemPrivateKey.as_slice
  {SIZE : Std.Usize} :
  libcrux_ml_kem.types.MlKemPrivateKey SIZE → RustM (Array Std.U8 SIZE)

/-- [libcrux_ml_kem::types::{libcrux_ml_kem::types::MlKemPublicKey<SIZE>}::as_slice]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-ml-kem-0.0.11/src/types.rs', lines 60:12-60:49; this code is generated from a macro invocation at: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-ml-kem-0.0.11/src/types.rs', lines 140:0-140:60
    Name pattern: [libcrux_ml_kem::types::{libcrux_ml_kem::types::MlKemPublicKey<@SIZE>}::as_slice]
    Visibility: public -/
@[rust_fun
  "libcrux_ml_kem::types::{libcrux_ml_kem::types::MlKemPublicKey<@SIZE>}::as_slice"]
axiom libcrux_ml_kem.types.MlKemPublicKey.as_slice
  {SIZE : Std.Usize} :
  libcrux_ml_kem.types.MlKemPublicKey SIZE → RustM (Array Std.U8 SIZE)

/-- [libcrux_ml_kem::types::{libcrux_ml_kem::types::MlKemKeyPair<PRIVATE_KEY_SIZE, PUBLIC_KEY_SIZE>}::into_parts]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-ml-kem-0.0.11/src/types.rs', lines 314:4-319:5
    Name pattern: [libcrux_ml_kem::types::{libcrux_ml_kem::types::MlKemKeyPair<@PRIVATE_KEY_SIZE, @PUBLIC_KEY_SIZE>}::into_parts]
    Visibility: public -/
@[rust_fun
  "libcrux_ml_kem::types::{libcrux_ml_kem::types::MlKemKeyPair<@PRIVATE_KEY_SIZE, @PUBLIC_KEY_SIZE>}::into_parts"]
axiom libcrux_ml_kem.types.MlKemKeyPair.into_parts
  {PRIVATE_KEY_SIZE : Std.Usize} {PUBLIC_KEY_SIZE : Std.Usize} :
  libcrux_ml_kem.types.MlKemKeyPair PRIVATE_KEY_SIZE PUBLIC_KEY_SIZE → RustM
    ((libcrux_ml_kem.types.MlKemPrivateKey PRIVATE_KEY_SIZE) ×
    (libcrux_ml_kem.types.MlKemPublicKey PUBLIC_KEY_SIZE))

/-- [securedrop_protocol_minimal::client::challenge::solve_fetch_challenges]:
    Source: 'protocol-minimal/src/client/challenge.rs', lines 11:0-37:1
    Visibility: public -/
axiom client.challenge.solve_fetch_challenges
  {S : Type _} (traitsUserSecretInst : traits.UserSecret S) :
  S → Slice wire.core.FetchResponse → RustM (alloc.vec.Vec uuid.Uuid)

/-- [securedrop_protocol_minimal::schemes::message::auth_enc]:
    Source: 'protocol-minimal/src/schemes/message.rs', lines 270:0-327:1
    Visibility: public -/
axiom schemes.message.auth_enc
  {R : Type _} {Clause1_Clause1_Clause0_Error : Type _} (rand_coreRngCoreInst :
  rand_core.RngCore R) (rand_coreCryptoRngInst : rand_core.CryptoRng R
  Clause1_Clause1_Clause0_Error) :
  R → schemes.message.MessageKeyPair → schemes.message.MessagePublicKey →
    Slice Std.U8 → Slice Std.U8 → primitives.ristretto255.DHPublicKey →
    RustM ((core.result.Result schemes.message.MessageCiphertext anyhow.Error)
    × R)

/-- [securedrop_protocol_minimal::primitives::provider::ristretto255::dh]:
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 111:4-113:5 -/
axiom primitives.provider.ristretto255.dh
  :
  primitives.provider.ristretto255.Point →
    primitives.provider.ristretto255.Scalar → RustM
    primitives.provider.ristretto255.Point

/-- [securedrop_protocol_minimal::primitives::provider::ristretto255::secret_to_public]:
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 105:4-107:5 -/
axiom primitives.provider.ristretto255.secret_to_public
  :
  primitives.provider.ristretto255.Scalar → RustM
    primitives.provider.ristretto255.Point

/-- [securedrop_protocol_minimal::primitives::provider::ristretto255::scalar_from_wide]:
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 59:4-61:5 -/
axiom primitives.provider.ristretto255.scalar_from_wide
  : Array Std.U8 64#usize → RustM primitives.provider.ristretto255.Scalar

/-- [securedrop_protocol_minimal::primitives::provider::rng::fill_bytes]:
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 156:4-161:5 -/
axiom primitives.provider.rng.fill_bytes
  {R : Type _} {Clause1_Clause1_Clause0_Error : Type _} {N : Std.Usize}
  (rand_coreRngCoreInst : rand_core.RngCore R) (rand_coreCryptoRngInst :
  rand_core.CryptoRng R Clause1_Clause1_Clause0_Error) :
  R → Array Std.U8 N → RustM (R × (Array Std.U8 N))

/-- [securedrop_protocol_minimal::primitives::provider::ristretto255::encode]:
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 99:4-101:5 -/
axiom primitives.provider.ristretto255.encode
  : primitives.provider.ristretto255.Point → RustM (Array Std.U8 32#usize)

/-- [securedrop_protocol_minimal::client::message::decrypt]:
    Source: 'protocol-minimal/src/client/message.rs', lines 70:0-72:1
    Visibility: public -/
axiom client.message.decrypt
  {U : Type _} (traitsUserSecretInst : traits.UserSecret U) :
  U → wire.core.Envelope → RustM client.plaintext.Plaintext

/-- [securedrop_protocol_minimal::client::message::decrypt_with_sender]:
    Source: 'protocol-minimal/src/client/message.rs', lines 77:0-111:1
    Visibility: public -/
axiom client.message.decrypt_with_sender
  {U : Type _} (traitsUserSecretInst : traits.UserSecret U) :
  U → wire.core.Envelope → RustM (client.plaintext.Plaintext ×
    schemes.message.MessagePublicKey)

/-- [securedrop_protocol_minimal::client::plaintext::{impl core::fmt::Debug for securedrop_protocol_minimal::client::plaintext::Plaintext}::fmt]:
    Source: 'protocol-minimal/src/client/plaintext.rs', lines 6:9-6:14
    Visibility: public -/
axiom client.plaintext.Plaintext.Insts.CoreFmtDebug.fmt
  :
  client.plaintext.Plaintext → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::schemes::metadata::{securedrop_protocol_minimal::schemes::metadata::MetadataPublicKey}::from_bytes]:
    Source: 'protocol-minimal/src/schemes/metadata.rs', lines 195:4-204:5
    Visibility: public -/
axiom schemes.metadata.MetadataPublicKey.from_bytes
  :
  Slice Std.U8 → RustM (core.result.Result schemes.metadata.MetadataPublicKey
    anyhow.Error)

/-- [securedrop_protocol_minimal::primitives::provider::ristretto255::decode]:
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 91:4-95:5 -/
axiom primitives.provider.ristretto255.decode
  :
  Array Std.U8 32#usize → RustM (core.option.Option
    primitives.provider.ristretto255.Point)

/-- [securedrop_protocol_minimal::primitives::provider::ed25519::sign]:
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 129:4-131:5 -/
axiom primitives.provider.ed25519.sign
  : Slice Std.U8 → Array Std.U8 32#usize → RustM (Array Std.U8 64#usize)

/-- [securedrop_protocol_minimal::schemes::sign::{impl securedrop_protocol_minimal::schemes::sign::DomainTag for securedrop_protocol_minimal::schemes::sign::JournalistEphemeralKey}::tag]:
    Source: 'protocol-minimal/src/schemes/sign.rs', lines 68:4-70:5
    Visibility: public -/
axiom
  schemes.sign.JournalistEphemeralKey.Insts.Securedrop_protocol_minimalSchemesSignDomainTag.tag
  : RustM (Slice Std.U8)

/-- [securedrop_protocol_minimal::primitives::provider::sha2::sha512]:
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 244:4-246:5 -/
axiom primitives.provider.sha2.sha512
  : Slice Std.U8 → RustM (Array Std.U8 64#usize)

/-- [securedrop_protocol_minimal::primitives::provider::ristretto255::from_uniform_bytes]:
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 82:4-84:5 -/
axiom primitives.provider.ristretto255.from_uniform_bytes
  : Array Std.U8 64#usize → RustM primitives.provider.ristretto255.Point

/-- [securedrop_protocol_minimal::schemes::sign::{impl securedrop_protocol_minimal::schemes::sign::DomainTag for securedrop_protocol_minimal::schemes::sign::JournalistLongTermKey}::tag]:
    Source: 'protocol-minimal/src/schemes/sign.rs', lines 63:4-65:5
    Visibility: public -/
axiom
  schemes.sign.JournalistLongTermKey.Insts.Securedrop_protocol_minimalSchemesSignDomainTag.tag
  : RustM (Slice Std.U8)

/-- [securedrop_protocol_minimal::journalist::{securedrop_protocol_minimal::journalist::Journalist}::new]:
    Source: 'protocol-minimal/src/journalist.rs', lines 194:4-225:5
    Visibility: public -/
axiom journalist.Journalist.new
  {R : Type _} {Clause1_Clause1_Clause0_Error : Type _} (rand_coreRngCoreInst :
  rand_core.RngCore R) (rand_coreCryptoRngInst : rand_core.CryptoRng R
  Clause1_Clause1_Clause0_Error) :
  R → Std.Usize → RustM (journalist.Journalist × R)

/-- [securedrop_protocol_minimal::journalist::{securedrop_protocol_minimal::journalist::Journalist}::public]:
    Source: 'protocol-minimal/src/journalist.rs', lines 228:4-235:5
    Visibility: public -/
axiom journalist.Journalist.public
  :
  journalist.Journalist → Std.Usize → RustM journalist.JournalistPublicView

/-- [securedrop_protocol_minimal::primitives::provider::ristretto255::scalar_encode]:
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 74:4-76:5 -/
axiom primitives.provider.ristretto255.scalar_encode
  : primitives.provider.ristretto255.Scalar → RustM (Array Std.U8 32#usize)

/-- [securedrop_protocol_minimal::journalist::{securedrop_protocol_minimal::journalist::Journalist}::from_long_term_bytes]:
    Source: 'protocol-minimal/src/journalist.rs', lines 261:4-303:5
    Visibility: public -/
axiom journalist.Journalist.from_long_term_bytes
  :
  journalist.JournalistLongTermBytes → RustM (core.result.Result
    journalist.Journalist anyhow.Error)

/-- [securedrop_protocol_minimal::journalist::{securedrop_protocol_minimal::journalist::Journalist}::generate_ephemeral_bundles]:
    Source: 'protocol-minimal/src/journalist.rs', lines 312:4-316:5
    Visibility: public -/
axiom journalist.Journalist.generate_ephemeral_bundles
  {R : Type _} {Clause1_Clause1_Clause0_Error : Type _} (rand_coreRngCoreInst :
  rand_core.RngCore R) (rand_coreCryptoRngInst : rand_core.CryptoRng R
  Clause1_Clause1_Clause0_Error) :
  journalist.Journalist → R → Std.Usize → RustM (journalist.Journalist ×
    R)

/-- [securedrop_protocol_minimal::journalist::{securedrop_protocol_minimal::journalist::Journalist}::ephemeral_bundle_bytes]:
    Source: 'protocol-minimal/src/journalist.rs', lines 323:4-328:5
    Visibility: public -/
axiom journalist.Journalist.ephemeral_bundle_bytes
  :
  journalist.Journalist → RustM (alloc.vec.Vec
    journalist.EphemeralBundleBytes)

/-- [securedrop_protocol_minimal::journalist::{securedrop_protocol_minimal::journalist::Journalist}::load_ephemeral_bundles]:
    Source: 'protocol-minimal/src/journalist.rs', lines 334:4-339:5
    Visibility: public -/
axiom journalist.Journalist.load_ephemeral_bundles
  :
  journalist.Journalist → alloc.vec.Vec journalist.EphemeralBundleBytes →
    RustM journalist.Journalist

/-- [securedrop_protocol_minimal::journalist::{securedrop_protocol_minimal::journalist::EphemeralBundleBytes}::into_bundle]:
    Source: 'protocol-minimal/src/journalist.rs', lines 431:4-448:5 -/
axiom journalist.EphemeralBundleBytes.into_bundle
  : journalist.EphemeralBundleBytes → RustM keys.bundle.MessageKeyBundle

/-- [securedrop_protocol_minimal::keys::bundle::{impl core::fmt::Debug for securedrop_protocol_minimal::keys::bundle::KeyBundlePublic}::fmt]:
    Source: 'protocol-minimal/src/keys/bundle.rs', lines 10:9-10:14
    Visibility: public -/
axiom keys.bundle.KeyBundlePublic.Insts.CoreFmtDebug.fmt
  :
  keys.bundle.KeyBundlePublic → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::keys::bundle::{impl core::fmt::Debug for securedrop_protocol_minimal::keys::bundle::LongtermKeyBundle}::fmt]:
    Source: 'protocol-minimal/src/keys/bundle.rs', lines 49:9-49:14
    Visibility: public -/
axiom keys.bundle.LongtermKeyBundle.Insts.CoreFmtDebug.fmt
  :
  keys.bundle.LongtermKeyBundle → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::primitives::provider::ed25519::keygen]:
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 121:4-125:5 -/
axiom primitives.provider.ed25519.keygen
  {R : Type _} {Clause0_Clause1_Clause0_Error : Type _} (rand_coreCryptoRngInst
  : rand_core.CryptoRng R Clause0_Clause1_Clause0_Error) :
  R → RustM ((core.result.Result ((Array Std.U8 32#usize) × (Array Std.U8
    32#usize)) anyhow.Error) × R)

/-- [securedrop_protocol_minimal::primitives::provider::ed25519::secret_to_public]:
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 146:4-148:5 -/
axiom primitives.provider.ed25519.secret_to_public
  :
  Array Std.U8 32#usize → Array Std.U8 32#usize → RustM (Array Std.U8
    32#usize)

/-- [securedrop_protocol_minimal::primitives::dh_akem::{impl core::fmt::Debug for securedrop_protocol_minimal::primitives::dh_akem::DhAkemPublicKey}::fmt]:
    Source: 'protocol-minimal/src/primitives/dh_akem.rs', lines 13:9-13:14
    Visibility: public -/
axiom primitives.dh_akem.DhAkemPublicKey.Insts.CoreFmtDebug.fmt
  :
  primitives.dh_akem.DhAkemPublicKey → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::primitives::dh_akem::{impl core::fmt::Debug for securedrop_protocol_minimal::primitives::dh_akem::DhAkemPrivateKey}::fmt]:
    Source: 'protocol-minimal/src/primitives/dh_akem.rs', lines 17:9-17:14
    Visibility: public -/
axiom primitives.dh_akem.DhAkemPrivateKey.Insts.CoreFmtDebug.fmt
  :
  primitives.dh_akem.DhAkemPrivateKey → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::primitives::dh_akem::{impl core::fmt::Debug for securedrop_protocol_minimal::primitives::dh_akem::DhAkemSecret}::fmt]:
    Source: 'protocol-minimal/src/primitives/dh_akem.rs', lines 21:9-21:14
    Visibility: public -/
axiom primitives.dh_akem.DhAkemSecret.Insts.CoreFmtDebug.fmt
  :
  primitives.dh_akem.DhAkemSecret → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::primitives::provider::mlkem::KEY_GENERATION_SEED_SIZE]
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 191:4-191:96 -/
axiom primitives.provider.mlkem.KEY_GENERATION_SEED_SIZE : RustM Std.Usize

/-- [securedrop_protocol_minimal::primitives::mlkem::{impl core::fmt::Debug for securedrop_protocol_minimal::primitives::mlkem::MLKEM768PublicKey}::fmt]:
    Source: 'protocol-minimal/src/primitives/mlkem.rs', lines 16:9-16:14
    Visibility: public -/
axiom primitives.mlkem.MLKEM768PublicKey.Insts.CoreFmtDebug.fmt
  :
  primitives.mlkem.MLKEM768PublicKey → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::primitives::mlkem::{impl core::fmt::Debug for securedrop_protocol_minimal::primitives::mlkem::MLKEM768PrivateKey}::fmt]:
    Source: 'protocol-minimal/src/primitives/mlkem.rs', lines 20:9-20:14
    Visibility: public -/
axiom primitives.mlkem.MLKEM768PrivateKey.Insts.CoreFmtDebug.fmt
  :
  primitives.mlkem.MLKEM768PrivateKey → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::primitives::provider::ristretto255::{impl core::fmt::Debug for securedrop_protocol_minimal::primitives::provider::ristretto255::Point}::fmt]:
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 44:26-44:31
    Visibility: public -/
axiom primitives.provider.ristretto255.Point.Insts.CoreFmtDebug.fmt
  :
  primitives.provider.ristretto255.Point → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::primitives::provider::ristretto255::{impl core::fmt::Debug for securedrop_protocol_minimal::primitives::provider::ristretto255::Scalar}::fmt]:
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 49:26-49:31
    Visibility: public -/
axiom primitives.provider.ristretto255.Scalar.Insts.CoreFmtDebug.fmt
  :
  primitives.provider.ristretto255.Scalar → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::primitives::provider::ristretto255::scalar_decode]:
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 67:4-70:5 -/
axiom primitives.provider.ristretto255.scalar_decode
  :
  Array Std.U8 32#usize → RustM (core.option.Option
    primitives.provider.ristretto255.Scalar)

/-- [securedrop_protocol_minimal::primitives::provider::ed25519::verify]:
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 135:4-142:5 -/
axiom primitives.provider.ed25519.verify
  :
  Slice Std.U8 → Array Std.U8 32#usize → Array Std.U8 64#usize → RustM
    (core.result.Result Unit anyhow.Error)

/-- [securedrop_protocol_minimal::primitives::provider::uuid_parse::from_slice]:
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 168:4-170:5 -/
axiom primitives.provider.uuid_parse.from_slice
  : Slice Std.U8 → RustM uuid.Uuid

/-- [securedrop_protocol_minimal::primitives::provider::chacha20poly1305::encrypt]:
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 213:4-221:5
    Visibility: public -/
axiom primitives.provider.chacha20poly1305.encrypt
  :
  Array Std.U8 32#usize → Slice Std.U8 → Slice Std.U8 → Slice Std.U8 →
    Array Std.U8 12#usize → RustM ((core.result.Result Unit
    libcrux_chacha20poly1305.AeadError) × (Slice Std.U8))

/-- [securedrop_protocol_minimal::primitives::provider::chacha20poly1305::decrypt]:
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 225:4-233:5
    Visibility: public -/
axiom primitives.provider.chacha20poly1305.decrypt
  :
  Array Std.U8 32#usize → Slice Std.U8 → Slice Std.U8 → Slice Std.U8 →
    Array Std.U8 12#usize → RustM ((core.result.Result Unit
    libcrux_chacha20poly1305.AeadError) × (Slice Std.U8))

/-- [securedrop_protocol_minimal::primitives::provider::sha2::SHA512_LEN]
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 240:4-240:69 -/
axiom primitives.provider.sha2.SHA512_LEN : RustM Std.Usize

/-- [securedrop_protocol_minimal::primitives::provider::hkdf::sha256]:
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 260:4-267:5 -/
axiom primitives.provider.hkdf.sha256
  :
  Slice Std.U8 → Slice Std.U8 → Slice Std.U8 → Slice Std.U8 → RustM
    ((core.result.Result Unit libcrux_hkdf.ExpandError) × (Slice Std.U8))

/-- [securedrop_protocol_minimal::primitives::provider::constants::LEN_MESSAGE_ID]
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 284:4-284:48 -/
axiom primitives.provider.constants.LEN_MESSAGE_ID : RustM Std.Usize

/-- [securedrop_protocol_minimal::primitives::provider::constants::LEN_KMID]
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 287:4-288:80 -/
axiom primitives.provider.constants.LEN_KMID : RustM Std.Usize

/-- [securedrop_protocol_minimal::primitives::provider::{impl core::fmt::Debug for securedrop_protocol_minimal::primitives::provider::NoRngError}::fmt]:
    Source: 'protocol-minimal/src/primitives/provider.rs', lines 294:9-294:14
    Visibility: public -/
axiom primitives.provider.NoRngError.Insts.CoreFmtDebug.fmt
  :
  primitives.provider.NoRngError → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::primitives::ristretto255::{impl core::fmt::Debug for securedrop_protocol_minimal::primitives::ristretto255::DHPublicKey}::fmt]:
    Source: 'protocol-minimal/src/primitives/ristretto255.rs', lines 22:9-22:14
    Visibility: public -/
axiom primitives.ristretto255.DHPublicKey.Insts.CoreFmtDebug.fmt
  :
  primitives.ristretto255.DHPublicKey → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::primitives::ristretto255::{impl core::fmt::Debug for securedrop_protocol_minimal::primitives::ristretto255::DHPrivateKey}::fmt]:
    Source: 'protocol-minimal/src/primitives/ristretto255.rs', lines 29:9-29:14
    Visibility: public -/
axiom primitives.ristretto255.DHPrivateKey.Insts.CoreFmtDebug.fmt
  :
  primitives.ristretto255.DHPrivateKey → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::primitives::xwing::{impl core::fmt::Debug for securedrop_protocol_minimal::primitives::xwing::XWingPublicKey}::fmt]:
    Source: 'protocol-minimal/src/primitives/xwing.rs', lines 12:9-12:14
    Visibility: public -/
axiom primitives.xwing.XWingPublicKey.Insts.CoreFmtDebug.fmt
  :
  primitives.xwing.XWingPublicKey → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::primitives::xwing::{impl core::fmt::Debug for securedrop_protocol_minimal::primitives::xwing::XWingPrivateKey}::fmt]:
    Source: 'protocol-minimal/src/primitives/xwing.rs', lines 16:9-16:14
    Visibility: public -/
axiom primitives.xwing.XWingPrivateKey.Insts.CoreFmtDebug.fmt
  :
  primitives.xwing.XWingPrivateKey → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::schemes::message::{impl core::fmt::Debug for securedrop_protocol_minimal::schemes::message::MessagePublicKey}::fmt]:
    Source: 'protocol-minimal/src/schemes/message.rs', lines 60:9-60:14
    Visibility: public -/
axiom schemes.message.MessagePublicKey.Insts.CoreFmtDebug.fmt
  :
  schemes.message.MessagePublicKey → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::schemes::message::{impl core::fmt::Debug for securedrop_protocol_minimal::schemes::message::MessageCiphertext}::fmt]:
    Source: 'protocol-minimal/src/schemes/message.rs', lines 153:9-153:14
    Visibility: public -/
axiom schemes.message.MessageCiphertext.Insts.CoreFmtDebug.fmt
  :
  schemes.message.MessageCiphertext → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::schemes::message::auth_dec]:
    Source: 'protocol-minimal/src/schemes/message.rs', lines 339:0-379:1
    Visibility: public -/
axiom schemes.message.auth_dec
  :
  schemes.message.MessagePrivateKey → schemes.message.MessagePublicKey →
    schemes.message.MessageCiphertext → Slice Std.U8 →
    primitives.ristretto255.DHPublicKey → RustM (core.result.Result
    (alloc.vec.Vec Std.U8) anyhow.Error)

/-- [securedrop_protocol_minimal::schemes::metadata::{impl core::fmt::Debug for securedrop_protocol_minimal::schemes::metadata::MetadataPublicKey}::fmt]:
    Source: 'protocol-minimal/src/schemes/metadata.rs', lines 40:9-40:14
    Visibility: public -/
axiom schemes.metadata.MetadataPublicKey.Insts.CoreFmtDebug.fmt
  :
  schemes.metadata.MetadataPublicKey → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::schemes::metadata::{impl core::fmt::Debug for securedrop_protocol_minimal::schemes::metadata::MetadataCiphertext}::fmt]:
    Source: 'protocol-minimal/src/schemes/metadata.rs', lines 87:9-87:14
    Visibility: public -/
axiom schemes.metadata.MetadataCiphertext.Insts.CoreFmtDebug.fmt
  :
  schemes.metadata.MetadataCiphertext → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::schemes::metadata::{securedrop_protocol_minimal::schemes::metadata::MetadataCiphertext}::from_bytes]:
    Source: 'protocol-minimal/src/schemes/metadata.rs', lines 114:4-131:5
    Visibility: public -/
axiom schemes.metadata.MetadataCiphertext.from_bytes
  :
  Slice Std.U8 → RustM (core.result.Result
    schemes.metadata.MetadataCiphertext anyhow.Error)

/-- [securedrop_protocol_minimal::schemes::metadata::decrypt]:
    Source: 'protocol-minimal/src/schemes/metadata.rs', lines 280:0-296:1
    Visibility: public -/
axiom schemes.metadata.decrypt
  :
  schemes.metadata.MetadataPrivateKey → schemes.metadata.MetadataCiphertext
    → RustM (core.result.Result (alloc.vec.Vec Std.U8) anyhow.Error)

/-- [securedrop_protocol_minimal::schemes::sign::{impl core::fmt::Debug for securedrop_protocol_minimal::schemes::sign::JournalistLongTermKey}::fmt]:
    Source: 'protocol-minimal/src/schemes/sign.rs', lines 37:9-37:14
    Visibility: public -/
axiom schemes.sign.JournalistLongTermKey.Insts.CoreFmtDebug.fmt
  :
  schemes.sign.JournalistLongTermKey → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::schemes::sign::{impl core::fmt::Debug for securedrop_protocol_minimal::schemes::sign::JournalistEphemeralKey}::fmt]:
    Source: 'protocol-minimal/src/schemes/sign.rs', lines 41:9-41:14
    Visibility: public -/
axiom schemes.sign.JournalistEphemeralKey.Insts.CoreFmtDebug.fmt
  :
  schemes.sign.JournalistEphemeralKey → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::schemes::sign::{impl core::fmt::Debug for securedrop_protocol_minimal::schemes::sign::NewsroomOnJournalist}::fmt]:
    Source: 'protocol-minimal/src/schemes/sign.rs', lines 45:9-45:14
    Visibility: public -/
axiom schemes.sign.NewsroomOnJournalist.Insts.CoreFmtDebug.fmt
  :
  schemes.sign.NewsroomOnJournalist → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::schemes::sign::{impl core::fmt::Debug for securedrop_protocol_minimal::schemes::sign::FpfOnNewsroom}::fmt]:
    Source: 'protocol-minimal/src/schemes/sign.rs', lines 49:9-49:14
    Visibility: public -/
axiom schemes.sign.FpfOnNewsroom.Insts.CoreFmtDebug.fmt
  :
  schemes.sign.FpfOnNewsroom → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::schemes::sign::{impl securedrop_protocol_minimal::schemes::sign::DomainTag for securedrop_protocol_minimal::schemes::sign::NewsroomOnJournalist}::tag]:
    Source: 'protocol-minimal/src/schemes/sign.rs', lines 73:4-75:5
    Visibility: public -/
axiom
  schemes.sign.NewsroomOnJournalist.Insts.Securedrop_protocol_minimalSchemesSignDomainTag.tag
  : RustM (Slice Std.U8)

/-- [securedrop_protocol_minimal::schemes::sign::{impl securedrop_protocol_minimal::schemes::sign::DomainTag for securedrop_protocol_minimal::schemes::sign::FpfOnNewsroom}::tag]:
    Source: 'protocol-minimal/src/schemes/sign.rs', lines 78:4-80:5
    Visibility: public -/
axiom
  schemes.sign.FpfOnNewsroom.Insts.Securedrop_protocol_minimalSchemesSignDomainTag.tag
  : RustM (Slice Std.U8)

/-- [securedrop_protocol_minimal::server::challenge::sort_by_id]:
    Source: 'protocol-minimal/src/server/challenge.rs', lines 14:0-16:1 -/
axiom server.challenge.sort_by_id
  : Slice wire.core.FetchResponse → RustM (Slice wire.core.FetchResponse)

/-- [securedrop_protocol_minimal::server::challenge::compute_fetch_challenges]:
    Source: 'protocol-minimal/src/server/challenge.rs', lines 26:0-64:1
    Visibility: public -/
axiom server.challenge.compute_fetch_challenges
  {R : Type _} {Clause1_Clause1_Clause0_Error : Type _} (rand_coreRngCoreInst :
  rand_core.RngCore R) (rand_coreCryptoRngInst : rand_core.CryptoRng R
  Clause1_Clause1_Clause0_Error) :
  R → Slice ((Array Std.U8 16#usize) × wire.core.Envelope) → Std.Usize →
    RustM ((alloc.vec.Vec wire.core.FetchResponse) × R)

/-- [securedrop_protocol_minimal::source::{impl core::fmt::Debug for securedrop_protocol_minimal::source::SourcePublicView}::fmt]:
    Source: 'protocol-minimal/src/source.rs', lines 54:9-54:14
    Visibility: public -/
axiom source.SourcePublicView.Insts.CoreFmtDebug.fmt
  :
  source.SourcePublicView → core.fmt.Formatter → RustM ((core.result.Result
    Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::source::{impl securedrop_protocol_minimal::traits::UserSecret for securedrop_protocol_minimal::source::Source}::keybundles]:
    Source: 'protocol-minimal/src/source.rs', lines 110:4-112:5
    Visibility: public -/
axiom
  source.Source.Insts.Securedrop_protocol_minimalTraitsUserSecret.keybundles
  : source.Source → RustM (alloc.vec.Vec keys.bundle.MessageKeyBundle)

/-- [securedrop_protocol_minimal::source::{securedrop_protocol_minimal::source::Source}::new]:
    Source: 'protocol-minimal/src/source.rs', lines 118:4-123:5
    Visibility: public -/
axiom source.Source.new
  {R : Type _} {Clause1_Clause1_Clause0_Error : Type _} (rand_coreRngCoreInst :
  rand_core.RngCore R) (rand_coreCryptoRngInst : rand_core.CryptoRng R
  Clause1_Clause1_Clause0_Error) :
  R → RustM source.Source

/-- [securedrop_protocol_minimal::source::{securedrop_protocol_minimal::source::Source}::passphrase]:
    Source: 'protocol-minimal/src/source.rs', lines 132:4-134:5
    Visibility: public -/
axiom source.Source.impl.passphrase : source.Source → RustM Str

/-- [securedrop_protocol_minimal::source::{securedrop_protocol_minimal::source::Source}::from_passphrase]:
    Source: 'protocol-minimal/src/source.rs', lines 144:4-158:5
    Visibility: public -/
axiom source.Source.from_passphrase
  : Str → RustM (core.result.Result source.Source anyhow.Error)

/-- [securedrop_protocol_minimal::source::{securedrop_protocol_minimal::source::Source}::from_master_key]:
    Source: 'protocol-minimal/src/source.rs', lines 166:4-210:5 -/
axiom source.Source.from_master_key
  : Array Std.U8 16#usize → alloc.string.String → RustM source.Source

/-- [securedrop_protocol_minimal::wire::bundle::{impl core::fmt::Debug for securedrop_protocol_minimal::wire::bundle::SignedLongtermKeyBundle}::fmt]:
    Source: 'protocol-minimal/src/wire/bundle.rs', lines 15:9-15:14
    Visibility: public -/
axiom wire.bundle.SignedLongtermKeyBundle.Insts.CoreFmtDebug.fmt
  :
  wire.bundle.SignedLongtermKeyBundle → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::wire::core::{impl core::fmt::Debug for securedrop_protocol_minimal::wire::core::FetchResponse}::fmt]:
    Source: 'protocol-minimal/src/wire/core.rs', lines 94:16-94:21
    Visibility: public -/
axiom wire.core.FetchResponse.Insts.CoreFmtDebug.fmt
  :
  wire.core.FetchResponse → core.fmt.Formatter → RustM ((core.result.Result
    Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::wire::core::{impl core::fmt::Debug for securedrop_protocol_minimal::wire::core::Envelope}::fmt]:
    Source: 'protocol-minimal/src/wire/core.rs', lines 116:9-116:14
    Visibility: public -/
axiom wire.core.Envelope.Insts.CoreFmtDebug.fmt
  :
  wire.core.Envelope → core.fmt.Formatter → RustM ((core.result.Result Unit
    core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::wire::enrollment::{impl core::fmt::Debug for securedrop_protocol_minimal::wire::enrollment::Enrollment}::fmt]:
    Source: 'protocol-minimal/src/wire/enrollment.rs', lines 6:16-6:21
    Visibility: public -/
axiom wire.enrollment.Enrollment.Insts.CoreFmtDebug.fmt
  :
  wire.enrollment.Enrollment → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::wire::setup::{impl core::fmt::Debug for securedrop_protocol_minimal::wire::setup::NewsroomSetupRequest}::fmt]:
    Source: 'protocol-minimal/src/wire/setup.rs', lines 19:9-19:14
    Visibility: public -/
axiom wire.setup.NewsroomSetupRequest.Insts.CoreFmtDebug.fmt
  :
  wire.setup.NewsroomSetupRequest → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::wire::setup::{impl core::fmt::Debug for securedrop_protocol_minimal::wire::setup::NewsroomSetupResponse}::fmt]:
    Source: 'protocol-minimal/src/wire/setup.rs', lines 27:9-27:14
    Visibility: public -/
axiom wire.setup.NewsroomSetupResponse.Insts.CoreFmtDebug.fmt
  :
  wire.setup.NewsroomSetupResponse → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::wire::setup::{impl core::fmt::Debug for securedrop_protocol_minimal::wire::setup::JournalistSetupRequest}::fmt]:
    Source: 'protocol-minimal/src/wire/setup.rs', lines 36:9-36:14
    Visibility: public -/
axiom wire.setup.JournalistSetupRequest.Insts.CoreFmtDebug.fmt
  :
  wire.setup.JournalistSetupRequest → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::wire::setup::{impl core::fmt::Debug for securedrop_protocol_minimal::wire::setup::JournalistSetupResponse}::fmt]:
    Source: 'protocol-minimal/src/wire/setup.rs', lines 45:9-45:14
    Visibility: public -/
axiom wire.setup.JournalistSetupResponse.Insts.CoreFmtDebug.fmt
  :
  wire.setup.JournalistSetupResponse → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::wire::setup::{impl core::fmt::Debug for securedrop_protocol_minimal::wire::setup::JournalistEphemeralKeyRequest}::fmt]:
    Source: 'protocol-minimal/src/wire/setup.rs', lines 55:9-55:14
    Visibility: public -/
axiom wire.setup.JournalistEphemeralKeyRequest.Insts.CoreFmtDebug.fmt
  :
  wire.setup.JournalistEphemeralKeyRequest → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)

/-- [securedrop_protocol_minimal::wire::setup::{impl core::fmt::Debug for securedrop_protocol_minimal::wire::setup::JournalistEphemeralKeyResponse}::fmt]:
    Source: 'protocol-minimal/src/wire/setup.rs', lines 68:9-68:14
    Visibility: public -/
axiom wire.setup.JournalistEphemeralKeyResponse.Insts.CoreFmtDebug.fmt
  :
  wire.setup.JournalistEphemeralKeyResponse → core.fmt.Formatter → RustM
    ((core.result.Result Unit core.fmt.Error) × core.fmt.Formatter)
