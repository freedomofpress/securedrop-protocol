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
open securedrop_protocol_minimal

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

/-- [libcrux_chacha20poly1305::TAG_LEN]
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/libcrux-chacha20poly1305-0.0.10/src/lib.rs', lines 89:0-89:24
    Name pattern: [libcrux_chacha20poly1305::TAG_LEN]
    Visibility: public -/
@[rust_const "libcrux_chacha20poly1305::TAG_LEN"]
axiom libcrux_chacha20poly1305.TAG_LEN : RustM Std.Usize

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

/-- [core::fmt::Arguments::from_str]: missing from CoreModels; `anyhow!` with a
    literal message expands to it. -/
@[rust_fun "core::fmt::Arguments::from_str"]
axiom CoreModels.core.fmt.Arguments.from_str : Str → RustM CoreModels.core.fmt.Arguments


/-! ## `hax_lib` aliases -/

abbrev hax_lib_1.prop.Prop : Type := hax_lib.prop.Prop

abbrev hax_lib_1.prop.Prop.implies := @hax_lib.prop.Prop.implies

abbrev hax_lib_1.prop.«forall» := @hax_lib.prop.«forall»

abbrev hax_lib.hax_lib_1.prop.Prop.Insts.CoreConvertFromBool :=
  hax_lib.prop.Prop.Insts.CoreConvertFromBool

abbrev hax_lib.hax_lib_1.prop.Prop.Insts.CoreConvertFromBool.«from» :=
  hax_lib.prop.Prop.Insts.CoreConvertFromBool.«from»

abbrev hax_lib.hax_lib_1.prop.Prop.Insts.CoreOpsBitBitAndTProp.bitand :=
  @hax_lib.prop.Prop.Insts.CoreOpsBitBitAndTProp.bitand
