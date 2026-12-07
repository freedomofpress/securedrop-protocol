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

/-- Building an `anyhow::Error` from a message does not panic. -/
@[spec]
axiom anyhow.__private.format_err_spec (a : core.fmt.Arguments) :
    ⦃⌜True⌝⦄ anyhow.__private.format_err a ⦃⇓ _ => ⌜True⌝⦄

/-- [anyhow::__private::must_use]:
    Source: '/cargo/registry/src/index.crates.io-1949cf8c6b5b557f/anyhow-1.0.104/src/lib.rs', lines 698:4-698:42
    Name pattern: [anyhow::__private::must_use]
    Visibility: public -/
@[rust_fun "anyhow::__private::must_use"]
axiom anyhow.__private.must_use : anyhow.Error → RustM anyhow.Error

/-- `must_use` returns its argument. -/
@[spec]
axiom anyhow.__private.must_use_spec (e : anyhow.Error) :
    ⦃⌜True⌝⦄ anyhow.__private.must_use e ⦃⇓ r => ⌜r = e⌝⦄

/-- [core::fmt::Arguments::from_str]: missing from CoreModels; `anyhow!` with a
    literal message expands to it. CoreModels models `fmt::Arguments` as `Unit`. -/
@[spec, rust_fun "core::fmt::Arguments::from_str"]
def CoreModels.core.fmt.Arguments.from_str (_ : Str) : RustM CoreModels.core.fmt.Arguments :=
  RustM.ok ()


/-! ## `hax_lib` aliases -/

abbrev hax_lib_1.prop.Prop : Type := hax_lib.prop.Prop

@[spec] abbrev hax_lib_1.prop.Prop.implies := @hax_lib.prop.Prop.implies

@[spec] abbrev hax_lib_1.prop.«forall» := @hax_lib.prop.«forall»

@[spec] abbrev hax_lib.hax_lib_1.prop.Prop.Insts.CoreConvertFromBool :=
  hax_lib.prop.Prop.Insts.CoreConvertFromBool

@[spec] abbrev hax_lib.hax_lib_1.prop.Prop.Insts.CoreConvertFromBool.«from» :=
  hax_lib.prop.Prop.Insts.CoreConvertFromBool.«from»

@[spec] abbrev hax_lib.hax_lib_1.prop.Prop.Insts.CoreOpsBitBitAndTProp.bitand :=
  @hax_lib.prop.Prop.Insts.CoreOpsBitBitAndTProp.bitand
