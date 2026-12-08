module Securedrop_protocol_minimal.Epoch
#set-options "--fuel 0 --ifuel 1 --z3rlimit 15"
open FStar.Mul
open Core_models

/// Length of an epoch in seconds (1 day).
let v_EPOCH_SECS: u64 = (mk_u64 60 *! mk_u64 60 <: u64) *! mk_u64 24

/// Seconds since the Unix epoch, constructed from the caller time.
type t_Timestamp = | Timestamp : u64 -> t_Timestamp

/// An index for an epoch.
/// Serialized as a 4-byte little-endian unsigned integer.
/// Used for indexing key bundles and server message storage.
type t_Epoch = | Epoch : u32 -> t_Epoch

[@@ FStar.Tactics.Typeclasses.tcinstance]
assume
val impl_1': Core_models.Fmt.t_Debug t_Epoch

unfold
let impl_1 = impl_1'

let impl_2: Core_models.Clone.t_Clone t_Epoch =
  { f_clone = (fun x -> x); f_clone_pre = (fun _ -> True); f_clone_post = (fun _ _ -> True) }

[@@ FStar.Tactics.Typeclasses.tcinstance]
assume
val impl_3': Core_models.Marker.t_Copy t_Epoch

unfold
let impl_3 = impl_3'

[@@ FStar.Tactics.Typeclasses.tcinstance]
assume
val impl_4': Core_models.Marker.t_StructuralPartialEq t_Epoch

unfold
let impl_4 = impl_4'

[@@ FStar.Tactics.Typeclasses.tcinstance]
assume
val impl_5': Core_models.Cmp.t_PartialEq t_Epoch t_Epoch

unfold
let impl_5 = impl_5'

[@@ FStar.Tactics.Typeclasses.tcinstance]
assume
val impl_6': Core_models.Cmp.t_Eq t_Epoch

unfold
let impl_6 = impl_6'

let impl_Epoch__LEN: usize = mk_usize 4

let impl_Epoch__new (index: u32) : t_Epoch = Epoch index <: t_Epoch

let impl_Epoch__index (self: t_Epoch) : u32 = self._0

/// Convert a timestamp to an epoch index.
/// `Epoch(t) = floor(t / EPOCH_SECS)`.
/// Returns `None` if the epoch index is too large to fit in a `u32`.
let impl_Epoch__from_timestamp (t: t_Timestamp) : Core_models.Option.t_Option t_Epoch =
  let epoch:u64 = t._0 /! v_EPOCH_SECS in
  if epoch >. (cast (Core_models.Num.impl_u32__MAX <: u32) <: u64)
  then Core_models.Option.Option_None <: Core_models.Option.t_Option t_Epoch
  else
    Core_models.Option.Option_Some (Epoch (cast (epoch <: u64) <: u32) <: t_Epoch)
    <:
    Core_models.Option.t_Option t_Epoch

/// Returns true if the given timestamp is within this epoch.
let impl_Epoch__contains (self: t_Epoch) (t: t_Timestamp) : bool =
  (impl_Epoch__from_timestamp t <: Core_models.Option.t_Option t_Epoch) =.
  (Core_models.Option.Option_Some self <: Core_models.Option.t_Option t_Epoch)

let impl_Epoch__to_le_bytes (self: t_Epoch) : t_Array u8 (mk_usize 4) =
  Core_models.Num.impl_u32__to_le_bytes self._0

let impl_Epoch__from_le_bytes (bytes: t_Array u8 (mk_usize 4)) : t_Epoch =
  Epoch (Core_models.Num.impl_u32__from_le_bytes bytes) <: t_Epoch
