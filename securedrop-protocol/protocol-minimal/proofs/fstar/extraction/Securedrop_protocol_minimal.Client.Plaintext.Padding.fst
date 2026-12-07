module Securedrop_protocol_minimal.Client.Plaintext.Padding
#set-options "--fuel 0 --ifuel 1 --z3rlimit 15"
open FStar.Mul
open Core_models

let v_LEN: usize =
  Securedrop_protocol_minimal.Wire.Core.impl_Envelope__LEN -!
  Securedrop_protocol_minimal.Wire.Core.impl_Envelope__OVERHEAD

let v_PREFIX_LEN: usize = mk_usize 4

let v_MAX_CONTENT_LEN: usize = v_LEN -! v_PREFIX_LEN

let pad_bytes (content: t_Slice u8) : Alloc.Vec.t_Vec u8 Alloc.Alloc.t_Global =
  let out:Alloc.Vec.t_Vec u8 Alloc.Alloc.t_Global = Alloc.Vec.impl__with_capacity #u8 v_LEN in
  let out:Alloc.Vec.t_Vec u8 Alloc.Alloc.t_Global =
    Alloc.Vec.impl_2__extend_from_slice #u8
      #Alloc.Alloc.t_Global
      out
      (Core_models.Num.impl_u32__to_be_bytes (cast (Core_models.Slice.impl__len #u8 content <: usize
              )
            <:
            u32)
        <:
        t_Slice u8)
  in
  let out:Alloc.Vec.t_Vec u8 Alloc.Alloc.t_Global =
    Alloc.Vec.impl_2__extend_from_slice #u8 #Alloc.Alloc.t_Global out content
  in
  let out:Alloc.Vec.t_Vec u8 Alloc.Alloc.t_Global =
    Alloc.Vec.impl_2__resize #u8 #Alloc.Alloc.t_Global out v_LEN (mk_u8 0)
  in
  out

let unpad_bytes (bytes: t_Slice u8) : Core_models.Result.t_Result (t_Slice u8) Anyhow.t_Error =
  let (len_bytes: t_Slice u8), (payload: t_Slice u8) =
    Core_models.Option.impl__expect #(t_Slice u8 & t_Slice u8)
      (Core_models.Slice.impl__split_at_checked #u8 bytes v_PREFIX_LEN
        <:
        Core_models.Option.t_Option (t_Slice u8 & t_Slice u8))
      "prefix split should not fail as PaddedPlaintext is guaranteed to have length padded bytes"
  in
  let len:usize =
    cast (Core_models.Num.impl_u32__from_be_bytes (Core_models.Result.impl__expect #(t_Array u8
                  (mk_usize 4))
              #Core_models.Array.t_TryFromSliceError
              (Core_models.Convert.f_try_into #(t_Slice u8)
                  #(t_Array u8 (mk_usize 4))
                  #FStar.Tactics.Typeclasses.solve
                  len_bytes
                <:
                Core_models.Result.t_Result (t_Array u8 (mk_usize 4))
                  Core_models.Array.t_TryFromSliceError)
              "prefix slice must be 4 bytes"
            <:
            t_Array u8 (mk_usize 4))
        <:
        u32)
    <:
    usize
  in
  if len >. v_MAX_CONTENT_LEN || len >. (Core_models.Slice.impl__len #u8 payload <: usize)
  then
    let error:Anyhow.t_Error =
      Anyhow.__private.format_err (Core_models.Fmt.Rt.impl_1__new_const (mk_usize 1)
            (let list = ["Content too large to unpad"] in
              FStar.Pervasives.assert_norm (Prims.eq2 (List.Tot.length list) 1);
              Rust_primitives.Hax.array_of_list 1 list)
          <:
          Core_models.Fmt.t_Arguments)
    in
    Core_models.Result.Result_Err (Anyhow.__private.must_use error)
    <:
    Core_models.Result.t_Result (t_Slice u8) Anyhow.t_Error
  else
    let (content: t_Slice u8), (padding: t_Slice u8) =
      Core_models.Option.impl__expect #(t_Slice u8 & t_Slice u8)
        (Core_models.Slice.impl__split_at_checked #u8 payload len
          <:
          Core_models.Option.t_Option (t_Slice u8 & t_Slice u8))
        "content splitting should not fail as the split value was checked to be in range"
    in
    match
      Rust_primitives.Hax.Folds.fold_return (Core_models.Iter.Traits.Collect.f_into_iter #(t_Slice
              u8)
            #FStar.Tactics.Typeclasses.solve
            padding
          <:
          Core_models.Slice.Iter.t_Iter u8)
        ()
        (fun temp_0_ byte ->
            let _:Prims.unit = temp_0_ in
            let byte:u8 = byte in
            if byte <>. mk_u8 0 <: bool
            then
              let error:Anyhow.t_Error =
                Anyhow.__private.format_err (Core_models.Fmt.Rt.impl_1__new_const (mk_usize 1)
                      (let list = ["Invalid zero padding"] in
                        FStar.Pervasives.assert_norm (Prims.eq2 (List.Tot.length list) 1);
                        Rust_primitives.Hax.array_of_list 1 list)
                    <:
                    Core_models.Fmt.t_Arguments)
              in
              Core_models.Ops.Control_flow.ControlFlow_Break
              (Core_models.Ops.Control_flow.ControlFlow_Break
                (Core_models.Result.Result_Err (Anyhow.__private.must_use error)
                  <:
                  Core_models.Result.t_Result (t_Slice u8) Anyhow.t_Error)
                <:
                Core_models.Ops.Control_flow.t_ControlFlow
                  (Core_models.Result.t_Result (t_Slice u8) Anyhow.t_Error)
                  (Prims.unit & Prims.unit))
              <:
              Core_models.Ops.Control_flow.t_ControlFlow
                (Core_models.Ops.Control_flow.t_ControlFlow
                    (Core_models.Result.t_Result (t_Slice u8) Anyhow.t_Error)
                    (Prims.unit & Prims.unit)) Prims.unit
            else
              Core_models.Ops.Control_flow.ControlFlow_Continue ()
              <:
              Core_models.Ops.Control_flow.t_ControlFlow
                (Core_models.Ops.Control_flow.t_ControlFlow
                    (Core_models.Result.t_Result (t_Slice u8) Anyhow.t_Error)
                    (Prims.unit & Prims.unit)) Prims.unit)
      <:
      Core_models.Ops.Control_flow.t_ControlFlow
        (Core_models.Result.t_Result (t_Slice u8) Anyhow.t_Error) Prims.unit
    with
    | Core_models.Ops.Control_flow.ControlFlow_Break ret -> ret
    | Core_models.Ops.Control_flow.ControlFlow_Continue _ ->
      Core_models.Result.Result_Ok content
      <:
      Core_models.Result.t_Result (t_Slice u8) Anyhow.t_Error
