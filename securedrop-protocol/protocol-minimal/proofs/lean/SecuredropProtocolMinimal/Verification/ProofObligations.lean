import Hax
import SecureDropProtocolMinimal.Extraction
import Mathlib.Tactic.CasesM
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open Std.Do

set_option linter.deprecated.syntax false

namespace securedrop_protocol_minimal

@[spec]
theorem client.plaintext.padding.LEN.spec :
    ⦃⌜True⌝⦄ client.plaintext.padding.LEN ⦃⇓ r => ⌜r.val = 96448⌝⦄ := by
  hax_mvcgen [client.plaintext.padding.LEN, wire.core.Envelope.OVERHEAD,
    schemes.message.MessageCiphertext.OVERHEAD,
    schemes.metadata.MetadataCiphertext.LEN,
    schemes.metadata.LEN_METADATA_CIPHERTEXT]
  all_goals first | omega | simp_all [global_simps] <;> scalar_tac

@[spec]
theorem client.plaintext.padding.MAX_CONTENT_LEN.spec :
    ⦃⌜True⌝⦄ client.plaintext.padding.MAX_CONTENT_LEN ⦃⇓ r => ⌜r.val = 96444⌝⦄ := by
  hax_mvcgen [client.plaintext.padding.MAX_CONTENT_LEN]
  all_goals first | omega | simp_all [global_simps]

/-- Every byte of `bytes` from index `n` on is zero. -/
def zero_from (bytes : Slice Std.U8) (n : Nat) : Prop :=
  ∀ j (hj : j < bytes.val.length), n ≤ j → bytes.val[j] = 0#u8

/-- The padding check: the loop over `PREFIX_LEN + len..bytes.len()` returns the content if every
byte it visits is zero, and an error otherwise. -/
theorem client.plaintext.padding.unpad_bytes_loop.spec
    (bytes : Slice Std.U8) (len : Std.Usize) (iter : core.ops.range.Range Std.Usize)
    (hstart : iter.start.val = 4 + len.val) (hend : iter.end.val = bytes.length)
    (hle : iter.start.val ≤ iter.end.val) :
    ⦃⌜True⌝⦄
    client.plaintext.padding.unpad_bytes_loop iter bytes len
    ⦃⇓ r => ⌜match r with
      | .Ok s => s.val = bytes.val.slice 4 (4 + len.val) ∧ zero_from bytes (4 + len.val)
      | .Err _ => ¬ zero_from bytes (4 + len.val)⌝⦄ := by
  unfold client.plaintext.padding.unpad_bytes_loop
  -- Invariant: the end is fixed, and every byte from `iter.start` up to the cursor is zero.
  -- Measure: the number of bytes left to visit.
  apply loop_spec
    (inv := fun it : core.ops.range.Range Std.Usize =>
      it.end = iter.end ∧ iter.start.val ≤ it.start.val ∧
      ∀ j (hj : j < bytes.length), iter.start.val ≤ j → j < it.start.val → bytes.val[j] = 0#u8)
    (rel := (· < ·)) (termination := fun it => it.end.val - it.start.val)
    (hwf := Nat.lt_wfRel.wf)
  · exact ⟨rfl, Nat.le_refl _, fun j _ h1 h2 => absurd h2 (by omega)⟩
  · rintro it ⟨hit_end, hit_start, hzero⟩
    mvcgen [client.plaintext.padding.unpad_bytes_loop.body]
    all_goals simp_all [global_simps, zero_from]
    all_goals first
      | scalar_tac
      | grind

/-- The length prefix: the first four bytes as a big-endian `u32`. -/
def prefix_len (bytes : Slice Std.U8) : Nat :=
  (Std.core.num.U32.from_be_bytes
    (Array.make 4#usize [bytes.val[0]!, bytes.val[1]!, bytes.val[2]!, bytes.val[3]!])).val

/-- A well-formed padded plaintext: the content fits after the prefix, and every byte after the
content is zero. -/
def well_padded (bytes : Slice Std.U8) : Prop :=
  prefix_len bytes ≤ 96444 ∧ zero_from bytes (4 + prefix_len bytes)

/-- `pad_bytes` returns the big-endian length, the content, then zeros up to `LEN`. -/
theorem client.plaintext.padding.pad_bytes.spec (content : Slice Std.U8)
    (h : content.val.length ≤ 96444) :
    ⦃⌜True⌝⦄ client.plaintext.padding.pad_bytes content
    ⦃⇓ r => ⌜r.val = (Std.core.num.U32.to_be_bytes (UScalar.cast .U32 content.len)).val
                     ++ content.val ++ List.replicate (96444 - content.val.length) 0#u8⌝⦄ := by
  hax_mvcgen [client.plaintext.padding.pad_bytes]
  -- Lengths fit in a `usize`.
  all_goals try (simp_all [global_simps, List.length_append, List.length_take,
    List.length_replicate] <;> scalar_tac)
  -- The output: `resize` keeps all of prefix and content, and adds `96444 - len` zeros.
  all_goals (
    have hsub : 96448 - (4 + content.val.length) = 96444 - content.val.length := by omega
    have htake : List.take 96448
        ((Std.core.num.U32.to_be_bytes (UScalar.cast UScalarTy.U32 content.len)).val
          ++ content.val) =
        (Std.core.num.U32.to_be_bytes (UScalar.cast UScalarTy.U32 content.len)).val
          ++ content.val :=
      List.take_of_length_le (by simp; omega)
    simp_all [global_simps])

/-- `unpad_bytes` succeeds exactly on well-padded input, and then returns the content. -/
theorem client.plaintext.padding.unpad_bytes.spec (bytes : Slice Std.U8)
    (h : bytes.val.length = 96448) :
    ⦃⌜True⌝⦄ client.plaintext.padding.unpad_bytes bytes
    ⦃⇓ r => ⌜match r with
      | .Ok s => well_padded bytes ∧ s.val = bytes.val.slice 4 (4 + prefix_len bytes)
      | .Err _ => ¬ well_padded bytes⌝⦄ := by
  hax_mvcgen [client.plaintext.padding.unpad_bytes,
    client.plaintext.padding.unpad_bytes_loop.spec]
  -- Index panics ruled out by `bytes.len = LEN`.
  all_goals try (simp_all [global_simps] <;> scalar_tac)
  -- One read of each prefix byte; `getElem!_pos` identifies `prefix_len`'s reads with them.
  all_goals (casesm* ∃ _ : _ < _, _ = _; subst_vars)
  all_goals simp_all [global_simps, well_padded, zero_from, prefix_len, getElem!_pos]
  all_goals ((try intros); first | scalar_tac | grind)

end securedrop_protocol_minimal
