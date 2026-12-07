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

/-! ## `hax_lib::forall` bodies

`forall(f)` holds when `f t` returns a true proposition for every `t`. These turn a spec of `f t`
into that statement. -/

/-- A body whose result is equivalent to `Q` holds iff `Q` does. -/
theorem holds_iff_of_spec {x : RustM Prop} {Q : Prop}
    (h : ⦃⌜True⌝⦄ x ⦃⇓ p => ⌜p ↔ Q⌝⦄) :
    (do let u ← x; RustM.ok u).holds ↔ Q := by
  obtain ⟨p, rfl, hp⟩ := triple_iff_exists_ok.1 h
  rw [← hp]
  -- `RustM` is an interaction tree, so `do let u ← ok p; ok u` does not compute to `ok p`;
  -- let `mvcgen` take it apart in both directions.
  constructor
  · intro hh
    exact triple_in_hypothesis p hh (by
      mvcgen
      all_goals first | (intro h; exact h) | simp_all)
  · intro hq
    unfold RustM.holds
    mvcgen
    all_goals first | exact hq | simp_all

/-- A body whose result is true holds. -/
theorem holds_of_spec {x : RustM Prop} (h : ⦃⌜True⌝⦄ x ⦃⇓ p => ⌜p⌝⦄) :
    (do let u ← x; RustM.ok u).holds := by
  obtain ⟨p, rfl, hp⟩ := triple_iff_exists_ok.1 h
  exact (holds_iff_of_spec (Q := p) (triple_iff_exists_ok.2 ⟨p, rfl, Iff.rfl⟩)).2 hp

/-- The list `pad_bytes` builds: the prefix `p`, the content `c`, then `z` up to length `n`. -/
private theorem padded_list {α : Type} (p c : List α) (z : α) (n : Nat)
    (h : p.length + c.length ≤ n) :
    let L := List.take n (p ++ c) ++ List.replicate (n - (p ++ c).length) z
    L.length = n ∧ L.take p.length = p ∧ (L.drop p.length).take c.length = c ∧
    ∀ t, p.length + c.length ≤ t → t < n → L[t]? = some z := by
  intro L
  have hpc : (p ++ c).length ≤ n := by simp only [List.length_append]; omega
  have hL : L = p ++ c ++ List.replicate (n - (p ++ c).length) z := by
    show List.take n (p ++ c) ++ _ = _
    rw [List.take_of_length_le hpc]
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [hL]; simp only [List.length_append, List.length_replicate]; omega
  · rw [hL, List.append_assoc, List.take_left' rfl]
  · rw [hL, List.append_assoc, List.drop_left' rfl, List.take_left' rfl]
  · intro t h1 h2
    rw [hL, List.getElem?_append_right (by simp only [List.length_append]; omega),
      List.getElem?_replicate]
    simp only [List.length_append, ite_eq_left_iff, reduceCtorEq, imp_false, not_not]
    omega

theorem client.plaintext.padding.pad_bytes.spec.proof (content : Slice Std.U8)
  : client.plaintext.padding.pad_bytes.spec content
  := by
  unfold client.plaintext.padding.pad_bytes.spec
  hax_mvcgen [client.plaintext.padding.pad_bytes]
  -- Lengths, and `PREFIX_LEN ≤ len` for indexing the output.
  all_goals try (simp_all [global_simps, List.length_append, List.length_take,
    List.length_replicate] <;> scalar_tac)
  -- What is left is the postcondition: the prefix and the content compare equal, and every
  -- byte after the content is zero. Both follow from the shape of the output, `padded_list`.
  all_goals (
    have hbe : (Std.core.num.U32.to_be_bytes
        (UScalar.cast UScalarTy.U32 content.len)).to_slice.val.length = 4 := by
      simp
    have hc : content.val.length ≤ 96444 := by simp_all
    have hP := padded_list
      (Std.core.num.U32.to_be_bytes (UScalar.cast UScalarTy.U32 content.len)).to_slice.val
      content.val 0#u8 96448 (by omega)
    simp only [hbe] at hP
    refine ⟨?_, fun t => ?_⟩
    · simp_all [global_simps, List.slice]
    · apply holds_of_spec
      hax_mvcgen [client.plaintext.padding.__1.ensures.closure.Insts.CoreOpsFunctionFnTupleUsizeProp.call]
      all_goals simp_all [global_simps]
      all_goals scalar_tac)

/-- What the padding check in `unpad_bytes` returns: the content if every byte after it is zero,
and an error naming no particular byte otherwise. -/
def unpad_loop_post (bytes : Slice Std.U8) (len : Std.Usize)
    (r : core.result.Result (Slice Std.U8) anyhow.Error) : Prop :=
  match r with
  | .Ok s => s.val = bytes.val.slice 4 (4 + len.val) ∧
      ∀ j (hj : j < bytes.length), 4 + len.val ≤ j → bytes.val[j] = 0#u8
  | .Err _ => ∃ j, ∃ hj : j < bytes.length, 4 + len.val ≤ j ∧ bytes.val[j] ≠ 0#u8

/-- The padding check: the loop over `PREFIX_LEN + len..bytes.len()` returns the content if every
byte it visits is zero, and an error otherwise. -/
theorem client.plaintext.padding.unpad_bytes_loop.spec
    (bytes : Slice Std.U8) (len : Std.Usize) (iter : core.ops.range.Range Std.Usize)
    (hstart : iter.start.val = 4 + len.val) (hend : iter.end.val = bytes.length)
    (hle : iter.start.val ≤ iter.end.val) :
    ⦃⌜True⌝⦄
    client.plaintext.padding.unpad_bytes_loop iter bytes len
    ⦃⇓ r => ⌜unpad_loop_post bytes len r⌝⦄ := by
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
    all_goals simp_all [global_simps, unpad_loop_post]
    all_goals first
      | scalar_tac
      | grind

/-- The `forall` body in `unpad_bytes`'s postcondition: byte `t` is zero if it follows the content. -/
theorem unpad_closure_holds (bytes : Slice Std.U8) (len t : Std.Usize)
    (hbytes : bytes.length = 96448) (hl : len.val ≤ 96444) :
    (do let u ← client.plaintext.padding.__3.ensures.closure.Insts.CoreOpsFunctionFnTupleUsizeProp.call (len, bytes) t; RustM.ok u).holds ↔
      (4 + len.val ≤ t.val → ∀ hj : t.val < bytes.length, bytes.val[t.val] = 0#u8) := by
  apply holds_iff_of_spec
  hax_mvcgen [client.plaintext.padding.__3.ensures.closure.Insts.CoreOpsFunctionFnTupleUsizeProp.call]
  all_goals simp_all [global_simps]
  all_goals scalar_tac

/-- The `forall` in `unpad_bytes`'s postcondition, as extracted. -/
abbrev unpad_forall (bytes : Slice Std.U8) (len : Std.Usize) : Prop :=
  ∀ t, (do let u ← client.plaintext.padding.__3.ensures.closure.Insts.CoreOpsFunctionFnTupleUsizeProp.call (len, bytes) t; RustM.ok u).holds

/-- `unpad_bytes`'s postcondition when the padding check succeeds. -/
theorem unpad_ok_post (bytes : Slice Std.U8) (len : Std.Usize) (s : Slice Std.U8) (b : Bool)
    (hbytes : bytes.length = 96448) (hl : len.val ≤ 96444)
    (hloop : unpad_loop_post bytes len (.Ok s)) (hb : b = true) :
    True ∧
      unpad_forall bytes len ∧
      (unpad_forall bytes len → b = true) := by
  simp only [unpad_loop_post] at hloop
  refine ⟨trivial, fun t => ?_, fun _ => hb⟩
  show (do let u ← _; RustM.ok u).holds
  rw [unpad_closure_holds bytes len t hbytes hl]
  intro h1 hj
  exact hloop.2 t.val hj h1

/-- `unpad_bytes`'s postcondition when the padding check fails: some byte after the content is
not zero, so the `forall` does not hold. -/
theorem unpad_err_post (bytes : Slice Std.U8) (len : Std.Usize) (e : anyhow.Error)
    (hbytes : bytes.length = 96448) (hl : len.val ≤ 96444)
    (hloop : unpad_loop_post bytes len (.Err e)) :
    True ∧
      (false = true → unpad_forall bytes len) ∧
      (unpad_forall bytes len → false = true) := by
  simp only [unpad_loop_post] at hloop
  obtain ⟨j, hj, h4, hne⟩ := hloop
  refine ⟨trivial, fun h => absurd h Bool.false_ne_true, fun hall => ?_⟩
  have hj' : j < 96448 := by omega
  have hjv : (⟨BitVec.ofNat UScalarTy.Usize.numBits j⟩ : Std.Usize).val = j := by
    obtain hb | hb := System.Platform.numBits_eq <;> simp [UScalar.val, hb] <;> omega
  have h := (unpad_closure_holds bytes len _ hbytes hl).1 (hall ⟨BitVec.ofNat _ j⟩)
  simp only [hjv] at h
  exact absurd (h h4 hj) hne

set_option maxHeartbeats 1000000 in
theorem client.plaintext.padding.unpad_bytes.spec.proof (bytes : Slice Std.U8)
  : client.plaintext.padding.unpad_bytes.spec bytes
  := by
  unfold client.plaintext.padding.unpad_bytes.spec
  hax_mvcgen [client.plaintext.padding.unpad_bytes,
    client.plaintext.padding.unpad_bytes_loop.spec]
  -- Index panics ruled out by `bytes.len = LEN`.
  all_goals try (simp_all [global_simps] <;> scalar_tac)
  -- The postcondition reads `bytes[0..4]` again. Replace each read by the byte it returns: the
  -- two reads then differ only in proofs.
  -- (`casesm*` clears each existential it destructs; `repeat obtain` on `‹_›` did not, and looped.)
  all_goals (casesm* ∃ _ : _ < _, _ = _; subst_vars)
  -- Length prefix too large: the two tests of it contradict each other.
  all_goals try (simp_all [global_simps] <;> scalar_tac)
  -- The padding check returned: its result decides the `forall`. Unification identifies the
  -- lengths from the two reads.
  all_goals first
    | refine unpad_ok_post bytes _ _ _ ?_ ?_ ‹_› ?_
    | refine unpad_err_post bytes _ _ ?_ ?_ ‹_›
  all_goals (simp_all [global_simps, unpad_loop_post, List.slice]; scalar_tac)

end securedrop_protocol_minimal
