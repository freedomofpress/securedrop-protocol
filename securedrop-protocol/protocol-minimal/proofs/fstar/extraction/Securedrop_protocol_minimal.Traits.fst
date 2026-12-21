module Securedrop_protocol_minimal.Traits
#set-options "--fuel 0 --ifuel 1 --z3rlimit 15"
open FStar.Mul
open Core_models

/// Users have the following (public traits) in common:
/// They expose a fetch pubkey, a message auth pubkey
/// (implicit authentication),
/// and a collection of KeyBundles (tuples of keys - a keybundle contains
/// all the key material required to send a message to a given user).
/// A Source has a KeyBundle collection of size 1.
/// A Journalist has KeyBundle collection of size > 1.
/// Some users (Sources) use a key from their message bundle as
/// their message auth key.
class t_UserPublic (v_Self: Type0) = {
  f_fetch_pk_pre:v_Self -> Type0;
  f_fetch_pk_post:v_Self -> Securedrop_protocol_minimal.Primitives.Ristretto255.t_DHPublicKey
    -> Type0;
  f_fetch_pk:x0: v_Self
    -> Prims.Pure Securedrop_protocol_minimal.Primitives.Ristretto255.t_DHPublicKey
        (f_fetch_pk_pre x0)
        (fun result -> f_fetch_pk_post x0 result);
  f_message_auth_pk_pre:v_Self -> Type0;
  f_message_auth_pk_post:v_Self -> Securedrop_protocol_minimal.Schemes.Message.t_MessagePublicKey
    -> Type0;
  f_message_auth_pk:x0: v_Self
    -> Prims.Pure Securedrop_protocol_minimal.Schemes.Message.t_MessagePublicKey
        (f_message_auth_pk_pre x0)
        (fun result -> f_message_auth_pk_post x0 result);
  f_message_metadata_pk_pre:v_Self -> Type0;
  f_message_metadata_pk_post:
      v_Self ->
      Securedrop_protocol_minimal.Schemes.Metadata.t_MetadataPublicKey
    -> Type0;
  f_message_metadata_pk:x0: v_Self
    -> Prims.Pure Securedrop_protocol_minimal.Schemes.Metadata.t_MetadataPublicKey
        (f_message_metadata_pk_pre x0)
        (fun result -> f_message_metadata_pk_post x0 result);
  f_message_enc_pk_pre:v_Self -> Type0;
  f_message_enc_pk_post:v_Self -> Securedrop_protocol_minimal.Schemes.Message.t_MessagePublicKey
    -> Type0;
  f_message_enc_pk:x0: v_Self
    -> Prims.Pure Securedrop_protocol_minimal.Schemes.Message.t_MessagePublicKey
        (f_message_enc_pk_pre x0)
        (fun result -> f_message_enc_pk_post x0 result)
}

class t_JournalistPublic (v_Self: Type0) = {
  [@@@ FStar.Tactics.Typeclasses.no_method]_super_i0:t_UserPublic v_Self;
  f_verifying_key_pre:v_Self -> Type0;
  f_verifying_key_post:v_Self -> Securedrop_protocol_minimal.Schemes.Sign.t_VerifyingKey -> Type0;
  f_verifying_key:x0: v_Self
    -> Prims.Pure Securedrop_protocol_minimal.Schemes.Sign.t_VerifyingKey
        (f_verifying_key_pre x0)
        (fun result -> f_verifying_key_post x0 result);
  f_self_signature_pre:v_Self -> Type0;
  f_self_signature_post:
      v_Self ->
      Securedrop_protocol_minimal.Schemes.Sign.t_Signature
        Securedrop_protocol_minimal.Schemes.Sign.t_JournalistLongTermKey
    -> Type0;
  f_self_signature:x0: v_Self
    -> Prims.Pure
        (Securedrop_protocol_minimal.Schemes.Sign.t_Signature
          Securedrop_protocol_minimal.Schemes.Sign.t_JournalistLongTermKey)
        (f_self_signature_pre x0)
        (fun result -> f_self_signature_post x0 result);
  f_signed_keybytes_pre:v_Self -> Type0;
  f_signed_keybytes_post:v_Self -> Securedrop_protocol_minimal.Wire.Bundle.t_SignedLongtermKeyBundle
    -> Type0;
  f_signed_keybytes:x0: v_Self
    -> Prims.Pure Securedrop_protocol_minimal.Wire.Bundle.t_SignedLongtermKeyBundle
        (f_signed_keybytes_pre x0)
        (fun result -> f_signed_keybytes_post x0 result);
  f_ephemeral_bundle_pre:v_Self -> Type0;
  f_ephemeral_bundle_post:v_Self -> Securedrop_protocol_minimal.Keys.Bundle.t_KeyBundlePublic
    -> Type0;
  f_ephemeral_bundle:x0: v_Self
    -> Prims.Pure Securedrop_protocol_minimal.Keys.Bundle.t_KeyBundlePublic
        (f_ephemeral_bundle_pre x0)
        (fun result -> f_ephemeral_bundle_post x0 result);
  f_ephemeral_signature_pre:v_Self -> Type0;
  f_ephemeral_signature_post:
      v_Self ->
      Securedrop_protocol_minimal.Schemes.Sign.t_Signature
        Securedrop_protocol_minimal.Schemes.Sign.t_JournalistEphemeralKey
    -> Type0;
  f_ephemeral_signature:x0: v_Self
    -> Prims.Pure
        (Securedrop_protocol_minimal.Schemes.Sign.t_Signature
          Securedrop_protocol_minimal.Schemes.Sign.t_JournalistEphemeralKey)
        (f_ephemeral_signature_pre x0)
        (fun result -> f_ephemeral_signature_post x0 result)
}

[@@ FStar.Tactics.Typeclasses.tcinstance]
let _ = fun (v_Self:Type0) {|i: t_JournalistPublic v_Self|} -> i._super_i0

class t_Enrollable (v_Self: Type0) = {
  f_signing_key_pre:v_Self -> Type0;
  f_signing_key_post:v_Self -> Securedrop_protocol_minimal.Schemes.Sign.t_VerifyingKey -> Type0;
  f_signing_key:x0: v_Self
    -> Prims.Pure Securedrop_protocol_minimal.Schemes.Sign.t_VerifyingKey
        (f_signing_key_pre x0)
        (fun result -> f_signing_key_post x0 result);
  f_make_enrollment_bundle_pre:v_Self -> Type0;
  f_make_enrollment_bundle_post:v_Self -> Securedrop_protocol_minimal.Wire.Enrollment.t_Enrollment
    -> Type0;
  f_make_enrollment_bundle:x0: v_Self
    -> Prims.Pure Securedrop_protocol_minimal.Wire.Enrollment.t_Enrollment
        (f_make_enrollment_bundle_pre x0)
        (fun result -> f_make_enrollment_bundle_post x0 result);
  f_signed_keybundles_pre:v_Self -> Type0;
  f_signed_keybundles_post:
      v_Self ->
      Alloc.Vec.t_Vec
          (Securedrop_protocol_minimal.Keys.Bundle.t_KeyBundlePublic &
            Securedrop_protocol_minimal.Schemes.Sign.t_Signature
            Securedrop_protocol_minimal.Schemes.Sign.t_JournalistEphemeralKey) Alloc.Alloc.t_Global
    -> Type0;
  f_signed_keybundles:x0: v_Self
    -> Prims.Pure
        (Alloc.Vec.t_Vec
            (Securedrop_protocol_minimal.Keys.Bundle.t_KeyBundlePublic &
              Securedrop_protocol_minimal.Schemes.Sign.t_Signature
              Securedrop_protocol_minimal.Schemes.Sign.t_JournalistEphemeralKey)
            Alloc.Alloc.t_Global)
        (f_signed_keybundles_pre x0)
        (fun result -> f_signed_keybundles_post x0 result)
}

class t_UserSecret (v_Self: Type0) = {
  f_num_bundles_pre:v_Self -> Type0;
  f_num_bundles_post:v_Self -> usize -> Type0;
  f_num_bundles:x0: v_Self
    -> Prims.Pure usize (f_num_bundles_pre x0) (fun result -> f_num_bundles_post x0 result);
  f_fetch_keypair_pre:v_Self -> Type0;
  f_fetch_keypair_post:
      v_Self ->
      (Securedrop_protocol_minimal.Primitives.Ristretto255.t_DHPrivateKey &
          Securedrop_protocol_minimal.Primitives.Ristretto255.t_DHPublicKey)
    -> Type0;
  f_fetch_keypair:x0: v_Self
    -> Prims.Pure
        (Securedrop_protocol_minimal.Primitives.Ristretto255.t_DHPrivateKey &
          Securedrop_protocol_minimal.Primitives.Ristretto255.t_DHPublicKey)
        (f_fetch_keypair_pre x0)
        (fun result -> f_fetch_keypair_post x0 result);
  f_message_auth_keypair_pre:v_Self -> Type0;
  f_message_auth_keypair_post:v_Self -> Securedrop_protocol_minimal.Schemes.Message.t_MessageKeyPair
    -> Type0;
  f_message_auth_keypair:x0: v_Self
    -> Prims.Pure Securedrop_protocol_minimal.Schemes.Message.t_MessageKeyPair
        (f_message_auth_keypair_pre x0)
        (fun result -> f_message_auth_keypair_post x0 result);
  f_build_message_pre:v_Self -> Alloc.Vec.t_Vec u8 Alloc.Alloc.t_Global -> Type0;
  f_build_message_post:
      v_Self ->
      Alloc.Vec.t_Vec u8 Alloc.Alloc.t_Global ->
      Securedrop_protocol_minimal.Client.Plaintext.t_Plaintext
    -> Type0;
  f_build_message:x0: v_Self -> x1: Alloc.Vec.t_Vec u8 Alloc.Alloc.t_Global
    -> Prims.Pure Securedrop_protocol_minimal.Client.Plaintext.t_Plaintext
        (f_build_message_pre x0 x1)
        (fun result -> f_build_message_post x0 x1 result);
  f_keybundles_pre:v_Self -> Type0;
  f_keybundles_post:
      v_Self ->
      Alloc.Vec.t_Vec Securedrop_protocol_minimal.Keys.Bundle.t_MessageKeyBundle
          Alloc.Alloc.t_Global
    -> Type0;
  f_keybundles:x0: v_Self
    -> Prims.Pure
        (Alloc.Vec.t_Vec Securedrop_protocol_minimal.Keys.Bundle.t_MessageKeyBundle
            Alloc.Alloc.t_Global) (f_keybundles_pre x0) (fun result -> f_keybundles_post x0 result)
}

class t_RestrictedApi (v_Self: Type0) = { __marker_trait_t_RestrictedApi:Prims.unit }
