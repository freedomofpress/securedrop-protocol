module Securedrop_protocol_minimal.Server
#set-options "--fuel 0 --ifuel 1 --z3rlimit 15"
open FStar.Mul
open Core_models

/// The maximum number of messages the server stores (`MAX_MESSAGES` in the
/// spec's configuration table).
/// This is also the fixed number of challenges returned to every message ID
/// fetch (step 7), so the response size does not reveal how many messages are
/// stored. The server rejects submissions once it holds this many messages
/// (step 6).
let v_MAX_MESSAGES: usize = mk_usize 500
