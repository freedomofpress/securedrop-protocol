import Hax
import SecureDropProtocolMinimal.Extraction
open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open Std.Do

namespace securedrop_protocol_minimal

theorem client.plaintext.padding.pad_bytes.spec.proof (content : Slice Std.U8)
  : client.plaintext.padding.pad_bytes.spec content
  := by sorry

theorem client.plaintext.padding.unpad_bytes.spec.proof (bytes : Slice Std.U8)
  : client.plaintext.padding.unpad_bytes.spec bytes
  := by sorry

end securedrop_protocol_minimal
