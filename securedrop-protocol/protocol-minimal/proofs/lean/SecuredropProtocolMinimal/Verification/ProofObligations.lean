/- Handwritten proofs about the extracted definitions.

hax creates this file once and never modifies anything under
`Verification/`. Import the extraction modules to prove properties
about, e.g. `import SecuredropProtocolMinimal.Extraction`. -/

import Hax
import SecuredropProtocolMinimal.Extraction

open CoreModels Aeneas
open Aeneas.Std hiding namespace core alloc
open Std.Do

namespace securedrop_protocol_minimal

theorem schemes.metadata.MetadataCiphertext.len.spec.proof
    (self : schemes.metadata.MetadataCiphertext) :
    schemes.metadata.MetadataCiphertext.len.spec self := by
  unfold schemes.metadata.MetadataCiphertext.len.spec
  hax_mvcgen [schemes.metadata.MetadataCiphertext.len, core.array.Array.as_slice]
  all_goals grind [primitives.xwing.LEN_XWING_SHAREDSECRET_ENCAPS,
    schemes.metadata.LEN_METADATA_CIPHERTEXT]

end securedrop_protocol_minimal
