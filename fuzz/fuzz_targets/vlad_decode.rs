#![no_main]

use libfuzzer_sys::fuzz_target;
use multi_sig::AttrId;
use multi_trait::Null;
use multi_vlad::Vlad;

// The strict slice rule of the multiformats wire form: `TryFrom<&[u8]>`
// accepts exactly one Vlad body — the Vlad sigil varuint and the
// combined multisig behind it — and rejects the null sentinel, the
// attribute outside the combined `SigData` and `Depth` set, the
// non-zero-leaf merkle-Lamport signature, and the header-only or
// oversize container message; every other malformed input is a
// structured `Error`, never a panic. An accepted Vlad re-encodes into
// wire bytes and re-decodes to the same Vlad, and its attribute map
// never leaves the combined set.
fuzz_target!(|data: &[u8]| {
    if let Ok(vlad) = Vlad::try_from(data) {
        assert!(!vlad.is_null());
        assert!(
            vlad.multisig()
                .attributes
                .keys()
                .all(|id| matches!(id, AttrId::SigData | AttrId::Depth)),
            "the combined set holds only the two attrs the strict decode accepts"
        );
        let wire: Vec<u8> = vlad.clone().into();
        let again = Vlad::try_from(wire.as_ref()).expect("wire re-encode re-decodes");
        assert_eq!(again, vlad);
    }
});
