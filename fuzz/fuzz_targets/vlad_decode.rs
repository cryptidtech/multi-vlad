#![no_main]

use libfuzzer_sys::fuzz_target;
use multi_trait::Null;
use multi_vlad::{COMMIT_DIGEST_CODECS, COMMIT_DIGEST_LEN, Vlad};

// The strict slice rule of the multiformats wire form: `TryFrom<&[u8]>`
// accepts exactly one Vlad body — the Vlad sigil varuint, the
// length-prefixed container message, and the commit multihash behind it
// — and rejects the null sentinel, the header-only or oversize container
// message, and a digest outside the codec allowlist or the 64-octet
// length; every other malformed input is a structured `Error`, never a
// panic. An accepted Vlad re-encodes into wire bytes and re-decodes to
// the same Vlad, and its digest never leaves the allowlist.
fuzz_target!(|data: &[u8]| {
    if let Ok(vlad) = Vlad::try_from(data) {
        assert!(!vlad.is_null());
        assert!(
            COMMIT_DIGEST_CODECS.contains(&multi_util::CodecInfo::codec(vlad.commit())),
            "the digest rides one codec of the allowlist"
        );
        assert_eq!(vlad.commit().as_ref().len(), COMMIT_DIGEST_LEN);
        let wire: Vec<u8> = vlad.clone().into();
        let again = Vlad::try_from(wire.as_ref()).expect("wire re-encode re-decodes");
        assert_eq!(again, vlad);
    }
});
