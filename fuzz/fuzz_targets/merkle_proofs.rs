//! Made-up inclusion and consistency proofs: refused or accepted, never a
//! crash or a hang.
#![no_main]

use libfuzzer_sys::fuzz_target;
use vak::audit::transparency::{
    verify_consistency, verify_inclusion, ConsistencyProof, Digest, InclusionProof,
};

fn take<const N: usize>(data: &mut &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    let n = N.min(data.len());
    out[..n].copy_from_slice(&data[..n]);
    *data = &data[n..];
    out
}

fuzz_target!(|data: &[u8]| {
    let mut data = data;
    let leaf = Digest(take::<32>(&mut data));
    let root = Digest(take::<32>(&mut data));
    let other_root = Digest(take::<32>(&mut data));
    let index = u64::from_le_bytes(take::<8>(&mut data));
    let size = u64::from_le_bytes(take::<8>(&mut data));
    let old_size = u64::from_le_bytes(take::<8>(&mut data));
    let path: Vec<Digest> = data
        .chunks(32)
        .take(128)
        .map(|chunk| {
            let mut d = [0u8; 32];
            d[..chunk.len()].copy_from_slice(chunk);
            Digest(d)
        })
        .collect();

    let inclusion = InclusionProof {
        leaf_index: index,
        tree_size: size,
        path: path.clone(),
    };
    let _ = verify_inclusion(&leaf, &inclusion, &root);
    let consistency = ConsistencyProof {
        old_size,
        new_size: size,
        path,
    };
    let _ = verify_consistency(&consistency, &root, &other_root);
});
