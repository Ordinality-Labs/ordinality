use pqvcs_server_foundation::rec_codec::put_b;
use pqvcs_server_proofs_core::publication_roles::MAX_PUBLICATION_PROOF_NODES;

use pqvcs_server_proofs_aux::proof_serving::{
    decode_strict_bundle, leaf_hash, node_hash, sha256, ProofServingError, STRICT_BUNDLE_TAG,
};

// Feature: m4-server-core, Property AT-18: RFC 9162 publication proof generation vectors

fn hashes(count: usize) -> Vec<Vec<u8>> {
    (0..count)
        .map(|index| leaf_hash(&[u8::try_from(index).unwrap_or(0)]))
        .collect()
}

fn tree(count: usize) -> PublicationTree {
    let mut tree = PublicationTree::default();
    for hash in hashes(count) {
        tree.push(hash);
    }
    tree
}

fn verify_inclusion(leaf: &[u8], index: u64, size: u64, proof: &[Vec<u8>], root: &[u8]) -> bool {
    let mut f = index;
    let mut s = size.saturating_sub(1);
    let mut r = leaf.to_vec();
    for p in proof {
        if s == 0 {
            return false;
        }
        if !f.is_multiple_of(2) || f == s {
            r = node_hash(p, &r);
            while f.is_multiple_of(2) && f != 0 {
                f /= 2;
                s /= 2;
            }
        } else {
            r = node_hash(&r, p);
        }
        f /= 2;
        s /= 2;
    }
    s == 0 && r == root
}

#[test]
fn inclusion_proofs_verify_for_small_trees() {
    for size in 1..20usize {
        let tree = tree(size);
        let root = tree.root(size as u64).expect("root");
        for index in 0..size {
            let proof = tree
                .inclusion_proof(index as u64, size as u64)
                .expect("proof");
            assert!(verify_inclusion(
                &hashes(size)[index],
                index as u64,
                size as u64,
                &proof,
                &root
            ));
        }
    }
}

fn verify_consistency(
    old_size: u64,
    new_size: u64,
    old_root: &[u8],
    new_root: &[u8],
    proof: &[Vec<u8>],
) -> bool {
    if old_size == 0 || old_size > new_size {
        return false;
    }
    if old_size == new_size {
        return proof.is_empty() && old_root == new_root;
    }
    let mut path: Vec<&[u8]> = Vec::new();
    if old_size.is_power_of_two() {
        path.push(old_root);
    }
    path.extend(proof.iter().map(Vec::as_slice));
    let mut f = old_size - 1;
    let mut s = new_size - 1;
    while !f.is_multiple_of(2) {
        f /= 2;
        s /= 2;
    }
    let Some((seed, rest)) = path.split_first() else {
        return false;
    };
    let mut fr = seed.to_vec();
    let mut sr = fr.clone();
    for c in rest {
        if s == 0 {
            return false;
        }
        if !f.is_multiple_of(2) || f == s {
            fr = node_hash(c, &fr);
            sr = node_hash(c, &sr);
            while f.is_multiple_of(2) && f != 0 {
                f /= 2;
                s /= 2;
            }
        } else {
            sr = node_hash(&sr, c);
        }
        f /= 2;
        s /= 2;
    }
    s == 0 && fr == old_root && sr == new_root
}

#[test]
fn consistency_proofs_verify_for_small_trees() {
    for size in 1..20usize {
        let tree = tree(size);
        for old in 1..=size {
            let proof = tree
                .consistency_proof(old as u64, size as u64)
                .expect("proof");
            assert!(verify_consistency(
                old as u64,
                size as u64,
                &tree.root(old as u64).expect("old root"),
                &tree.root(size as u64).expect("new root"),
                &proof,
            ));
        }
    }
    let tree = tree(10);
    assert!(tree.consistency_proof(4, 4).expect("same").is_empty());
    assert!(!tree.consistency_proof(4, 10).expect("extension").is_empty());
    assert!(tree.consistency_proof(0, 10).is_err());
}

#[test]
fn strict_bundle_decode_requires_exact_shape() {
    let mut bytes = Vec::from(STRICT_BUNDLE_TAG);
    pqvcs_server_foundation::rec_codec::put_u64(&mut bytes, 1);
    pqvcs_server_foundation::rec_codec::put_n(&mut bytes, 1).expect("count");
    put_b(&mut bytes, b"item").expect("item");
    assert_eq!(
        decode_strict_bundle(&bytes, 2).expect("bundle"),
        vec![b"item".to_vec()]
    );
    assert!(decode_strict_bundle(&bytes[..bytes.len().saturating_sub(1)], 2).is_err());
}

fn split_point(n: usize) -> usize {
    let mut k = 1usize;
    while k.saturating_mul(2) < n {
        k = k.saturating_mul(2);
    }
    k
}

/// Incremental RFC 9162 SHA-256 tree used to regenerate serving proofs.
///
/// The layout caches every complete aligned subtree, mirroring the kernel's
/// Merkle implementation but using the publication tree's fixed SHA-256 hash.
#[derive(Debug, Clone, Default)]
struct PublicationTree {
    levels: Vec<Vec<Vec<u8>>>,
}

impl PublicationTree {
    fn push(&mut self, hash: Vec<u8>) {
        let mut hash = hash;
        let mut level_index = 0usize;
        loop {
            if self.levels.len() <= level_index {
                self.levels.push(Vec::new());
            }
            let Some(level) = self.levels.get_mut(level_index) else {
                return;
            };
            level.push(hash);
            let Some([left, right]) = level.last_chunk::<2>() else {
                return;
            };
            if !level.len().is_multiple_of(2) {
                return;
            }
            hash = node_hash(left, right);
            level_index = level_index.saturating_add(1);
        }
    }

    fn complete(&self, start: usize, width: usize) -> Option<&Vec<u8>> {
        if !width.is_power_of_two() || !start.is_multiple_of(width) {
            return None;
        }
        let level = usize::try_from(width.trailing_zeros()).ok()?;
        self.levels.get(level)?.get(start.checked_div(width)?)
    }

    fn mth(&self, start: usize, width: usize) -> Vec<u8> {
        if width == 0 {
            return sha256(&[]);
        }
        if let Some(cached) = self.complete(start, width) {
            return cached.clone();
        }
        if width == 1 {
            return sha256(&[]);
        }
        let split = split_point(width);
        node_hash(
            &self.mth(start, split),
            &self.mth(start.saturating_add(split), width.saturating_sub(split)),
        )
    }

    fn root(&self, size: u64) -> Result<Vec<u8>, ProofServingError> {
        let width = usize::try_from(size).map_err(|_| ProofServingError::Internal)?;
        if width > self.len() {
            return Err(ProofServingError::Internal);
        }
        Ok(self.mth(0, width))
    }

    fn len(&self) -> usize {
        self.levels.first().map_or(0, Vec::len)
    }

    fn inclusion_path(&self, index: usize, start: usize, width: usize, out: &mut Vec<Vec<u8>>) {
        if width <= 1 {
            return;
        }
        let split = split_point(width);
        let right_start = start.saturating_add(split);
        let right_width = width.saturating_sub(split);
        if index < split {
            self.inclusion_path(index, start, split, out);
            out.push(self.mth(right_start, right_width));
        } else {
            self.inclusion_path(index.saturating_sub(split), right_start, right_width, out);
            out.push(self.mth(start, split));
        }
    }

    fn inclusion_proof(&self, index: u64, size: u64) -> Result<Vec<Vec<u8>>, ProofServingError> {
        if index >= size {
            return Err(ProofServingError::InvalidInput("proof.index"));
        }
        let index = usize::try_from(index).map_err(|_| ProofServingError::Internal)?;
        let size = usize::try_from(size).map_err(|_| ProofServingError::Internal)?;
        if size > self.len() {
            return Err(ProofServingError::Internal);
        }
        let mut out = Vec::new();
        self.inclusion_path(index, 0, size, &mut out);
        if out.len() > MAX_PUBLICATION_PROOF_NODES {
            return Err(ProofServingError::ProofBudgetExceeded("inclusionNodes"));
        }
        Ok(out)
    }

    fn consistency_subproof(
        &self,
        old: usize,
        start: usize,
        width: usize,
        complete: bool,
        out: &mut Vec<Vec<u8>>,
    ) {
        if old == width {
            if !complete {
                out.push(self.mth(start, width));
            }
            return;
        }
        if old == 0 || old > width {
            return;
        }
        let split = split_point(width);
        let right_start = start.saturating_add(split);
        let right_width = width.saturating_sub(split);
        if old <= split {
            self.consistency_subproof(old, start, split, complete, out);
            out.push(self.mth(right_start, right_width));
        } else {
            self.consistency_subproof(
                old.saturating_sub(split),
                right_start,
                right_width,
                false,
                out,
            );
            out.push(self.mth(start, split));
        }
    }

    fn consistency_proof(
        &self,
        old_size: u64,
        new_size: u64,
    ) -> Result<Vec<Vec<u8>>, ProofServingError> {
        if old_size == 0 || old_size > new_size {
            return Err(ProofServingError::InvalidInput("proof.consistency"));
        }
        if old_size == new_size {
            return Ok(Vec::new());
        }
        let old = usize::try_from(old_size).map_err(|_| ProofServingError::Internal)?;
        let new = usize::try_from(new_size).map_err(|_| ProofServingError::Internal)?;
        if new > self.len() {
            return Err(ProofServingError::Internal);
        }
        let mut out = Vec::new();
        self.consistency_subproof(old, 0, new, true, &mut out);
        if out.len() > MAX_PUBLICATION_PROOF_NODES {
            return Err(ProofServingError::ProofBudgetExceeded("consistencyNodes"));
        }
        Ok(out)
    }
}
