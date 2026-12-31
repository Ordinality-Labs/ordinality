use std::fs;
use std::path::PathBuf;

use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::Repo;
use pqvcs_kernel::crypto::{default_composite_algorithm, Profile};
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_keystore::{device_entry_name, KeyStore};

use pqvcs_cli_test_support::git::RepoTemplate;

use super::init;

pub(super) struct FixtureTemplate {
    _template: RepoTemplate,
    pub(super) sentinel: PathBuf,
    pub(super) signer: Signer,
    pub(super) config_before: Vec<u8>,
}

impl FixtureTemplate {
    pub(super) fn cached() -> Self {
        let entry = device_entry_name(default_composite_algorithm());
        let (template, config_before) = RepoTemplate::cached_with_metadata(
            "prop-no-escape",
            |ord| {
                let sentinel = ord.work();
                let wc = sentinel.join("wc");
                let outside = sentinel.join("outside");
                fs::create_dir(&wc).unwrap();
                fs::create_dir_all(outside.join("nested")).unwrap();
                fs::write(outside.join("keep.txt"), b"sentinel keep\n").unwrap();
                fs::write(
                    outside.join("nested").join("inner.txt"),
                    b"sentinel inner\n",
                )
                .unwrap();
                let (key, _) = KeyStore::file(ord.key_dir())
                    .load_or_create_key_pair(entry, Profile::Default)
                    .unwrap();
                let signer = Signer::Device(key);
                let repo = Repo::init(&wc, HashAlgorithm::Sha384, Profile::Default).unwrap();
                let (mut idx, _) = OpIndex::open(&repo).unwrap();
                let config_before = fs::read(repo.dir().join("config")).unwrap();
                init(&repo, &mut idx, &signer);
                config_before
            },
            |cfg| cfg.clone(),
            |bytes| bytes.to_vec(),
        );
        let sentinel = template.work();
        let signer = Signer::Device(
            KeyStore::file(template.key_dir())
                .load_key_pair(entry)
                .unwrap()
                .unwrap(),
        );
        Self {
            _template: template,
            sentinel,
            signer,
            config_before,
        }
    }
}
