use pqvcs_cli::keys::Signer;
use pqvcs_cli::repo::Repo;
use pqvcs_kernel::crypto::{default_composite_algorithm, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::Tree;
use pqvcs_keystore::{device_entry_name, KeyStore};

use pqvcs_cli_test_support::git::RepoTemplate;

use super::{commit_tx, open_fixture};

pub(super) fn cached_template() -> (RepoTemplate, Signer) {
    let entry = device_entry_name(default_composite_algorithm());
    let template = RepoTemplate::cached("prop-roundtrip", |ord| {
        let (key, _) = KeyStore::file(ord.key_dir())
            .load_or_create_key_pair(entry, Profile::Default)
            .unwrap();
        let device = Signer::Device(key);
        let repo = Repo::init(&ord.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
        let empty_bytes = Tree::empty().encode().unwrap();
        let empty = ObjectId::of_encoded(HashAlgorithm::Sha384, &empty_bytes);
        let mut f = open_fixture(None, repo, &device);
        commit_tx(&mut f, (&empty, &empty), Some(&empty_bytes), true);
    });
    let device = Signer::Device(
        KeyStore::file(template.key_dir())
            .load_key_pair(entry)
            .unwrap()
            .unwrap(),
    );
    (template, device)
}
