//! Golden vector file writer helper for `golden_pack`.

#![allow(dead_code)]

use crate::reference::hash::lower_hex;

/// Builds one vector file.
pub struct Out(String);

impl Out {
    pub fn new(header: &str) -> Self {
        let mut s = String::new();
        for line in header.lines() {
            s.push_str(&format!("# {line}\n").replace("# \n", "#\n"));
        }
        Self(s)
    }

    pub fn case(&mut self, id: &str, comment: &str) {
        self.0.push_str(&format!("\ntcId = {id}\n"));
        for line in comment.lines() {
            self.0.push_str(&format!("# {line}\n"));
        }
    }

    pub fn kv(&mut self, key: &str, value: &[u8]) {
        let hex = lower_hex(value);
        if hex.is_empty() {
            self.0.push_str(&format!("{key} =\n"));
        } else {
            self.0.push_str(&format!("{key} = {hex}\n"));
        }
    }

    pub fn write(self, subdir: &str, name: &str) {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(subdir)
            .join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, self.0).unwrap();
    }
}
