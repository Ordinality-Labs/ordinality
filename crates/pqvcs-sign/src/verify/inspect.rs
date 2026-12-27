use pqvcs_kernel::artifact::SignatureFile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::error::ArtifactError;

use super::{read_sig, InspectArgs};
use crate::display::escape;
use crate::error::ToolError;
use crate::json;
use crate::keys::profile_name;
use crate::output::{BatchOut, OutputMode};
use crate::verify_output::{print_claims, write_claims_fields};

/// `pqvcs-sign inspect`: shows a Signature_File without trusting it
/// (Requirement 10), formatting output according to `mode`.
pub fn inspect_with_mode(args: &InspectArgs, mode: OutputMode) -> Result<(), ToolError> {
    let bytes = read_sig(&args.signature)?;
    let malformed = |e| ToolError::Verify(ArtifactError::Malformed(e));
    let file = SignatureFile::decode(&bytes).map_err(malformed)?;
    let statement = file.statement().map_err(malformed)?;
    let s = &statement.record;
    let statement_id = file.statement_id()?;

    match mode {
        OutputMode::Human => {
            let mut out = BatchOut::default();
            out.line(format_args!(
                "not verified: this only shows what the file says"
            ));
            out.line(format_args!("  file       {}", args.signature.display()));
            out.line(format_args!(
                "  profile    {} ({})",
                profile_name(statement.header.profile),
                escape(statement.header.alg.id())
            ));
            out.line(format_args!(
                "  key        {}",
                hex::encode(s.signer.key_id().as_bytes())
            ));
            out.line(format_args!("  digest     {}", s.digest));
            out.line(format_args!("  length     {}", s.length));
            out.line(format_args!("  statement  {statement_id}"));
            out.line(format_args!(
                "claims made by the signer (not checked by anyone):"
            ));
            print_claims(&mut out, &s.claims);
            out.line(format_args!(
                "To trust this file, check it with `pqvcs-sign verify <file> --key <Key_ID>`, using a \
                 Key_ID the project publishes, not the one above."
            ));
            out.finish()
        }
        OutputMode::Quiet => Ok(()),
        OutputMode::Json => {
            let file_str = args.signature.display().to_string();
            let alg = escape(statement.header.alg.id());
            let key_id = hex::encode(s.signer.key_id().as_bytes());
            let digest = s.digest.render();
            let stmt_id = statement_id.to_string();
            json::write_success_stream("inspect", |w| {
                w.object(|obj| {
                    obj.field_bool("verified", false);
                    obj.field_str("file", &file_str);
                    obj.field_str("profile", profile_name(statement.header.profile));
                    obj.field_str("algorithm", &alg);
                    obj.field_str("key_id", &key_id);
                    obj.field_str("digest", &digest);
                    obj.field_u64("length", s.length);
                    obj.field_str("statement_id", &stmt_id);
                    obj.field_object("claims", |claims| write_claims_fields(claims, &s.claims));
                });
            })
        }
    }
}
