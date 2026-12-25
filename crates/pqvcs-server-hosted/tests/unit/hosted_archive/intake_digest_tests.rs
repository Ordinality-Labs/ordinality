use super::*;
use aws_lc_rs::digest;

#[test]
fn intake_input_digest_streaming_matches_vec_encoding() {
    fn legacy_intake_input_digest(input: &ProofSetInput) -> Result<[u8; 48], HostedArchiveError> {
        let mut out = Vec::new();
        out.extend_from_slice(INTAKE_INPUT_TAG);
        input.scope.encode(&mut out)?;
        put_b(&mut out, &input.target)?;
        put_b(&mut out, input.proof_name.as_bytes())?;
        put_b(&mut out, &input.proof_bytes)?;
        put_n(&mut out, input.objects.len())?;
        for object in &input.objects {
            put_b(&mut out, object.name.as_bytes())?;
            put_u64(&mut out, object.kind.code());
            put_u64(&mut out, object.class.code());
            put_b(&mut out, &object.object_id)?;
            put_b(&mut out, &object.bytes)?;
            put_u64(&mut out, object.in_declared_closure as u64);
        }
        put_u64(&mut out, input.evaluation_time_ms.is_some() as u64);
        put_u64(&mut out, input.evaluation_time_ms.unwrap_or(0));
        put_n(&mut out, input.object_roots.len())?;
        for root in &input.object_roots {
            put_b(&mut out, root.as_bytes())?;
        }
        Ok(sha384(&out))
    }

    let (_scopes, scope, _caller) = scope_service();
    let cases = [
        ProofSetInput {
            scope: scope.clone(),
            target: scope.target.clone(),
            proof_name: "objects/empty.ocp".to_owned(),
            proof_bytes: b"proof-bytes-empty".to_vec(),
            objects: Vec::new(),
            evaluation_time_ms: None,
            object_roots: Vec::new(),
        },
        ProofSetInput {
            scope: scope.clone(),
            target: scope.target.clone(),
            proof_name: "objects/full.ocp".to_owned(),
            proof_bytes: vec![0xab; 257],
            objects: vec![
                ArchiveObjectInput {
                    name: "objects/a.bin".to_owned(),
                    kind: ArchiveObjectKind::Dependency,
                    class: EvidenceClass::DependencyObjects,
                    object_id: sha384(b"dep-a"),
                    bytes: b"dep-a".to_vec(),
                    in_declared_closure: true,
                },
                ArchiveObjectInput {
                    name: "objects/b.bin".to_owned(),
                    kind: ArchiveObjectKind::RefusalReport,
                    class: EvidenceClass::RefusalReports,
                    object_id: sha384(b""),
                    bytes: Vec::new(),
                    in_declared_closure: false,
                },
            ],
            evaluation_time_ms: Some(1_700_000_000_123),
            object_roots: vec!["root/alpha".to_owned(), "root/beta".to_owned()],
        },
    ];

    for case in &cases {
        assert_eq!(
            intake_input_digest(case).unwrap(),
            legacy_intake_input_digest(case).unwrap()
        );
    }

    #[cfg(target_pointer_width = "64")]
    {
        let mut ctx = digest::Context::new(&digest::SHA384);
        let mut out = Vec::new();
        let over_u32 = (u32::MAX as usize) + 1;
        assert_eq!(update_n(&mut ctx, over_u32), put_n(&mut out, over_u32));
    }
}
