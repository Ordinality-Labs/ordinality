use super::{
    add_edge, add_workspace, analyze, assert_has, fixture, PathBuf, SourceFile, Violation,
    KIND_DEV, KIND_NORMAL,
};

#[test]
fn server_sim_fs_permits_sim_and_test_support_dependents_only() {
    let mut metadata = fixture();
    let sim_fs_id = add_workspace(&mut metadata, "pqvcs-server-sim-fs");
    add_workspace(&mut metadata, "pqvcs-server-sim");
    add_workspace(&mut metadata, "pqvcs-server-sim-test-support");
    add_edge(&mut metadata, "pqvcs-server-sim", &sim_fs_id, KIND_NORMAL);
    add_edge(
        &mut metadata,
        "pqvcs-server-sim-test-support",
        &sim_fs_id,
        KIND_NORMAL,
    );
    let sources = vec![
        SourceFile {
            path: PathBuf::from("/workspace/crates/pqvcs-server-sim/src/lib.rs"),
            text: "#[cfg(not(debug_assertions))]\ncompile_error!(\"dev-only\");\n".to_owned(),
        },
        SourceFile {
            path: PathBuf::from("/workspace/crates/pqvcs-server-sim-fs/src/lib.rs"),
            text: "#[cfg(not(debug_assertions))]\ncompile_error!(\"dev-only\");\n".to_owned(),
        },
        SourceFile {
            path: PathBuf::from("/workspace/crates/pqvcs-server-sim-test-support/src/lib.rs"),
            text: "#[cfg(not(debug_assertions))]\ncompile_error!(\"dev-only\");\n".to_owned(),
        },
    ];
    let violations = analyze(&metadata, &sources);
    assert!(
        violations.is_empty(),
        "permitted dev-only dependents of pqvcs-server-sim-fs should pass: {violations:?}"
    );
}

#[test]
fn dev_dependency_cycle_direct_and_transitive_are_typed() {
    // Direct cycle: pqvcs-alpha --(dev)--> pqvcs-beta --(normal)--> pqvcs-alpha
    {
        let mut metadata = fixture();
        let alpha_id = add_workspace(&mut metadata, "pqvcs-alpha");
        let beta_id = add_workspace(&mut metadata, "pqvcs-beta");
        add_edge(&mut metadata, "pqvcs-alpha", &beta_id, KIND_DEV);
        add_edge(&mut metadata, "pqvcs-beta", &alpha_id, KIND_NORMAL);
        let violations = analyze(&metadata, &[]);
        let expected = Violation::DevDependencyCycle {
            dependent: "pqvcs-alpha".to_owned(),
            dependency: "pqvcs-beta".to_owned(),
        };
        assert_eq!(expected.code(), "ERR_DEV_DEPENDENCY_CYCLE");
        assert_has(&violations, expected);
    }

    // Transitive cycle: pqvcs-alpha --(dev)--> pqvcs-beta --(normal)--> pqvcs-gamma --(normal)--> pqvcs-alpha
    {
        let mut metadata = fixture();
        let alpha_id = add_workspace(&mut metadata, "pqvcs-alpha");
        let beta_id = add_workspace(&mut metadata, "pqvcs-beta");
        let gamma_id = add_workspace(&mut metadata, "pqvcs-gamma");
        add_edge(&mut metadata, "pqvcs-alpha", &beta_id, KIND_DEV);
        add_edge(&mut metadata, "pqvcs-beta", &gamma_id, KIND_NORMAL);
        add_edge(&mut metadata, "pqvcs-gamma", &alpha_id, KIND_NORMAL);
        let violations = analyze(&metadata, &[]);
        assert_has(
            &violations,
            Violation::DevDependencyCycle {
                dependent: "pqvcs-alpha".to_owned(),
                dependency: "pqvcs-beta".to_owned(),
            },
        );
    }

    // Acyclic dev-dependency stays clean
    {
        let mut metadata = fixture();
        let beta_id = add_workspace(&mut metadata, "pqvcs-beta");
        let gamma_id = add_workspace(&mut metadata, "pqvcs-gamma");
        add_workspace(&mut metadata, "pqvcs-alpha");
        add_edge(&mut metadata, "pqvcs-alpha", &beta_id, KIND_DEV);
        add_edge(&mut metadata, "pqvcs-beta", &gamma_id, KIND_NORMAL);
        let violations = analyze(&metadata, &[]);
        assert!(
            !violations
                .iter()
                .any(|v| matches!(v, Violation::DevDependencyCycle { .. })),
            "acyclic dev-dependency graph must not trigger ERR_DEV_DEPENDENCY_CYCLE: {violations:?}"
        );
    }
}
