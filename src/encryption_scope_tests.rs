use super::*;

#[test]
fn encryption_only_scope_never_unignores_credentials() {
    let base: WardenPolicy = toml::from_str(
        "protected_patterns = ['config/services.json']\nhygiene_patterns = ['.env.dev']\n",
    )
    .unwrap();
    let mut scoped = base.clone();
    scoped.encryption_only_patterns = vec![".env.dev".into()];
    assert_eq!(
        build_gitignore_block(&base).unwrap(),
        build_gitignore_block(&scoped).unwrap()
    );
    let attrs = build_gitattributes_block(&scoped).unwrap();
    assert!(attrs.contains(".env.dev filter=dracon diff=dracon merge=dracon"));
    assert!(!scoped
        .effective_protected_patterns()
        .contains(&".env.dev".into()));
    assert!(scoped
        .effective_encryption_patterns()
        .contains(&".env.dev".into()));
    assert!(!scoped
        .effective_encryption_patterns()
        .contains(&"*.rs".into()));
    let mut security = dracon_security_kit::WardenSecurity::new(None)
        .unwrap()
        .with_managed_patterns(scoped.effective_encryption_patterns());
    security.add_memory_identity(age::x25519::Identity::generate());
    let raw = b"PASSWORD=synthetic-example\n";
    let encrypted = security
        .smart_clean_with_path(raw, "apis/services/auth-api/.env.dev")
        .unwrap();
    assert!(encrypted.starts_with(b"[DRACON_SECRET:"));
    let decoded = security
        .smart_smudge(std::str::from_utf8(&encrypted).unwrap())
        .unwrap();
    assert!(decoded.ends_with(std::str::from_utf8(raw).unwrap()));
    assert!(decoded.contains("Dracon Warden"));
}

#[test]
fn encryption_only_scope_keeps_legacy_defaults_and_rejects_plaintext_conflicts() {
    let omitted: WardenPolicy = toml::from_str("").unwrap();
    assert!(omitted.encryption_only_patterns.is_empty());
    let legacy: WardenPolicy = toml::from_str("encryption_only_patterns = ['.env.dev']\n").unwrap();
    assert!(
        legacy.effective_encryption_patterns().is_empty(),
        "legacy empty protected scope still scans everything"
    );
    let conflict: WardenPolicy = toml::from_str(
        "encryption_only_patterns = ['Cargo.lock']\nplaintext_patterns = ['Cargo.lock']\n",
    )
    .unwrap();
    assert!(conflict
        .validate()
        .unwrap_err()
        .to_string()
        .contains("both protected and plaintext"));
}

#[test]
fn credential_defaults_encrypt_oauth_cache_without_unignoring_it() {
    let policy: WardenPolicy =
        toml::from_str("protected_patterns = ['config/services.json']\nhygiene_patterns = []\n")
            .unwrap();
    let effective = policy.effective_encryption_patterns();
    assert!(effective.contains(&"**/secrets/**".into()));
    assert!(effective.contains(&"**/*.env".into()));

    let attrs = build_gitattributes_block(&policy).unwrap();
    assert!(attrs.contains("**/secrets/** filter=dracon diff=dracon merge=dracon"));
    let ignore = build_gitignore_block(&policy).unwrap();
    assert!(ignore.lines().any(|line| line == "**/secrets/**"));
    assert!(!ignore.lines().any(|line| line == "!**/secrets/**"));

    let mut security = dracon_security_kit::WardenSecurity::new(None)
        .unwrap()
        .with_managed_patterns(effective);
    security.add_memory_identity(age::x25519::Identity::generate());
    let raw = br#"{"access_token":"synthetic-access","refresh_token":"synthetic-refresh"}"#;
    for path in [
        "secrets/gsc/token.json",
        "secrets/calendar/token.json",
        "nested/secrets/provider/token",
    ] {
        let encrypted = security.smart_clean_with_path(raw, path).unwrap();
        assert!(encrypted.starts_with(b"[DRACON_SECRET:"));
        assert_eq!(
            security
                .smart_smudge(std::str::from_utf8(&encrypted).unwrap())
                .unwrap()
                .as_bytes(),
            raw
        );
    }
}

#[test]
fn credential_defaults_keep_raw_age_identities_local() {
    let policy: WardenPolicy = toml::from_str("hygiene_patterns = []").unwrap();
    let attrs = build_gitattributes_block(&policy).unwrap();
    let ignore = build_gitignore_block(&policy).unwrap();
    let security = dracon_security_kit::WardenSecurity::new(None).unwrap();
    let identity = age::x25519::Identity::generate().to_string();
    for pattern in PRIVATE_IDENTITY_PATTERNS {
        assert!(attrs.contains(&format!("{pattern} filter=dracon")));
        assert!(ignore.lines().any(|line| line == *pattern));
    }
    for path in ["keys/master.age", "data/keys/machine_local.age"] {
        let error = security
            .smart_clean_with_path(identity.expose_secret().as_bytes(), path)
            .unwrap_err();
        assert!(error.to_string().contains("plaintext private age identity"));
    }
}
