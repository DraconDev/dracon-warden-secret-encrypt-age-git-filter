//! Git representation reuse must not weaken protection or hide actual edits.
use dracon_security::WardenSecurity;

fn security() -> WardenSecurity {
    let mut s = WardenSecurity::new(None).unwrap();
    s.add_memory_identity(age::x25519::Identity::generate());
    s.with_managed_patterns(vec!["keys.json".into()])
}

#[test]
fn unchanged_ciphertext_is_reused_but_edits_and_plaintext_are_not() {
    let s = security();
    let plain = format!(
        "const TOKEN: &str = {:?};\n",
        format!("sk_live_{}", "A".repeat(24))
    );
    let old = s
        .smart_clean_with_path(plain.as_bytes(), "src/a.rs")
        .unwrap();
    assert_ne!(old, plain.as_bytes());
    assert_eq!(
        s.clean_reusing_index(plain.as_bytes(), "src/a.rs", Some(&old))
            .unwrap(),
        old
    );
    let changed = plain.replace('A', "B");
    let fresh = s
        .clean_reusing_index(changed.as_bytes(), "src/a.rs", Some(&old))
        .unwrap();
    assert_ne!(fresh, old);
    assert_eq!(
        s.smart_smudge(std::str::from_utf8(&fresh).unwrap())
            .unwrap(),
        changed
    );
    assert_ne!(
        s.clean_reusing_index(plain.as_bytes(), "src/a.rs", Some(plain.as_bytes()))
            .unwrap(),
        plain.as_bytes()
    );
    let corrupted = String::from_utf8(old.clone())
        .unwrap()
        .replace("[DRACON_SECRET:", "[DRACON_SECRET:INVALID");
    assert_ne!(
        s.clean_reusing_index(plain.as_bytes(), "src/a.rs", Some(corrupted.as_bytes()))
            .unwrap(),
        corrupted.as_bytes()
    );
}

#[test]
fn policy_upgrade_does_not_reuse_partially_protected_index() {
    let s = security();
    let plain = format!(
        "{{\"key\":{:?},\"short\":\"example\"}}",
        format!("sk_live_{}", "A".repeat(24))
    );
    let inline = s
        .smart_clean_with_path(plain.as_bytes(), "src/a.rs")
        .unwrap();
    let whole = s
        .clean_reusing_index(plain.as_bytes(), "keys.json", Some(&inline))
        .unwrap();
    assert_ne!(whole, inline);
    assert!(whole.starts_with(b"[DRACON_SECRET:"));
    assert_eq!(
        s.clean_reusing_index(plain.as_bytes(), "keys.json", Some(&whole))
            .unwrap(),
        whole
    );
}

#[test]
fn newly_detected_secrets_in_index_force_reencryption() {
    let s = security();
    let token = format!("sk_live_{}", "A".repeat(24));
    let first = s.smart_clean_with_path(token.as_bytes(), "a.rs").unwrap();
    let second = format!("AIza{}", "B".repeat(35));
    let partial = [first, format!("\n{second}").into_bytes()].concat();
    let plain = format!("{token}\n{second}");
    let fresh = s
        .clean_reusing_index(plain.as_bytes(), "a.rs", Some(&partial))
        .unwrap();
    assert_ne!(fresh, partial);
    assert!(!String::from_utf8(fresh).unwrap().contains(&second));
}

#[test]
fn inline_key_tag_with_exterior_newline_reuses_only_exact_plaintext_and_layout() {
    let s = security();
    let plain = format!(
        "[DRACON_SECRET:YWdlLWVuY3J5cHRpb24ub3JnL3YxCi0+IFgyNTUxOSB1ME1CSi9RNWp6MFVVTG5ManhpZU9kdFd5UVhjWld6bFB4bkxNTzE4QWhRClY3RjhVU1k4L2Z6bGJUWW9nQXBRTSttdnRBMVgwcGc5aCtHYzB0UlR0Q2MKLT4gWDI1NTE5ICtWU280a3ltbEs0TGhwQlF6UVJlampFYnJ0cUpISVNJVHBoT3EvdEd2MkUKNk95VHFpMlVRTEFxejJiWWswN3RFY3pUcUhTMzB0WFRNc3FrSHVrUCtvZwotPiBYMjU1MTkgL2o4MVJhWXpQNmM5QjdsSGJlTUZsMTltN2gyV2RmdVVuZ25WVGVaNElCQQpCbjl2SlFOZmdVVk5ZQlZTNXc2TVZQT0xKWGN6Q0g1a0Z2bzNtY3JLQ2ZBCi0+IFgyNTUxOSBIa2M3TTlhWkZEdmNEYmtyVllveE5jME1XMit5NWxselAvRWR3ZlBNaTFBCi9rUzZzRmUrVDdPa2JiYndUaGt3QkJrSDUyVUtwTmFQSjBZQnZNMjJLWGsKLT4gWDI1NTE5IHdQamJJK1lqRm5QTjF0THpQelF1QjNIVm9HeGluOW1rblRXVlBna1FMZ3MKczc5eHpsS3plTkZNRVdYdlB2Q2IyRU5aTVNicTk1TE5VZmZDNkliYVUzMAotPiBpV2IzZHY2Wi1ncmVhc2UgbFIuX0Qge3hPYz9ebgpFTy9oeEU5aFNoam03RFlHNEhwUWFCRnNWVExwbldLOFBNeW1vMDIzakh2Y0tFUHFlelJTSVlZVXJ4cndUM3d3Cm4rbGVVM3JnZkV0aWdZdXJnb2NmaTA4eE1yV3FsNVU3Ci0tLSBvTTV3ZTlpWlVJTjBCaTlYdWhOMzd3bHBTN2NlbndYZFdQYXNXN1kybndVCkQ/ps62dQ/yV9OvmQKAti5FOUMeyIEfUzdYZwPjoCihD45O2oEVTYOZsODYXEjCtTydfNKCoSBYs8jZldNSozSHUgKxsdFPyjdpXWNFmHJ+rKY2jJIGcuE+DWGvMLCu3VrMJFj8YbvyF0w=]\n",
        "QUJD".repeat(60)
    );
    let old = s
        .smart_clean_with_path(plain.as_bytes(), "notes/key.txt")
        .unwrap();
    assert!(old.starts_with(b"[DRACON_SECRET:"));
    assert!(
        old.ends_with(b"]\n"),
        "scanner keeps the PEM's exterior newline"
    );
    assert_eq!(
        s.smart_smudge(std::str::from_utf8(&old).unwrap()).unwrap(),
        plain
    );
    assert_eq!(
        s.clean_reusing_index(plain.as_bytes(), "notes/key.txt", Some(&old))
            .unwrap(),
        old
    );
    for edited in [
        plain.trim_end().to_string(),
        format!("{plain}\n"),
        plain.replace("QUJD", "REVG"),
    ] {
        assert_ne!(
            s.clean_reusing_index(edited.as_bytes(), "notes/key.txt", Some(&old))
                .unwrap(),
            old,
            "real content or exterior whitespace edits must remain visible"
        );
    }
    assert_ne!(
        s
            .clean_reusing_index(plain.as_bytes(), "secrets/key", Some(&old))
            .unwrap(),
        old,
        "whole-file upgrade must move the exterior newline inside the encrypted payload"
    );
}

#[test]
fn generated_env_header_does_not_reencrypt_an_unchanged_headerless_worktree() {
    let s = security().with_managed_patterns(vec![".env.dev".into()]);
    let raw = b"PASSWORD=synthetic-example\n";
    let old = s.smart_clean_with_path(raw, "service/.env.dev").unwrap();
    assert!(old.starts_with(b"[DRACON_SECRET:"));
    assert_eq!(
        s.clean_reusing_index(raw, "service/.env.dev", Some(&old))
            .unwrap(),
        old
    );
    assert_ne!(
        s.clean_reusing_index(
            b"PASSWORD=changed-example\n",
            "service/.env.dev",
            Some(&old)
        )
        .unwrap(),
        old
    );
    let managed = s.smart_smudge(std::str::from_utf8(&old).unwrap()).unwrap();
    let bumped = s
        .smart_clean_with_path(managed.as_bytes(), "service/.env.dev")
        .unwrap();
    assert_eq!(
        s.clean_reusing_index(managed.as_bytes(), "service/.env.dev", Some(&bumped))
            .unwrap(),
        bumped
    );
    for changed in [
        managed.replace("synthetic-example", "changed-example"),
        format!("{managed}\n"),
    ] {
        assert_ne!(
            s.clean_reusing_index(changed.as_bytes(), "service/.env.dev", Some(&bumped))
                .unwrap(),
            bumped
        );
    }
}
