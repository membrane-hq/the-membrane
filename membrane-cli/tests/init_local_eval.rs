use std::process::Command;

fn membrane() -> Command {
    Command::new(env!("CARGO_BIN_EXE_membrane"))
}

#[test]
fn init_local_eval_writes_a_working_profile_and_refuses_to_overwrite() {
    let tmp = std::env::temp_dir().join(format!("membrane-init-eval-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let dir = tmp.join("ev");

    let out = membrane()
        .args(["--no-relay", "init", "--local-eval", "--dir"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("LOCAL-EVAL profile ready"));

    for f in [
        "operator.nsec",
        "caller.nsec",
        "registry.yaml",
        "registry.yaml.revision-state.json",
        "iac.json",
        "LOCAL-EVAL-ONLY.txt",
    ] {
        assert!(dir.join(f).exists(), "missing {f}");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for f in ["operator.nsec", "caller.nsec"] {
            let mode = std::fs::metadata(dir.join(f)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{f} must be 0600");
        }
    }
    // Secrets never printed.
    let secret = std::fs::read_to_string(dir.join("operator.nsec")).unwrap();
    assert!(!stdout.contains(secret.trim()));

    // Validates offline and re-run refuses to overwrite.
    let v = membrane()
        .args(["registry", "validate"])
        .arg(dir.join("registry.yaml"))
        .output()
        .unwrap();
    assert!(v.status.success(), "{}", String::from_utf8_lossy(&v.stderr));
    let again = membrane()
        .args(["--no-relay", "init", "--local-eval", "--dir"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(!again.status.success());
    let _ = std::fs::remove_dir_all(&tmp);
}
