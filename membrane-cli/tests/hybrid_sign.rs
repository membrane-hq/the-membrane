//! Hybrid (Schnorr + ML-DSA-65) signing through the CLI, end to end.
use std::path::Path;
use std::process::{Command, Output};

fn membrane(args: &[&str], envs: &[(&str, &Path)]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_membrane"));
    c.args(args);
    for (k, v) in envs {
        c.env(k, v);
    }
    c.output().unwrap()
}

fn ok(o: &Output) -> String {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&o.stdout).to_string()
}

#[test]
fn hybrid_iac_sth_and_operator_bundle_end_to_end() {
    let dir = std::env::temp_dir().join(format!("membrane-hybrid-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let nsec = dir.join("op.nsec");
    // Operator Schnorr key via the bundled helper path: generate with nostr.
    let keys = nostr::Keys::generate();
    {
        use nostr::ToBech32;
        std::fs::write(&nsec, keys.secret_key().to_bech32().unwrap()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&nsec, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    let pubkey = keys.public_key().to_hex();
    let pqc = dir.join("pqc.key");
    let out = ok(&membrane(
        &[
            "keygen",
            "pqc",
            "--scheme",
            "ml-dsa-65",
            "--out",
            pqc.to_str().unwrap(),
        ],
        &[],
    ));
    let pqc_pub = out.lines().last().unwrap().trim().to_string();

    // Operator bundle binds both keys and verifies.
    let bundle = dir.join("bundle.json");
    ok(&membrane(
        &[
            "keygen",
            "operator-bundle",
            "--out",
            bundle.to_str().unwrap(),
        ],
        &[("NOSTR_NSEC_FILE", &nsec), ("MEMBRANE_PQC_KEY_FILE", &pqc)],
    ));
    let v = ok(&membrane(
        &[
            "keygen",
            "bundle-verify",
            "--input",
            bundle.to_str().unwrap(),
            "--pubkey",
            &pubkey,
        ],
        &[],
    ));
    assert!(v.contains(&pqc_pub));
    let wrong = "ab".repeat(32);
    assert!(!membrane(
        &[
            "keygen",
            "bundle-verify",
            "--input",
            bundle.to_str().unwrap(),
            "--pubkey",
            &wrong
        ],
        &[]
    )
    .status
    .success());

    // Hybrid IAC: issue with the PQC key, verify with and without the pin.
    let iac = dir.join("iac.json");
    let caller = nostr::Keys::generate().public_key().to_hex();
    ok(&membrane(
        &[
            "iac",
            "issue",
            "--relay",
            "local://t",
            "--parent-cp-hash",
            &"0".repeat(64),
            "--model",
            "m",
            "--caller-pubkey",
            &caller,
            "--out",
            iac.to_str().unwrap(),
        ],
        &[("NOSTR_NSEC_FILE", &nsec), ("MEMBRANE_PQC_KEY_FILE", &pqc)],
    ));
    let text = std::fs::read_to_string(&iac).unwrap();
    assert!(text.contains("pqc_signature"));
    let args = [
        "iac",
        "verify",
        "--input",
        iac.to_str().unwrap(),
        "--pubkey",
        &pubkey,
    ];
    assert!(ok(&membrane(&args, &[])).contains("valid"));
    let pin = dir.join("unused");
    let _ = pin;
    let mut with_pin = args.to_vec();
    with_pin.extend(["--pqc-pubkey", &pqc_pub]);
    assert!(ok(&membrane(&with_pin, &[])).contains("ML-DSA-65"));
    // A classical-only IAC fails when the PQC pubkey is demanded.
    let classical = dir.join("iac-classical.json");
    ok(&membrane(
        &[
            "iac",
            "issue",
            "--relay",
            "local://t",
            "--parent-cp-hash",
            &"0".repeat(64),
            "--model",
            "m",
            "--caller-pubkey",
            &caller,
            "--out",
            classical.to_str().unwrap(),
        ],
        &[("NOSTR_NSEC_FILE", &nsec)],
    ));
    let mut downgrade = vec![
        "iac",
        "verify",
        "--input",
        classical.to_str().unwrap(),
        "--pubkey",
        &pubkey,
    ];
    downgrade.extend(["--pqc-pubkey", &pqc_pub]);
    assert!(
        !membrane(&downgrade, &[]).status.success(),
        "downgrade must be refused"
    );
    // A different PQC key fails.
    let pqc2 = dir.join("pqc2.key");
    let out2 = ok(&membrane(
        &[
            "keygen",
            "pqc",
            "--scheme",
            "ml-dsa-65",
            "--out",
            pqc2.to_str().unwrap(),
        ],
        &[],
    ));
    let other_pub = out2.lines().last().unwrap().trim().to_string();
    let mut swapped = args.to_vec();
    swapped.extend(["--pqc-pubkey", &other_pub]);
    assert!(!membrane(&swapped, &[]).status.success());

    // Hybrid STH.
    let log = dir.join("log.jsonl");
    std::fs::write(&log, "{\"a\":1}\n{\"a\":2}\n").unwrap();
    let sth = ok(&membrane(
        &[
            "log",
            "sth",
            "--input",
            log.to_str().unwrap(),
            "--timestamp",
            "1000",
        ],
        &[("NOSTR_NSEC_FILE", &nsec), ("MEMBRANE_PQC_KEY_FILE", &pqc)],
    ));
    assert!(sth.contains("pqc_signature"));
    let sth_file = dir.join("sth.json");
    std::fs::write(&sth_file, &sth).unwrap();
    let r = ok(&membrane(
        &[
            "log",
            "sth-verify",
            "--input",
            sth_file.to_str().unwrap(),
            "--pubkey",
            &pubkey,
            "--pqc-pubkey",
            &pqc_pub,
        ],
        &[],
    ));
    assert!(r.contains("ML-DSA-65"));
    let _ = std::fs::remove_dir_all(&dir);
}
