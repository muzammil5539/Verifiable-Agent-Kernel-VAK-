//! End-to-end tests of the `vak` binary: a call is allowed and receipted, a
//! call is refused, the log verifies, the receipt verifies against the right
//! key only, and a tampered log is caught.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::Value;

fn vak(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vak"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run vak")
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not JSON ({e}): {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

/// A config with a durable JSONL log, a fresh audit key and its public key.
fn setup(dir: &Path) -> String {
    let log = dir.join("audit.jsonl");
    fs::write(
        dir.join("vak.yaml"),
        format!("audit:\n  log_path: {:?}\n", log.display().to_string()),
    )
    .unwrap();
    let keygen = vak(dir, &["keygen", "key.hex"]);
    assert!(keygen.status.success(), "{keygen:?}");
    stdout(&keygen)
}

const ADD: &str = r#"{"operation":"add","operands":[2,3]}"#;

#[test]
fn keygen_writes_a_private_key_once() {
    let dir = tempfile::tempdir().unwrap();
    let public = setup(dir.path());
    assert_eq!(public.len(), 64);

    let again = vak(dir.path(), &["keygen", "key.hex"]);
    assert_eq!(again.status.code(), Some(1), "must not overwrite a key");

    let pubkey = vak(dir.path(), &["pubkey", "key.hex"]);
    assert_eq!(stdout(&pubkey), public);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(dir.path().join("key.hex"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn check_allows_a_listed_tool_and_refuses_another() {
    let dir = tempfile::tempdir().unwrap();
    let allowed = vak(dir.path(), &["check", "calculator", ADD]);
    assert_eq!(allowed.status.code(), Some(0));
    assert_eq!(json(&allowed)["allowed"], true);

    let refused = vak(dir.path(), &["check", "shell", r#"{"cmd":"ls"}"#]);
    assert_eq!(refused.status.code(), Some(3));
    assert_eq!(json(&refused)["allowed"], false);
}

#[test]
fn run_receipt_and_log_verify_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let public = setup(path);

    let run = vak(
        path,
        &[
            "run",
            "-c",
            "vak.yaml",
            "--key",
            "key.hex",
            "calculator",
            ADD,
        ],
    );
    assert_eq!(run.status.code(), Some(0), "{run:?}");
    let response = json(&run);
    assert_eq!(response["response"]["result"]["result"], 5.0);
    assert_eq!(response["audit_public_key"], public.as_str());
    fs::write(path.join("receipt.json"), &run.stdout).unwrap();

    let refused = vak(
        path,
        &[
            "run",
            "-c",
            "vak.yaml",
            "--key",
            "key.hex",
            "shell",
            r#"{"cmd":"ls"}"#,
        ],
    );
    assert_eq!(refused.status.code(), Some(3));
    assert_eq!(
        json(&refused)["refused"]["policy_id"],
        "security.allowed_tools"
    );

    let verify = vak(path, &["audit", "verify", "--log", "audit.jsonl"]);
    assert_eq!(verify.status.code(), Some(0), "{verify:?}");
    let summary = json(&verify);
    assert_eq!(summary["entries"], 3);
    assert_eq!(summary["allowed"], 1);
    assert_eq!(summary["refused"], 1);
    assert_eq!(summary["outcomes"], 1);

    let receipt = vak(
        path,
        &[
            "receipt",
            "verify",
            "receipt.json",
            "--log",
            "audit.jsonl",
            "--public-key",
            &public,
        ],
    );
    assert_eq!(receipt.status.code(), Some(0), "{receipt:?}");
    assert_eq!(json(&receipt)["verified"], true);
    assert_eq!(json(&receipt)["result_checked"], true);

    // A real receipt beside a result the call didn't return.
    let mut forged = response.clone();
    forged["response"]["result"]["result"] = 500.0.into();
    fs::write(path.join("forged.json"), forged.to_string()).unwrap();
    let forged = vak(
        path,
        &[
            "receipt",
            "verify",
            "forged.json",
            "--log",
            "audit.jsonl",
            "--public-key",
            &public,
        ],
    );
    assert_eq!(forged.status.code(), Some(5), "{forged:?}");

    // The same receipt read from stdin.
    let mut child = Command::new(env!("CARGO_BIN_EXE_vak"))
        .args([
            "receipt",
            "verify",
            "-",
            "--log",
            "audit.jsonl",
            "--public-key",
            &public,
        ])
        .current_dir(path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(&fs::read(path.join("receipt.json")).unwrap())
        .unwrap();
    assert!(child.wait_with_output().unwrap().status.success());

    // A head signed by another key is not trusted.
    let other = vak(path, &["keygen", "other.hex"]);
    let wrong = vak(
        path,
        &[
            "receipt",
            "verify",
            "receipt.json",
            "--log",
            "audit.jsonl",
            "--public-key",
            &stdout(&other),
        ],
    );
    assert_eq!(wrong.status.code(), Some(5));

    let head = vak(
        path,
        &["audit", "head", "--log", "audit.jsonl", "--key", "key.hex"],
    );
    assert_eq!(head.status.code(), Some(0));
    assert_eq!(json(&head)["head"]["size"], 3);
    assert_eq!(json(&head)["public_key"], public.as_str());
}

#[test]
fn a_tampered_log_fails_verification() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    setup(path);
    let run = vak(
        path,
        &[
            "run",
            "-c",
            "vak.yaml",
            "--key",
            "key.hex",
            "calculator",
            ADD,
        ],
    );
    assert!(run.status.success(), "{run:?}");

    let log = path.join("audit.jsonl");
    let text = fs::read_to_string(&log).unwrap();
    assert!(text.contains("\"calculator\""));
    fs::write(&log, text.replacen("\"calculator\"", "\"calculatoR\"", 1)).unwrap();

    let verify = vak(path, &["audit", "verify", "--log", "audit.jsonl"]);
    assert_eq!(verify.status.code(), Some(5), "{verify:?}");
}

#[test]
fn a_cut_off_log_fails_against_a_saved_head() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let public = setup(path);
    let run = |args: &str| {
        let output = vak(
            path,
            &[
                "run",
                "-c",
                "vak.yaml",
                "--key",
                "key.hex",
                "calculator",
                args,
            ],
        );
        assert!(output.status.success(), "{output:?}");
    };
    let verify = |extra: &[&str]| {
        let mut args = vec!["audit", "verify", "--log", "audit.jsonl"];
        args.extend_from_slice(extra);
        vak(path, &args)
    };
    let against_head = ["--head", "head.json", "--public-key", public.as_str()];

    run(ADD);
    let head = vak(
        path,
        &["audit", "head", "--log", "audit.jsonl", "--key", "key.hex"],
    );
    fs::write(path.join("head.json"), &head.stdout).unwrap();
    // Entries added since the head was saved are fine.
    run(ADD);
    let ok = verify(&against_head);
    assert_eq!(ok.status.code(), Some(0), "{ok:?}");
    assert_eq!(json(&ok)["covered_by_head"], 2);
    assert_eq!(json(&ok)["entries"], 4);

    // Drop everything but the first entry: what is left still chains.
    let log = path.join("audit.jsonl");
    let text = fs::read_to_string(&log).unwrap();
    let first: String = text.split_inclusive('\n').take(1).collect();
    fs::write(&log, first).unwrap();
    assert_eq!(verify(&[]).status.code(), Some(0));
    let cut = verify(&against_head);
    assert_eq!(cut.status.code(), Some(5), "{cut:?}");

    // An emptied log fails too.
    fs::write(&log, "").unwrap();
    assert_eq!(verify(&against_head).status.code(), Some(5));

    // The head has to be signed by the key you name, and both go together.
    let other = vak(path, &["keygen", "other.hex"]);
    let wrong = verify(&["--head", "head.json", "--public-key", &stdout(&other)]);
    assert_eq!(wrong.status.code(), Some(5), "{wrong:?}");
    assert_eq!(verify(&["--head", "head.json"]).status.code(), Some(2));
}

#[test]
fn a_missing_log_is_not_created() {
    let dir = tempfile::tempdir().unwrap();
    let verify = vak(dir.path(), &["audit", "verify", "--log", "nope.jsonl"]);
    assert_eq!(verify.status.code(), Some(1));
    assert!(!dir.path().join("nope.jsonl").exists());
}

#[test]
fn a_switch_with_an_unknown_value_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let run = |value: &str| {
        Command::new(env!("CARGO_BIN_EXE_vak"))
            .args(["run", "calculator", ADD])
            .env("VAK_POLICY__ENABLED", value)
            .current_dir(dir.path())
            .output()
            .unwrap()
    };
    assert_eq!(run("1").status.code(), Some(0));
    let wrong = run("enabled");
    assert_eq!(wrong.status.code(), Some(1), "{wrong:?}");
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("VAK_POLICY__ENABLED"));
}

#[test]
fn without_a_config_file_the_environment_applies() {
    let dir = tempfile::tempdir().unwrap();
    let run = Command::new(env!("CARGO_BIN_EXE_vak"))
        .args(["run", "calculator", ADD])
        .env("VAK_AUDIT__LOG_PATH", "env-audit.jsonl")
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(run.status.success(), "{run:?}");
    let verify = vak(dir.path(), &["audit", "verify", "--log", "env-audit.jsonl"]);
    assert_eq!(json(&verify)["entries"], 2);
}

#[test]
fn a_call_refused_before_policy_exits_as_a_refusal() {
    for (config, policy_id) in [
        (
            "security:\n  require_registered_agents: true\n",
            "security.require_registered_agents",
        ),
        ("security:\n  max_requests_per_minute: 0\n", "kernel.budget"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("vak.yaml"), config).unwrap();
        let run = vak(dir.path(), &["run", "-c", "vak.yaml", "calculator", ADD]);
        assert_eq!(run.status.code(), Some(3), "{config}: {run:?}");
        assert_eq!(json(&run)["refused"]["policy_id"], policy_id, "{config}");
    }
}
