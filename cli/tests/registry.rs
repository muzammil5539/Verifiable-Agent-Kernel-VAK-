//! `vak registry` and `vak skill` end to end: package and sign a skill,
//! publish it, serve the registry, install the skill and run it with
//! `vak run`.

#![cfg(feature = "registry")]
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};

use serde_json::Value;

/// Echoes its input (the kernel's skill ABI).
const ECHO_WAT: &str = r#"
(module
  (memory (export "memory") 1)
  (global $next (mut i32) (i32.const 1024))
  (func (export "alloc") (param $len i32) (result i32)
    (local $p i32)
    (local.set $p (global.get $next))
    (global.set $next (i32.add (global.get $next) (local.get $len)))
    (local.get $p))
  (func (export "execute") (param $ptr i32) (param $len i32) (result i32)
    (i32.store (i32.const 0) (local.get $len))
    (memory.copy (i32.const 4) (local.get $ptr) (local.get $len))
    (i32.const 0)))
"#;

fn vak(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vak"))
        .args(args)
        .current_dir(dir)
        .output()
        .expect("run vak")
}

fn ok_json(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "exit {:?}\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

/// Stops the server when the test ends, pass or fail.
struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts `vak registry serve` on a free port and returns its URL.
fn serve(dir: &Path) -> (Server, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_vak"))
        .args([
            "registry",
            "serve",
            "--registry",
            "registry",
            "--listen",
            "127.0.0.1:0",
        ])
        .current_dir(dir)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start vak registry serve");
    let stderr = child.stderr.take().unwrap();
    let server = Server(child);
    let mut line = String::new();
    BufReader::new(stderr).read_line(&mut line).unwrap();
    let url = line
        .split_whitespace()
        .find(|w| w.starts_with("http://"))
        .unwrap_or_else(|| panic!("no address in {line:?}"))
        .to_string();
    (server, url)
}

#[test]
fn package_publish_serve_install_and_run() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    let keygen = vak(path, &["keygen", "publisher.hex"]);
    assert!(keygen.status.success());
    let public = String::from_utf8_lossy(&keygen.stdout).trim().to_string();

    fs::write(
        path.join("skill.yaml.in"),
        "name: echo\nversion: \"1.0.0\"\ndescription: Echoes its input\n\
         input_schema: {type: object}\noutput_schema: {type: object}\n",
    )
    .unwrap();
    fs::write(path.join("echo.wat"), ECHO_WAT).unwrap();
    let packaged = ok_json(&vak(
        path,
        &[
            "skill",
            "package",
            "skill.yaml.in",
            "echo.wat",
            "--out",
            "out",
            "--key",
            "publisher.hex",
        ],
    ));
    assert_eq!(packaged["signed_by"], public.as_str());

    ok_json(&vak(path, &["registry", "init", "registry"]));
    ok_json(&vak(
        path,
        &[
            "registry",
            "add-publisher",
            "--registry",
            "registry",
            "acme",
            &public,
        ],
    ));
    // Not signed by the publisher it claims: refused.
    let other = vak(path, &["keygen", "other.hex"]);
    let other_key = String::from_utf8_lossy(&other.stdout).trim().to_string();
    ok_json(&vak(
        path,
        &[
            "registry",
            "add-publisher",
            "--registry",
            "registry",
            "other",
            &other_key,
        ],
    ));
    let wrong = vak(
        path,
        &[
            "registry",
            "publish",
            "--registry",
            "registry",
            "--publisher",
            "other",
            "out/echo",
        ],
    );
    assert_eq!(wrong.status.code(), Some(1), "{wrong:?}");

    let published = ok_json(&vak(
        path,
        &[
            "registry",
            "publish",
            "--registry",
            "registry",
            "--publisher",
            "acme",
            "--tag",
            "demo",
            "--license",
            "Apache-2.0",
            "out/echo",
        ],
    ));
    assert_eq!(published["published"]["version"], "1.0.0");
    let again = vak(
        path,
        &[
            "registry",
            "publish",
            "--registry",
            "registry",
            "--publisher",
            "acme",
            "out/echo",
        ],
    );
    assert_eq!(again.status.code(), Some(1), "versions can't be replaced");

    let (_server, url) = serve(path);
    let found = ok_json(&vak(
        path,
        &["skill", "search", "--registry-url", &url, "demo"],
    ));
    assert_eq!(found["total"], 1);
    assert_eq!(found["skills"][0]["public_key"], public.as_str());

    // Without a key to trust, nothing installs.
    let untrusted = vak(path, &["skill", "install", "--registry-url", &url, "echo"]);
    assert_eq!(untrusted.status.code(), Some(1));
    let wrong_key = vak(
        path,
        &[
            "skill",
            "install",
            "--registry-url",
            &url,
            "echo",
            "--trusted-key",
            &other_key,
        ],
    );
    assert_eq!(wrong_key.status.code(), Some(5), "{wrong_key:?}");

    let installed = ok_json(&vak(
        path,
        &[
            "skill",
            "install",
            "--registry-url",
            &url,
            "echo",
            "--trusted-key",
            &public,
        ],
    ));
    assert_eq!(installed["installed"]["version"], "1.0.0");

    fs::write(
        path.join("vak.yaml"),
        format!(
            "security:\n  allowed_tools: [echo]\n  skills_path: .vak/installed\n  trusted_skill_keys: [\"{public}\"]\n"
        ),
    )
    .unwrap();
    let run = ok_json(&vak(
        path,
        &["run", "-c", "vak.yaml", "echo", r#"{"hi":"there"}"#],
    ));
    assert_eq!(run["response"]["result"]["hi"], "there");

    let check = ok_json(&vak(path, &["registry", "check", "--registry", "registry"]));
    assert_eq!(check["ok"], true);
    fs::write(
        path.join("registry/skills/echo/1.0.0/echo.wasm"),
        "(module)",
    )
    .unwrap();
    let tampered = vak(path, &["registry", "check", "--registry", "registry"]);
    assert_eq!(tampered.status.code(), Some(5));

    ok_json(&vak(
        path,
        &[
            "registry",
            "yank",
            "--registry",
            "registry",
            "echo",
            "1.0.0",
            "--reason",
            "test",
        ],
    ));
    ok_json(&vak(
        path,
        &[
            "registry",
            "unyank",
            "--registry",
            "registry",
            "echo",
            "1.0.0",
        ],
    ));
}
