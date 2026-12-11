//! Package the WASM skill crates for the registry.
//!
//! ```text
//! cargo run --example package_skills -- [--key <secret-key-file>] \
//!     [--skills <dir>] [--modules <dir>] <out-dir>
//! ```
//!
//! For every `<skills>/<crate>/skill.yaml.in` (default `.github/skills`), it
//! takes the built module `<modules>/<crate>.wasm` (default
//! `target/wasm32-unknown-unknown/release`, with `-` in the crate name read
//! as `_`) and writes `<out-dir>/<name>/skill.yaml` and `<name>.wasm`. With
//! `--key` (a hex Ed25519 secret key, as `sign_skill keygen` writes) each
//! manifest is signed, and the public key to put in
//! `security.trusted_skill_keys` is printed. Then set `security.skills_path`
//! to `<out-dir>`. `make skills` builds the crates and runs this.
//! See `docs/adr/0005`.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ed25519_dalek::SigningKey;
use vak::sandbox::packaging::package_skill;

struct Args {
    key: Option<PathBuf>,
    skills: PathBuf,
    modules: PathBuf,
    out: PathBuf,
}

const USAGE: &str = "usage: package_skills [--key <secret-key-file>] [--skills <dir>] \
                     [--modules <dir>] <out-dir>";

fn parse(args: &[String]) -> Result<Args, String> {
    let mut key = None;
    let mut skills = PathBuf::from(".github/skills");
    let mut modules = PathBuf::from("target/wasm32-unknown-unknown/release");
    let mut out = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = || {
            it.next()
                .map(PathBuf::from)
                .ok_or_else(|| USAGE.to_string())
        };
        match arg.as_str() {
            "--key" => key = Some(value()?),
            "--skills" => skills = value()?,
            "--modules" => modules = value()?,
            other if out.is_none() && !other.starts_with("--") => out = Some(PathBuf::from(other)),
            _ => return Err(USAGE.to_string()),
        }
    }
    Ok(Args {
        key,
        skills,
        modules,
        out: out.ok_or_else(|| USAGE.to_string())?,
    })
}

fn read_key(path: &Path) -> Result<SigningKey, String> {
    let secret = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let bytes: [u8; 32] = hex::decode(secret.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| format!("{} is not a hex Ed25519 secret key", path.display()))?;
    Ok(SigningKey::from_bytes(&bytes))
}

fn run(args: &Args) -> Result<(), String> {
    let key = args.key.as_deref().map(read_key).transpose()?;
    let mut crates: Vec<PathBuf> = std::fs::read_dir(&args.skills)
        .map_err(|e| format!("{}: {e}", args.skills.display()))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|dir| dir.join("skill.yaml.in").is_file())
        .collect();
    crates.sort();
    if crates.is_empty() {
        return Err(format!("no skill.yaml.in under {}", args.skills.display()));
    }
    for dir in crates {
        let crate_name = dir
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("{}: not a crate directory", dir.display()))?;
        let module = args
            .modules
            .join(format!("{}.wasm", crate_name.replace('-', "_")));
        let packaged = package_skill(&dir.join("skill.yaml.in"), &module, &args.out, key.as_ref())
            .map_err(|e| e.to_string())?;
        println!(
            "{} -> {} (module sha256 {}{})",
            packaged.name,
            packaged.manifest.display(),
            hex::encode(packaged.module_sha256),
            if packaged.signed_by.is_some() {
                ", signed"
            } else {
                ", unsigned"
            }
        );
    }
    match key {
        Some(key) => println!(
            "trusted key (add to security.trusted_skill_keys): {}",
            hex::encode(key.verifying_key().to_bytes())
        ),
        None => println!(
            "unsigned: the kernel refuses these unless security.allow_unsigned_skills is set"
        ),
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match parse(&args).and_then(|args| run(&args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("{message}");
            ExitCode::FAILURE
        }
    }
}
