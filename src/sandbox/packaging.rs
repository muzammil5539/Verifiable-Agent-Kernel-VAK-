//! Packaging a skill crate for the registry: a manifest, its module, and
//! (optionally) a publisher signature.
//!
//! Each WASM skill under `.github/skills/<crate>/` keeps a manifest template,
//! `skill.yaml.in`: every [`SkillManifest`] field except `wasm_path`,
//! `signed_by` and `signature`, which packaging sets. (The template isn't
//! named `*.yaml`, so the registry, which loads every `*.yaml` under its
//! directory, never mistakes it for a skill.)
//!
//! [`package_skill`] writes `<out>/<name>/skill.yaml` and
//! `<out>/<name>/<name>.wasm`, and signs the manifest when given a key. A
//! registry pointed at `<out>` (`security.skills_path`) then loads each skill,
//! verified against `security.trusted_skill_keys` (docs/adr/0005).
//! `examples/package_skills.rs` and `make skills` drive it.

use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;

use super::registry::{SignatureError, SkillManifest};
use super::signing::{module_digest, read_module, sign_skill};

/// What packaging can't do.
#[derive(Debug, thiserror::Error)]
pub enum PackageError {
    /// A file couldn't be read or written.
    #[error("{path}: {message}")]
    Io {
        /// The file.
        path: PathBuf,
        /// What went wrong.
        message: String,
    },

    /// The template isn't a manifest without its packaging fields.
    #[error("{path}: {message}")]
    Template {
        /// The template.
        path: PathBuf,
        /// What is wrong with it.
        message: String,
    },

    /// The module couldn't be read or the manifest signed.
    #[error(transparent)]
    Signature(#[from] SignatureError),
}

/// A packaged skill.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackagedSkill {
    /// The skill's name, which is also its tool name.
    pub name: String,
    /// Where its manifest was written.
    pub manifest: PathBuf,
    /// SHA-256 of its module.
    pub module_sha256: [u8; 32],
    /// The hex public key that signed it, if one did.
    pub signed_by: Option<String>,
}

/// Fields the template must not set: packaging sets them.
const PACKAGING_FIELDS: [&str; 3] = ["wasm_path", "signed_by", "signature"];

/// The file `module` is copied to, next to the manifest.
fn module_file(name: &str) -> String {
    format!("{name}.wasm")
}

/// Packages the skill `template` describes, with the module at `module`,
/// into `out_dir/<name>/`, signed with `key` if one is given.
///
/// # Errors
///
/// - [`PackageError::Template`] if the template doesn't parse, sets a field
///   packaging sets, fails [`SkillManifest::validate`], or has a name that
///   isn't a plain directory name (it becomes one).
/// - [`PackageError::Signature`] if the module can't be read.
/// - [`PackageError::Io`] if the output can't be written.
pub fn package_skill(
    template: &Path,
    module: &Path,
    out_dir: &Path,
    key: Option<&SigningKey>,
) -> Result<PackagedSkill, PackageError> {
    let bad = |message: String| PackageError::Template {
        path: template.to_path_buf(),
        message,
    };
    let io = |path: &Path, e: std::io::Error| PackageError::Io {
        path: path.to_path_buf(),
        message: e.to_string(),
    };

    let text = std::fs::read_to_string(template).map_err(|e| io(template, e))?;
    let mut fields: serde_json::Map<String, serde_json::Value> =
        serde_saphyr::from_str(&text).map_err(|e| bad(e.to_string()))?;
    for field in PACKAGING_FIELDS {
        if fields.contains_key(field) {
            return Err(bad(format!("sets `{field}`, which packaging sets")));
        }
    }
    let name = fields
        .get("name")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
        .to_string();
    if !is_plain_name(&name) {
        return Err(bad(format!(
            "name '{name}' must be letters, digits, '_' or '-': it names a directory"
        )));
    }
    fields.insert("wasm_path".into(), module_file(&name).into());
    let mut manifest: SkillManifest = serde_json::from_value(serde_json::Value::Object(fields))
        .map_err(|e| bad(e.to_string()))?;
    manifest.validate().map_err(|e| bad(e.to_string()))?;

    let bytes = read_module(module)?;
    if let Some(key) = key {
        sign_skill(&mut manifest, &bytes, key)?;
    }

    let dir = out_dir.join(&name);
    std::fs::create_dir_all(&dir).map_err(|e| io(&dir, e))?;
    let module_out = dir.join(module_file(&name));
    std::fs::write(&module_out, &bytes).map_err(|e| io(&module_out, e))?;
    let manifest_out = dir.join("skill.yaml");
    let yaml = serde_saphyr::to_string(&manifest).map_err(|e| bad(e.to_string()))?;
    std::fs::write(&manifest_out, yaml).map_err(|e| io(&manifest_out, e))?;

    Ok(PackagedSkill {
        name,
        manifest: manifest_out,
        module_sha256: module_digest(&bytes),
        signed_by: manifest.signed_by,
    })
}

/// Whether `name` is safe as a single directory name.
fn is_plain_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::registry::{SignatureConfig, SkillRegistry};
    use crate::sandbox::signing::SkillSignatureVerifier;

    const TEMPLATE: &str = "name: skill_echo\nversion: \"1.0.0\"\ndescription: Echoes\n\
                            input_schema: {type: object}\noutput_schema: {type: object}\n";
    const MODULE: &[u8] = b"(module)";

    fn setup(template: &str) -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let t = dir.path().join("skill.yaml.in");
        std::fs::write(&t, template).unwrap();
        let m = dir.path().join("echo.wat");
        std::fs::write(&m, MODULE).unwrap();
        (dir, t, m)
    }

    #[test]
    fn a_signed_package_loads_in_a_verifying_registry() {
        let (dir, template, module) = setup(TEMPLATE);
        let key = SigningKey::from_bytes(&[7u8; 32]);
        let out = dir.path().join("out");
        let packaged = package_skill(&template, &module, &out, Some(&key)).unwrap();
        assert_eq!(packaged.name, "skill_echo");
        assert_eq!(packaged.manifest, out.join("skill_echo/skill.yaml"));
        assert_eq!(packaged.module_sha256, module_digest(MODULE));
        let public = hex::encode(key.verifying_key().to_bytes());
        assert_eq!(packaged.signed_by.as_deref(), Some(public.as_str()));
        assert_eq!(
            std::fs::read(out.join("skill_echo/skill_echo.wasm")).unwrap(),
            MODULE
        );

        let verifier = SkillSignatureVerifier::try_new(SignatureConfig {
            trusted_keys: vec![public],
            ..SignatureConfig::default()
        })
        .unwrap();
        let mut registry = SkillRegistry::with_signature_verification(out.clone(), verifier);
        let ids = registry.load_all_skills().unwrap();
        assert_eq!(ids.len(), 1);

        // Another publisher's key isn't trusted.
        let other = SkillSignatureVerifier::try_new(SignatureConfig {
            trusted_keys: vec![hex::encode(
                SigningKey::from_bytes(&[8u8; 32])
                    .verifying_key()
                    .to_bytes(),
            )],
            ..SignatureConfig::default()
        })
        .unwrap();
        let mut registry = SkillRegistry::with_signature_verification(out, other);
        assert!(registry.load_skill(&packaged.manifest).is_err());
    }

    #[test]
    fn an_unsigned_package_has_no_signature() {
        let (dir, template, module) = setup(TEMPLATE);
        let packaged = package_skill(&template, &module, dir.path(), None).unwrap();
        assert_eq!(packaged.signed_by, None);
        let manifest = SkillManifest::from_file(&packaged.manifest).unwrap();
        assert!(manifest.signature.is_none());
    }

    #[test]
    fn templates_that_set_packaging_fields_or_bad_names_are_refused() {
        for extra in [
            "wasm_path: other.wasm\n",
            "signed_by: \"00\"\n",
            "signature: \"00\"\n",
        ] {
            let (dir, template, module) = setup(&format!("{TEMPLATE}{extra}"));
            let err = package_skill(&template, &module, dir.path(), None).unwrap_err();
            assert!(matches!(err, PackageError::Template { .. }), "{err}");
        }
        for name in ["../escape", "a/b", ""] {
            let (dir, template, module) = setup(
                &TEMPLATE
                    .replace("skill_echo", name)
                    .replace("name: \n", "name: \"\"\n"),
            );
            let err = package_skill(&template, &module, dir.path(), None).unwrap_err();
            assert!(
                matches!(err, PackageError::Template { .. }),
                "{name}: {err}"
            );
        }
    }

    #[test]
    fn a_missing_module_is_an_error() {
        let (dir, template, _) = setup(TEMPLATE);
        let err =
            package_skill(&template, &dir.path().join("nope.wasm"), dir.path(), None).unwrap_err();
        assert!(matches!(err, PackageError::Signature(_)), "{err}");
    }
}
