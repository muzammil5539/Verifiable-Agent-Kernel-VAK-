//! `vak registry` and `vak skill`: keep a skill registry, serve it, and
//! package, find and install skills from one (docs/adr/0026).

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand};
use serde_json::json;

use vak::sandbox::marketplace::{
    MarketplaceClient, MarketplaceConfig, MarketplaceError, SkillCategory, SkillDependency,
    SkillLicense, SkillQuery,
};
use vak::sandbox::marketplace_registry::{PublishRequest, RegistryStore};
use vak::sandbox::marketplace_server::{serve, RegistryServerConfig};
use vak::sandbox::packaging::package_skill;

use crate::{load_config, print_json, read_secret, Failure, Outcome, EXIT_VERIFY_FAILED};

#[derive(Subcommand)]
pub(crate) enum RegistryCommand {
    /// Make a new, empty registry in DIR (or check that DIR is one).
    Init {
        /// The registry directory.
        dir: PathBuf,
    },
    /// Let a publisher publish skills signed with PUBLIC_KEY.
    AddPublisher {
        #[command(flatten)]
        registry: RegistryDir,
        /// The id skills are published under.
        id: String,
        /// Its Ed25519 public key, hex (from `vak keygen` or `vak pubkey`).
        public_key: String,
        /// A display name. Defaults to the id.
        #[arg(long)]
        name: Option<String>,
    },
    /// Publish a signed package (from `vak skill package` or `make skills`).
    Publish(PublishArgs),
    /// Yank a version: installs and dependency ranges stop taking it.
    Yank {
        #[command(flatten)]
        registry: RegistryDir,
        /// The skill.
        name: String,
        /// The version.
        version: String,
        /// Why, shown to anyone who asks for it.
        #[arg(long)]
        reason: String,
    },
    /// Undo a yank.
    Unyank {
        #[command(flatten)]
        registry: RegistryDir,
        /// The skill.
        name: String,
        /// The version.
        version: String,
    },
    /// Check every stored version against its hash and signature.
    Check {
        #[command(flatten)]
        registry: RegistryDir,
    },
    /// Serve the registry over HTTP until interrupted.
    Serve {
        #[command(flatten)]
        registry: RegistryDir,
        /// Where to listen. Serve beyond this machine only behind a TLS proxy.
        #[arg(long, default_value = "127.0.0.1:7878")]
        listen: SocketAddr,
    },
}

#[derive(Args)]
pub(crate) struct RegistryDir {
    /// The registry directory (from `vak registry init`).
    #[arg(long = "registry")]
    dir: PathBuf,
}

#[derive(Args)]
pub(crate) struct PublishArgs {
    #[command(flatten)]
    registry: RegistryDir,
    /// The package directory: skill.yaml and NAME.wasm.
    package: PathBuf,
    /// The publisher. The package must be signed with its key.
    #[arg(long)]
    publisher: String,
    /// A search tag. Repeat for more.
    #[arg(long = "tag")]
    tags: Vec<String>,
    /// A category: math, text, data, filesystem, network, database,
    /// security, utility, ai, or your own. Repeat for more.
    #[arg(long = "category")]
    categories: Vec<String>,
    /// License: MIT, Apache-2.0, BSD-3-Clause, GPL-3.0, Proprietary, or
    /// another name.
    #[arg(long)]
    license: Option<String>,
    /// Release notes for this version.
    #[arg(long)]
    notes: Option<String>,
    /// A skill this version needs, as NAME@REQUIREMENT (Cargo syntax, such
    /// as textlib@^1.2). Repeat for more.
    #[arg(long = "depends")]
    dependencies: Vec<String>,
    /// Homepage URL.
    #[arg(long)]
    homepage: Option<String>,
    /// Source repository URL.
    #[arg(long)]
    repository: Option<String>,
}

#[derive(Subcommand)]
pub(crate) enum SkillCommand {
    /// Package a skill: write OUT/NAME/skill.yaml and NAME.wasm, signed with
    /// --key, ready to publish.
    Package {
        /// The manifest template (skill.yaml without wasm_path or signature).
        template: PathBuf,
        /// The compiled module.
        module: PathBuf,
        /// Where to write the package.
        #[arg(long, default_value = "target/skills")]
        out: PathBuf,
        /// The publisher's secret key (from `vak keygen`).
        #[arg(long)]
        key: PathBuf,
    },
    /// Search a registry.
    Search {
        #[command(flatten)]
        remote: RemoteArgs,
        /// Words to look for in names, descriptions and tags.
        #[arg(default_value = "")]
        query: String,
    },
    /// Install a skill and its dependencies, verifying each against a key
    /// you trust.
    Install {
        #[command(flatten)]
        remote: RemoteArgs,
        /// The skill.
        name: String,
        /// The version. Defaults to the latest the registry offers.
        version: Option<String>,
        /// A publisher public key to accept, hex. Repeat for more.
        #[arg(long = "trusted-key")]
        trusted_keys: Vec<String>,
        /// A kernel configuration whose `security.trusted_skill_keys` to
        /// accept too.
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Install into DIR/installed (point `security.skills_path` there);
        /// downloads are cached in DIR/cache.
        #[arg(long, default_value = ".vak")]
        dir: PathBuf,
    },
}

#[derive(Args)]
pub(crate) struct RemoteArgs {
    /// The registry's address, such as http://127.0.0.1:7878.
    #[arg(long = "registry-url")]
    url: String,
}

fn store_failure(e: impl std::fmt::Display) -> Failure {
    Failure::error(e.to_string())
}

fn open(dir: &RegistryDir) -> Result<RegistryStore, Failure> {
    RegistryStore::open(&dir.dir).map_err(store_failure)
}

fn category(name: &str) -> SkillCategory {
    match name.to_ascii_lowercase().as_str() {
        "math" => SkillCategory::Math,
        "text" => SkillCategory::Text,
        "data" => SkillCategory::Data,
        "filesystem" => SkillCategory::FileSystem,
        "network" => SkillCategory::Network,
        "database" => SkillCategory::Database,
        "security" => SkillCategory::Security,
        "utility" => SkillCategory::Utility,
        "ai" => SkillCategory::Ai,
        _ => SkillCategory::Custom(name.to_string()),
    }
}

fn license(name: &str) -> SkillLicense {
    match name.to_ascii_lowercase().as_str() {
        "mit" => SkillLicense::Mit,
        "apache-2.0" | "apache2" => SkillLicense::Apache2,
        "bsd-3-clause" | "bsd3" => SkillLicense::Bsd3,
        "gpl-3.0" | "gpl3" => SkillLicense::Gpl3,
        "proprietary" => SkillLicense::Proprietary,
        _ => SkillLicense::Other(name.to_string()),
    }
}

fn dependency(spec: &str) -> Result<SkillDependency, Failure> {
    let (name, req) = spec.split_once('@').ok_or_else(|| {
        Failure::error(format!(
            "--depends {spec}: write NAME@REQUIREMENT, such as textlib@^1.2"
        ))
    })?;
    Ok(SkillDependency {
        name: name.to_string(),
        version_req: req.to_string(),
        optional: false,
    })
}

pub(crate) async fn registry(command: RegistryCommand) -> Outcome {
    match command {
        RegistryCommand::Init { dir } => {
            let store = RegistryStore::init(&dir).map_err(store_failure)?;
            print_json(&json!({ "registry": store.root() }))?;
            Ok(0)
        }
        RegistryCommand::AddPublisher {
            registry,
            id,
            public_key,
            name,
        } => {
            let publisher = open(&registry)?
                .add_publisher(&id, name.as_deref().unwrap_or(&id), &public_key)
                .map_err(store_failure)?;
            print_json(&json!({ "publisher": publisher }))?;
            Ok(0)
        }
        RegistryCommand::Publish(args) => publish(args),
        RegistryCommand::Yank {
            registry,
            name,
            version,
            reason,
        } => {
            open(&registry)?
                .set_yanked(&name, &version, Some(&reason))
                .map_err(store_failure)?;
            print_json(&json!({ "name": name, "version": version, "yanked": true }))?;
            Ok(0)
        }
        RegistryCommand::Unyank {
            registry,
            name,
            version,
        } => {
            open(&registry)?
                .set_yanked(&name, &version, None)
                .map_err(store_failure)?;
            print_json(&json!({ "name": name, "version": version, "yanked": false }))?;
            Ok(0)
        }
        RegistryCommand::Check { registry } => {
            let problems = open(&registry)?.check().map_err(store_failure)?;
            let list: Vec<_> = problems
                .iter()
                .map(|p| json!({ "name": p.name, "version": p.version, "problem": p.problem }))
                .collect();
            print_json(&json!({ "ok": list.is_empty(), "problems": list }))?;
            Ok(if problems.is_empty() {
                0
            } else {
                EXIT_VERIFY_FAILED
            })
        }
        RegistryCommand::Serve { registry, listen } => {
            let store = open(&registry)?;
            let listener = tokio::net::TcpListener::bind(listen)
                .await
                .map_err(|e| Failure::error(format!("{listen}: {e}")))?;
            let address = listener
                .local_addr()
                .map_err(|e| Failure::error(e.to_string()))?;
            eprintln!(
                "serving {} at http://{address} (Ctrl-C stops)",
                store.root().display()
            );
            serve(listener, store, RegistryServerConfig::default(), async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await
            .map_err(|e| Failure::error(e.to_string()))?;
            Ok(0)
        }
    }
}

fn publish(args: PublishArgs) -> Outcome {
    let store = open(&args.registry)?;
    let request = PublishRequest {
        publisher: args.publisher,
        categories: args.categories.iter().map(|c| category(c)).collect(),
        tags: args.tags,
        license: args.license.as_deref().map(license),
        release_notes: args.notes,
        dependencies: args
            .dependencies
            .iter()
            .map(|d| dependency(d))
            .collect::<Result<_, _>>()?,
        homepage: args.homepage,
        repository: args.repository,
    };
    let published = store
        .publish(&args.package, &request)
        .map_err(store_failure)?;
    print_json(&json!({ "published": published }))?;
    Ok(0)
}

pub(crate) async fn skill(command: SkillCommand) -> Outcome {
    match command {
        SkillCommand::Package {
            template,
            module,
            out,
            key,
        } => {
            let key = read_secret(&key)?;
            let packaged = package_skill(&template, &module, &out, Some(&key))
                .map_err(|e| Failure::error(e.to_string()))?;
            print_json(&json!({
                "name": packaged.name,
                "package": packaged.manifest.parent().unwrap_or(&out),
                "module_sha256": hex::encode(packaged.module_sha256),
                "signed_by": packaged.signed_by,
            }))?;
            Ok(0)
        }
        SkillCommand::Search { remote, query } => {
            let client = client(&remote, Vec::new(), &PathBuf::from(".vak"), false).await?;
            let results = client
                .search(&SkillQuery::new(query))
                .await
                .map_err(|e| Failure::error(e.to_string()))?;
            let skills: Vec<_> = results
                .skills
                .iter()
                .map(|s| {
                    json!({
                        "name": s.name,
                        "version": s.version,
                        "description": s.description,
                        "publisher": s.publisher.id,
                        "public_key": s.publisher.public_key,
                        "permissions": s.required_permissions,
                        "downloads": s.downloads,
                    })
                })
                .collect();
            print_json(&json!({ "total": results.total, "skills": skills }))?;
            Ok(0)
        }
        SkillCommand::Install {
            remote,
            name,
            version,
            mut trusted_keys,
            config,
            dir,
        } => {
            if let Some(config) = config {
                trusted_keys.extend(load_config(Some(&config))?.security.trusted_skill_keys);
            }
            if trusted_keys.is_empty() {
                return Err(Failure::error(
                    "name a publisher key to trust with --trusted-key, or a --config with security.trusted_skill_keys",
                ));
            }
            let client = client(&remote, trusted_keys, &dir, true).await?;
            let version = match version {
                Some(version) => version,
                None => {
                    client
                        .get_skill(&name)
                        .await
                        .map_err(|e| Failure::error(e.to_string()))?
                        .version
                }
            };
            let installed = client
                .install(&name, &version)
                .await
                .map_err(install_failure)?;
            print_json(&json!({
                "installed": installed,
                "skills_path": dir.join("installed"),
            }))?;
            Ok(0)
        }
    }
}

/// A refusal over signatures, hashes or publishers is a failed
/// verification (exit 5); anything else is an error.
fn install_failure(e: MarketplaceError) -> Failure {
    match e {
        MarketplaceError::InvalidSignature { .. }
        | MarketplaceError::SignatureUnverifiable { .. }
        | MarketplaceError::HashMismatch { .. }
        | MarketplaceError::UntrustedPublisher(_) => Failure::verify(e.to_string()),
        _ => Failure::error(e.to_string()),
    }
}

async fn client(
    remote: &RemoteArgs,
    trusted_keys: Vec<String>,
    dir: &Path,
    cache: bool,
) -> Result<MarketplaceClient, Failure> {
    let config = MarketplaceConfig {
        registry_url: remote.url.trim_end_matches('/').to_string(),
        cache_dir: dir.join("cache"),
        enable_cache: cache,
        trusted_keys,
        ..MarketplaceConfig::default()
    };
    MarketplaceClient::new(config)
        .await
        .map_err(|e| Failure::error(e.to_string()))
}
