//! The skill marketplace end to end (docs/adr/0026): package and sign a
//! skill, publish it to a registry, serve the registry over HTTP, install it
//! with `MarketplaceClient`, and run it through `Kernel::execute`.

#![cfg(feature = "registry-server")]

use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use vak::kernel::types::{AgentId, SessionId, ToolRequest};
use vak::kernel::{Kernel, KernelConfig};
use vak::sandbox::marketplace::{
    MarketplaceClient, MarketplaceConfig, SkillDependency, SkillQuery,
};
use vak::sandbox::marketplace_registry::{PublishRequest, RegistryStore};
use vak::sandbox::marketplace_server::{serve, RegistryServerConfig};
use vak::sandbox::packaging::package_skill;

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

fn publisher_key() -> SigningKey {
    SigningKey::from_bytes(&[21u8; 32])
}

fn key_hex(key: &SigningKey) -> String {
    hex::encode(key.verifying_key().to_bytes())
}

struct Fixture {
    dir: tempfile::TempDir,
    store: RegistryStore,
    url: String,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

impl Fixture {
    /// A registry with publisher "acme", served on a free local port.
    async fn start() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = RegistryStore::init(dir.path().join("registry")).unwrap();
        store
            .add_publisher("acme", "ACME", &key_hex(&publisher_key()))
            .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v1", listener.local_addr().unwrap());
        let (stop, stopped) = tokio::sync::oneshot::channel();
        tokio::spawn(serve(
            listener,
            store.clone(),
            RegistryServerConfig::default(),
            async {
                let _ = stopped.await;
            },
        ));
        Self {
            dir,
            store,
            url,
            stop: Some(stop),
        }
    }

    /// Packages the echo module as `name` `version`, signed by `key`, the
    /// way `make skills` does.
    fn package(&self, name: &str, version: &str, key: &SigningKey) -> PathBuf {
        let work = self.dir.path().join(format!("work-{name}-{version}"));
        std::fs::create_dir_all(&work).unwrap();
        let template = work.join("skill.yaml.in");
        std::fs::write(
            &template,
            format!(
                "name: {name}\nversion: \"{version}\"\ndescription: Echoes its input\n\
                 input_schema: {{type: object}}\noutput_schema: {{type: object}}\n"
            ),
        )
        .unwrap();
        let module = work.join("echo.wat");
        std::fs::write(&module, ECHO_WAT).unwrap();
        package_skill(&template, &module, &work.join("out"), Some(key)).unwrap();
        work.join("out").join(name)
    }

    fn publish(&self, name: &str, version: &str, request: PublishRequest) {
        let package = self.package(name, version, &publisher_key());
        self.store.publish(package, &request).unwrap();
    }

    /// A client that trusts `keys`, installing under `<dir>/client/installed`.
    async fn client(&self, keys: Vec<String>) -> MarketplaceClient {
        let config = MarketplaceConfig {
            registry_url: self.url.clone(),
            cache_dir: self.installed().parent().unwrap().join("cache"),
            trusted_keys: keys,
            ..MarketplaceConfig::default()
        };
        MarketplaceClient::new(config).await.unwrap()
    }

    fn installed(&self) -> PathBuf {
        self.dir.path().join("client").join("installed")
    }
}

fn kernel_config(skills: &Path, tools: &[&str]) -> KernelConfig {
    let mut config = KernelConfig::default();
    config
        .security
        .allowed_tools
        .extend(tools.iter().map(|t| t.to_string()));
    config.security.skills_path = Some(skills.to_path_buf());
    config.security.trusted_skill_keys = vec![key_hex(&publisher_key())];
    config
}

#[tokio::test]
async fn a_published_skill_installs_from_the_registry_and_runs() {
    let fx = Fixture::start().await;
    fx.publish("echo", "1.0.0", PublishRequest::new("acme"));
    fx.publish(
        "echo",
        "1.1.0",
        PublishRequest {
            release_notes: Some("faster".into()),
            tags: vec!["demo".into()],
            ..PublishRequest::new("acme")
        },
    );

    let client = fx.client(vec![key_hex(&publisher_key())]).await;
    let found = client.search(&SkillQuery::new("demo")).await.unwrap();
    assert_eq!(found.total, 1);
    let skill = client.get_skill("echo").await.unwrap();
    assert_eq!(skill.version, "1.1.0");
    assert_eq!(skill.publisher.public_key, Some(key_hex(&publisher_key())));

    let installed = client.install("echo", &skill.version).await.unwrap();
    assert_eq!(installed.version, "1.1.0");
    assert!(installed.install_path.starts_with(fx.installed()));
    assert_eq!(fx.store.listing("echo").unwrap().unwrap().downloads, 1);

    let kernel = Kernel::new(kernel_config(&fx.installed(), &["echo"]))
        .await
        .unwrap();
    let response = kernel
        .execute(
            &AgentId::new(),
            &SessionId::new(),
            ToolRequest::new("echo", serde_json::json!({"hello": "registry"})),
        )
        .await
        .unwrap();
    assert!(response.success, "{response:?}");
    assert_eq!(
        response.result,
        Some(serde_json::json!({"hello": "registry"}))
    );
}

#[tokio::test]
async fn dependencies_install_with_the_skill() {
    let fx = Fixture::start().await;
    fx.publish("textlib", "1.2.0", PublishRequest::new("acme"));
    fx.publish("textlib", "1.4.0", PublishRequest::new("acme"));
    fx.store
        .set_yanked("textlib", "1.4.0", Some("broken"))
        .unwrap();
    fx.publish(
        "summarize",
        "1.0.0",
        PublishRequest {
            dependencies: vec![SkillDependency {
                name: "textlib".into(),
                version_req: "^1.1".into(),
                optional: false,
            }],
            ..PublishRequest::new("acme")
        },
    );

    let client = fx.client(vec![key_hex(&publisher_key())]).await;
    let installed = client.install("summarize", "1.0.0").await.unwrap();
    assert_eq!(installed.dependencies.len(), 1);
    assert_eq!(
        installed.dependencies[0].version, "1.2.0",
        "the yanked 1.4.0 is skipped"
    );
    assert!(fx.installed().join("textlib/textlib.wasm").is_file());
}

#[tokio::test]
async fn installs_refuse_what_the_registry_cannot_vouch_for() {
    let fx = Fixture::start().await;
    fx.publish("echo", "1.0.0", PublishRequest::new("acme"));
    fx.publish("echo", "1.0.1", PublishRequest::new("acme"));

    // A client that doesn't trust the publisher's key.
    let stranger = key_hex(&SigningKey::from_bytes(&[99u8; 32]));
    let wary = fx.client(vec![stranger]).await;
    assert!(wary.install("echo", "1.0.1").await.is_err());

    let client = fx.client(vec![key_hex(&publisher_key())]).await;

    // Yanked: refused by version too.
    fx.store
        .set_yanked("echo", "1.0.1", Some("leaks input"))
        .unwrap();
    let err = client.install("echo", "1.0.1").await.unwrap_err();
    assert!(err.to_string().contains("yanked"), "{err}");

    // The stored module changed after publishing (and before any client
    // fetched and cached it): the registry won't serve it, and nothing is
    // installed.
    let stored = fx.store.root().join("skills/echo/1.0.0/echo.wasm");
    std::fs::write(&stored, b"(module)").unwrap();
    assert!(client.install("echo", "1.0.0").await.is_err());
    assert!(!fx.installed().join("echo/echo.wasm").exists());
    assert_eq!(fx.store.check().unwrap().len(), 1);
}
