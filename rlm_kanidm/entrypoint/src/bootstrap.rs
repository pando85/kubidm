use anyhow::{anyhow, bail, Context, Result};
use rlm_kanidm_shared::config::KubidmRadiusConfig;
use std::{
    ffi::OsString,
    fs,
    io::{Read, Write},
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
};

const CONTAINER_CONFIG_FILE_PATH: &str = "/data/radius.toml";
/// Search order after the explicit/container path, compatible with the upstream
/// Kanidm python RADIUS image (`kanidm.radius.CONFIG_PATHS`).
const USER_CONFIG_FILE_PATH: &str = ".config/radius.toml";
const SYSTEM_CONFIG_FILE_PATHS: [&str; 3] = [
    "/etc/kubidm/radius.toml",
    // Upstream Kanidm locations.
    "/etc/kanidm/radius.toml",
    "/data/kanidm",
];
/// Exported to FreeRADIUS so that the rlm_kanidm module (`mods-available/kanidm_rust`)
/// reads the same configuration file that was resolved here.
const MODULE_CONFIG_ENV: &str = "KUBIDM_RLM_CONFIG";

const CLIENTS_CONF_PATH_DEST: &str = "/etc/raddb/clients.conf";
const CA_DIR_PATH: &str = "/etc/raddb/certs";
const CERT_CA_DEST_PATH: &str = "/etc/raddb/certs/ca.pem";
const CERT_SERVER_DEST_PATH: &str = "/etc/raddb/certs/server.pem";
const FREERADIUS_EXEC: &str = "/usr/sbin/radiusd";
const FREERADIUS_TLS_CACHE_PATH: &str = "/dev/shm/tlscache";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapLayout {
    pub clients_conf_dest: PathBuf,
    pub ca_dir_dest: PathBuf,
    pub cert_ca_dest: PathBuf,
    pub cert_server_dest: PathBuf,
}

impl Default for BootstrapLayout {
    fn default() -> Self {
        Self {
            clients_conf_dest: PathBuf::from(CLIENTS_CONF_PATH_DEST),
            ca_dir_dest: PathBuf::from(CA_DIR_PATH),
            cert_ca_dest: PathBuf::from(CERT_CA_DEST_PATH),
            cert_server_dest: PathBuf::from(CERT_SERVER_DEST_PATH),
        }
    }
}

pub fn load_radius_config(config_path: &Path) -> Result<KubidmRadiusConfig> {
    let config_text = fs::read_to_string(config_path).with_context(|| {
        format!(
            "failed to read configuration file {}",
            config_path.display()
        )
    })?;
    toml::from_str(&config_text).with_context(|| {
        format!(
            "failed to parse configuration file {}",
            config_path.display()
        )
    })
}

pub fn write_clients_conf<O: Write>(
    config: &KubidmRadiusConfig,
    output: &mut O,
) -> std::io::Result<()> {
    let mut rendered = String::new();

    for client in &config.radius_clients {
        rendered.push_str(&format!("client {} {{\n", client.name));
        rendered.push_str(&format!("    ipaddr = {}\n", client.ipaddr));
        rendered.push_str(&format!("    secret = {}\n", client.secret));
        rendered.push_str("    require_message_authenticator = yes\n");
        rendered.push_str("    proto = *\n");
        rendered.push_str("}\n");
    }

    output.write_all(rendered.as_bytes())
}

pub fn prepare_certs(config: &KubidmRadiusConfig, layout: &BootstrapLayout) -> Result<()> {
    fs::create_dir_all(&layout.ca_dir_dest).with_context(|| {
        format!(
            "failed to create certificate directory {}",
            layout.ca_dir_dest.display()
        )
    })?;

    if let Some(radius_ca_path) = &config.radius_ca_path {
        let ca_source = resolve_existing_file(radius_ca_path, "radius CA file")?;
        fs::copy(&ca_source, &layout.cert_ca_dest)?;
    }

    if let Some(radius_ca_dir) = &config.radius_ca_dir {
        let ca_dir_source = resolve_existing_dir(radius_ca_dir, "radius CA directory")?;
        copy_dir(&ca_dir_source, &layout.ca_dir_dest)?;
        // Only the CA dir needs rehash
        rehash_certificates(layout.ca_dir_dest.as_ref())?;
    }

    let cert_source = resolve_existing_file(&config.radius_cert_path, "server certificate")?;
    let key_source = resolve_existing_file(&config.radius_key_path, "server key")?;

    let mut cert_source_file = fs::File::open(&cert_source).with_context(|| {
        format!(
            "failed to read server certificate {}",
            cert_source.display()
        )
    })?;

    let mut key_source_file = fs::File::open(&key_source)
        .with_context(|| format!("failed to read server key {}", key_source.display()))?;

    let mut bundle_dest = fs::File::create(&layout.cert_server_dest).with_context(|| {
        format!(
            "failed to open server key bundle {}",
            layout.cert_server_dest.display()
        )
    })?;

    write_server_pem(
        &mut cert_source_file,
        &mut key_source_file,
        &mut bundle_dest,
    )
}

fn resolve_existing_file(path: &str, label: &str) -> Result<PathBuf> {
    let resolved = PathBuf::from(path);
    if !resolved.is_file() {
        bail!("failed to find {label} ({})", resolved.display());
    }
    Ok(resolved)
}

fn resolve_existing_dir(path: &str, label: &str) -> Result<PathBuf> {
    let resolved = PathBuf::from(path);
    if !resolved.is_dir() {
        bail!("failed to find {label} ({})", resolved.display());
    }
    Ok(resolved)
}

fn copy_dir(source: &Path, destination: &Path) -> Result<()> {
    fs::create_dir_all(destination).with_context(|| {
        format!(
            "failed to create destination directory {}",
            destination.display()
        )
    })?;

    for entry in fs::read_dir(source)
        .with_context(|| format!("failed to read directory {}", source.display()))?
    {
        let entry =
            entry.with_context(|| format!("failed to iterate directory {}", source.display()))?;
        let source_path = entry.path();
        let destination_path = destination.join(entry.file_name());
        let file_type = entry.file_type().with_context(|| {
            format!(
                "failed to determine file type for {}",
                source_path.display()
            )
        })?;

        // Anything else will fail, it can't be valid in a container
        if file_type.is_file() {
            fs::copy(&source_path, &destination_path)?;
        }
    }

    Ok(())
}

fn rehash_certificates(certs_dir: &Path) -> Result<()> {
    let status = Command::new("openssl")
        .arg("rehash")
        .arg(certs_dir)
        .status()
        .with_context(|| format!("failed to execute openssl rehash {}", certs_dir.display()))?;

    if !status.success() {
        bail!("openssl rehash failed for {}", certs_dir.display());
    }

    Ok(())
}

fn write_server_pem<I: Read, O: Write>(
    cert_source: &mut I,
    key_source: &mut I,
    server_pem: &mut O,
) -> Result<()> {
    let mut buf = String::new();
    cert_source.read_to_string(&mut buf)?;

    if !buf.ends_with('\n') {
        buf.push('\n');
    }

    key_source.read_to_string(&mut buf)?;

    server_pem.write_all(buf.as_bytes())?;

    Ok(())
}

/// Candidate configuration files, in priority order: the explicit path (from
/// `--config` / `KUBIDM_RLM_CONFIG` / legacy `KANIDM_RLM_CONFIG`) or
/// `/data/radius.toml`, then `~/.config/radius.toml`, `/etc/kubidm/radius.toml`
/// and the upstream Kanidm locations `/etc/kanidm/radius.toml` and `/data/kanidm`.
pub fn config_path_candidates(config_override: Option<&Path>, home: Option<&Path>) -> Vec<PathBuf> {
    let mut candidates = vec![config_override
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from(CONTAINER_CONFIG_FILE_PATH))];
    if let Some(home) = home {
        candidates.push(home.join(USER_CONFIG_FILE_PATH));
    }
    candidates.extend(SYSTEM_CONFIG_FILE_PATHS.iter().map(PathBuf::from));
    candidates
}

/// Returns the first existing candidate, like the upstream Kanidm RADIUS image.
pub fn resolve_config_path<F>(
    config_override: Option<&Path>,
    home: Option<&Path>,
    is_file: F,
) -> Result<PathBuf>
where
    F: Fn(&Path) -> bool,
{
    let candidates = config_path_candidates(config_override, home);
    candidates
        .iter()
        .find(|candidate| is_file(candidate))
        .cloned()
        .ok_or_else(|| anyhow!("failed to find configuration file in {candidates:?}"))
}

fn exec_radiusd(debug: bool, config_path: &Path) -> Result<()> {
    let args = if debug {
        vec![OsString::from("-X")]
    } else {
        vec![
            OsString::from("-f"),
            OsString::from("-l"),
            OsString::from("stdout"),
        ]
    };

    // NOTE: Command.exec() *does not* return if it succeeds. This
    // is why there is no good path - only an error one.
    let err = Command::new(FREERADIUS_EXEC)
        .args(&args)
        .env(MODULE_CONFIG_ENV, config_path)
        .exec();

    Err(anyhow!("failed to exec {FREERADIUS_EXEC}: {err}",))
}

pub fn run(config_override: Option<&Path>, debug: bool) -> Result<()> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let config_path = resolve_config_path(config_override, home.as_deref(), Path::is_file)?;
    eprintln!("Using configuration file {}", config_path.display());

    let config = load_radius_config(&config_path)?;
    let layout = BootstrapLayout::default();

    let mut clients_conf_dest = fs::File::create(&layout.clients_conf_dest)?;
    write_clients_conf(&config, &mut clients_conf_dest).with_context(|| {
        format!(
            "failed to write clients.conf to {}",
            layout.clients_conf_dest.display()
        )
    })?;

    prepare_certs(&config, &layout)?;

    // Create the tlscache dir.
    let cache_path: &Path = FREERADIUS_TLS_CACHE_PATH.as_ref();
    if !cache_path.exists() {
        fs::create_dir(cache_path).with_context(|| {
            format!("failed to create tls cache directory {FREERADIUS_TLS_CACHE_PATH}")
        })?;
    }

    eprintln!("Configuration set up, starting FreeRADIUS");
    exec_radiusd(debug, &config_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rlm_kanidm_shared::config::{KubidmRadiusConfig, RadiusClientConfig};
    use std::io::Cursor;

    #[test]
    fn write_clients_conf_renders_message_authenticator_and_proto() {
        let mut clients_conf = Vec::new();

        let config = KubidmRadiusConfig {
            radius_clients: vec![RadiusClientConfig {
                name: "localhost".to_string(),
                ipaddr: "127.0.0.1".to_string(),
                secret: "radius-secret".to_string(),
            }],
            ..KubidmRadiusConfig::default()
        };

        write_clients_conf(&config, &mut clients_conf).expect("failed to write clients.conf");

        let rendered = String::from_utf8(clients_conf).expect("Invalid utf8 written to vector!");

        assert!(rendered.contains("client localhost {"));
        assert!(rendered.contains("require_message_authenticator = yes"));
        assert!(rendered.contains("proto = *"));
    }

    #[test]
    fn config_path_defaults_to_container_path() {
        let resolved = resolve_config_path(None, Some(Path::new("/home/radiusd")), |_| true)
            .expect("config path");
        assert_eq!(resolved, PathBuf::from("/data/radius.toml"));
    }

    #[test]
    fn config_path_prefers_explicit_override() {
        let resolved = resolve_config_path(Some(Path::new("/srv/radius.toml")), None, |_| true)
            .expect("config path");
        assert_eq!(resolved, PathBuf::from("/srv/radius.toml"));
    }

    #[test]
    fn config_path_falls_back_like_upstream_kanidm() {
        let home = Some(Path::new("/home/radiusd"));
        for expected in [
            "/home/radiusd/.config/radius.toml",
            "/etc/kubidm/radius.toml",
            "/etc/kanidm/radius.toml",
            "/data/kanidm",
        ] {
            let resolved = resolve_config_path(Some(Path::new("/missing.toml")), home, |p| {
                p == Path::new(expected)
            })
            .expect("config path");
            assert_eq!(resolved, PathBuf::from(expected));
        }
    }

    #[test]
    fn config_path_kubidm_system_path_wins_over_kanidm() {
        let resolved = resolve_config_path(None, None, |p| {
            p == Path::new("/etc/kubidm/radius.toml") || p == Path::new("/etc/kanidm/radius.toml")
        })
        .expect("config path");
        assert_eq!(resolved, PathBuf::from("/etc/kubidm/radius.toml"));
    }

    #[test]
    fn config_path_errors_when_nothing_exists() {
        assert!(resolve_config_path(None, None, |_| false).is_err());
    }

    #[test]
    fn upstream_python_radius_config_parses() {
        // Taken from the upstream Kanidm examples/radius.toml format.
        let config: KubidmRadiusConfig = toml::from_str(
            r#"
uri = "https://idm.example.com"
auth_token = "token"
verify_hostnames = true
verify_certificate = true
verify_ca = true
ca_path = "/data/ca.pem"
connect_timeout = 5
radius_required_groups = ["radius_access_allowed@idm.example.com"]
radius_default_vlan = 1
radius_cert_path = "/data/cert.pem"
radius_key_path = "/data/key.pem"
radius_ca_path = "/data/ca.pem"

[[radius_groups]]
spn = "radius_access_allowed@idm.example.com"
vlan = 10

[[radius_clients]]
name = "localhost"
ipaddr = "127.0.0.1"
secret = "testing123"
"#,
        )
        .expect("upstream radius config must parse");
        assert_eq!(config.connect_timeout_secs, 5);
        assert_eq!(config.radius_groups[0].vlan, Some(10));
        assert_eq!(config.radius_clients[0].secret, "testing123");
    }

    #[test]
    fn write_server_pem_concatenates_cert_and_key() {
        let mut cert = Cursor::new(b"CERTIFICATE");
        let mut key = Cursor::new(b"PRIVATE KEY");
        let mut server_pem = Vec::new();

        write_server_pem(&mut cert, &mut key, &mut server_pem).expect("failed to write server.pem");

        let pem = String::from_utf8(server_pem).expect("Invalid utf8 written to vector!");
        assert_eq!(pem, "CERTIFICATE\nPRIVATE KEY");
    }
}
