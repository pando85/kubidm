use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_with::{formats::CommaSeparator, serde_as, DefaultOnNull, StringWithSeparator};
use std::{fmt, fs::File, io::Read, path::Path, str::FromStr};

#[derive(Serialize, Deserialize, Debug, Default, Clone)]
pub struct EtcDb {
    pub users: Vec<EtcUser>,
    pub shadow: Vec<EtcShadow>,
    pub groups: Vec<EtcGroup>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
pub struct EtcUser {
    pub name: String,
    pub password: String,
    pub uid: u32,
    pub gid: u32,
    // libc accepts an account without the last fields, so it must not be missed here.
    #[serde(default)]
    pub gecos: String,
    #[serde(default)]
    pub homedir: String,
    #[serde(default)]
    pub shell: String,
}

pub fn parse_etc_passwd(bytes: &[u8]) -> Result<Vec<EtcUser>, UnixIntegrationError> {
    let users = parse_etc_lines(bytes, "passwd");

    // Every system has local accounts. Without any, this is not the file we expect.
    if users.is_empty() {
        Err(UnixIntegrationError)
    } else {
        Ok(users)
    }
}

pub fn read_etc_passwd_file<P: AsRef<Path>>(path: P) -> Result<Vec<EtcUser>, UnixIntegrationError> {
    let mut file = File::open(path.as_ref()).map_err(|_| UnixIntegrationError)?;

    let mut contents = vec![];
    file.read_to_end(&mut contents)
        .map_err(|_| UnixIntegrationError)?;

    parse_etc_passwd(contents.as_slice()).map_err(|_| UnixIntegrationError)
}

#[derive(PartialEq, Default, Clone)]
pub enum CryptPw {
    Sha256(String),
    Sha512(String),
    YesCrypt(String),
    #[default]
    Invalid,
}

impl fmt::Display for CryptPw {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptPw::Invalid => write!(f, "x"),
            CryptPw::Sha256(s) | CryptPw::Sha512(s) | CryptPw::YesCrypt(s) => write!(f, "{s}"),
        }
    }
}

impl fmt::Debug for CryptPw {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptPw::Invalid => write!(f, "x"),
            CryptPw::Sha256(_s) => write!(f, "crypt sha256"),
            CryptPw::Sha512(_s) => write!(f, "crypt sha512"),
            CryptPw::YesCrypt(_s) => write!(f, "crypt yescrypt"),
        }
    }
}

impl FromStr for CryptPw {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value.starts_with("$6$") {
            Ok(CryptPw::Sha512(value.to_string()))
        } else if value.starts_with("$5$") {
            Ok(CryptPw::Sha256(value.to_string()))
        } else if value.starts_with("$y$") {
            Ok(CryptPw::YesCrypt(value.to_string()))
        } else {
            Ok(CryptPw::Invalid)
        }
    }
}

impl CryptPw {
    pub fn is_valid(&self) -> bool {
        !matches!(self, CryptPw::Invalid)
    }

    pub fn check_pw(&self, cred: &str) -> bool {
        match &self {
            CryptPw::Sha256(crypt) => sha_crypt::sha256_check(cred, crypt.as_str()).is_ok(),
            CryptPw::Sha512(crypt) => sha_crypt::sha512_check(cred, crypt.as_str()).is_ok(),
            CryptPw::YesCrypt(crypt) => {
                use yescrypt::{PasswordHash, PasswordVerifier, Yescrypt};
                let password_hash = match PasswordHash::new(crypt.as_str()) {
                    Ok(ph) => ph,
                    Err(err) => {
                        debug!("Failed to parse yescrypt password hash: {err:?}");
                        return false;
                    }
                };
                Yescrypt::default()
                    .verify_password(cred.as_bytes(), &password_hash)
                    .inspect_err(|err| debug!("Failed to verify password: {err:?}"))
                    .is_ok()
            }
            CryptPw::Invalid => false,
        }
    }
}

mod timestamp_days {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use time::OffsetDateTime;

    /// Serialize an `Option<OffsetDateTime>` as the days from epoch.
    pub fn serialize<S: Serializer>(
        option: &Option<OffsetDateTime>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        option
            .map(|odt| {
                let difference = odt - OffsetDateTime::UNIX_EPOCH;
                difference.whole_days()
            })
            .serialize(serializer)
    }

    /// Deserialize an `Option<OffsetDateTime>` from the days since epoch
    pub fn deserialize<'a, D: Deserializer<'a>>(
        deserializer: D,
    ) -> Result<Option<OffsetDateTime>, D::Error> {
        Option::deserialize(deserializer)?
            .map(|value| {
                let difference = time::Duration::days(value);
                Ok(OffsetDateTime::UNIX_EPOCH + difference)
            })
            .transpose()
    }
}

#[serde_as]
#[derive(Serialize, Deserialize, Debug, PartialEq, Default, Clone)]
pub struct EtcShadow {
    pub name: String,
    #[serde_as(as = "serde_with::DisplayFromStr")]
    pub password: CryptPw,
    // 0 means must change next login.
    // None means all other aging features are disabled
    #[serde(with = "timestamp_days")]
    pub epoch_change_seconds: Option<time::OffsetDateTime>,
    // 0 means no age
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub days_min_password_age: i64,
    pub days_max_password_age: Option<i64>,
    // 0 means no warning
    #[serde_as(deserialize_as = "DefaultOnNull")]
    pub days_warning_period: i64,
    // Number of days after max_password_age passes where the password can
    // still be accepted such that the user can update their password
    pub days_inactivity_period: Option<i64>,
    #[serde(with = "timestamp_days")]
    pub epoch_expire_seconds: Option<time::OffsetDateTime>,
    pub flag_reserved: Option<u32>,
}

#[cfg(any(all(target_family = "unix", not(target_os = "freebsd")), test))]
fn parse_linux_etc_shadow(bytes: &[u8]) -> Result<Vec<EtcShadow>, UnixIntegrationError> {
    Ok(parse_etc_lines(bytes, "shadow"))
}

pub fn parse_etc_shadow(bytes: &[u8]) -> Result<Vec<EtcShadow>, UnixIntegrationError> {
    #[cfg(all(target_family = "unix", not(target_os = "freebsd")))]
    return parse_linux_etc_shadow(bytes);

    #[cfg(all(target_family = "unix", target_os = "freebsd"))]
    return parse_etc_master_passwd(bytes);
}

pub fn read_etc_shadow_file<P: AsRef<Path>>(
    path: P,
) -> Result<Vec<EtcShadow>, UnixIntegrationError> {
    let mut file = File::open(path.as_ref()).map_err(|_| UnixIntegrationError)?;

    let mut contents = vec![];
    file.read_to_end(&mut contents)
        .map_err(|_| UnixIntegrationError)?;

    parse_etc_shadow(contents.as_slice()).map_err(|_| UnixIntegrationError)
}

#[serde_as]
#[derive(Serialize, Deserialize, Debug, PartialEq, Default, Clone)]
pub struct EtcMasterPasswd {
    pub name: String,
    #[serde_as(as = "serde_with::DisplayFromStr")]
    pub password: CryptPw,
    pub uid: u32,
    pub gid: u32,
    pub class: String,
    #[serde(with = "time::serde::timestamp::option")]
    pub epoch_change_seconds: Option<time::OffsetDateTime>,
    #[serde(with = "time::serde::timestamp::option")]
    pub epoch_expire_seconds: Option<time::OffsetDateTime>,
    pub gecos: String,
    pub homedir: String,
    pub shell: String,
}

impl From<EtcMasterPasswd> for EtcShadow {
    fn from(etc_master_passwd: EtcMasterPasswd) -> Self {
        let EtcMasterPasswd {
            name,
            password,
            epoch_change_seconds,
            epoch_expire_seconds,
            ..
        } = etc_master_passwd;

        let epoch_change_seconds = if epoch_change_seconds == Some(time::OffsetDateTime::UNIX_EPOCH)
        {
            None
        } else {
            epoch_change_seconds
        };

        let epoch_expire_seconds = if epoch_expire_seconds == Some(time::OffsetDateTime::UNIX_EPOCH)
        {
            None
        } else {
            epoch_expire_seconds
        };

        Self {
            name,
            password,
            epoch_change_seconds,
            epoch_expire_seconds,
            ..Default::default()
        }
    }
}

#[cfg(any(all(target_family = "unix", target_os = "freebsd"), test))]
fn parse_etc_master_passwd(bytes: &[u8]) -> Result<Vec<EtcShadow>, UnixIntegrationError> {
    Ok(parse_etc_lines::<EtcMasterPasswd>(bytes, "master.passwd")
        .into_iter()
        .map(EtcShadow::from)
        .collect())
}

#[serde_as]
#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
pub struct EtcGroup {
    pub name: String,
    pub password: String,
    pub gid: u32,
    #[serde_as(as = "StringWithSeparator::<CommaSeparator, String>")]
    pub members: Vec<String>,
}

#[derive(Debug)]
pub struct UnixIntegrationError;

pub fn parse_etc_group(bytes: &[u8]) -> Result<Vec<EtcGroup>, UnixIntegrationError> {
    Ok(parse_etc_lines(bytes, "group"))
}

pub fn read_etc_group_file<P: AsRef<Path>>(path: P) -> Result<Vec<EtcGroup>, UnixIntegrationError> {
    let mut file = File::open(path.as_ref()).map_err(|_| UnixIntegrationError)?;

    let mut contents = vec![];
    file.read_to_end(&mut contents)
        .map_err(|_| UnixIntegrationError)?;

    parse_etc_group(contents.as_slice()).map_err(|_| UnixIntegrationError)
}

/// Parse a colon separated file such as `/etc/passwd`, one line at a time.
///
/// A line that can not be read is skipped. It must never hide the other lines: the resolver keeps
/// Kubidm accounts apart from the local accounts that it finds here. For the same reason bytes that
/// are not UTF-8 are replaced, quotes have no meaning, and spaces around a field are ignored: libc
/// accepts them in front of a number.
fn parse_etc_lines<T: DeserializeOwned>(bytes: &[u8], file: &str) -> Vec<T> {
    String::from_utf8_lossy(bytes)
        .lines()
        .enumerate()
        .filter_map(|(index, line)| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return None;
            }

            if trimmed.starts_with(['+', '-']) {
                // An entry for the `compat` module of nsswitch, not a local one.
                debug!(file, line = index + 1, "skipping a compat (NIS) entry");
                return None;
            }

            // Do not log the content or the error, this could be a line with a password hash.
            csv::StringRecord::from(line.split(':').map(str::trim).collect::<Vec<_>>())
                .deserialize(None)
                .inspect_err(|_| warn!(file, line = index + 1, "skipping an unreadable line"))
                .ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE_PASSWD: &str = r#"root:x:0:0:root:/root:/bin/bash
systemd-timesync:x:498:498:systemd Time Synchronization:/:/usr/sbin/nologin
nobody:x:65534:65534:nobody:/var/lib/nobody:/bin/bash
"#;

    #[test]
    fn test_parse_passwd() {
        let users =
            parse_etc_passwd(EXAMPLE_PASSWD.as_bytes()).expect("Failed to parse passwd data");

        assert_eq!(
            users[0],
            EtcUser {
                name: "root".to_string(),
                password: "x".to_string(),
                uid: 0,
                gid: 0,
                gecos: "root".to_string(),
                homedir: "/root".to_string(),
                shell: "/bin/bash".to_string(),
            }
        );

        assert_eq!(
            users[1],
            EtcUser {
                name: "systemd-timesync".to_string(),
                password: "x".to_string(),
                uid: 498,
                gid: 498,
                gecos: "systemd Time Synchronization".to_string(),
                homedir: "/".to_string(),
                shell: "/usr/sbin/nologin".to_string(),
            }
        );

        assert_eq!(
            users[2],
            EtcUser {
                name: "nobody".to_string(),
                password: "x".to_string(),
                uid: 65534,
                gid: 65534,
                gecos: "nobody".to_string(),
                homedir: "/var/lib/nobody".to_string(),
                shell: "/bin/bash".to_string(),
            }
        );
    }

    #[test]
    fn test_parse_passwd_keeps_the_other_accounts() {
        // A line that can't be read, or that means something to a naive parser, must not hide a
        // local account.
        let mut passwd = b"+@admins::::::\n-mallory::::::\n# comment\n\n".to_vec();
        passwd.extend(EXAMPLE_PASSWD.as_bytes());
        passwd.extend(b"broken\nbroken:x:NaN:1:::\n");
        passwd.extend(b"quote:x:1500:1500:\"Q:/home/quote:/bin/sh\n");
        passwd.extend(b"latin:x:1501:1501:Andr\xe9:/home/latin:/bin/sh\n");
        passwd.extend(b"short:x:1502:1502\nspace:x: 1503:\t1503:::\n+::::::\n");

        let users = parse_etc_passwd(&passwd).expect("Failed to parse passwd data");
        let found: Vec<_> = users.iter().map(|u| (u.name.as_str(), u.uid)).collect();
        assert_eq!(
            found,
            [
                ("root", 0),
                ("systemd-timesync", 498),
                ("nobody", 65534),
                ("quote", 1500),
                ("latin", 1501),
                ("short", 1502),
                ("space", 1503),
            ]
        );

        assert!(parse_etc_passwd(b"").is_err());
        assert!(parse_etc_passwd(b"+::::::\n").is_err());
    }

    #[test]
    fn test_parse_shadow_and_group_skip_compat_entries() {
        let shadow = format!("{EXAMPLE_SHADOW}+::::::::\n");
        assert_eq!(
            parse_linux_etc_shadow(shadow.as_bytes())
                .expect("Failed to parse shadow data")
                .len(),
            4
        );

        let groups =
            parse_etc_group(b"root:x:0:\nwheel:x:10:a,b\n+:::\n").expect("Failed to parse groups");
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[1].members, ["a", "b"]);
    }

    // IMPORTANT this is the password "a". Very secure, totes secret.
    const EXAMPLE_SHADOW: &str = r#"sshd:!:19978::::::
tss:!:19980::::::
admin:$6$5.bXZTIXuVv.xI3.$sAubscCJPwnBWwaLt2JR33lo539UyiDku.aH5WVSX0Tct9nGL2ePMEmrqT3POEdBlgNQ12HJBwskewGu2dpF//:19980:0:99999:7:::
admin_yescrypt:$y$j9T$LdJMENpBABJJ3hIHjB1Bi.$GFxnbKnR8WaEdBMGMctf6JGMs56hU5dYcy6UrKGWr62:19980:0:99999:7:::
"#;

    #[test]
    fn test_parse_shadow() {
        let shadow =
            parse_linux_etc_shadow(EXAMPLE_SHADOW.as_bytes()).expect("Failed to parse passwd data");

        assert_eq!(
            shadow[0],
            EtcShadow {
                name: "sshd".to_string(),
                password: CryptPw::Invalid,
                epoch_change_seconds: Some(
                    time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(19978)
                ),
                days_min_password_age: 0,
                days_max_password_age: None,
                days_warning_period: 0,
                days_inactivity_period: None,
                epoch_expire_seconds: None,
                flag_reserved: None
            }
        );

        assert_eq!(
            shadow[1],
            EtcShadow {
                name: "tss".to_string(),
                password: CryptPw::Invalid,
                epoch_change_seconds: Some(
                    time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(19980)
                ),
                days_min_password_age: 0,
                days_max_password_age: None,
                days_warning_period: 0,
                days_inactivity_period: None,
                epoch_expire_seconds: None,
                flag_reserved: None
            }
        );

        assert_eq!(shadow[2], EtcShadow {
            name: "admin".to_string(),
            password: CryptPw::Sha512("$6$5.bXZTIXuVv.xI3.$sAubscCJPwnBWwaLt2JR33lo539UyiDku.aH5WVSX0Tct9nGL2ePMEmrqT3POEdBlgNQ12HJBwskewGu2dpF//".to_string()),
            epoch_change_seconds: Some(time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(19980)),
            days_min_password_age: 0,
            days_max_password_age: Some(99999),
            days_warning_period: 7,
            days_inactivity_period: None,
            epoch_expire_seconds: None,
            flag_reserved: None
        });

        assert_eq!(
            shadow[3],
            EtcShadow {
                name: "admin_yescrypt".to_string(),
                password: CryptPw::YesCrypt(
                    "$y$j9T$LdJMENpBABJJ3hIHjB1Bi.$GFxnbKnR8WaEdBMGMctf6JGMs56hU5dYcy6UrKGWr62"
                        .to_string()
                ),
                epoch_change_seconds: Some(
                    time::OffsetDateTime::UNIX_EPOCH + time::Duration::days(19980)
                ),
                days_min_password_age: 0,
                days_max_password_age: Some(99999),
                days_warning_period: 7,
                days_inactivity_period: None,
                epoch_expire_seconds: None,
                flag_reserved: None
            }
        );
    }

    const EXAMPLE_GROUP: &str = r#"root:x:0:
wheel:x:481:admin,testuser
"#;

    #[test]
    fn test_parse_group() {
        let groups = parse_etc_group(EXAMPLE_GROUP.as_bytes()).expect("Failed to parse groups");

        assert_eq!(
            groups[0],
            EtcGroup {
                name: "root".to_string(),
                password: "x".to_string(),
                gid: 0,
                members: vec![]
            }
        );

        assert_eq!(
            groups[1],
            EtcGroup {
                name: "wheel".to_string(),
                password: "x".to_string(),
                gid: 481,
                members: vec!["admin".to_string(), "testuser".to_string(),]
            }
        );
    }

    #[test]
    fn test_parse_group_freebsd() {
        let group_data = r#"wheel:*:0:root,testuser,kubidm"#;
        let groups = parse_etc_group(group_data.as_bytes()).expect("Failed to parse groups");
        assert_eq!(
            groups[0],
            EtcGroup {
                name: "wheel".to_string(),
                password: "*".to_string(),
                gid: 0,
                members: vec![
                    "root".to_string(),
                    "testuser".to_string(),
                    "kubidm".to_string()
                ]
            }
        );
        // empty group
        let group_data = r#"
        # $FreeBSD$
#
wheel:*:0:"#;
        let groups = parse_etc_group(group_data.as_bytes()).expect("Failed to parse groups");
        assert_eq!(
            groups[0],
            EtcGroup {
                name: "wheel".to_string(),
                password: "*".to_string(),
                gid: 0,
                members: vec![]
            }
        );
    }

    #[test]
    fn test_parse_passwd_freebsd() {
        let passwd_data = r#" # Comment
root:*:0:0:Charlie &:/root:/bin/sh
toor:*:0:0:Bourne-again Superuser:/root:
daemon:*:1:1:Owner of many system processes:/root:/usr/sbin/nologin
"#;
        let users = parse_etc_passwd(passwd_data.as_bytes()).expect("Failed to parse passwd data");

        assert_eq!(
            users[0],
            EtcUser {
                name: "root".to_string(),
                password: "*".to_string(),
                uid: 0,
                gid: 0,
                gecos: "Charlie &".to_string(),
                homedir: "/root".to_string(),
                shell: "/bin/sh".to_string(),
            }
        );

        assert_eq!(
            users[1],
            EtcUser {
                name: "toor".to_string(),
                password: "*".to_string(),
                uid: 0,
                gid: 0,
                gecos: "Bourne-again Superuser".to_string(),
                homedir: "/root".to_string(),
                shell: "".to_string(),
            }
        );

        assert_eq!(
            users[2],
            EtcUser {
                name: "daemon".to_string(),
                password: "*".to_string(),
                uid: 1,
                gid: 1,
                gecos: "Owner of many system processes".to_string(),
                homedir: "/root".to_string(),
                shell: "/usr/sbin/nologin".to_string(),
            }
        );
    }

    #[test]
    fn test_parse_masterpasswd_freebsd() {
        let master_passwd_data = r#"# $FreeBSD$
root:$6$U7ePyqmS.jKiqDWG$EFhw5zmkjK1h02QJvefu5RuTryxIhqzUmcFjnofafd2abgHzYuvWdqpyCw/ZfNOSTUAMNiJUcwtCW8SOFwq/i/:0:0::0:0:Charlie &:/root:/bin/sh
toor:*:0:0::0:0:Bourne-again Superuser:/root:
daemon:*:1:1::0:0:Owner of many system processes:/root:/usr/sbin/nologin
operator:*:2:5::0:0:System &:/:/usr/sbin/nologin
bin:*:3:7::0:0:Binaries Commands and Source:/:/usr/sbin/nologin
tty:*:4:65533::0:0:Tty Sandbox:/:/usr/sbin/nologin
"#;

        let shadow = parse_etc_master_passwd(master_passwd_data.as_bytes())
            .expect("Failed to parse freebsd shadow");

        assert_eq!(
            shadow[0],
            EtcShadow {
                name: "root".to_string(),
                password: CryptPw::Sha512("$6$U7ePyqmS.jKiqDWG$EFhw5zmkjK1h02QJvefu5RuTryxIhqzUmcFjnofafd2abgHzYuvWdqpyCw/ZfNOSTUAMNiJUcwtCW8SOFwq/i/".to_string()),
                epoch_change_seconds: None,
                days_min_password_age: 0,
                days_max_password_age: None,
                days_warning_period: 0,
                days_inactivity_period: None,
                epoch_expire_seconds: None,
                flag_reserved: None
            }
        );

        assert_eq!(
            shadow[1],
            EtcShadow {
                name: "toor".to_string(),
                password: CryptPw::Invalid,
                epoch_change_seconds: None,
                days_min_password_age: 0,
                days_max_password_age: None,
                days_warning_period: 0,
                days_inactivity_period: None,
                epoch_expire_seconds: None,
                flag_reserved: None
            }
        );

        assert_eq!(
            shadow[2],
            EtcShadow {
                name: "daemon".to_string(),
                password: CryptPw::Invalid,
                epoch_change_seconds: None,
                days_min_password_age: 0,
                days_max_password_age: None,
                days_warning_period: 0,
                days_inactivity_period: None,
                epoch_expire_seconds: None,
                flag_reserved: None
            }
        );
    }
}
