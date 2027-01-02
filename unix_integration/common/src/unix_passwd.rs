use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_with::{formats::CommaSeparator, serde_as, DefaultOnNull, StringWithSeparator};
use std::{
    fmt,
    fs::{File, Metadata},
    io::Read,
    os::unix::fs::MetadataExt,
    path::Path,
    str::FromStr,
};
use time::OffsetDateTime;

#[derive(Serialize, Deserialize, Debug, Default, Clone)]
pub struct EtcDb {
    pub users: Vec<EtcUser>,
    pub shadow: Vec<EtcShadow>,
    pub groups: Vec<EtcGroup>,
    /// What the shadow file was like before it was read. None if the sender is an older version.
    #[serde(default)]
    pub shadow_stamp: Option<FileStamp>,
}

/// What shows that a file was changed or replaced.
#[derive(Serialize, Deserialize, Debug, PartialEq, Clone)]
pub struct FileStamp {
    dev: u64,
    ino: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl FileStamp {
    /// None if the file is missing or can't be examined.
    pub fn new(path: &Path) -> Option<Self> {
        std::fs::metadata(path).ok().as_ref().map(FileStamp::from)
    }
}

impl From<&Metadata> for FileStamp {
    fn from(meta: &Metadata) -> Self {
        FileStamp {
            dev: meta.dev(),
            ino: meta.ino(),
            size: meta.size(),
            mtime: (meta.mtime(), meta.mtime_nsec()),
            ctime: (meta.ctime(), meta.ctime_nsec()),
        }
    }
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
    use super::add_days;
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

    /// Deserialize an `Option<OffsetDateTime>` from the days since epoch. A day after the last date
    /// that we can have becomes that date.
    pub fn deserialize<'a, D: Deserializer<'a>>(
        deserializer: D,
    ) -> Result<Option<OffsetDateTime>, D::Error> {
        let days = Option::<i64>::deserialize(deserializer)?;
        Ok(days.map(|days| add_days(OffsetDateTime::UNIX_EPOCH, days)))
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

/// Add days from a shadow entry. They can be any number, so this must not overflow.
fn add_days(date: OffsetDateTime, days: i64) -> OffsetDateTime {
    // More than the years that a date can have.
    const MAX_DAYS: i64 = 10_000 * 366;
    date.saturating_add(time::Duration::days(days.clamp(-MAX_DAYS, MAX_DAYS)))
}

/// When the password of a local account has to be changed.
#[derive(Debug, PartialEq, Clone)]
pub struct AgingPolicy {
    pub last_change: OffsetDateTime,
    pub min_password_change: OffsetDateTime,
    pub max_password_change: Option<OffsetDateTime>,
    pub warning_period_start: Option<OffsetDateTime>,
    pub inactivity_period_deadline: Option<OffsetDateTime>,
}

impl AgingPolicy {
    fn new(
        last_change: OffsetDateTime,
        days_min_password_age: i64,
        days_max_password_age: Option<i64>,
        days_warning_period: i64,
        days_inactivity_period: Option<i64>,
    ) -> Self {
        let min_password_change = add_days(last_change, days_min_password_age);

        // A negative number means that there is no limit, as an empty field.
        let max_password_change = days_max_password_age
            .filter(|max| *max >= 0)
            .map(|max| add_days(last_change, max));

        let (warning_period_start, inactivity_period_deadline) = if let Some(expiry) =
            max_password_change
        {
            // Both of these values are relative to the max age, so without a max age
            // they are meaningless.

            // If the warning isn't 0
            let warning = (days_warning_period > 0).then(|| add_days(expiry, -days_warning_period));

            let inactive = days_inactivity_period
                .filter(|inactive| *inactive >= 0)
                .map(|inactive| add_days(expiry, inactive));

            (warning, inactive)
        } else {
            (None, None)
        };

        AgingPolicy {
            last_change,
            min_password_change,
            max_password_change,
            warning_period_start,
            inactivity_period_deadline,
        }
    }
}

/// Whether a local account may be used, apart from its password being right.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum AccountValidity {
    Valid,
    /// The password must be changed, and still can be.
    PasswordChangeRequired,
    /// The password was not changed in time, and the inactivity period is over.
    PasswordInactive,
    /// The expiry date of the account was reached.
    Expired,
}

/// The dates of a shadow entry that limit the use of an account. They also count when the password
/// is locked or unknown to us, because there are other ways to sign in, such as SSH keys.
#[derive(Debug, PartialEq, Clone)]
pub struct AccountAging {
    pub expiration_date: Option<OffsetDateTime>,
    /// None if password aging is disabled.
    pub aging_policy: Option<AgingPolicy>,
}

impl From<&EtcShadow> for AccountAging {
    fn from(shadow: &EtcShadow) -> Self {
        AccountAging {
            // A negative number means that there is no date, as an empty field.
            expiration_date: shadow
                .epoch_expire_seconds
                .filter(|expire| *expire >= OffsetDateTime::UNIX_EPOCH),
            aging_policy: shadow.epoch_change_seconds.map(|last_change| {
                AgingPolicy::new(
                    last_change,
                    shadow.days_min_password_age,
                    shadow.days_max_password_age,
                    shadow.days_warning_period,
                    shadow.days_inactivity_period,
                )
            }),
        }
    }
}

impl AccountAging {
    pub fn is_expired(&self, current_time: OffsetDateTime) -> bool {
        self.expiration_date
            .is_some_and(|expire| current_time >= expire)
    }

    /// The same answers, in the same order, as `check_shadow_expiry` of pam_unix.
    pub fn validity(&self, current_time: OffsetDateTime) -> AccountValidity {
        if self.is_expired(current_time) {
            return AccountValidity::Expired;
        }

        let Some(policy) = &self.aging_policy else {
            return AccountValidity::Valid;
        };

        if policy.last_change == OffsetDateTime::UNIX_EPOCH {
            // The administrator wants a new password. This is not a date, so no period has passed.
            AccountValidity::PasswordChangeRequired
        } else if policy.last_change < OffsetDateTime::UNIX_EPOCH
            || current_time < policy.last_change
        {
            // Not a date, or the clock is wrong.
            AccountValidity::Valid
        } else if policy
            .inactivity_period_deadline
            .is_some_and(|deadline| current_time >= deadline)
        {
            AccountValidity::PasswordInactive
        } else if policy
            .max_password_change
            .is_some_and(|max| current_time >= max)
        {
            AccountValidity::PasswordChangeRequired
        } else {
            AccountValidity::Valid
        }
    }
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

// These are seconds, but the tasks daemon sends days to the resolver. So an account on FreeBSD expires
// there at the start of that day in UTC, and not at the exact time.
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

    /// What a shadow line, without its name and password, means on a day.
    fn validity(dates: &str, day: i64) -> AccountValidity {
        // The password is locked, which must make no difference.
        let shadow = parse_linux_etc_shadow(format!("user:!:{dates}\n").as_bytes())
            .expect("Failed to parse shadow data");
        assert_eq!(shadow.len(), 1, "{dates}");
        AccountAging::from(&shadow[0])
            .validity(OffsetDateTime::UNIX_EPOCH + time::Duration::days(day))
    }

    #[test]
    fn test_account_validity() {
        use AccountValidity::*;

        for (dates, day, expected) in [
            // No limits.
            ("::::::", 20000, Valid),
            ("19000::::::", 20000, Valid),
            ("19000:0:99999:7:::", 20000, Valid),
            // The expiry date of the account, which is the first day that is refused.
            ("19000:0:99999:7::20000:", 19999, Valid),
            ("19000:0:99999:7::20000:", 20000, Expired),
            ("19000:0:99999:7::20000:", 20001, Expired),
            (":::::20000:", 20000, Expired),
            (":::::1:", 20000, Expired),
            (":::::0:", 20000, Expired),
            // It wins over the password.
            ("0:0:99999:7::20000:", 20000, Expired),
            ("19000:0:10:7:5:20000:", 20000, Expired),
            // The password is too old, with and without an inactivity period.
            ("19000:0:10:7:5::", 19009, Valid),
            ("19000:0:10:7:5::", 19010, PasswordChangeRequired),
            ("19000:0:10:7:5::", 19014, PasswordChangeRequired),
            ("19000:0:10:7:5::", 19015, PasswordInactive),
            ("19000:0:10:7:0::", 19010, PasswordInactive),
            ("19000:0:10:7:::", 20000, PasswordChangeRequired),
            // An inactivity period alone means nothing.
            ("19000:0::7:5::", 20000, Valid),
            // A new password is wanted. The inactivity period must not count from 1970.
            ("0:0:99999:7:::", 20000, PasswordChangeRequired),
            ("0:0:10:7:5::", 20000, PasswordChangeRequired),
            // The password was changed in the future: the clock is wrong.
            ("20001:0:0:7:0::", 20000, Valid),
            // It can't be changed again yet, which only matters for a change.
            ("20000:5:10:7:5::", 20000, Valid),
            // Some tools write -1 for an empty field.
            ("19000:0:99999:7::-1:", 20000, Valid),
            ("19000:0:-1:7:5::", 20000, Valid),
            ("19000:0:10:7:-1::", 20000, PasswordChangeRequired),
            ("-1:0:10:7:5::", 20000, Valid),
            // Dates that are too late for us. No number may stop a daemon or a sign-in.
            ("19000:0:99999:7::2932896:", 20000, Valid),
            ("19000:0:99999:7::2932897:", 20000, Valid),
            ("19000:0:99999:7::9999999:", 20000, Valid),
            ("19000:0:99999:7::9223372036854775807:", 20000, Valid),
            ("19000:0:99999:7::-9223372036854775808:", 20000, Valid),
            ("9999999:0:10:7:5::", 20000, Valid),
            ("9223372036854775807:0:10:7:5::", 20000, Valid),
            ("-9223372036854775808:0:10:7:5::", 20000, Valid),
            ("9999999:0:10:7:5:20000:", 20000, Expired),
            (
                "19000:9223372036854775807:9223372036854775807:9223372036854775807:9223372036854775807::",
                20000,
                Valid,
            ),
            (
                "19000:-9223372036854775808:10:-9223372036854775808:9223372036854775807::",
                20000,
                PasswordChangeRequired,
            ),
        ] {
            assert_eq!(validity(dates, day), expected, "{dates} on day {day}");
        }
    }

    /// The tasks daemon sends what it has read to the resolver, which has to read it again.
    #[test]
    fn test_late_dates_can_be_sent() {
        let shadow =
            parse_linux_etc_shadow(b"late:!:9999999:0:99999:7::9999999:\nbob:!:19000::::::\n")
                .expect("Failed to parse shadow data");
        assert_eq!(shadow.len(), 2);

        let sent = serde_json::to_string(&shadow).expect("Failed to serialize");
        let received: Vec<EtcShadow> = serde_json::from_str(&sent).expect("Failed to deserialize");
        assert_eq!(received.len(), 2);
        assert_eq!(
            AccountAging::from(&received[0])
                .validity(OffsetDateTime::UNIX_EPOCH + time::Duration::days(20000)),
            AccountValidity::Valid
        );
        assert_eq!(received[1], shadow[1]);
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

    /// The daemon and the tasks daemon can have different versions for a moment during an upgrade.
    #[test]
    fn test_etc_db_between_versions() {
        #[derive(Serialize, Deserialize)]
        struct OlderEtcDb {
            users: Vec<EtcUser>,
            shadow: Vec<EtcShadow>,
            groups: Vec<EtcGroup>,
        }

        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("shadow");
        std::fs::write(&file, "root:!:20000::::::\n").expect("write");
        let stamp = FileStamp::new(&file);
        assert!(stamp.is_some());

        let shadow = read_etc_shadow_file(&file).expect("shadow");
        let etc_db = EtcDb {
            shadow: shadow.clone(),
            shadow_stamp: stamp.clone(),
            ..Default::default()
        };
        let sent = serde_json::to_string(&etc_db).expect("serialise");

        let received: EtcDb = serde_json::from_str(&sent).expect("the same version");
        assert_eq!(received.shadow, shadow);
        assert_eq!(received.shadow_stamp, stamp);

        let older: OlderEtcDb = serde_json::from_str(&sent).expect("an older daemon");
        assert_eq!(older.shadow, shadow);

        let sent = serde_json::to_string(&older).expect("serialise");
        let received: EtcDb = serde_json::from_str(&sent).expect("an older tasks daemon");
        assert_eq!(received.shadow, shadow);
        assert_eq!(received.shadow_stamp, None);
    }

    #[test]
    fn test_file_stamp() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("shadow");
        assert_eq!(FileStamp::new(&file), None);

        std::fs::write(&file, "one").expect("write");
        let one = FileStamp::new(&file);
        assert_eq!(FileStamp::new(&file), one);
        let open = std::fs::File::open(&file).expect("open");
        assert_eq!(
            open.metadata().ok().as_ref().map(FileStamp::from),
            one,
            "the open file has the same stamp"
        );

        // Another file with the same size and times.
        let times = std::fs::FileTimes::new().set_modified(
            open.metadata()
                .and_then(|meta| meta.modified())
                .expect("mtime"),
        );
        let new = dir.path().join("shadow+");
        std::fs::write(&new, "two").expect("write");
        std::fs::File::options()
            .write(true)
            .open(&new)
            .and_then(|file| file.set_times(times))
            .expect("set times");
        std::fs::rename(&new, &file).expect("rename");
        assert_ne!(FileStamp::new(&file), one);
    }
}
