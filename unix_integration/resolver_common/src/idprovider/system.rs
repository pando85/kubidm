use super::interface::{
    unix_common::{
        unix_passwd::{
            read_etc_group_file, read_etc_passwd_file, AccountAging, AccountValidity, CryptPw,
            EtcDb, EtcGroup, EtcShadow, EtcUser, FileStamp,
        },
        unix_proto::{NssGroup, NssUser, PamAuthRequest},
    },
    AuthCredHandler, AuthRequest, Id, IdpError,
};
use hashbrown::HashMap;
use kubidm_lib_file_permissions::diagnose_path;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::Arc,
};
use time::OffsetDateTime;
use tokio::sync::{Mutex, MutexGuard};

// The minimum GID that Kubidm will consider for creating a UPG
const SYSTEM_GID_BOUNDARY: u32 = 1000;

pub struct SystemProviderInternal {
    /// False until the local accounts have been loaded.
    loaded: bool,
    /// False until the local groups have been loaded.
    groups_loaded: bool,
    users: HashMap<Id, Arc<EtcUser>>,
    user_list: Vec<Arc<EtcUser>>,
    groups: HashMap<Id, Arc<EtcGroup>>,
    group_list: Vec<Arc<EtcGroup>>,
    names: Arc<LocalNames>,

    /// What the files were like when we last read them.
    files_stamp: Option<[Option<FileStamp>; 2]>,

    shadow_enabled: bool,
    /// The accounts are newer than the passwords, which only the tasks daemon can read.
    shadow_outdated: bool,
    /// What the file with the passwords was like when the tasks daemon read what it last sent.
    shadow_stamp: Option<FileStamp>,
    shadow: HashMap<String, Arc<Shadow>>,
}

/// Who uses a gid on this host.
pub struct LocalGid {
    pub groups: Vec<String>,
    /// The accounts that have it as their own group.
    pub accounts: Vec<String>,
}

/// The names in use on this host.
///
/// Sudo ignores the case of names, so they are compared in lower case. See [`LocalNames::key`].
#[derive(Default)]
pub struct LocalNames {
    /// The names of the local accounts, or None if they are not known.
    pub accounts: Option<BTreeMap<String, Vec<String>>>,
    /// The local groups, or None if they are not known.
    pub groups: Option<BTreeMap<String, Vec<NamedGroup>>>,
}

pub struct NamedGroup {
    pub name: String,
    /// The local accounts that have it as their own group.
    pub accounts: Vec<String>,
}

impl LocalNames {
    pub fn key(name: &str) -> String {
        name.to_lowercase()
    }
}

pub enum SystemProviderAuthInit {
    Begin {
        next_request: AuthRequest,
        cred_handler: AuthCredHandler,
    },
    /// The passwords are not known, or not as they are in the file now.
    ShadowMissing,
    CredentialsUnavailable,
    Expired,
    Ignore,
}

pub enum SystemProviderSession {
    Start,
    // Not sure that we need this
    // StartCreateHome(HomeDirectoryInfo),
    Ignore,
}

pub enum SystemAuthResult {
    Denied,
    Success,
    /// As in [`SystemProviderAuthInit`].
    ShadowMissing,
    Next(AuthRequest),
}

enum PasswordEntry {
    Found(Arc<Shadow>),
    /// We can't tell. Somebody who can read the file has to check the password.
    NotKnown,
    /// The account has no password that we can check.
    Missing,
}

struct Shadow {
    /// Invalid if the password is locked, or of a kind that we can't check.
    crypt_pw: CryptPw,
    aging: AccountAging,
}

impl Shadow {
    fn auth_step(
        &self,
        cred_handler: &mut AuthCredHandler,
        pam_next_req: PamAuthRequest,
    ) -> SystemAuthResult {
        match (cred_handler, pam_next_req) {
            (AuthCredHandler::Password, PamAuthRequest::Password { cred }) => {
                if self.crypt_pw.check_pw(&cred) {
                    SystemAuthResult::Success
                } else {
                    SystemAuthResult::Denied
                }
            }
            _ => SystemAuthResult::Denied,
        }
    }
}

impl SystemProviderInternal {
    fn load_shadow(&mut self, shadow: Vec<EtcShadow>) {
        self.shadow.clear();
        self.shadow_outdated = false;
        self.shadow_enabled = !shadow.is_empty();

        let s_iter = shadow.into_iter().map(|shadow_entry| {
            let aging = AccountAging::from(&shadow_entry);
            let EtcShadow { name, password, .. } = shadow_entry;

            if !password.is_valid() {
                // It can't sign in with a password, but it can expire.
                debug!(?name, "account password is invalid.");
            }

            (
                name,
                Arc::new(Shadow {
                    crypt_pw: password,
                    aging,
                }),
            )
        });

        self.shadow.extend(s_iter);
    }

    /// Replace the local accounts and groups. An empty list is one that could not be read, because
    /// every system has local accounts and groups. Without them we could not keep the ones of Kubidm
    /// apart, so the previous list stays.
    fn load_accounts(&mut self, users: Vec<EtcUser>, groups: Vec<EtcGroup>) {
        if users.is_empty() {
            error!("Received an empty list of local accounts, keeping the previous one.");
            return;
        }

        self.loaded = true;
        self.users.clear();
        self.user_list.clear();

        if groups.is_empty() {
            error!("Received an empty list of local groups, keeping the previous one.");
        } else {
            self.groups.clear();
            self.group_list.clear();
            self.groups_loaded = true;
        }

        for group in groups {
            let name = Id::Name(group.name.clone());
            let gid = Id::Gid(group.gid);
            let group = Arc::new(group);

            if self.groups.insert(name, group.clone()).is_some() {
                error!(name = %group.name, gid = %group.gid, "group name conflict");
            };
            if self.groups.insert(gid, group.clone()).is_some() {
                error!(name = %group.name, gid = %group.gid, "group id conflict");
            }
            self.group_list.push(group);
        }

        for user in users {
            let name = Id::Name(user.name.clone());
            let uid = Id::Gid(user.uid);
            let gid = Id::Gid(user.gid);

            // Security checks.
            if user.uid != user.gid {
                warn!(name = %user.name, uid = %user.uid, gid = %user.gid, "user uid and gid are not the same, this may be a security risk!");
            } else if let Some(group) = self.groups.get(&gid) {
                if group.name != user.name {
                    warn!(name = %user.name, uid = %user.uid, gid = %user.gid, "user private group does not appear to have the same name as the user, this may be a security risk!");
                }
                if !(group.members.is_empty()
                    || (group.members.len() == 1 && group.members.first() == Some(&user.name)))
                {
                    warn!(name = %user.name, uid = %user.uid, gid = %user.gid, members = ?group.members, "user private group must not have members, THIS IS A SECURITY RISK!");
                }
            } else if user.uid < SYSTEM_GID_BOUNDARY {
                warn!(name = %user.name, uid = %user.uid, gid = %user.gid, "user private group is not present on system, ignoring as this is a system account.");
            } else {
                info!(name = %user.name, uid = %user.uid, gid = %user.gid, "user private group is not present on system, synthesising it.");
                let group = Arc::new(EtcGroup {
                    name: user.name.clone(),
                    password: String::new(),
                    gid: user.gid,
                    members: vec![user.name.clone()],
                });

                self.groups.insert(name.clone(), group.clone());
                self.groups.insert(gid.clone(), group.clone());
                self.group_list.push(group);
            }

            let user = Arc::new(user);
            if self.users.insert(name, user.clone()).is_some() {
                error!(name = %user.name, uid = %user.uid, "user name conflict");
            }
            if self.users.insert(uid, user.clone()).is_some() {
                error!(name = %user.name, uid = %user.uid, "user id conflict");
            }
            self.user_list.push(user);
        }

        self.load_names();
    }

    fn load_names(&mut self) {
        let mut accounts: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut own_group_of: BTreeMap<u32, Vec<String>> = BTreeMap::new();
        for user in &self.user_list {
            accounts
                .entry(LocalNames::key(&user.name))
                .or_default()
                .push(user.name.clone());
            own_group_of
                .entry(user.gid)
                .or_default()
                .push(user.name.clone());
        }

        let mut groups: BTreeMap<String, Vec<NamedGroup>> = BTreeMap::new();
        for group in &self.group_list {
            groups
                .entry(LocalNames::key(&group.name))
                .or_default()
                .push(NamedGroup {
                    name: group.name.clone(),
                    accounts: own_group_of.get(&group.gid).cloned().unwrap_or_default(),
                });
        }

        self.names = Arc::new(LocalNames {
            accounts: self.loaded.then_some(accounts),
            groups: self.groups_loaded.then_some(groups),
        });
    }

    /// Read the local accounts and groups again if one of the files has changed.
    fn refresh(&mut self, files: &LocalFiles) {
        let stamp = Some(files.stamp());
        if self.files_stamp == stamp {
            return;
        }

        // The stamp is older than what we read now, so a change in between is found the next time.
        self.files_stamp = stamp;
        let (users, groups) = files.read();
        if users.is_empty() {
            error!("Until {} can be read or kubidm-unixd-tasks sends the local accounts, only accounts with an automatic uid can sign in, unless they were known before.", files.passwd.display());
        }
        self.load_accounts(users, groups);
        self.shadow_outdated = true;
    }
}

struct LocalFiles {
    passwd: PathBuf,
    group: PathBuf,
    /// We can't read this one, only see that it has changed.
    shadow: PathBuf,
}

impl LocalFiles {
    fn stamp(&self) -> [Option<FileStamp>; 2] {
        [FileStamp::new(&self.passwd), FileStamp::new(&self.group)]
    }

    /// A file that can't be read gives an empty list.
    fn read(&self) -> (Vec<EtcUser>, Vec<EtcGroup>) {
        let users = read_etc_passwd_file(&self.passwd).unwrap_or_else(|_| {
            error!("Unable to read {}", self.passwd.display());
            info!(diag = %diagnose_path(&self.passwd));
            Vec::with_capacity(0)
        });
        let groups = read_etc_group_file(&self.group).unwrap_or_else(|_| {
            error!("Unable to read {}", self.group.display());
            info!(diag = %diagnose_path(&self.group));
            Vec::with_capacity(0)
        });
        (users, groups)
    }
}

pub struct SystemProvider {
    inner: Mutex<SystemProviderInternal>,
    /// Without files, only `reload` changes the local accounts.
    files: Option<LocalFiles>,
}

impl SystemProvider {
    pub fn new() -> Result<Self, IdpError> {
        Ok(SystemProvider {
            inner: Mutex::new(SystemProviderInternal {
                loaded: false,
                groups_loaded: false,
                files_stamp: None,
                users: Default::default(),
                user_list: Default::default(),
                groups: Default::default(),
                group_list: Default::default(),
                names: Default::default(),
                shadow_enabled: Default::default(),
                shadow_outdated: Default::default(),
                shadow_stamp: None,
                shadow: Default::default(),
            }),
            files: None,
        })
    }

    /// Read the local accounts and groups from these files, now and whenever they have changed. Only
    /// the passwords have to come from the tasks daemon, which may not be running.
    pub fn with_files(self, passwd: &Path, group: &Path, shadow: &Path) -> Self {
        let files = LocalFiles {
            passwd: passwd.to_path_buf(),
            group: group.to_path_buf(),
            shadow: shadow.to_path_buf(),
        };
        let mut inner = self.inner.into_inner();
        inner.refresh(&files);

        SystemProvider {
            inner: Mutex::new(inner),
            files: Some(files),
        }
    }

    /// The local accounts and groups as they are now. Every answer must come from here, so that it
    /// never misses a local account that was just added.
    async fn current(&self) -> MutexGuard<'_, SystemProviderInternal> {
        let mut inner = self.inner.lock().await;
        if let Some(files) = &self.files {
            inner.refresh(files);
        }
        inner
    }

    /// Load what the tasks daemon has sent.
    pub async fn reload(&self, etc_db: EtcDb) {
        let EtcDb {
            users,
            shadow,
            groups,
            shadow_stamp,
        } = etc_db;

        if users.is_empty() {
            error!("Received an empty list of local accounts, keeping the previous one.");
            return;
        }

        let mut inner = self.inner.lock().await;

        // It may have read the files before the last change, so what we can read ourselves wins.
        let (users, groups) = match &self.files {
            Some(files) => {
                inner.files_stamp = Some(files.stamp());
                let (own_users, own_groups) = files.read();
                (
                    if own_users.is_empty() {
                        users
                    } else {
                        own_users
                    },
                    if own_groups.is_empty() {
                        groups
                    } else {
                        own_groups
                    },
                )
            }
            None => (users, groups),
        };

        inner.load_accounts(users, groups);
        inner.load_shadow(shadow);
        inner.shadow_stamp = shadow_stamp;
    }

    /// The entry to check the password of a local account with. An old password must not be accepted,
    /// so this needs the file as it is now.
    fn password_entry(&self, inner: &SystemProviderInternal, user: &EtcUser) -> PasswordEntry {
        if !inner.shadow_enabled || self.shadow_has_changed(inner) {
            return PasswordEntry::NotKnown;
        }

        match inner.shadow.get(user.name.as_str()) {
            Some(shadow) if shadow.crypt_pw.is_valid() => PasswordEntry::Found(shadow.clone()),
            // This may be a new account.
            _ if inner.shadow_outdated => PasswordEntry::NotKnown,
            _ => PasswordEntry::Missing,
        }
    }

    pub async fn auth_init(
        &self,
        account_id: &Id,
        current_time: OffsetDateTime,
    ) -> SystemProviderAuthInit {
        let inner = self.current().await;

        let Some(user) = inner.users.get(account_id) else {
            // Not for us, not a system user.
            return SystemProviderAuthInit::Ignore;
        };

        // Does the user have a related shadow entry, with a password?
        let shadow = match self.password_entry(&inner, user) {
            PasswordEntry::Found(shadow) => shadow,
            PasswordEntry::NotKnown => return SystemProviderAuthInit::ShadowMissing,
            PasswordEntry::Missing => return SystemProviderAuthInit::CredentialsUnavailable,
        };

        // If they do, is there a unix style auth policy attached?
        if shadow.aging.is_expired(current_time) {
            return SystemProviderAuthInit::Expired;
        }

        // Good to go, lets try to auth them.
        // Today, we only support password, but we can support more in future.
        let cred_handler = AuthCredHandler::Password;

        let next_request = AuthRequest::Password;

        SystemProviderAuthInit::Begin {
            next_request,
            cred_handler,
        }
    }

    /// Check what the person has entered. That can take a while, so the entry is looked up again.
    pub async fn auth_step(
        &self,
        account_id: &Id,
        cred_handler: &mut AuthCredHandler,
        pam_next_req: PamAuthRequest,
    ) -> SystemAuthResult {
        let entry = {
            let inner = self.current().await;
            match inner.users.get(account_id) {
                Some(user) => self.password_entry(&inner, user),
                None => PasswordEntry::Missing,
            }
        };

        match entry {
            PasswordEntry::Found(shadow) => shadow.auth_step(cred_handler, pam_next_req),
            PasswordEntry::NotKnown => SystemAuthResult::ShadowMissing,
            PasswordEntry::Missing => SystemAuthResult::Denied,
        }
    }

    /// The tasks daemon has not sent the passwords and dates as they are in the file now. It needs some
    /// seconds for a change, so if this stays true then it is not running, or an older version.
    fn shadow_has_changed(&self, inner: &SystemProviderInternal) -> bool {
        let Some(files) = &self.files else {
            return false;
        };

        // If one of them is not known, then nothing shows that we have the current file.
        match (&inner.shadow_stamp, FileStamp::new(&files.shadow)) {
            (Some(sent), Some(now)) => *sent != now,
            _ => true,
        }
    }

    /// Whether a local account may be used now, or None if it is not a local account.
    ///
    /// Our module can be the only one in the PAM stack, or its success can end the stack although
    /// pam_unix has refused the account. So this has to refuse what pam_unix refuses, and it can't
    /// leave the decision about a valid account to others: root could be locked out.
    pub async fn authorise(&self, account_id: &Id, current_time: OffsetDateTime) -> Option<bool> {
        let inner = self.current().await;
        let user = inner.users.get(account_id)?;
        let name = user.name.as_str();

        let Some(shadow) = inner.shadow.get(name) else {
            // Don't lock anybody out because kubidm-unixd-tasks is not running or still starting, or
            // because we could not read the line of this account.
            if !inner.shadow_enabled || inner.shadow_outdated {
                warn!(%name, "Allowing a local account without checking if it has expired, because kubidm-unixd-tasks has not sent its shadow entry.");
            } else if user.password == "x" {
                warn!(%name, "Allowing a local account without checking if it has expired, because it has no readable shadow entry.");
            }
            return Some(true);
        };

        if self.shadow_has_changed(&inner) {
            // The old dates still count: most changes are of other accounts. If pam_kubidm can read
            // the file, it doesn't use this answer.
            warn!(%name, "Checking a local account with old dates, because kubidm-unixd-tasks has not sent the last change of the shadow file yet. This only matters for programs that don't run as root. If this stays, check that it is running.");
        }

        match shadow.aging.validity(current_time) {
            AccountValidity::Valid => Some(true),
            AccountValidity::PasswordChangeRequired => {
                // We can't ask for a new password. Modules such as pam_unix can, if they are in the
                // stack. If not, refusing the account would lock it out.
                info!(%name, "The password of this local account must be changed.");
                Some(true)
            }
            AccountValidity::PasswordInactive => {
                warn!(%name, "Refusing a local account, its password has expired and was not changed in time.");
                Some(false)
            }
            AccountValidity::Expired => {
                warn!(%name, "Refusing a local account that has expired.");
                Some(false)
            }
        }
    }

    pub async fn begin_session(&self, account_id: &Id) -> SystemProviderSession {
        let inner = self.current().await;
        if inner.users.contains_key(account_id) {
            SystemProviderSession::Start
        } else {
            SystemProviderSession::Ignore
        }
    }

    pub async fn contains_group(&self, account_id: &Id) -> bool {
        let inner = self.current().await;
        inner.groups.contains_key(account_id)
    }

    pub async fn get_nssaccount(&self, account_id: &Id) -> Option<NssUser> {
        let inner = self.current().await;
        inner.users.get(account_id).map(NssUser::from)
    }

    /// The names of the local accounts with this uid, or None if the local accounts are not known.
    pub async fn local_names_of_uid(&self, uid: u32) -> Option<Vec<String>> {
        let inner = self.current().await;
        if !inner.loaded {
            return None;
        }

        if !inner.users.contains_key(&Id::Gid(uid)) {
            return Some(Vec::with_capacity(0));
        }

        // More than one local account can have the same uid.
        Some(
            inner
                .user_list
                .iter()
                .filter(|user| user.uid == uid)
                .map(|user| user.name.clone())
                .collect(),
        )
    }

    pub async fn local_names(&self) -> Arc<LocalNames> {
        self.current().await.names.clone()
    }

    /// The local groups and accounts with this gid, or None if the local groups are not known.
    pub async fn local_gid(&self, gid: u32) -> Option<LocalGid> {
        let inner = self.current().await;
        if !inner.loaded || !inner.groups_loaded {
            return None;
        }

        Some(LocalGid {
            groups: inner
                .group_list
                .iter()
                .filter(|group| group.gid == gid)
                .map(|group| group.name.clone())
                .collect(),
            accounts: inner
                .user_list
                .iter()
                .filter(|user| user.gid == gid)
                .map(|user| user.name.clone())
                .collect(),
        })
    }

    pub async fn get_nssaccounts(&self) -> Vec<NssUser> {
        let inner = self.current().await;
        inner.user_list.iter().map(NssUser::from).collect()
    }

    pub async fn get_nssgroup(&self, grp_id: &Id) -> Option<NssGroup> {
        let inner = self.current().await;
        inner.groups.get(grp_id).map(NssGroup::from)
    }

    pub async fn get_nssgroups(&self) -> Vec<NssGroup> {
        let inner = self.current().await;
        inner.group_list.iter().map(NssGroup::from).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idprovider::interface::unix_common::unix_passwd::read_etc_shadow_file;
    use std::fs;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/sh\n";
    const GROUP: &str = "root:x:0:\n";
    const DAY: time::Duration = time::Duration::DAY;
    /// The very secure passwords "a" and "b".
    const HASH_A: &str = "$6$5.bXZTIXuVv.xI3.$sAubscCJPwnBWwaLt2JR33lo539UyiDku.aH5WVSX0Tct9nGL2ePMEmrqT3POEdBlgNQ12HJBwskewGu2dpF//";
    const HASH_B: &str = "$6$5.bXZTIXuVv.xI3.$UZSu4OXJ5bqiuyqGJc66ZTSpdPtaKdpdBxnIF6MkHgQ66DUn0XXQ.I42ugjf8XUMAj4Dm.WSWk3sTk9I080.c/";

    fn user(name: &str, uid: u32) -> EtcUser {
        EtcUser {
            name: name.to_string(),
            password: "x".to_string(),
            uid,
            gid: uid,
            gecos: String::new(),
            homedir: String::new(),
            shell: String::new(),
        }
    }

    /// What the tasks daemon sends if it reads this shadow file now.
    fn etc_db(users: Vec<EtcUser>, shadow: Vec<EtcShadow>, shadow_file: &Path) -> EtcDb {
        EtcDb {
            users,
            shadow,
            groups: vec![],
            shadow_stamp: FileStamp::new(shadow_file),
        }
    }

    async fn names(provider: &SystemProvider, uid: u32) -> Option<Vec<String>> {
        provider.local_names_of_uid(uid).await
    }

    #[tokio::test]
    async fn test_local_files_are_read_when_they_change() {
        let dir = tempfile::tempdir().expect("tempdir");
        let passwd = dir.path().join("passwd");
        let group = dir.path().join("group");
        fs::write(&passwd, PASSWD).expect("write");
        fs::write(&group, GROUP).expect("write");
        let shadow_file = dir.path().join("shadow");

        // No tasks daemon.
        let provider =
            SystemProvider::new()
                .expect("provider")
                .with_files(&passwd, &group, &shadow_file);
        assert_eq!(names(&provider, 0).await, Some(vec!["root".to_string()]));
        assert_eq!(names(&provider, 1500).await, Some(vec![]));

        // A new account, by uid and by name. Tools replace the file.
        let new = dir.path().join("passwd+");
        fs::write(
            &new,
            format!("{PASSWD}bob:x:1500:1500::/home/bob:/bin/sh\n"),
        )
        .expect("write");
        fs::rename(&new, &passwd).expect("rename");
        assert_eq!(names(&provider, 1500).await, Some(vec!["bob".to_string()]));
        assert_eq!(
            provider
                .authorise(&Id::Name("bob".to_string()), OffsetDateTime::UNIX_EPOCH)
                .await,
            Some(true)
        );

        // A new group. This one is edited in place.
        fs::write(&group, format!("{GROUP}ops:x:2000:\n")).expect("write");
        assert!(provider.contains_group(&Id::Gid(2000)).await);

        // The tasks daemon sends what it has read before the last change.
        provider
            .reload(etc_db(
                vec![user("root", 0), user("old", 1501)],
                vec![],
                &shadow_file,
            ))
            .await;
        assert_eq!(names(&provider, 1500).await, Some(vec!["bob".to_string()]));
        assert_eq!(names(&provider, 1501).await, Some(vec![]));

        // A file that is gone or empty does not make the accounts unknown.
        fs::write(&passwd, "").expect("write");
        assert_eq!(names(&provider, 1500).await, Some(vec!["bob".to_string()]));
        fs::remove_file(&passwd).expect("remove");
        assert_eq!(names(&provider, 1500).await, Some(vec!["bob".to_string()]));

        // Then the tasks daemon is the only one who knows.
        provider
            .reload(etc_db(
                vec![user("root", 0), user("erin", 1502)],
                vec![],
                &shadow_file,
            ))
            .await;
        assert_eq!(names(&provider, 1500).await, Some(vec![]));
        assert_eq!(names(&provider, 1502).await, Some(vec!["erin".to_string()]));

        // An account that was removed.
        fs::write(&passwd, PASSWD).expect("write");
        assert_eq!(names(&provider, 1502).await, Some(vec![]));
    }

    #[tokio::test]
    async fn test_new_account_without_password_yet() {
        let dir = tempfile::tempdir().expect("tempdir");
        let passwd = dir.path().join("passwd");
        let group = dir.path().join("group");
        fs::write(&passwd, PASSWD).expect("write");
        fs::write(&group, GROUP).expect("write");
        let shadow_file = dir.path().join("shadow");
        fs::write(&shadow_file, "root:$6$:20000::::::\n").expect("write");
        let provider =
            SystemProvider::new()
                .expect("provider")
                .with_files(&passwd, &group, &shadow_file);

        let shadow = |name: &str| EtcShadow {
            name: name.to_string(),
            password: CryptPw::Sha512("$6$".to_string()),
            ..Default::default()
        };
        provider
            .reload(etc_db(
                vec![user("root", 0)],
                vec![shadow("root")],
                &shadow_file,
            ))
            .await;

        fs::write(&passwd, format!("{PASSWD}bob:x:1500:1500:::\n")).expect("write");
        let bob = Id::Name("bob".to_string());
        let root = Id::Name("root".to_string());
        let now = OffsetDateTime::UNIX_EPOCH;

        // Not denied: pam_unix can still check the password. The other passwords stay known.
        assert!(matches!(
            provider.auth_init(&bob, now).await,
            SystemProviderAuthInit::ShadowMissing
        ));
        assert!(matches!(
            provider.auth_init(&root, now).await,
            SystemProviderAuthInit::Begin { .. }
        ));

        // The tasks daemon has sent the passwords: this account has none.
        provider
            .reload(etc_db(
                vec![user("root", 0)],
                vec![shadow("root")],
                &shadow_file,
            ))
            .await;
        assert!(matches!(
            provider.auth_init(&bob, now).await,
            SystemProviderAuthInit::CredentialsUnavailable
        ));
    }

    async fn shadow_has_changed(provider: &SystemProvider) -> bool {
        let inner = provider.current().await;
        provider.shadow_has_changed(&inner)
    }

    /// Old dates are noticed, but still used.
    #[tokio::test]
    async fn test_shadow_file_changes_alone() {
        let dir = tempfile::tempdir().expect("tempdir");
        let passwd = dir.path().join("passwd");
        let group = dir.path().join("group");
        let shadow_file = dir.path().join("shadow");
        fs::write(&passwd, PASSWD).expect("write");
        fs::write(&group, GROUP).expect("write");
        fs::write(&shadow_file, "root:!:20000::::::\n").expect("write");
        let provider =
            SystemProvider::new()
                .expect("provider")
                .with_files(&passwd, &group, &shadow_file);

        let root = Id::Name("root".to_string());
        let now = OffsetDateTime::UNIX_EPOCH + time::Duration::days(20000);
        let shadow = |expire: Option<OffsetDateTime>| EtcShadow {
            name: "root".to_string(),
            epoch_expire_seconds: expire,
            ..Default::default()
        };

        provider
            .reload(etc_db(
                vec![user("root", 0)],
                vec![shadow(None)],
                &shadow_file,
            ))
            .await;
        assert!(!shadow_has_changed(&provider).await);
        assert_eq!(provider.authorise(&root, now).await, Some(true));

        // Tools replace the file.
        let new = dir.path().join("shadow+");
        fs::write(&new, "root:!:20000:::::1:\n").expect("write");
        fs::rename(&new, &shadow_file).expect("rename");
        assert!(shadow_has_changed(&provider).await);
        assert_eq!(provider.authorise(&root, now).await, Some(true));

        // The tasks daemon sends the change.
        provider
            .reload(etc_db(
                vec![user("root", 0)],
                vec![shadow(Some(now))],
                &shadow_file,
            ))
            .await;
        assert!(!shadow_has_changed(&provider).await);
        assert_eq!(provider.authorise(&root, now).await, Some(false));
    }

    #[tokio::test]
    async fn test_authorise_local_accounts() {
        let now = OffsetDateTime::UNIX_EPOCH + DAY * 20000;
        let id = |name: &str| Id::Name(name.to_string());

        let locked = |name: &str| EtcShadow {
            name: name.to_string(),
            password: CryptPw::Invalid,
            epoch_change_seconds: Some(now - DAY * 100),
            ..Default::default()
        };
        let names = [
            "root", "key", "expired", "inactive", "change", "aged", "noshadow",
        ];
        let users: Vec<_> = (0..)
            .zip(names)
            .map(|(uid, name)| user(name, uid))
            .collect();
        let shadow = vec![
            locked("root"),
            locked("key"),
            EtcShadow {
                epoch_expire_seconds: Some(now),
                ..locked("expired")
            },
            EtcShadow {
                days_max_password_age: Some(90),
                days_inactivity_period: Some(10),
                ..locked("inactive")
            },
            EtcShadow {
                epoch_change_seconds: Some(OffsetDateTime::UNIX_EPOCH),
                ..locked("change")
            },
            EtcShadow {
                days_max_password_age: Some(90),
                ..locked("aged")
            },
        ];

        // Nothing is known about the dates until the tasks daemon has sent them.
        let provider = SystemProvider::new().expect("provider");
        provider
            .reload(etc_db(users.clone(), vec![], Path::new("")))
            .await;
        for name in names {
            assert_eq!(
                provider.authorise(&id(name), now).await,
                Some(true),
                "{name}"
            );
        }

        provider.reload(etc_db(users, shadow, Path::new(""))).await;
        for (name, expected) in [
            // A locked password says nothing about other ways to sign in.
            ("root", Some(true)),
            ("key", Some(true)),
            ("expired", Some(false)),
            ("inactive", Some(false)),
            ("change", Some(true)),
            ("aged", Some(true)),
            ("noshadow", Some(true)),
            // Not a local account.
            ("remote", None),
        ] {
            assert_eq!(provider.authorise(&id(name), now).await, expected, "{name}");
        }

        // The day before.
        for name in ["expired", "inactive"] {
            assert_eq!(
                provider.authorise(&id(name), now - DAY).await,
                Some(true),
                "{name}"
            );
        }

        // These passwords are still locked.
        for name in names {
            assert!(matches!(
                provider.auth_init(&id(name), now).await,
                SystemProviderAuthInit::CredentialsUnavailable
            ));
        }
    }

    /// A host with a tasks daemon that sends the files when a test says so.
    struct Host {
        dir: tempfile::TempDir,
        provider: SystemProvider,
    }

    impl Host {
        fn new(shadow: &str) -> Self {
            let dir = tempfile::tempdir().expect("tempdir");
            fs::write(dir.path().join("passwd"), PASSWD).expect("write");
            fs::write(dir.path().join("group"), GROUP).expect("write");
            fs::write(dir.path().join("shadow"), shadow).expect("write");
            let provider = SystemProvider::new().expect("provider").with_files(
                &dir.path().join("passwd"),
                &dir.path().join("group"),
                &dir.path().join("shadow"),
            );
            Host { dir, provider }
        }

        /// As passwd and usermod do it.
        fn replace_shadow(&self, shadow: &str) {
            let new = self.dir.path().join("shadow+");
            fs::write(&new, shadow).expect("write");
            fs::rename(&new, self.dir.path().join("shadow")).expect("rename");
        }

        fn read(&self) -> EtcDb {
            let file = self.dir.path().join("shadow");
            let shadow = read_etc_shadow_file(&file).expect("shadow");
            etc_db(vec![user("root", 0)], shadow, &file)
        }

        async fn send(&self) {
            self.provider.reload(self.read()).await;
        }

        async fn init(&self) -> SystemProviderAuthInit {
            self.provider.auth_init(&root(), now()).await
        }

        async fn step(&self, password: &str) -> SystemAuthResult {
            let req = PamAuthRequest::Password {
                cred: password.to_string(),
            };
            self.provider
                .auth_step(&root(), &mut AuthCredHandler::Password, req)
                .await
        }

        /// Neither the start nor the check of a password uses what we have.
        async fn assert_left_to_others(&self, when: &str) {
            assert!(
                matches!(self.init().await, SystemProviderAuthInit::ShadowMissing),
                "{when}"
            );
            for password in ["a", "b"] {
                assert!(
                    matches!(self.step(password).await, SystemAuthResult::ShadowMissing),
                    "{when}: {password}"
                );
            }
        }

        async fn assert_password(&self, right: &str, wrong: &str) {
            assert!(matches!(
                self.init().await,
                SystemProviderAuthInit::Begin { .. }
            ));
            assert!(matches!(self.step(right).await, SystemAuthResult::Success));
            assert!(matches!(self.step(wrong).await, SystemAuthResult::Denied));
        }
    }

    fn root() -> Id {
        Id::Name("root".to_string())
    }

    fn now() -> OffsetDateTime {
        OffsetDateTime::UNIX_EPOCH + DAY * 20000
    }

    fn line(password: &str) -> String {
        format!("root:{password}:20000::::::\n")
    }

    #[tokio::test]
    async fn test_changed_password_counts_at_once() {
        let host = Host::new(&line(HASH_A));
        host.assert_left_to_others("before the tasks daemon has sent anything")
            .await;
        host.send().await;
        host.assert_password("a", "b").await;

        host.replace_shadow(&line(HASH_B));
        host.assert_left_to_others("another password").await;
        host.send().await;
        host.assert_password("b", "a").await;

        // Edited in place, with the same size. The clock of the file system can be too coarse for a
        // test, so set the time.
        let file = host.dir.path().join("shadow");
        fs::write(&file, line(HASH_A)).expect("write");
        fs::File::options()
            .write(true)
            .open(&file)
            .and_then(|file| file.set_modified(std::time::SystemTime::UNIX_EPOCH))
            .expect("set the time");
        host.assert_left_to_others("edited in place").await;
        host.send().await;
        host.assert_password("a", "b").await;
    }

    #[tokio::test]
    async fn test_locked_password_counts_at_once() {
        let host = Host::new(&line(HASH_A));
        host.send().await;

        let locked = line(&format!("!{HASH_A}"));
        host.replace_shadow(&locked);
        host.assert_left_to_others("locked").await;
        host.send().await;
        assert!(matches!(
            host.init().await,
            SystemProviderAuthInit::CredentialsUnavailable
        ));
        assert!(matches!(host.step("a").await, SystemAuthResult::Denied));

        // Unlocked again: nobody is refused because of what was true before.
        host.replace_shadow(&line(HASH_A));
        host.assert_left_to_others("unlocked").await;
        host.send().await;
        host.assert_password("a", "b").await;
    }

    #[tokio::test]
    async fn test_extended_account_is_not_refused() {
        let host = Host::new(&format!("root:{HASH_A}:20000:::::1:\n"));
        host.send().await;
        assert!(matches!(host.init().await, SystemProviderAuthInit::Expired));

        host.replace_shadow(&line(HASH_A));
        host.assert_left_to_others("extended").await;
    }

    /// The tasks daemon has read the file before the change, and what it has read arrives later. It
    /// also sends it again when this daemon has started again.
    #[tokio::test]
    async fn test_old_shadow_that_arrives_late() {
        let host = Host::new(&line(HASH_A));
        let old = host.read();
        host.replace_shadow(&line(HASH_B));
        host.provider.reload(old).await;
        host.assert_left_to_others("old content").await;
        host.send().await;
        host.assert_password("b", "a").await;
    }

    #[tokio::test]
    async fn test_shadow_that_can_not_be_compared() {
        // A tasks daemon of an older version.
        let host = Host::new(&line(HASH_A));
        let older = EtcDb {
            shadow_stamp: None,
            ..host.read()
        };
        host.provider.reload(older.clone()).await;
        host.assert_left_to_others("no stamp").await;

        host.send().await;
        host.assert_password("a", "b").await;

        // We can't see the file.
        fs::remove_file(host.dir.path().join("shadow")).expect("remove");
        host.assert_left_to_others("no file").await;
        host.provider.reload(older).await;
        host.assert_left_to_others("neither").await;
    }
}
