use serde::{
    de::{self, Unexpected, Visitor},
    Deserialize, Deserializer, Serialize,
};
use std::{fmt, fmt::Display, str::FromStr};

#[derive(Debug, Serialize, Deserialize, Clone, Copy, Default, Eq, PartialEq)]
pub enum ServerRole {
    #[default]
    WriteReplica,
    WriteReplicaNoUI,
    ReadOnlyReplica,
}

impl Display for ServerRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ServerRole::WriteReplica => f.write_str("write replica"),
            ServerRole::WriteReplicaNoUI => f.write_str("write replica (no ui)"),
            ServerRole::ReadOnlyReplica => f.write_str("read only replica"),
        }
    }
}

impl FromStr for ServerRole {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "write_replica" => Ok(ServerRole::WriteReplica),
            "write_replica_no_ui" => Ok(ServerRole::WriteReplicaNoUI),
            "read_only_replica" => Ok(ServerRole::ReadOnlyReplica),
            _ => Err("Must be one of write_replica, write_replica_no_ui, read_only_replica"),
        }
    }
}

/// Kubidm: the score that zxcvbn has to give a new account or UNIX password at least. A lower one
/// than 2 can't be set.
#[derive(Debug, Clone, Copy, Default, Eq, PartialEq, Ord, PartialOrd)]
pub enum PasswordMinimumStrength {
    Two,
    Three,
    #[default]
    Four,
}

impl PasswordMinimumStrength {
    fn from_score(score: u64) -> Option<Self> {
        match score {
            2 => Some(Self::Two),
            3 => Some(Self::Three),
            4 => Some(Self::Four),
            _ => None,
        }
    }

    pub fn score(self) -> u8 {
        match self {
            Self::Two => 2,
            Self::Three => 3,
            Self::Four => 4,
        }
    }

    /// A password with this score takes more than ten to the power of this many guesses.
    pub fn guesses_log10(self) -> u8 {
        match self {
            Self::Two => 6,
            Self::Three => 8,
            Self::Four => 10,
        }
    }

    /// The characters that a password needs at least to reach this score. zxcvbn never counts more
    /// than a factor of ten for a character.
    pub fn shortest_password(self) -> usize {
        usize::from(self.guesses_log10()) + 1
    }
}

impl Display for PasswordMinimumStrength {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.score())
    }
}

impl FromStr for PasswordMinimumStrength {
    type Err = &'static str;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse::<u64>()
            .ok()
            .and_then(Self::from_score)
            .ok_or("the password strength must be 2, 3 or 4")
    }
}

impl<'de> Deserialize<'de> for PasswordMinimumStrength {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ScoreVisitor;

        impl Visitor<'_> for ScoreVisitor {
            type Value = PasswordMinimumStrength;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a password strength of 2, 3 or 4")
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                PasswordMinimumStrength::from_score(value)
                    .ok_or_else(|| E::invalid_value(Unexpected::Unsigned(value), &self))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Self::Value, E> {
                u64::try_from(value)
                    .ok()
                    .and_then(PasswordMinimumStrength::from_score)
                    .ok_or_else(|| E::invalid_value(Unexpected::Signed(value), &self))
            }
        }

        deserializer.deserialize_u64(ScoreVisitor)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn test_password_minimum_strength() {
        assert_eq!(
            PasswordMinimumStrength::default(),
            PasswordMinimumStrength::Four
        );
        for (value, strength, shortest) in [
            ("2", PasswordMinimumStrength::Two, 7),
            ("3", PasswordMinimumStrength::Three, 9),
            ("4", PasswordMinimumStrength::Four, 11),
        ] {
            assert_eq!(PasswordMinimumStrength::from_str(value), Ok(strength));
            assert_eq!(
                serde_json::from_str::<PasswordMinimumStrength>(value).unwrap(),
                strength
            );
            assert_eq!(strength.to_string(), value);
            assert_eq!(strength.shortest_password(), shortest);
        }
        for value in ["0", "1", "5", "-3", "3.5", "300", "high", "\"3\"", ""] {
            let err = PasswordMinimumStrength::from_str(value).expect_err(value);
            assert!(err.contains("2, 3 or 4"), "{err}");
            assert!(
                serde_json::from_str::<PasswordMinimumStrength>(value).is_err(),
                "{value}"
            );
        }
    }

    #[test]
    fn test_server_role_serde_roundtrip() {
        let variants = [
            ServerRole::WriteReplica,
            ServerRole::WriteReplicaNoUI,
            ServerRole::ReadOnlyReplica,
        ];
        for role in variants {
            let json = serde_json::to_string(&role).unwrap();
            let back: ServerRole = serde_json::from_str(&json).unwrap();
            assert_eq!(role, back);
        }
    }

    #[test]
    fn test_server_role_deserialize() {
        assert_eq!(
            serde_json::from_str::<ServerRole>("\"WriteReplica\"").unwrap(),
            ServerRole::WriteReplica
        );
        assert_eq!(
            serde_json::from_str::<ServerRole>("\"WriteReplicaNoUI\"").unwrap(),
            ServerRole::WriteReplicaNoUI
        );
        assert_eq!(
            serde_json::from_str::<ServerRole>("\"ReadOnlyReplica\"").unwrap(),
            ServerRole::ReadOnlyReplica
        );
    }

    #[test]
    fn test_server_role_default() {
        assert_eq!(ServerRole::default(), ServerRole::WriteReplica);
    }

    #[test]
    fn test_server_role_display() {
        assert_eq!(ServerRole::WriteReplica.to_string(), "write replica");
        assert_eq!(
            ServerRole::WriteReplicaNoUI.to_string(),
            "write replica (no ui)"
        );
        assert_eq!(ServerRole::ReadOnlyReplica.to_string(), "read only replica");
    }

    #[test]
    fn test_server_role_from_str_valid() {
        assert_eq!(
            ServerRole::from_str("write_replica").unwrap(),
            ServerRole::WriteReplica
        );
        assert_eq!(
            ServerRole::from_str("write_replica_no_ui").unwrap(),
            ServerRole::WriteReplicaNoUI
        );
        assert_eq!(
            ServerRole::from_str("read_only_replica").unwrap(),
            ServerRole::ReadOnlyReplica
        );
    }

    #[test]
    fn test_server_role_from_str_invalid() {
        assert!(ServerRole::from_str("invalid").is_err());
        assert!(ServerRole::from_str("").is_err());
        assert!(ServerRole::from_str("WriteReplica").is_err());
        assert!(ServerRole::from_str("WRITE_REPLICA").is_err());
        assert!(ServerRole::from_str("write-replica").is_err());
        assert!(ServerRole::from_str("read_only").is_err());
    }
}
