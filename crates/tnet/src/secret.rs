//! Secrets, and the places they can be kept.

use std::fmt;
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// A secret value, or a reference saying where to fetch it from.
///
/// In the config file this is one string:
///
/// | Written as                | Meaning                                      |
/// | ------------------------- | -------------------------------------------- |
/// | `env:NAME`                | the value of environment variable `NAME`     |
/// | `op://vault/item/field`   | a 1Password item, read with `op read`        |
/// | anything else             | the secret itself                            |
///
/// References keep the secret out of the config file; they are resolved each
/// time the secret is needed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub enum Secret {
    /// The secret itself, stored in the config file.
    Literal(String),
    /// The name of an environment variable.
    Env(String),
    /// A full `op://…` 1Password secret reference.
    Op(String),
}

impl Secret {
    /// Reads the string form described on [`Secret`].
    pub fn parse(text: &str) -> Secret {
        if let Some(name) = text.strip_prefix("env:") {
            Secret::Env(name.to_string())
        } else if text.starts_with("op://") {
            Secret::Op(text.to_string())
        } else {
            Secret::Literal(text.to_string())
        }
    }

    /// True if resolving this needs nothing outside the config file.
    pub fn is_literal(&self) -> bool {
        matches!(self, Secret::Literal(_))
    }

    /// Says where the secret lives, without revealing it.
    pub fn describe(&self) -> String {
        match self {
            Secret::Literal(_) => "stored in config".to_string(),
            Secret::Env(name) => format!("env:{name}"),
            Secret::Op(reference) => reference.clone(),
        }
    }

    /// Fetches the secret value.
    pub fn resolve(&self) -> Result<String> {
        match self {
            Secret::Literal(value) => Ok(value.clone()),
            // Trimmed like a secret that is typed, piped or read by `op`: a
            // variable filled from a file often ends in a newline, which is
            // no part of the secret and cannot be sent in a header.
            Secret::Env(name) => match std::env::var(name) {
                Ok(value) if !value.trim().is_empty() => Ok(value.trim().to_string()),
                _ => Err(self.error("the environment variable is not set")),
            },
            Secret::Op(reference) => self.read_from_1password(reference),
        }
    }

    fn read_from_1password(&self, reference: &str) -> Result<String> {
        let output = Command::new("op")
            .args(["read", "--no-newline", reference])
            .output()
            .map_err(|err| self.error(format!("could not run the 1Password CLI `op`: {err}")))?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(self.error(format!("`op read` failed: {}", stderr.trim())));
        }
        let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
        if value.is_empty() {
            return Err(self.error("`op read` returned nothing"));
        }
        Ok(value)
    }

    fn error(&self, message: impl Into<String>) -> Error {
        Error::Secret {
            reference: self.describe(),
            message: message.into(),
        }
    }
}

impl From<String> for Secret {
    fn from(text: String) -> Secret {
        Secret::parse(&text)
    }
}

impl From<Secret> for String {
    fn from(secret: Secret) -> String {
        match secret {
            Secret::Literal(value) => value,
            Secret::Env(name) => format!("env:{name}"),
            Secret::Op(reference) => reference,
        }
    }
}

/// Never prints a stored secret, so a `{:?}` of a config is safe to log.
impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Secret::Literal(_) => f.write_str("Secret(<stored>)"),
            other => write!(f, "Secret({})", other.describe()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_each_form() {
        assert_eq!(Secret::parse("env:TS_KEY"), Secret::Env("TS_KEY".into()));
        assert_eq!(
            Secret::parse("op://infra/tailscale/secret"),
            Secret::Op("op://infra/tailscale/secret".into())
        );
        assert_eq!(
            Secret::parse("tskey-client-abc-def"),
            Secret::Literal("tskey-client-abc-def".into())
        );
    }

    #[test]
    fn string_form_round_trips() {
        for text in ["env:TS_KEY", "op://vault/item/field", "tskey-api-abc"] {
            assert_eq!(String::from(Secret::parse(text)), text);
        }
    }

    #[test]
    fn debug_does_not_reveal_a_stored_secret() {
        let shown = format!("{:?}", Secret::parse("tskey-client-abc-def"));
        assert!(!shown.contains("tskey"), "{shown}");
    }

    #[test]
    fn unset_environment_variable_is_an_error() {
        let err = Secret::parse("env:TNET_TEST_SURELY_NOT_SET")
            .resolve()
            .unwrap_err();
        assert!(
            err.to_string().contains("env:TNET_TEST_SURELY_NOT_SET"),
            "{err}"
        );
    }
}
