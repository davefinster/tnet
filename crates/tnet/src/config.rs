//! The config file: credentials and the tailnets they give access to.
//!
//! ```toml
//! default_tailnet = "production"
//!
//! [auth.org]                      # can list the organization's tailnets
//! type = "oauth"
//! client_id = "kAbCdEfCNTRL"
//! client_secret = "op://infra/tailscale-org/secret"
//!
//! [auth.prod]                     # the production tailnet's own client
//! type = "oauth"
//! client_id = "kGhIjKlCNTRL"
//! client_secret = "tskey-client-kGhIjKlCNTRL-…"
//!
//! [tailnets.production]
//! id = "T123456CNTRL"
//! display_name = "Production"
//! discovered_via = "org"
//! auth = "prod"
//! ```

use std::collections::BTreeMap;
use std::path::Path;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::api::Auth;
use crate::error::{Error, Result};
use crate::fsutil;
use crate::model::OrgTailnet;
use crate::secret::Secret;

/// The contents of `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// The tailnet commands act on when none is named.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_tailnet: Option<String>,
    /// An API address other than Tailscale's, for testing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_url: Option<String>,
    /// Credentials, by the name the user gave them.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub auth: BTreeMap<String, Credential>,
    /// Known tailnets, by the name they are referred to on the command line.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub tailnets: BTreeMap<String, Tailnet>,
}

/// A way to authenticate to the Tailscale API.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum Credential {
    /// An OAuth client. It does not expire, and is scoped to what it was
    /// created for.
    Oauth {
        client_id: String,
        client_secret: Secret,
    },
    /// An API access token (`tskey-api-…`). It acts as the user who made it
    /// and expires within 90 days.
    ApiKey { api_key: Secret },
}

impl Credential {
    /// Builds a credential from a secret, working out which kind it is.
    ///
    /// `value` is the resolved secret; `secret` is what to store, which may
    /// be a reference to it. Tailscale secrets say what they are:
    /// `tskey-api-…` is an API access token, and `tskey-client-<id>-…` an
    /// OAuth client secret that carries its client's ID. A secret in
    /// neither form is taken as an OAuth client secret if `client_id` says
    /// whose, and is otherwise refused with `None`.
    pub fn detect(secret: Secret, value: &str, client_id: Option<&str>) -> Option<Credential> {
        let embedded_id = value
            .strip_prefix("tskey-client-")
            .and_then(|rest| rest.split_once('-'))
            .map(|(id, _)| id)
            .filter(|id| !id.is_empty());

        if let Some(client_id) = client_id.or(embedded_id) {
            Some(Credential::Oauth {
                client_id: client_id.to_string(),
                client_secret: secret,
            })
        } else if value.starts_with("tskey-api-") {
            Some(Credential::ApiKey { api_key: secret })
        } else {
            None
        }
    }

    /// The secret this credential rests on.
    pub fn secret(&self) -> &Secret {
        match self {
            Credential::Oauth { client_secret, .. } => client_secret,
            Credential::ApiKey { api_key } => api_key,
        }
    }

    /// Resolves the secret, giving the form the API client takes.
    pub fn resolve(&self) -> Result<Auth> {
        Ok(match self {
            Credential::Oauth {
                client_id,
                client_secret,
            } => Auth::OAuth {
                client_id: client_id.clone(),
                client_secret: client_secret.resolve()?,
            },
            Credential::ApiKey { api_key } => Auth::ApiKey(api_key.resolve()?),
        })
    }
}

/// What is known about one tailnet.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Tailnet {
    /// The tailnet ID (`T123456CNTRL`). Without one, API calls address "the
    /// credential's own tailnet", which is right when the credential is the
    /// tailnet's own.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    /// The MagicDNS suffix, like `tail1234.ts.net`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub created_at: Option<Timestamp>,
    /// The credential that listed this tailnet during discovery. It is used
    /// for the tailnet too, unless `auth` names another.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub discovered_via: Option<String>,
    /// The credential to use for this tailnet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<String>,
}

impl Tailnet {
    /// The name of the credential used for this tailnet, if it has one.
    pub fn credential(&self) -> Option<&str> {
        self.auth.as_deref().or(self.discovered_via.as_deref())
    }
}

/// What a discovery changed in the config. Each list holds tailnet names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Discovery {
    /// Tailnets not known before.
    pub added: Vec<String>,
    /// Known tailnets whose details changed.
    pub updated: Vec<String>,
    /// Known tailnets that are as they were.
    pub unchanged: Vec<String>,
    /// Tailnets this credential listed before and no longer does. They are
    /// left in the config.
    pub missing: Vec<String>,
}

impl Config {
    /// Reads the config at `path`. A missing file is an empty config.
    pub fn load(path: &Path) -> Result<Config> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Config::default()),
            Err(source) => {
                return Err(Error::Io {
                    action: "read",
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        toml::from_str(&text).map_err(|err| Error::ConfigParse {
            path: path.to_path_buf(),
            message: parse_error_message(&text, &err),
        })
    }

    /// Writes the config to `path`, readable by the owner only.
    pub fn save(&self, path: &Path) -> Result<()> {
        let text = toml::to_string_pretty(self).map_err(|err| Error::ConfigParse {
            path: path.to_path_buf(),
            message: err.to_string(),
        })?;
        fsutil::write_private(path, text.as_bytes())
    }

    /// Looks up a credential by name.
    pub fn credential(&self, name: &str) -> Result<&Credential> {
        self.auth
            .get(name)
            .ok_or_else(|| Error::UnknownCredential(name.to_string()))
    }

    /// Adds a credential, or with `replace` overwrites the one of that name.
    pub fn add_credential(
        &mut self,
        name: &str,
        credential: Credential,
        replace: bool,
    ) -> Result<()> {
        self.check_new_credential(name, replace)?;
        self.auth.insert(name.to_string(), credential);
        Ok(())
    }

    /// Checks that [`Config::add_credential`] would accept `name`, for when
    /// that has to be known before there is a credential to add.
    pub fn check_new_credential(&self, name: &str, replace: bool) -> Result<()> {
        check_name(name)?;
        if self.auth.contains_key(name) && !replace {
            return Err(Error::AlreadyExists {
                kind: "credential",
                name: name.to_string(),
            });
        }
        Ok(())
    }

    /// Removes a credential, and every tailnet's reference to it. Returns
    /// the names of the tailnets that are left without one.
    pub fn remove_credential(&mut self, name: &str) -> Result<Vec<String>> {
        if self.auth.remove(name).is_none() {
            return Err(Error::UnknownCredential(name.to_string()));
        }
        let mut stranded = Vec::new();
        for (tailnet_name, tailnet) in &mut self.tailnets {
            let used = tailnet.credential() == Some(name);
            for reference in [&mut tailnet.auth, &mut tailnet.discovered_via] {
                if reference.as_deref() == Some(name) {
                    *reference = None;
                }
            }
            if used && tailnet.credential().is_none() {
                stranded.push(tailnet_name.clone());
            }
        }
        Ok(stranded)
    }

    /// Finds the tailnet a person means by `query`, returning its name.
    ///
    /// A name matches first; then a tailnet ID, a display name or a DNS
    /// name; then the start of a name, if only one name starts that way.
    pub fn find_tailnet(&self, query: &str) -> Result<&str> {
        if let Some((name, _)) = self.tailnets.get_key_value(query) {
            return Ok(name);
        }

        let same = |field: &Option<String>| {
            field
                .as_deref()
                .is_some_and(|text| text.eq_ignore_ascii_case(query))
        };
        let by_detail = |tailnet: &Tailnet| {
            tailnet.id.as_deref() == Some(query)
                || same(&tailnet.display_name)
                || same(&tailnet.dns_name)
        };
        // Names keep the letter case they were given, so both sides are
        // lowercased: lowercasing only the query would never match a name
        // that has a capital in it.
        let by_prefix = |name: &str| {
            !query.is_empty() && name.to_lowercase().starts_with(&query.to_lowercase())
        };

        let mut candidates: Vec<&str> = self
            .tailnets
            .iter()
            .filter(|(_, tailnet)| by_detail(tailnet))
            .map(|(name, _)| name.as_str())
            .collect();
        if candidates.is_empty() {
            candidates = self
                .tailnets
                .keys()
                .map(String::as_str)
                .filter(|name| by_prefix(name))
                .collect();
        }

        match candidates.as_slice() {
            [] => Err(Error::UnknownTailnet(query.to_string())),
            [name] => Ok(*name),
            several => Err(Error::AmbiguousTailnet {
                query: query.to_string(),
                candidates: several.iter().map(|name| name.to_string()).collect(),
            }),
        }
    }

    /// The tailnet to act on: the one `query` names, else the default, else
    /// the only one there is.
    pub fn select_tailnet(&self, query: Option<&str>) -> Result<&str> {
        if let Some(query) = query.or(self.default_tailnet.as_deref()) {
            return self.find_tailnet(query);
        }
        let mut names = self.tailnets.keys();
        match (names.next(), names.next()) {
            (Some(only), None) => Ok(only),
            _ => Err(Error::NoDefaultTailnet),
        }
    }

    /// Makes a credential the one used for a tailnet. A tailnet that is not
    /// known yet is added under `tailnet` as its name. Returns that name.
    pub fn bind(&mut self, tailnet: &str, credential: &str) -> Result<String> {
        self.credential(credential)?;
        let name = match self.find_tailnet(tailnet) {
            Ok(name) => name.to_string(),
            Err(Error::UnknownTailnet(_)) => {
                check_name(tailnet)?;
                tailnet.to_string()
            }
            Err(other) => return Err(other),
        };
        self.tailnets.entry(name.clone()).or_default().auth = Some(credential.to_string());
        Ok(name)
    }

    /// Gives a tailnet another name, keeping the default pointed at it.
    pub fn rename_tailnet(&mut self, tailnet: &str, new_name: &str) -> Result<String> {
        let old_name = self.find_tailnet(tailnet)?.to_string();
        check_name(new_name)?;
        if old_name != new_name && self.tailnets.contains_key(new_name) {
            return Err(Error::AlreadyExists {
                kind: "tailnet",
                name: new_name.to_string(),
            });
        }
        if let Some(entry) = self.tailnets.remove(&old_name) {
            self.tailnets.insert(new_name.to_string(), entry);
        }
        if self.default_tailnet.as_deref() == Some(old_name.as_str()) {
            self.default_tailnet = Some(new_name.to_string());
        }
        Ok(old_name)
    }

    /// Forgets a tailnet. Returns the name it was known by.
    pub fn remove_tailnet(&mut self, tailnet: &str) -> Result<String> {
        let name = self.find_tailnet(tailnet)?.to_string();
        self.tailnets.remove(&name);
        if self.default_tailnet.as_deref() == Some(name.as_str()) {
            self.default_tailnet = None;
        }
        Ok(name)
    }

    /// Records the tailnets that `credential` listed.
    ///
    /// A listed tailnet is matched to a known one by ID. Failing that it is
    /// matched to a known tailnet that has no ID yet and is named like it,
    /// after its display name or after its ID, which is how a tailnet added
    /// by hand gets its details. Otherwise it is added, named after its
    /// display name.
    pub fn merge_discovered(&mut self, credential: &str, found: &[OrgTailnet]) -> Discovery {
        let mut report = Discovery::default();

        for listed in found {
            let known = self
                .tailnets
                .iter()
                .find(|(_, t)| t.id.as_deref() == Some(&listed.id));
            let known = known.map(|(name, _)| name.clone());
            let slug = slugify(&listed.display_name);

            let (name, is_new) = match known.or_else(|| self.added_by_hand(&slug, &listed.id)) {
                Some(name) => (name, false),
                None => (self.unused_name(&slug, &listed.id), true),
            };

            let entry = self.tailnets.entry(name.clone()).or_default();
            let before = entry.clone();
            entry.id = Some(listed.id.clone());
            entry.display_name = non_empty(&listed.display_name).or(entry.display_name.take());
            entry.org_id = non_empty(&listed.org_id).or(entry.org_id.take());
            entry.dns_name = listed.dns_name.clone().or(entry.dns_name.take());
            entry.created_at = listed.created_at.or(entry.created_at);
            // The first credential to list a tailnet keeps the credit, for
            // as long as it exists.
            let credited = entry
                .discovered_via
                .as_ref()
                .is_some_and(|c| self.auth.contains_key(c));
            if !credited {
                entry.discovered_via = Some(credential.to_string());
            }

            let list = if is_new {
                &mut report.added
            } else if *entry != before {
                &mut report.updated
            } else {
                &mut report.unchanged
            };
            list.push(name);
        }

        for (name, tailnet) in &self.tailnets {
            let listed_before = tailnet.discovered_via.as_deref() == Some(credential);
            let listed_now = found
                .iter()
                .any(|listed| Some(&listed.id) == tailnet.id.as_ref());
            if listed_before && !listed_now {
                report.missing.push(name.clone());
            }
        }
        report
    }

    /// The name of the tailnet that was added by hand for a listed one, if
    /// there is one: a tailnet with no ID yet, named after the listed
    /// tailnet's display name (`slug`, as discovery would name it) or after
    /// its ID. Someone who attaches a credential before discovering uses
    /// one or the other, and without this the tailnet would be on record
    /// twice. The name as it stands is looked for first, then one that
    /// differs from it in letter case only.
    fn added_by_hand(&self, slug: &str, id: &str) -> Option<String> {
        let without_id = |name: &str| self.tailnets.get(name).is_some_and(|t| t.id.is_none());
        // An empty display name gives an empty slug, which names nothing.
        let wanted = [slug, id].into_iter().filter(|name| !name.is_empty());

        for name in wanted.clone() {
            if without_id(name) {
                return Some(name.to_string());
            }
        }
        for name in wanted {
            let found = self
                .tailnets
                .keys()
                .find(|known| known.eq_ignore_ascii_case(name) && without_id(known));
            if let Some(found) = found {
                return Some(found.clone());
            }
        }
        None
    }

    /// A tailnet name based on `slug` that nothing uses yet.
    fn unused_name(&self, slug: &str, id: &str) -> String {
        let base = if slug.is_empty() {
            slugify(id)
        } else {
            slug.to_string()
        };
        let mut name = base.clone();
        let mut n = 2;
        while self.tailnets.contains_key(&name) {
            name = format!("{base}-{n}");
            n += 1;
        }
        name
    }
}

/// Says what is wrong with the config and where, without quoting it.
///
/// The error's own `Display` shows the line the mistake is on, and that line
/// can be one that holds a secret. An error message ends up on a terminal,
/// in a log or in a bug report, so the line is left out.
fn parse_error_message(text: &str, err: &toml::de::Error) -> String {
    // `span` is the range of bytes in `text` that the error is about.
    let Some(before) = err.span().and_then(|span| text.get(..span.start)) else {
        return err.message().to_string();
    };
    let line = before.matches('\n').count() + 1;
    let column = before.chars().rev().take_while(|c| *c != '\n').count() + 1;
    format!("line {line}, column {column}: {}", err.message())
}

fn non_empty(text: &str) -> Option<String> {
    (!text.is_empty()).then(|| text.to_string())
}

/// Names are typed on command lines and used as TOML keys, so keep them
/// free of anything that needs quoting.
fn check_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && !name.starts_with('-')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    if ok {
        Ok(())
    } else {
        Err(Error::InvalidName(name.to_string()))
    }
}

/// Turns a display name into a name that is easy to type:
/// `Production staging` becomes `production-staging`.
fn slugify(text: &str) -> String {
    let mut slug = String::new();
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '.' | '_') {
            slug.push(c.to_ascii_lowercase());
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    slug.trim_matches('-').to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oauth(id: &str) -> Credential {
        Credential::Oauth {
            client_id: id.into(),
            client_secret: Secret::parse("env:SECRET"),
        }
    }

    fn listed(id: &str, display_name: &str) -> OrgTailnet {
        OrgTailnet {
            id: id.into(),
            display_name: display_name.into(),
            org_id: "o1CNTRL".into(),
            ..OrgTailnet::default()
        }
    }

    fn config_with_org() -> Config {
        let mut config = Config::default();
        config.add_credential("org", oauth("kORG"), false).unwrap();
        config
    }

    #[test]
    fn a_config_round_trips_through_its_file() {
        let mut config = config_with_org();
        config
            .add_credential(
                "me",
                Credential::ApiKey {
                    api_key: Secret::parse("tskey-api-abc"),
                },
                false,
            )
            .unwrap();
        config.merge_discovered("org", &[listed("T1CNTRL", "Production staging")]);
        config.bind("production-staging", "me").unwrap();
        config.default_tailnet = Some("production-staging".into());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        config.save(&path).unwrap();

        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("[auth.org]"), "{text}");
        assert!(text.contains(r#"type = "oauth""#), "{text}");
        assert!(text.contains(r#"type = "api-key""#), "{text}");
        assert_eq!(Config::load(&path).unwrap(), config);
    }

    #[test]
    fn a_missing_file_is_an_empty_config_and_a_broken_one_an_error() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            Config::load(&dir.path().join("absent.toml")).unwrap(),
            Config::default()
        );

        let path = dir.path().join("config.toml");
        std::fs::write(&path, "[auth.org]\ntype = \"password\"\n").unwrap();
        assert!(matches!(
            Config::load(&path),
            Err(Error::ConfigParse { .. })
        ));
    }

    #[test]
    fn a_broken_file_is_reported_without_quoting_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        // The closing quote of the secret is missing.
        let text = "[auth.org]\ntype = \"oauth\"\nclient_id = \"kORG\"\n\
                    client_secret = \"tskey-client-kORG-s3cr3t\n";
        std::fs::write(&path, text).unwrap();

        let err = Config::load(&path).unwrap_err().to_string();
        assert!(err.contains("line 4, column "), "{err}");
        assert!(!err.contains("s3cr3t"), "{err}");
    }

    #[test]
    fn detects_the_kind_of_credential_from_the_secret() {
        let stored = || Secret::parse("env:X");

        assert_eq!(
            Credential::detect(stored(), "tskey-client-kABC123CNTRL-s3cr3t", None),
            Some(oauth_with("kABC123CNTRL", stored()))
        );
        assert_eq!(
            Credential::detect(stored(), "tskey-api-kXYZ-s3cr3t", None),
            Some(Credential::ApiKey { api_key: stored() })
        );
        // An explicit client ID wins over the one in the secret.
        assert_eq!(
            Credential::detect(stored(), "tskey-client-kABC123CNTRL-s3cr3t", Some("kOTHER")),
            Some(oauth_with("kOTHER", stored()))
        );
        assert_eq!(
            Credential::detect(stored(), "opaque", Some("kID")),
            Some(oauth_with("kID", stored()))
        );
        assert_eq!(Credential::detect(stored(), "opaque", None), None);
    }

    fn oauth_with(id: &str, secret: Secret) -> Credential {
        Credential::Oauth {
            client_id: id.into(),
            client_secret: secret,
        }
    }

    #[test]
    fn discovery_adds_then_updates_then_reports_missing() {
        let mut config = config_with_org();

        let first = config.merge_discovered(
            "org",
            &[
                listed("T1CNTRL", "Production staging"),
                listed("T2CNTRL", "dev"),
            ],
        );
        assert_eq!(first.added, ["production-staging", "dev"]);
        assert_eq!(config.tailnets["dev"].id.as_deref(), Some("T2CNTRL"));
        assert_eq!(config.tailnets["dev"].credential(), Some("org"));

        // T1 was renamed upstream; T2 is gone.
        let second = config.merge_discovered("org", &[listed("T1CNTRL", "Production")]);
        assert_eq!(second.updated, ["production-staging"]);
        assert_eq!(second.missing, ["dev"]);
        assert!(second.added.is_empty());
        assert_eq!(
            config.tailnets["production-staging"]
                .display_name
                .as_deref(),
            Some("Production")
        );
        assert!(
            config.tailnets.contains_key("dev"),
            "a missing tailnet is kept"
        );

        let third = config.merge_discovered("org", &[listed("T1CNTRL", "Production")]);
        assert_eq!(third.unchanged, ["production-staging"]);
    }

    #[test]
    fn discovery_fills_in_a_tailnet_added_by_hand() {
        let mut config = config_with_org();
        config.add_credential("ss", oauth("kSS"), false).unwrap();
        config.bind("shared-services", "ss").unwrap();

        let report = config.merge_discovered("org", &[listed("T9CNTRL", "shared-services")]);

        assert_eq!(report.updated, ["shared-services"]);
        let tailnet = &config.tailnets["shared-services"];
        assert_eq!(tailnet.id.as_deref(), Some("T9CNTRL"));
        assert_eq!(
            tailnet.credential(),
            Some("ss"),
            "its own credential still wins"
        );
        assert_eq!(config.tailnets.len(), 1);
    }

    #[test]
    fn discovery_fills_in_a_tailnet_named_after_its_id_or_with_capitals() {
        let mut config = config_with_org();
        config
            .add_credential("prod", oauth("kPROD"), false)
            .unwrap();
        config.add_credential("lab", oauth("kLAB"), false).unwrap();
        // Attached before discovery: one under the ID that creating the
        // tailnet returned, one under its display name as it is written.
        config.bind("T1CNTRL", "prod").unwrap();
        config.bind("Lab", "lab").unwrap();

        let report = config.merge_discovered(
            "org",
            &[listed("T1CNTRL", "Production"), listed("T2CNTRL", "lab")],
        );

        assert_eq!(report.updated, ["T1CNTRL", "Lab"]);
        assert!(report.added.is_empty(), "{report:?}");
        assert_eq!(config.tailnets.len(), 2, "no tailnet is on record twice");
        assert_eq!(config.tailnets["T1CNTRL"].id.as_deref(), Some("T1CNTRL"));
        assert_eq!(config.tailnets["T1CNTRL"].credential(), Some("prod"));
        assert_eq!(config.tailnets["Lab"].id.as_deref(), Some("T2CNTRL"));
        assert_eq!(config.tailnets["Lab"].credential(), Some("lab"));
    }

    #[test]
    fn discovery_keeps_names_apart() {
        let mut config = config_with_org();
        config.merge_discovered(
            "org",
            &[
                listed("T1CNTRL", "Edge"),
                listed("T2CNTRL", "edge"),
                listed("T3CNTRL", ""),
            ],
        );
        let names: Vec<&str> = config.tailnets.keys().map(String::as_str).collect();
        assert_eq!(names, ["edge", "edge-2", "t3cntrl"]);
    }

    #[test]
    fn finds_tailnets_by_name_id_display_name_and_prefix() {
        let mut config = config_with_org();
        config.merge_discovered(
            "org",
            &[
                listed("T1CNTRL", "Production Staging"),
                listed("T2CNTRL", "Production"),
                listed("T3CNTRL", "dev"),
            ],
        );

        assert_eq!(config.find_tailnet("dev").unwrap(), "dev");
        assert_eq!(
            config.find_tailnet("T1CNTRL").unwrap(),
            "production-staging"
        );
        assert_eq!(
            config.find_tailnet("production staging").unwrap(),
            "production-staging"
        );
        assert_eq!(
            config.find_tailnet("production").unwrap(),
            "production",
            "an exact name beats a prefix"
        );
        assert_eq!(config.find_tailnet("d").unwrap(), "dev");
        assert!(matches!(
            config.find_tailnet("prod"),
            Err(Error::AmbiguousTailnet { .. })
        ));
        assert!(matches!(
            config.find_tailnet("nope"),
            Err(Error::UnknownTailnet(_))
        ));

        // A name given by hand keeps its capitals, and its start still
        // finds it, however that is typed.
        config.bind("Lab-EU", "org").unwrap();
        assert_eq!(config.find_tailnet("Lab").unwrap(), "Lab-EU");
        assert_eq!(config.find_tailnet("lab").unwrap(), "Lab-EU");
    }

    #[test]
    fn selects_the_named_then_default_then_only_tailnet() {
        let mut config = config_with_org();
        assert!(matches!(
            config.select_tailnet(None),
            Err(Error::NoDefaultTailnet)
        ));

        config.merge_discovered("org", &[listed("T1CNTRL", "one")]);
        assert_eq!(config.select_tailnet(None).unwrap(), "one");

        config.merge_discovered("org", &[listed("T1CNTRL", "one"), listed("T2CNTRL", "two")]);
        assert!(matches!(
            config.select_tailnet(None),
            Err(Error::NoDefaultTailnet)
        ));

        config.default_tailnet = Some("two".into());
        assert_eq!(config.select_tailnet(None).unwrap(), "two");
        assert_eq!(config.select_tailnet(Some("one")).unwrap(), "one");
    }

    #[test]
    fn removing_a_credential_unbinds_it() {
        let mut config = config_with_org();
        config.add_credential("ss", oauth("kSS"), false).unwrap();
        config.merge_discovered("org", &[listed("T1CNTRL", "one"), listed("T2CNTRL", "two")]);
        config.bind("one", "ss").unwrap();

        // "one" falls back to the credential that discovered it.
        assert_eq!(
            config.remove_credential("ss").unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(config.tailnets["one"].credential(), Some("org"));

        assert_eq!(config.remove_credential("org").unwrap(), ["one", "two"]);
        assert_eq!(config.tailnets["one"].credential(), None);
        assert!(matches!(
            config.remove_credential("org"),
            Err(Error::UnknownCredential(_))
        ));
    }

    #[test]
    fn renaming_and_removing_follow_the_default() {
        let mut config = config_with_org();
        config.merge_discovered(
            "org",
            &[
                listed("T1CNTRL", "shared-services"),
                listed("T2CNTRL", "two"),
            ],
        );
        config.default_tailnet = Some("shared-services".into());

        config.rename_tailnet("shared", "ss").unwrap();
        assert_eq!(config.default_tailnet.as_deref(), Some("ss"));
        assert_eq!(config.tailnets["ss"].id.as_deref(), Some("T1CNTRL"));
        assert!(matches!(
            config.rename_tailnet("ss", "two"),
            Err(Error::AlreadyExists { .. })
        ));
        assert!(matches!(
            config.rename_tailnet("ss", "bad name"),
            Err(Error::InvalidName(_))
        ));

        config.remove_tailnet("ss").unwrap();
        assert_eq!(config.default_tailnet, None);
    }

    #[test]
    fn names_must_be_plain() {
        let mut config = Config::default();
        for bad in ["", "has space", "-flag", "a/b"] {
            assert!(
                matches!(
                    config.add_credential(bad, oauth("k"), false),
                    Err(Error::InvalidName(_))
                ),
                "{bad:?}"
            );
        }
        config
            .add_credential("ok.name_1-x", oauth("k"), false)
            .unwrap();
        assert!(matches!(
            config.add_credential("ok.name_1-x", oauth("k"), false),
            Err(Error::AlreadyExists { .. })
        ));
        config
            .add_credential("ok.name_1-x", oauth("k2"), true)
            .unwrap();
    }
}
