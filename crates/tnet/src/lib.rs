//! Work with Tailscale tailnets through the Tailscale API.
//!
//! This is for tailnets that are managed through the API, and above all for
//! [API-only tailnets], which have no users and no admin console. An
//! organization can hold several, each with an OAuth client of its own.
//! This library keeps track of which tailnets exist and which credential
//! opens each one.
//!
//! [`Tnet`] is the place to start. It reads the config in `~/.tnet`:
//!
//! ```no_run
//! # fn main() -> tnet::Result<()> {
//! let tnet = tnet::Tnet::open()?;
//! let tailnet = tnet.config.select_tailnet(Some("production"))?;
//! for device in tnet.devices(tailnet)? {
//!     println!("{} {}", device.machine_name(), device.is_connected());
//! }
//! # Ok(())
//! # }
//! ```
//!
//! To call the API with a credential of your own, without any config, use
//! [`api::Client`] directly.
//!
//! [API-only tailnets]: https://tailscale.com/docs/features/tailnet-creation-api

pub mod api;
pub mod config;
mod error;
mod fsutil;
pub mod model;
mod secret;
mod token;

use std::path::{Path, PathBuf};
use std::sync::Arc;

pub use crate::api::Client;
pub use crate::config::{Config, Credential, Discovery, Tailnet};
pub use crate::error::{Error, Result};
pub use crate::model::{
    Device, NewOAuthClient, OAuthClient, OrgTailnet, PostureAttributes, find_device, match_devices,
};
pub use crate::secret::Secret;
pub use crate::token::TokenCache;

/// The environment variable that moves tnet's directory from `~/.tnet`.
pub const HOME_ENV: &str = "TNET_HOME";

/// The config in tnet's home directory, and API access built on it.
///
/// [`Tnet::update`] is the way to change the config: it applies a change to
/// the config as it is in the file at that moment and writes it back, so
/// that two tnets running at once do not undo each other's work. Changes
/// made to [`Tnet::config`] directly stay in memory until [`Tnet::save`].
#[derive(Debug)]
pub struct Tnet {
    home: PathBuf,
    /// The credentials and tailnets on record.
    pub config: Config,
    tokens: Arc<TokenCache>,
}

impl Tnet {
    /// Opens `$TNET_HOME`, or `~/.tnet` if that is not set. Nothing needs
    /// to exist there yet.
    pub fn open() -> Result<Tnet> {
        let home = match std::env::var_os(HOME_ENV) {
            Some(dir) if !dir.is_empty() => PathBuf::from(dir),
            _ => std::env::home_dir().ok_or(Error::NoHome)?.join(".tnet"),
        };
        Tnet::open_at(home)
    }

    /// Opens the given directory as tnet's home.
    pub fn open_at(home: impl Into<PathBuf>) -> Result<Tnet> {
        let home = home.into();
        let config = Config::load(&home.join("config.toml"))?;
        let tokens = Arc::new(TokenCache::in_file(home.join("cache").join("tokens.json")));
        Ok(Tnet {
            home,
            config,
            tokens,
        })
    }

    /// The directory this was opened at.
    pub fn home(&self) -> &Path {
        &self.home
    }

    pub fn config_path(&self) -> PathBuf {
        self.home.join("config.toml")
    }

    /// Writes the config back to its file, as it is in memory.
    ///
    /// That replaces whatever another tnet has written there since this one
    /// was opened. [`Tnet::update`] does not.
    pub fn save(&self) -> Result<()> {
        self.config.save(&self.config_path())
    }

    /// Reads the config from its file again, for a program that stays
    /// open while another tnet may change the file. Changes made to
    /// [`Tnet::config`] directly and not saved are dropped. If the file
    /// cannot be read, the config stays as it was.
    pub fn reload(&mut self) -> Result<()> {
        self.config = Config::load(&self.config_path())?;
        Ok(())
    }

    /// Changes the config and writes it to its file, as one step.
    ///
    /// `change` is a closure that is handed the config to change. That is
    /// the config as it is in the file now, which need not be as it was
    /// when this `Tnet` was opened: another tnet may have written to it
    /// while this one waited for a secret to be typed or for the API to
    /// answer. Applying the change to what is there now is what keeps the
    /// other's work, such as a credential it has just created. A lock on a
    /// file in tnet's home keeps two such steps from overlapping.
    ///
    /// If `change` fails, nothing is written and [`Tnet::config`] stays as
    /// it was. Otherwise it becomes what was written, which drops any
    /// change made to it directly and not saved. Whatever `change` returns
    /// is passed on.
    pub fn update<T>(&mut self, change: impl FnOnce(&mut Config) -> Result<T>) -> Result<T> {
        let _lock = self.lock()?;
        let mut config = Config::load(&self.config_path())?;
        let outcome = change(&mut config)?;
        config.save(&self.config_path())?;
        self.config = config;
        Ok(outcome)
    }

    /// Takes the lock on changes to the config, waiting for any other tnet
    /// to let go of it. It is released when what this returns is dropped.
    fn lock(&self) -> Result<Option<std::fs::File>> {
        fsutil::lock(&self.home.join("config.lock"))
    }

    /// An API client that acts with the named credential.
    pub fn client(&self, credential: &str) -> Result<Client> {
        self.client_with(self.config.credential(credential)?)
    }

    /// An API client that acts with a credential that need not be in the
    /// config, for trying one out before it is saved.
    pub fn client_with(&self, credential: &Credential) -> Result<Client> {
        let mut client = Client::new(credential.resolve()?).with_token_cache(self.tokens.clone());
        if let Some(api_url) = &self.config.api_url {
            client = client.with_api_url(api_url);
        }
        Ok(client)
    }

    /// Asks the API which tailnets the named credential's organization has,
    /// and records them in the config, which is written to its file.
    pub fn discover(&mut self, credential: &str) -> Result<Discovery> {
        let found = self.client(credential)?.organization_tailnets()?;
        self.update(|config| {
            // It may have been removed while the API was being asked.
            config.credential(credential)?;
            Ok(config.merge_discovered(credential, &found))
        })
    }

    /// An API client for a tailnet, by the tailnet's name in the config.
    pub fn tailnet(&self, name: &str) -> Result<TailnetClient> {
        let tailnet = self
            .config
            .tailnets
            .get(name)
            .ok_or_else(|| Error::UnknownTailnet(name.to_string()))?;
        let credential = tailnet
            .credential()
            .ok_or_else(|| Error::NoCredential(name.to_string()))?;
        let client = self.client(credential)?;

        // An OAuth client may belong to the organization's original tailnet
        // and be used for this one all the same: it can ask for a token for
        // this tailnet. That is only done once this tailnet has turned the
        // credential away as itself, so the tailnet's own client never asks:
        // see `TailnetClient::call`. Whether the credential is the one that
        // discovered the tailnet does not come into it. That is not known
        // of a credential that was removed and added again, or of the
        // second one to list a tailnet.
        let is_oauth = matches!(
            self.config.credential(credential)?,
            Credential::Oauth { .. }
        );
        let delegate = match &tailnet.id {
            Some(id) if is_oauth => Some(client.clone().acting_in(id)),
            _ => None,
        };
        Ok(TailnetClient {
            client,
            tailnet: tailnet.id.clone().unwrap_or_else(|| api::OWN.to_string()),
            delegate,
        })
    }

    /// Lists a tailnet's devices, by the tailnet's name in the config.
    pub fn devices(&self, name: &str) -> Result<Vec<Device>> {
        self.tailnet(name)?.devices()
    }

    /// An API client for a tailnet that acts with a credential from another
    /// tailnet, whatever credential the tailnet is set to use.
    ///
    /// This is how the organization's original tailnet reaches into an
    /// API-only tailnet it created. The credential has to be an OAuth client
    /// with the `all` scope: see [`Client::acting_in`].
    pub fn tailnet_as(&self, name: &str, credential: &str) -> Result<TailnetClient> {
        let tailnet = self
            .config
            .tailnets
            .get(name)
            .ok_or_else(|| Error::UnknownTailnet(name.to_string()))?;
        let id = tailnet
            .id
            .clone()
            .ok_or_else(|| Error::NoTailnetId(name.to_string()))?;
        if !matches!(
            self.config.credential(credential)?,
            Credential::Oauth { .. }
        ) {
            return Err(Error::NotAnOAuthClient(credential.to_string()));
        }
        Ok(TailnetClient {
            client: self.client(credential)?.acting_in(&id),
            tailnet: id,
            delegate: None,
        })
    }

    /// Creates an OAuth client in a tailnet and saves it as the tailnet's
    /// credential, under `name`.
    ///
    /// `issuer` names the credential that does the creating, as in
    /// [`Tnet::tailnet_as`]. `tailnet` is the tailnet's name in the config.
    /// The config is written to its file before this returns, because the
    /// new client's secret exists nowhere else: the API shows it once.
    ///
    /// Like [`Tnet::update`], this works on the config as it is in the file
    /// and holds the lock on it, here from the checks to the last write.
    /// Another tnet can then neither take the new credential's name in the
    /// meantime nor write over its secret.
    pub fn mint(
        &mut self,
        tailnet: &str,
        issuer: &str,
        name: &str,
        request: &NewOAuthClient,
        replace: bool,
    ) -> Result<OAuthClient> {
        let _lock = self.lock()?;
        self.config = Config::load(&self.config_path())?;
        let target = self.mint_target(tailnet, issuer, name, replace)?;
        // Find out that the config can be written while nothing depends on
        // it yet.
        self.save()?;

        let created = target.create_oauth_client(request)?;
        let credential = Credential::Oauth {
            client_id: created.id.clone(),
            client_secret: Secret::parse(&created.key),
        };
        self.config.add_credential(name, credential, replace)?;
        self.config.bind(tailnet, name)?;
        self.save()?;
        Ok(created)
    }

    /// Checks everything [`Tnet::mint`] needs, short of creating anything:
    /// that the names are usable, and that the API lets `issuer` act in the
    /// tailnet. The proof of the second is the answer: the OAuth clients
    /// the tailnet has now, read as `issuer`.
    pub fn check_mint(
        &self,
        tailnet: &str,
        issuer: &str,
        name: &str,
        replace: bool,
    ) -> Result<Vec<OAuthClient>> {
        self.mint_target(tailnet, issuer, name, replace)?
            .oauth_clients()
    }

    /// The checks that need no API call, and the client to mint with.
    fn mint_target(
        &self,
        tailnet: &str,
        issuer: &str,
        name: &str,
        replace: bool,
    ) -> Result<TailnetClient> {
        // `replace` must not be a way to overwrite the credential that the
        // new one is being made with.
        if name == issuer {
            return Err(Error::WouldReplaceIssuer(name.to_string()));
        }
        self.config.check_new_credential(name, replace)?;
        self.tailnet_as(tailnet, issuer)
    }
}

/// An API client together with the tailnet it is meant for.
///
/// The credential may not be this tailnet's own: it can be an OAuth client
/// of the organization's original tailnet. It is tried as it is first. If
/// the API then says the tailnet does not exist, which is how it turns away
/// a credential from another tailnet, the credential asks for an access
/// token for this tailnet and the call is made again with that. The API
/// grants such a token to an OAuth client with the `all` scope, from the
/// tailnet that created this one.
#[derive(Debug)]
pub struct TailnetClient {
    /// The client, for calls that are not specific to the tailnet. It acts
    /// as the credential itself.
    pub client: Client,
    tailnet: String,
    /// The same credential, asking for tokens for this tailnet.
    delegate: Option<Client>,
}

impl TailnetClient {
    /// Makes an API call for the tailnet: as the credential itself, or
    /// failing that with a token for this tailnet.
    ///
    /// `request` is the call to make, as a closure that is handed the client
    /// to make it with. It may be run more than once.
    fn call<T>(&self, request: impl Fn(&Client) -> Result<T>) -> Result<T> {
        let Some(delegate) = &self.delegate else {
            return request(&self.client);
        };

        // A token for this tailnet that is still good means the credential
        // needed one last time, so skip the attempt that would fail. If the
        // token has stopped working and no new one is to be had, start over.
        if delegate.holds_token() {
            match request(delegate) {
                Err(Error::TokenExchange { .. }) => {}
                answer => return answer,
            }
        }

        let turned_away = match request(&self.client) {
            Err(err) if err.status() == Some(404) => err,
            answer => return answer,
        };
        match request(delegate) {
            // No token for this tailnet either. The first answer is the one
            // that says what the trouble is.
            Err(Error::TokenExchange { .. }) => Err(turned_away),
            answer => answer,
        }
    }

    /// Lists the tailnet's devices, with every field.
    pub fn devices(&self) -> Result<Vec<Device>> {
        self.call(|client| client.devices(&self.tailnet))
    }

    /// Fetches the posture attributes of one of the tailnet's devices.
    pub fn posture_attributes(&self, device: &Device) -> Result<PostureAttributes> {
        let id = if device.node_id.is_empty() {
            &device.id
        } else {
            &device.node_id
        };
        self.call(|client| client.device_posture_attributes(id))
    }

    /// Lists the tailnet's OAuth clients, without their secrets.
    pub fn oauth_clients(&self) -> Result<Vec<OAuthClient>> {
        self.call(|client| client.oauth_clients(&self.tailnet))
    }

    /// Creates an OAuth client in the tailnet. The answer holds its secret,
    /// which the API does not show again.
    pub fn create_oauth_client(&self, request: &NewOAuthClient) -> Result<OAuthClient> {
        self.call(|client| client.create_oauth_client(&self.tailnet, request))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn api_key(text: &str) -> Credential {
        Credential::ApiKey {
            api_key: Secret::parse(text),
        }
    }

    fn credential_names(tnet: &Tnet) -> Vec<&str> {
        tnet.config.auth.keys().map(String::as_str).collect()
    }

    #[test]
    fn an_update_keeps_what_another_tnet_wrote_meanwhile() {
        let home = tempfile::tempdir().unwrap();
        // Two tnets open the same home, as two commands started together do.
        let mut first = Tnet::open_at(home.path()).unwrap();
        let mut second = Tnet::open_at(home.path()).unwrap();

        first
            .update(|config| config.add_credential("one", api_key("tskey-api-1"), false))
            .unwrap();
        // The second still has the config as it was before that.
        assert!(second.config.auth.is_empty());
        second
            .update(|config| config.add_credential("two", api_key("tskey-api-2"), false))
            .unwrap();

        assert_eq!(credential_names(&second), ["one", "two"]);
        let reopened = Tnet::open_at(home.path()).unwrap();
        assert_eq!(credential_names(&reopened), ["one", "two"]);
    }

    #[test]
    fn a_reload_sees_what_another_tnet_wrote() {
        let home = tempfile::tempdir().unwrap();
        let mut long_lived = Tnet::open_at(home.path()).unwrap();
        let mut other = Tnet::open_at(home.path()).unwrap();
        other
            .update(|config| config.add_credential("one", api_key("tskey-api-1"), false))
            .unwrap();
        assert!(long_lived.config.auth.is_empty());

        long_lived.reload().unwrap();

        assert_eq!(credential_names(&long_lived), ["one"]);
    }

    #[test]
    fn a_failed_update_changes_nothing() {
        let home = tempfile::tempdir().unwrap();
        let mut tnet = Tnet::open_at(home.path()).unwrap();
        tnet.update(|config| config.add_credential("one", api_key("tskey-api-1"), false))
            .unwrap();

        // The first half of this change works, and the second half does not.
        let failed = tnet.update(|config| {
            config.add_credential("two", api_key("tskey-api-2"), false)?;
            config.bind("no such tailnet", "two")
        });

        assert!(matches!(failed, Err(Error::InvalidName(_))), "{failed:?}");
        assert_eq!(credential_names(&tnet), ["one"]);
        let reopened = Tnet::open_at(home.path()).unwrap();
        assert_eq!(credential_names(&reopened), ["one"]);
    }
}
