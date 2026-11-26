//! A client for the parts of the Tailscale API this library uses.
//!
//! One [`Client`] acts with one credential. The API reference is at
//! <https://tailscale.com/api>.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use jiff::SignedDuration;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use ureq::http::Response;

use crate::error::{Error, Result};
use crate::model::{Device, NewOAuthClient, OAuthClient, OrgTailnet, PostureAttributes};
use crate::token::TokenCache;

/// Where the Tailscale API lives.
pub const DEFAULT_API_URL: &str = "https://api.tailscale.com/api/v2";

/// In a tailnet or organization position of a path, the API reads `-` as
/// "the one this credential belongs to".
pub const OWN: &str = "-";

/// A device list with every field runs to a few kilobytes per device.
const MAX_RESPONSE_BYTES: u64 = 256 * 1024 * 1024;

/// Everything but the characters RFC 3986 allows unescaped in a path segment.
const PATH_SEGMENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// A credential in usable form: any secret reference already resolved.
#[derive(Clone)]
pub enum Auth {
    /// An API access token (`tskey-api-…`), sent as it is.
    ApiKey(String),
    /// An OAuth client. Its id and secret are exchanged for a short-lived
    /// access token, which is what gets sent.
    OAuth {
        client_id: String,
        client_secret: String,
    },
}

impl fmt::Debug for Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Auth::ApiKey(_) => f.write_str("ApiKey(<redacted>)"),
            Auth::OAuth { client_id, .. } => write!(f, "OAuth({client_id})"),
        }
    }
}

/// A Tailscale API client acting with one credential.
///
/// Calls block until the API answers. A `Client` can be shared between
/// threads. Cloning one is cheap, and the clones share their connections
/// and their token cache.
#[derive(Debug, Clone)]
pub struct Client {
    agent: ureq::Agent,
    api_url: String,
    auth: Auth,
    /// The tailnet to ask the token endpoint for, when that is not the
    /// credential's own. See [`Client::acting_in`].
    acting_in: Option<String>,
    tokens: Arc<TokenCache>,
}

impl Client {
    pub fn new(auth: Auth) -> Client {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(30)))
            .user_agent(concat!("tnet/", env!("CARGO_PKG_VERSION")))
            // Error statuses carry a message in the body, which ureq would
            // drop if it turned them into errors itself.
            .http_status_as_error(false);
        // ureq takes a proxy from the environment (HTTPS_PROXY, ALL_PROXY).
        // This crate's own tests talk to a mock on this machine, and must
        // not be sent through the proxy of whoever runs them.
        #[cfg(test)]
        let config = config.proxy(None);
        let agent = config.build().new_agent();
        Client {
            agent,
            api_url: DEFAULT_API_URL.to_string(),
            auth,
            acting_in: None,
            tokens: Arc::new(TokenCache::in_memory()),
        }
    }

    /// Talks to an API at another address: a test server, say.
    pub fn with_api_url(mut self, api_url: impl Into<String>) -> Client {
        self.api_url = api_url.into().trim_end_matches('/').to_string();
        self
    }

    /// Keeps OAuth access tokens in `tokens` rather than in a cache private
    /// to this client.
    pub fn with_token_cache(mut self, tokens: Arc<TokenCache>) -> Client {
        self.tokens = tokens;
        self
    }

    /// Makes an OAuth client act in another tailnet of its organization.
    ///
    /// An organization's original tailnet can reach into the API-only
    /// tailnets it created: one of its OAuth clients may ask the token
    /// endpoint for an access token that works in such a tailnet, named by
    /// its ID. The API allows this only to an OAuth client with the `all`
    /// scope. An API access token cannot do it, and for one this changes
    /// nothing.
    pub fn acting_in(mut self, tailnet: impl Into<String>) -> Client {
        self.acting_in = Some(tailnet.into());
        self
    }

    /// Checks that an OAuth client's id and secret are accepted, by
    /// exchanging them for a new access token. After [`Client::acting_in`]
    /// that also checks that it may act in that tailnet. An API key cannot
    /// be checked without calling something it may not be allowed to, so it
    /// passes.
    pub fn verify(&self) -> Result<()> {
        self.access_token(true).map(drop)
    }

    /// Whether there is an access token to send without asking for one:
    /// always for an API key, and for an OAuth client when one from an
    /// earlier exchange is still good.
    pub fn holds_token(&self) -> bool {
        match &self.auth {
            Auth::ApiKey(_) => true,
            Auth::OAuth { client_id, .. } => self.tokens.get(&self.cache_key(client_id)).is_some(),
        }
    }

    /// Lists the tailnets of the organization this credential belongs to:
    /// the original tailnet and any API-only ones.
    ///
    /// Needs the `tailnets:read` scope.
    pub fn organization_tailnets(&self) -> Result<Vec<OrgTailnet>> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase", default)]
        #[derive(Default)]
        struct Page {
            tailnets: Vec<OrgTailnet>,
            cursor: String,
            total_count: Option<usize>,
        }

        let path = format!("/organizations/{OWN}/tailnets");
        let mut tailnets = Vec::new();
        let mut cursor = String::new();
        loop {
            let mut query = vec![("limit", "100")];
            if !cursor.is_empty() {
                query.push(("cursor", &cursor));
            }
            let page: Page = self.get(&path, &query)?;

            let got_any = !page.tailnets.is_empty();
            tailnets.extend(page.tailnets);
            let complete = page
                .total_count
                .is_some_and(|total| tailnets.len() >= total);
            // An empty or repeated cursor also ends the list, so that a
            // surprise from the API cannot turn this into an endless loop.
            if complete || !got_any || page.cursor.is_empty() || page.cursor == cursor {
                return Ok(tailnets);
            }
            cursor = page.cursor;
        }
    }

    /// Lists a tailnet's devices, with every field.
    ///
    /// `tailnet` is a tailnet ID, or [`OWN`] for the credential's own
    /// tailnet. Needs the `devices:core:read` scope.
    pub fn devices(&self, tailnet: &str) -> Result<Vec<Device>> {
        #[derive(Deserialize, Default)]
        #[serde(default)]
        struct Devices {
            devices: Vec<Device>,
        }

        let path = format!("/tailnet/{}/devices", segment(tailnet));
        let list: Devices = self.get(&path, &[("fields", "all")])?;
        Ok(list.devices)
    }

    /// Fetches one device, with every field, by node ID or legacy ID.
    pub fn device(&self, device_id: &str) -> Result<Device> {
        let path = format!("/device/{}", segment(device_id));
        self.get(&path, &[("fields", "all")])
    }

    /// Fetches a device's posture attributes.
    ///
    /// Needs the `devices:posture_attributes:read` scope.
    pub fn device_posture_attributes(&self, device_id: &str) -> Result<PostureAttributes> {
        let path = format!("/device/{}/attributes", segment(device_id));
        self.get(&path, &[])
    }

    /// Lists a tailnet's OAuth clients. Their secrets are not part of it.
    ///
    /// Needs the `oauth_keys:read` scope.
    pub fn oauth_clients(&self, tailnet: &str) -> Result<Vec<OAuthClient>> {
        // The endpoint lists keys of every kind. Which kinds depends on the
        // credential asking, so pick out the OAuth clients by `keyType`.
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Key {
            #[serde(default)]
            key_type: String,
            #[serde(flatten)]
            client: OAuthClient,
        }
        #[derive(Deserialize, Default)]
        #[serde(default)]
        struct Keys {
            keys: Vec<Key>,
        }

        let path = format!("/tailnet/{}/keys", segment(tailnet));
        let list: Keys = self.get(&path, &[])?;
        let clients = list.keys.into_iter().filter(|key| key.key_type == "client");
        Ok(clients.map(|key| key.client).collect())
    }

    /// Creates an OAuth client in a tailnet.
    ///
    /// The answer is the only place the new client's secret ever appears:
    /// the API does not show it again. Needs the `oauth_keys` scope.
    pub fn create_oauth_client(
        &self,
        tailnet: &str,
        request: &NewOAuthClient,
    ) -> Result<OAuthClient> {
        // The same endpoint makes auth keys and federated identities;
        // `keyType` says which. `flatten` puts the request's own fields
        // beside it rather than in an object of their own.
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct CreateKey<'a> {
            key_type: &'static str,
            #[serde(flatten)]
            request: &'a NewOAuthClient,
        }

        let path = format!("/tailnet/{}/keys", segment(tailnet));
        let body = CreateKey {
            key_type: "client",
            request,
        };
        let created: OAuthClient = self.post(&path, &body)?;

        // Without both halves there is no credential to keep. Say what is
        // known of the client, since it now exists and may want deleting.
        if created.id.is_empty() || created.key.is_empty() {
            let message = format!(
                "an OAuth client was created (id '{}'), but the answer did not hold both its id \
                 and its secret",
                created.id
            );
            return Err(Error::Decode {
                method: "POST",
                path,
                source: serde::de::Error::custom(message),
            });
        }
        Ok(created)
    }

    fn get<T: DeserializeOwned>(&self, path: &str, query: &[(&str, &str)]) -> Result<T> {
        self.call("GET", path, |url, authorization| {
            self.agent
                .get(url)
                .header("Authorization", authorization)
                .query_pairs(query.iter().copied())
                .call()
        })
    }

    fn post<T: DeserializeOwned>(&self, path: &str, body: &impl Serialize) -> Result<T> {
        self.call("POST", path, |url, authorization| {
            self.agent
                .post(url)
                .header("Authorization", authorization)
                .send_json(body)
        })
    }

    /// Makes one API call and reads the answer as `T`.
    ///
    /// `send` is what differs between a GET and a POST: a closure that is
    /// handed the URL and the `Authorization` header and sends the request.
    /// It can be called twice, which is why it is an `Fn` and not an
    /// `FnOnce`.
    fn call<T: DeserializeOwned>(
        &self,
        method: &'static str,
        path: &str,
        send: impl Fn(&str, &str) -> Result<Response<ureq::Body>, ureq::Error>,
    ) -> Result<T> {
        let transport = |source: ureq::Error| Error::Transport {
            method,
            path: path.to_string(),
            source: Box::new(source),
        };
        let url = format!("{}{}", self.api_url, path);

        let mut fresh_token = false;
        loop {
            let token = self.access_token(fresh_token)?;
            let mut response = send(&url, &format!("Bearer {token}")).map_err(transport)?;
            let status = response.status().as_u16();
            let body = response
                .body_mut()
                .with_config()
                .limit(MAX_RESPONSE_BYTES)
                .read_to_string()
                .map_err(transport)?;

            // A cached access token can stop working before its hour is up,
            // if its OAuth client was revoked or replaced. Try once more
            // with a new one before reporting that. A 401 means the API did
            // nothing, so this is safe for a call that creates something.
            if status == 401 && !fresh_token && matches!(self.auth, Auth::OAuth { .. }) {
                fresh_token = true;
                continue;
            }
            if !(200..300).contains(&status) {
                return Err(Error::Api {
                    status,
                    message: error_message(&body),
                    method,
                    path: path.to_string(),
                });
            }
            return decode(&body).map_err(|source| Error::Decode {
                method,
                path: path.to_string(),
                source,
            });
        }
    }

    /// The bearer token to send. With `fresh`, an OAuth client gets a new
    /// one even if a cached one looks usable.
    fn access_token(&self, fresh: bool) -> Result<String> {
        let (client_id, client_secret) = match &self.auth {
            Auth::ApiKey(key) => return Ok(key.clone()),
            Auth::OAuth {
                client_id,
                client_secret,
            } => (client_id, client_secret),
        };

        let cache_key = self.cache_key(client_id);
        if fresh {
            self.tokens.forget(&cache_key);
        } else if let Some(token) = self.tokens.get(&cache_key) {
            return Ok(token);
        }

        let (token, expires_in) = self.exchange(client_id, client_secret)?;
        self.tokens.put(&cache_key, &token, expires_in);
        Ok(token)
    }

    /// What an OAuth client's access token is filed under in the cache.
    ///
    /// A token is good for one client in one tailnet, so both are in it.
    /// Tokens from a test server must not be mistaken for real ones, so
    /// those have its address in it too.
    fn cache_key(&self, client_id: &str) -> String {
        let mut key = client_id.to_string();
        if let Some(tailnet) = &self.acting_in {
            key.push_str(&format!(">{tailnet}"));
        }
        if self.api_url != DEFAULT_API_URL {
            key.push_str(&format!("@{}", self.api_url));
        }
        key
    }

    /// Trades an OAuth client's id and secret for an access token.
    fn exchange(&self, client_id: &str, client_secret: &str) -> Result<(String, SignedDuration)> {
        #[derive(Deserialize)]
        struct Token {
            access_token: String,
            #[serde(default = "an_hour")]
            expires_in: i64,
        }
        fn an_hour() -> i64 {
            3600
        }

        const PATH: &str = "/oauth/token";
        let refused = |message: String| Error::TokenExchange {
            client_id: client_id.to_string(),
            message: match &self.acting_in {
                Some(tailnet) => format!("{message} (it asked to act in tailnet {tailnet})"),
                None => message,
            },
        };
        let transport = |source: ureq::Error| Error::Transport {
            method: "POST",
            path: PATH.to_string(),
            source: Box::new(source),
        };

        let mut form = vec![
            ("grant_type", "client_credentials"),
            ("client_id", client_id),
            ("client_secret", client_secret),
        ];
        if let Some(tailnet) = &self.acting_in {
            form.push(("tailnet", tailnet));
        }
        let mut response = self
            .agent
            .post(format!("{}{PATH}", self.api_url))
            .send_form(form)
            .map_err(transport)?;
        let status = response.status().as_u16();
        let body = response.body_mut().read_to_string().map_err(transport)?;

        if !(200..300).contains(&status) {
            let message = error_message(&body);
            // A 4xx is the endpoint turning this client down. A 429 or a 5xx
            // is the endpoint in trouble and says nothing about the client,
            // so it is reported as the API error it is. Callers treat the
            // two differently: see `TailnetClient::call`.
            let turned_down = (400..500).contains(&status) && status != 408 && status != 429;
            return Err(if turned_down {
                refused(format!("{status} {message}"))
            } else {
                Error::Api {
                    status,
                    message,
                    method: "POST",
                    path: PATH.to_string(),
                }
            });
        }
        let token: Token = serde_json::from_str(&body).map_err(|source| Error::Decode {
            method: "POST",
            path: PATH.to_string(),
            source,
        })?;
        Ok((
            token.access_token,
            SignedDuration::from_secs(token.expires_in),
        ))
    }
}

/// Escapes text for use as one segment of a URL path.
fn segment(text: &str) -> impl fmt::Display + '_ {
    utf8_percent_encode(text, PATH_SEGMENT)
}

/// Reads a response body as `T`, treating `null` like an absent field.
///
/// The API is written in Go, where an empty list or object can be sent as
/// `null`. Dropping those lets every field fall back to its default rather
/// than failing the whole response.
fn decode<T: DeserializeOwned>(body: &str) -> Result<T, serde_json::Error> {
    fn drop_nulls(value: &mut Value) {
        match value {
            Value::Object(fields) => {
                fields.retain(|_, field| !field.is_null());
                fields.values_mut().for_each(drop_nulls);
            }
            Value::Array(items) => items.iter_mut().for_each(drop_nulls),
            _ => {}
        }
    }

    let mut value: Value = serde_json::from_str(body)?;
    drop_nulls(&mut value);
    serde_json::from_value(value)
}

/// Pulls the human-readable part out of an error response.
///
/// API errors look like `{"message": "…"}`; the token endpoint uses OAuth's
/// `{"error": "…", "error_description": "…"}`.
fn error_message(body: &str) -> String {
    let field =
        |value: &Value, name: &str| value.get(name).and_then(Value::as_str).map(str::to_string);

    let parsed: Option<Value> = serde_json::from_str(body).ok();
    let message = parsed.as_ref().and_then(|value| {
        field(value, "message")
            .or_else(|| field(value, "error_description"))
            .or_else(|| field(value, "error"))
    });
    let message = message.unwrap_or_else(|| body.trim().to_string());
    if message.is_empty() {
        "(no message)".to_string()
    } else {
        message
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mockito::Matcher;

    fn oauth_client(server: &mockito::Server) -> Client {
        let auth = Auth::OAuth {
            client_id: "kTEST".into(),
            client_secret: "tskey-client-kTEST-secret".into(),
        };
        Client::new(auth).with_api_url(server.url())
    }

    /// Answers an exchange for the client's own tailnet. The body is
    /// matched whole, so that an exchange that asks for another tailnet
    /// does not match.
    fn token_endpoint(server: &mut mockito::Server, token: &str) -> mockito::Mock {
        server
            .mock("POST", "/oauth/token")
            .match_body(
                "grant_type=client_credentials&client_id=kTEST\
                 &client_secret=tskey-client-kTEST-secret",
            )
            .with_body(format!(
                r#"{{"access_token":"{token}","token_type":"Bearer","expires_in":3600}}"#
            ))
            .create()
    }

    #[test]
    fn an_api_key_is_sent_as_the_bearer_token() {
        let mut server = mockito::Server::new();
        let devices = server
            .mock("GET", "/tailnet/-/devices")
            .match_query(Matcher::UrlEncoded("fields".into(), "all".into()))
            .match_header("authorization", "Bearer tskey-api-abc")
            .with_body(r#"{"devices":[{"nodeId":"n1CNTRL","name":"a.tail1.ts.net"}]}"#)
            .create();

        let client = Client::new(Auth::ApiKey("tskey-api-abc".into())).with_api_url(server.url());
        let list = client.devices(OWN).unwrap();

        assert_eq!(list.len(), 1);
        assert_eq!(list[0].machine_name(), "a");
        devices.assert();
    }

    #[test]
    fn an_oauth_client_is_exchanged_once_and_the_token_reused() {
        let mut server = mockito::Server::new();
        let exchange = token_endpoint(&mut server, "access-1").expect(1);
        let devices = server
            .mock("GET", "/tailnet/T1CNTRL/devices")
            .match_query(Matcher::Any)
            .match_header("authorization", "Bearer access-1")
            .with_body(r#"{"devices":[]}"#)
            .expect(2)
            .create();

        let client = oauth_client(&server);
        client.devices("T1CNTRL").unwrap();
        client.devices("T1CNTRL").unwrap();

        exchange.assert();
        devices.assert();
    }

    #[test]
    fn a_rejected_cached_token_is_replaced_once() {
        let mut server = mockito::Server::new();
        let exchange = token_endpoint(&mut server, "access-new").expect(1);
        let stale = server
            .mock("GET", "/device/n1CNTRL")
            .match_query(Matcher::Any)
            .match_header("authorization", "Bearer access-stale")
            .with_status(401)
            .with_body(r#"{"message":"invalid token"}"#)
            .expect(1)
            .create();
        let fresh = server
            .mock("GET", "/device/n1CNTRL")
            .match_query(Matcher::Any)
            .match_header("authorization", "Bearer access-new")
            .with_body(r#"{"nodeId":"n1CNTRL"}"#)
            .expect(1)
            .create();

        let tokens = Arc::new(TokenCache::in_memory());
        tokens.put(
            &format!("kTEST@{}", server.url()),
            "access-stale",
            SignedDuration::from_secs(3600),
        );
        let client = oauth_client(&server).with_token_cache(tokens);

        assert_eq!(client.device("n1CNTRL").unwrap().node_id, "n1CNTRL");
        exchange.assert();
        stale.assert();
        fresh.assert();
    }

    #[test]
    fn acting_in_another_tailnet_asks_for_a_token_of_its_own() {
        let mut server = mockito::Server::new();
        let own = token_endpoint(&mut server, "access-own").expect(1);
        let other = server
            .mock("POST", "/oauth/token")
            .match_body(Matcher::AllOf(vec![
                Matcher::UrlEncoded("client_id".into(), "kTEST".into()),
                Matcher::UrlEncoded("tailnet".into(), "T2CNTRL".into()),
            ]))
            .with_body(r#"{"access_token":"access-other","expires_in":3600}"#)
            .expect(1)
            .create();
        let devices = |server: &mut mockito::Server, tailnet: &str, token: &str| {
            server
                .mock("GET", format!("/tailnet/{tailnet}/devices").as_str())
                .match_query(Matcher::Any)
                .match_header("authorization", format!("Bearer {token}").as_str())
                .with_body(r#"{"devices":[]}"#)
                .expect(1)
                .create()
        };
        let in_own = devices(&mut server, "T1CNTRL", "access-own");
        let in_other = devices(&mut server, "T2CNTRL", "access-other");

        // Both clients share a cache, as they do when tnet makes them.
        let tokens = Arc::new(TokenCache::in_memory());
        let home = oauth_client(&server).with_token_cache(tokens.clone());
        let away = oauth_client(&server)
            .with_token_cache(tokens)
            .acting_in("T2CNTRL");
        away.devices("T2CNTRL").unwrap();
        home.devices("T1CNTRL").unwrap();

        for mock in [own, other, in_own, in_other] {
            mock.assert();
        }
    }

    #[test]
    fn a_client_knows_whether_it_holds_a_token() {
        let mut server = mockito::Server::new();
        token_endpoint(&mut server, "access-1");

        let tokens = Arc::new(TokenCache::in_memory());
        let home = oauth_client(&server).with_token_cache(tokens.clone());
        let away = home.clone().acting_in("T2CNTRL");
        assert!(!home.holds_token());

        home.verify().unwrap();
        assert!(home.holds_token());
        assert!(!away.holds_token(), "a token is for one tailnet");
        assert!(Client::new(Auth::ApiKey("key".into())).holds_token());
    }

    #[test]
    fn a_refusal_to_act_in_another_tailnet_names_the_tailnet() {
        let mut server = mockito::Server::new();
        server
            .mock("POST", "/oauth/token")
            .with_status(403)
            .with_body(r#"{"message":"not permitted"}"#)
            .create();

        let err = oauth_client(&server)
            .acting_in("T2CNTRL")
            .verify()
            .unwrap_err();

        assert!(err.is_unauthenticated());
        let text = err.to_string();
        assert!(text.contains("403 not permitted"), "{text}");
        assert!(text.contains("tailnet T2CNTRL"), "{text}");
    }

    #[test]
    fn an_oauth_client_is_created_from_a_request() {
        let mut server = mockito::Server::new();
        let create = server
            .mock("POST", "/tailnet/T2CNTRL/keys")
            .match_header("authorization", "Bearer key")
            .match_body(Matcher::Json(serde_json::json!({
                "keyType": "client",
                "description": "tnet",
                "scopes": ["devices:core:read"],
            })))
            .with_body(
                r#"{"id":"kNEWCNTRL","key":"tskey-client-kNEWCNTRL-s3cr3t","keyType":"client",
                    "created":"2026-11-26T10:00:00Z","scopes":["devices:core:read"],
                    "description":"tnet","tags":null,"userId":""}"#,
            )
            .create();

        let client = Client::new(Auth::ApiKey("key".into())).with_api_url(server.url());
        let request = NewOAuthClient {
            description: "tnet".into(),
            scopes: vec!["devices:core:read".into()],
            tags: Vec::new(),
        };
        let created = client.create_oauth_client("T2CNTRL", &request).unwrap();

        create.assert();
        assert_eq!(created.id, "kNEWCNTRL");
        assert_eq!(created.key, "tskey-client-kNEWCNTRL-s3cr3t");
        assert_eq!(created.scopes, ["devices:core:read"]);
        assert!(created.created.is_some());
        assert!(
            !format!("{created:?}").contains("s3cr3t"),
            "the secret must not show up in debug output"
        );
    }

    #[test]
    fn oauth_clients_are_picked_out_of_the_keys() {
        let mut server = mockito::Server::new();
        server
            .mock("GET", "/tailnet/T2CNTRL/keys")
            .with_body(
                r#"{"keys":[
                    {"id":"kONECNTRL","keyType":"client","scopes":["all"],"description":"first"},
                    {"id":"kAUTHCNTRL","keyType":"auth","expirySeconds":7776000},
                    {"id":"kTWOCNTRL","keyType":"client","scopes":["devices:core:read"]}]}"#,
            )
            .create();

        let client = Client::new(Auth::ApiKey("key".into())).with_api_url(server.url());
        let clients = client.oauth_clients("T2CNTRL").unwrap();

        let ids: Vec<&str> = clients.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, ["kONECNTRL", "kTWOCNTRL"]);
        assert_eq!(clients[0].description, "first");
        assert!(clients[0].key.is_empty());
    }

    #[test]
    fn a_created_client_without_a_secret_is_an_error() {
        let mut server = mockito::Server::new();
        server
            .mock("POST", "/tailnet/-/keys")
            .with_body(r#"{"id":"kNEWCNTRL","keyType":"client"}"#)
            .create();

        let client = Client::new(Auth::ApiKey("key".into())).with_api_url(server.url());
        let err = client
            .create_oauth_client(OWN, &NewOAuthClient::default())
            .unwrap_err();

        assert!(matches!(err, Error::Decode { .. }), "{err:?}");
        // The cause names the client, so that it can be found and deleted.
        let cause = std::error::Error::source(&err).unwrap().to_string();
        assert!(cause.contains("kNEWCNTRL"), "{cause}");
    }

    #[test]
    fn a_refused_oauth_client_is_reported_with_the_reason() {
        let mut server = mockito::Server::new();
        server
            .mock("POST", "/oauth/token")
            .with_status(401)
            .with_body(r#"{"error":"invalid_client","error_description":"client secret is wrong"}"#)
            .create();

        let err = oauth_client(&server).verify().unwrap_err();
        assert!(err.is_unauthenticated());
        match err {
            Error::TokenExchange { client_id, message } => {
                assert_eq!(client_id, "kTEST");
                assert!(message.contains("client secret is wrong"), "{message}");
            }
            other => panic!("expected a token exchange error, got {other:?}"),
        }
    }

    #[test]
    fn a_token_endpoint_in_trouble_is_not_a_refusal() {
        let mut server = mockito::Server::new();
        let busy = server
            .mock("POST", "/oauth/token")
            .with_status(503)
            .with_body(r#"{"message":"try again later"}"#)
            .expect(1)
            .create();

        let err = oauth_client(&server).verify().unwrap_err();
        assert_eq!(err.status(), Some(503), "{err:?}");
        assert!(!err.is_unauthenticated(), "the credential was not judged");
        assert!(err.to_string().contains("POST /oauth/token"), "{err}");
        busy.assert();

        // Nor is an answer that cannot be read.
        let mut server = mockito::Server::new();
        server
            .mock("POST", "/oauth/token")
            .with_body(r#"{"token_type":"Bearer"}"#)
            .create();
        let err = oauth_client(&server).verify().unwrap_err();
        assert!(matches!(err, Error::Decode { .. }), "{err:?}");
        assert!(!err.is_unauthenticated());
    }

    #[test]
    fn an_api_error_carries_status_and_message() {
        let mut server = mockito::Server::new();
        server
            .mock("GET", "/tailnet/T9CNTRL/devices")
            .match_query(Matcher::Any)
            .with_status(403)
            .with_body(r#"{"message":"calling actor does not have enough permissions"}"#)
            .create();

        let client = Client::new(Auth::ApiKey("key".into())).with_api_url(server.url());
        let err = client.devices("T9CNTRL").unwrap_err();

        assert_eq!(err.status(), Some(403));
        assert!(err.is_access_denied());
        assert!(!err.is_unauthenticated());
        assert!(
            err.to_string().contains("does not have enough permissions"),
            "{err}"
        );
    }

    #[test]
    fn organization_tailnets_follow_the_cursor() {
        let mut server = mockito::Server::new();
        let first = server
            .mock("GET", "/organizations/-/tailnets")
            .match_query(Matcher::UrlEncoded("limit".into(), "100".into()))
            .with_body(
                r#"{"tailnets":[{"id":"T1CNTRL","displayName":"one","orgId":"o1CNTRL",
                    "createdAt":"2025-01-01T12:00:00Z"}],"cursor":"next","totalCount":2}"#,
            )
            .create();
        // Registered later, so it wins when its stricter matcher applies.
        let second = server
            .mock("GET", "/organizations/-/tailnets")
            .match_query(Matcher::UrlEncoded("cursor".into(), "next".into()))
            .with_body(
                r#"{"tailnets":[{"id":"T2CNTRL","displayName":"two"}],"cursor":"","totalCount":2}"#,
            )
            .create();

        let client = Client::new(Auth::ApiKey("key".into())).with_api_url(server.url());
        let tailnets = client.organization_tailnets().unwrap();

        let ids: Vec<&str> = tailnets.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, ["T1CNTRL", "T2CNTRL"]);
        assert_eq!(tailnets[0].org_id, "o1CNTRL");
        assert!(tailnets[0].created_at.is_some());
        first.assert();
        second.assert();
    }

    #[test]
    fn nulls_in_a_response_read_as_absent() {
        let body = r#"{"devices":[{"nodeId":"n1CNTRL","tags":null,"addresses":null,
            "clientConnectivity":{"endpoints":null,"clientSupports":{"hairPinning":null,"udp":true}}}]}"#;
        let mut server = mockito::Server::new();
        server
            .mock("GET", "/tailnet/-/devices")
            .match_query(Matcher::Any)
            .with_body(body)
            .create();

        let client = Client::new(Auth::ApiKey("key".into())).with_api_url(server.url());
        let device = client.devices(OWN).unwrap().remove(0);

        assert!(device.tags.is_empty());
        let supports = &device.client_connectivity.unwrap().client_supports;
        assert_eq!((supports.hair_pinning, supports.udp), (None, Some(true)));
    }

    #[test]
    fn path_segments_are_escaped() {
        assert_eq!(segment("-").to_string(), "-");
        assert_eq!(segment("example.com").to_string(), "example.com");
        assert_eq!(segment("a/b c").to_string(), "a%2Fb%20c");
    }

    #[test]
    fn error_messages_come_from_either_error_shape() {
        assert_eq!(error_message(r#"{"message":"nope"}"#), "nope");
        assert_eq!(
            error_message(r#"{"error":"invalid_client"}"#),
            "invalid_client"
        );
        assert_eq!(error_message("plain text\n"), "plain text");
        assert_eq!(error_message(""), "(no message)");
    }
}
