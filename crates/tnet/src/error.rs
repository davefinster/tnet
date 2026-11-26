//! The error type shared by the whole library.

use std::path::PathBuf;

/// A `Result` whose error type is [`Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// Everything that can go wrong in this library.
///
/// Variants that wrap another error expose it through
/// [`std::error::Error::source`] rather than repeating it in their own
/// message, so print the whole chain to see the cause (`anyhow`'s `{:#}`
/// does).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The API answered, with an error status.
    #[error("the Tailscale API answered {status} to {method} {path}: {message}")]
    Api {
        status: u16,
        message: String,
        method: &'static str,
        path: String,
    },

    /// The request did not produce an answer: DNS, TLS, a timeout.
    #[error("could not complete {method} {path}")]
    Transport {
        method: &'static str,
        path: String,
        #[source]
        source: Box<ureq::Error>,
    },

    /// The API answered 2xx with a body this library could not read.
    #[error("unexpected response to {method} {path}")]
    Decode {
        method: &'static str,
        path: String,
        #[source]
        source: serde_json::Error,
    },

    /// The token endpoint refused an OAuth client's id and secret, or what
    /// the client asked for. A token endpoint that fails in another way, as
    /// with a 5xx, is an [`Error::Api`].
    #[error("OAuth client {client_id} could not get an access token: {message}")]
    TokenExchange { client_id: String, message: String },

    /// A secret reference (`env:…`, `op://…`) could not be resolved.
    #[error("cannot read the secret {reference}: {message}")]
    Secret { reference: String, message: String },

    /// A file under the tnet home directory could not be read or written.
    #[error("cannot {action} {}", path.display())]
    Io {
        action: &'static str,
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    /// The config file exists but is not valid.
    #[error("{} is not a valid tnet config: {message}", path.display())]
    ConfigParse { path: PathBuf, message: String },

    /// Neither `$TNET_HOME` nor a home directory is available.
    #[error("cannot find a home directory; set TNET_HOME")]
    NoHome,

    #[error("'{0}' is not a usable name: use letters, digits, '.', '-' and '_'")]
    InvalidName(String),

    #[error("there is no credential named '{0}'")]
    UnknownCredential(String),

    #[error("there is already a {kind} named '{name}'")]
    AlreadyExists { kind: &'static str, name: String },

    #[error("there is no tailnet matching '{0}'")]
    UnknownTailnet(String),

    #[error("'{query}' matches more than one tailnet: {}", candidates.join(", "))]
    AmbiguousTailnet {
        query: String,
        candidates: Vec<String>,
    },

    /// No tailnet was named and the config does not single one out.
    #[error("no tailnet was named and there is no default")]
    NoDefaultTailnet,

    /// The tailnet has neither its own credential nor one it was discovered with.
    #[error("tailnet '{0}' has no credential")]
    NoCredential(String),

    /// The tailnet was added by hand and has not been matched to one the
    /// API lists, so there is no ID to ask the API for it by.
    #[error("tailnet '{0}' has no tailnet ID on record")]
    NoTailnetId(String),

    /// Only an OAuth client can ask for a token for another tailnet.
    #[error(
        "the credential '{0}' is an API access token, and only an OAuth client can act in another tailnet"
    )]
    NotAnOAuthClient(String),

    /// A new credential would take the name of the one creating it.
    #[error("'{0}' is the credential doing the creating, so the new one needs another name")]
    WouldReplaceIssuer(String),

    #[error("no device matches '{0}'")]
    DeviceNotFound(String),

    #[error("'{query}' matches more than one device: {}", candidates.join(", "))]
    AmbiguousDevice {
        query: String,
        candidates: Vec<String>,
    },
}

impl Error {
    /// The HTTP status, when the API itself answered with an error.
    pub fn status(&self) -> Option<u16> {
        match self {
            Error::Api { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// True when the API did not accept the credential itself: it is wrong,
    /// was revoked, or has expired.
    pub fn is_unauthenticated(&self) -> bool {
        matches!(self, Error::TokenExchange { .. }) || self.status() == Some(401)
    }

    /// True when the API accepted the credential but would not let it do
    /// this: it said so (403), or hid the resource from it (404).
    pub fn is_access_denied(&self) -> bool {
        matches!(self.status(), Some(403 | 404))
    }
}
