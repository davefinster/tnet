//! The data the Tailscale API returns, as Rust types.
//!
//! Field names follow the API's JSON (camelCase there, snake_case here).
//! Every field is optional on the wire: one the API leaves out, or sends as
//! `null`, takes its default. Fields this library does not know about are
//! kept in `extra`, so re-serializing a value loses nothing.

use std::collections::BTreeMap;

use jiff::Timestamp;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Map, Value};

use crate::error::{Error, Result};

/// A tailnet as listed by the organization API.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct OrgTailnet {
    /// Stable identifier, like `T123456CNTRL`.
    pub id: String,
    pub display_name: String,
    pub org_id: String,
    /// The MagicDNS suffix (`tail1234.ts.net`). The API reports it when a
    /// tailnet is created; the list may leave it out.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns_name: Option<String>,
    #[serde(
        deserialize_with = "lenient_timestamp",
        skip_serializing_if = "Option::is_none"
    )]
    pub created_at: Option<Timestamp>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// A device (node, machine) in a tailnet.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Device {
    /// The preferred identifier, like `n292kg92CNTRL`.
    pub node_id: String,
    /// The legacy numeric identifier.
    pub id: String,
    /// The MagicDNS name: `pangolin.tailfe8c.ts.net`.
    pub name: String,
    /// The hostname the device reports for itself.
    pub hostname: String,
    /// Who registered the device. For an untagged device, its owner.
    pub user: String,
    /// Tailscale addresses, IPv4 and IPv6.
    pub addresses: Vec<String>,
    pub os: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distro: Option<Distro>,
    /// The Tailscale client version. Empty for external devices.
    pub client_version: String,
    pub update_available: bool,
    #[serde(
        deserialize_with = "lenient_timestamp",
        skip_serializing_if = "Option::is_none"
    )]
    pub created: Option<Timestamp>,
    /// Whether the device holds a connection to the control server now.
    pub connected_to_control: bool,
    /// When the device last had that connection. The API leaves it out
    /// while the device is connected, and if it never was.
    #[serde(
        deserialize_with = "lenient_timestamp",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_seen: Option<Timestamp>,
    pub key_expiry_disabled: bool,
    /// When the node key expires. See [`Device::key_expiry`].
    #[serde(
        deserialize_with = "lenient_timestamp",
        skip_serializing_if = "Option::is_none"
    )]
    pub expires: Option<Timestamp>,
    /// False while the device waits for an admin's approval.
    #[serde(default = "yes")]
    pub authorized: bool,
    /// True for a device shared in from another tailnet.
    pub is_external: bool,
    pub is_ephemeral: bool,
    /// True while more than one machine is connected with this node key.
    pub multiple_connections: bool,
    pub blocks_incoming_connections: bool,
    pub ssh_enabled: bool,
    pub machine_key: String,
    pub node_key: String,
    pub tailnet_lock_key: String,
    pub tailnet_lock_error: String,
    pub tags: Vec<String>,
    /// Routes the device asks to expose.
    pub advertised_routes: Vec<String>,
    /// Routes an admin has approved.
    pub enabled_routes: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_connectivity: Option<ClientConnectivity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub posture_identity: Option<PostureIdentity>,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// The operating system distribution a device runs.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Distro {
    pub name: String,
    pub version: String,
    pub code_name: String,
}

/// What a device reports about the network it is on.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ClientConnectivity {
    /// The UDP `ip:port` endpoints peers can try for a direct connection.
    pub endpoints: Vec<String>,
    /// True when the NAT picks a different mapping per destination, which
    /// makes direct connections hard.
    #[serde(
        rename = "mappingVariesByDestIP",
        skip_serializing_if = "Option::is_none"
    )]
    pub mapping_varies_by_dest_ip: Option<bool>,
    /// Latency to each DERP relay region, by region name.
    pub latency: BTreeMap<String, DerpLatency>,
    pub client_supports: ClientSupports,
}

/// Latency from a device to one DERP relay region.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DerpLatency {
    /// True for the region the device prefers for incoming traffic.
    pub preferred: bool,
    pub latency_ms: f64,
}

/// Network features a device found. `None` means it did not report one.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ClientSupports {
    pub hair_pinning: Option<bool>,
    pub ipv6: Option<bool>,
    pub pcp: Option<bool>,
    pub pmp: Option<bool>,
    pub udp: Option<bool>,
    pub upnp: Option<bool>,
}

/// Hardware identifiers, when the tailnet collects them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PostureIdentity {
    pub serial_numbers: Vec<String>,
    /// True if the device has not opted in to the collection.
    pub disabled: bool,
}

/// A device's posture attributes: `node:os`, `node:tsVersion`, `custom:…`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PostureAttributes {
    /// Values are strings, numbers or booleans.
    pub attributes: BTreeMap<String, Value>,
    /// When each attribute lapses, for those that do.
    pub expiries: BTreeMap<String, Timestamp>,
}

/// What to ask for when creating an OAuth client.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct NewOAuthClient {
    /// What the client is for. The API takes up to 50 letters, digits,
    /// spaces and hyphens.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// What the client may do, as scope names like `devices:core:read`. The
    /// API wants at least one.
    pub scopes: Vec<String>,
    /// The tags the client acts for. The `devices:core` and `auth_keys`
    /// scopes need some.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// An OAuth client as the API describes it on creating it.
#[derive(Clone, Default, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct OAuthClient {
    /// The client ID, like `k123456CNTRL`.
    pub id: String,
    /// The client secret (`tskey-client-…`). The API sends it once, when
    /// the client is created.
    pub key: String,
    pub description: String,
    pub scopes: Vec<String>,
    pub tags: Vec<String>,
    #[serde(deserialize_with = "lenient_timestamp")]
    pub created: Option<Timestamp>,
}

// Written by hand rather than derived, so that the secret cannot end up in
// a log through `{:?}`.
impl std::fmt::Debug for OAuthClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthClient")
            .field("id", &self.id)
            .field("key", &"<redacted>")
            .field("description", &self.description)
            .field("scopes", &self.scopes)
            .field("tags", &self.tags)
            .field("created", &self.created)
            .finish()
    }
}

/// When a device's node key stops working.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyExpiry {
    /// Key expiry is switched off for this device.
    Disabled,
    /// The key expires, or expired, at this time.
    At(Timestamp),
    /// The API gave no expiry time.
    Unknown,
}

/// Whether a device serves as an exit node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitNode {
    /// The device does not offer to be one.
    No,
    /// The device offers, and waits for an admin's approval.
    AwaitingApproval,
    /// The device offers and is approved.
    Allowed,
}

/// A device's subnet routes, sorted by how far along they are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Routes<'a> {
    /// Advertised by the device and approved by an admin: in use.
    pub approved: Vec<&'a str>,
    /// Advertised by the device, not approved yet.
    pub awaiting_approval: Vec<&'a str>,
    /// Approved, but the device does not advertise them now.
    pub not_advertised: Vec<&'a str>,
    pub exit_node: ExitNode,
}

impl Device {
    /// The machine name: the first label of the MagicDNS name.
    pub fn machine_name(&self) -> &str {
        match self.name.split('.').next() {
            Some(label) if !label.is_empty() => label,
            _ => &self.hostname,
        }
    }

    /// The tailnet's MagicDNS suffix: what follows the machine name.
    pub fn dns_suffix(&self) -> Option<&str> {
        let (_, suffix) = self.name.split_once('.')?;
        let suffix = suffix.trim_end_matches('.');
        (!suffix.is_empty()).then_some(suffix)
    }

    pub fn ipv4(&self) -> Option<&str> {
        self.addresses
            .iter()
            .map(String::as_str)
            .find(|a| !a.contains(':'))
    }

    pub fn ipv6(&self) -> Option<&str> {
        self.addresses
            .iter()
            .map(String::as_str)
            .find(|a| a.contains(':'))
    }

    /// Whether the device is connected to the control server now.
    pub fn is_connected(&self) -> bool {
        self.connected_to_control
    }

    pub fn is_tagged(&self) -> bool {
        !self.tags.is_empty()
    }

    pub fn key_expiry(&self) -> KeyExpiry {
        if self.key_expiry_disabled {
            KeyExpiry::Disabled
        } else {
            self.expires.map_or(KeyExpiry::Unknown, KeyExpiry::At)
        }
    }

    /// True if the node key has an expiry time and it has passed.
    pub fn key_expired(&self, now: Timestamp) -> bool {
        matches!(self.key_expiry(), KeyExpiry::At(at) if at <= now)
    }

    /// Sorts the device's routes into approved, waiting and unused, and
    /// takes the two exit-node routes out as [`ExitNode`].
    pub fn routes(&self) -> Routes<'_> {
        fn is_exit(route: &str) -> bool {
            route == "0.0.0.0/0" || route == "::/0"
        }
        fn subnets(routes: &[String]) -> impl Iterator<Item = &str> {
            routes.iter().map(String::as_str).filter(|r| !is_exit(r))
        }
        let advertised = |route: &str| self.advertised_routes.iter().any(|r| r == route);
        let enabled = |route: &str| self.enabled_routes.iter().any(|r| r == route);

        let exit_node = if !self.advertised_routes.iter().any(|r| is_exit(r)) {
            ExitNode::No
        } else if self.enabled_routes.iter().any(|r| is_exit(r)) {
            ExitNode::Allowed
        } else {
            ExitNode::AwaitingApproval
        };

        Routes {
            approved: subnets(&self.enabled_routes)
                .filter(|r| advertised(r))
                .collect(),
            awaiting_approval: subnets(&self.advertised_routes)
                .filter(|r| !enabled(r))
                .collect(),
            not_advertised: subnets(&self.enabled_routes)
                .filter(|r| !advertised(r))
                .collect(),
            exit_node,
        }
    }
}

/// Finds the devices a person may mean by `query`, as their positions in
/// `devices`.
///
/// The query can be a node ID, a legacy ID, a MagicDNS name, a machine name,
/// a Tailscale address or the hostname the device reports. If none of those
/// match exactly, a machine name that starts with the query matches, and
/// failing that one that contains it. Names compare case-insensitively.
///
/// The most specific of those rules that matches any device decides, and
/// the answer is every device it matches: none, the one that was meant, or
/// several when the query is ambiguous. [`find_device`] is this for when
/// only one will do.
///
/// `devices` is anything that yields `&Device`: a slice, or an iterator over
/// the devices of several tailnets, so that an exact name in one tailnet
/// beats the start of a name in another.
pub fn match_devices<'a>(devices: impl IntoIterator<Item = &'a Device>, query: &str) -> Vec<usize> {
    let devices: Vec<&Device> = devices.into_iter().collect();
    let wanted = query.trim().trim_end_matches('.').to_lowercase();
    if wanted.is_empty() {
        return Vec::new();
    }
    // `wanted` is lowercased, so the other side has to be too, by the same
    // rules. (`eq_ignore_ascii_case` would not do: it leaves a capital that
    // is not ASCII, as in a hostname, unequal to its lowercase form.)
    let same = |text: &str| text.to_lowercase() == wanted;

    // Most specific first. The first rule that matches anything decides.
    let rules: [&dyn Fn(&Device) -> bool; 4] = [
        &|d| {
            same(&d.node_id)
                || same(&d.id)
                || same(d.name.trim_end_matches('.'))
                || same(d.machine_name())
                || d.addresses.iter().any(|a| same(a))
        },
        &|d| same(&d.hostname),
        &|d| d.machine_name().to_lowercase().starts_with(&wanted),
        &|d| d.machine_name().to_lowercase().contains(&wanted),
    ];

    for rule in rules {
        let matches: Vec<usize> = (0..devices.len()).filter(|&i| rule(devices[i])).collect();
        if !matches.is_empty() {
            return matches;
        }
    }
    Vec::new()
}

/// Finds the one device a person means by `query`, by the rules of
/// [`match_devices`].
pub fn find_device<'a>(devices: &'a [Device], query: &str) -> Result<&'a Device> {
    match match_devices(devices, query).as_slice() {
        [] => Err(Error::DeviceNotFound(query.to_string())),
        [only] => Ok(&devices[*only]),
        several => Err(Error::AmbiguousDevice {
            query: query.to_string(),
            candidates: several
                .iter()
                .map(|&i| format!("{} ({})", devices[i].machine_name(), devices[i].node_id))
                .collect(),
        }),
    }
}

fn yes() -> bool {
    true
}

/// The time Go, which the API is written in, uses for "no time".
const GO_ZERO_TIME: &str = "0001-01-01T00:00:00Z";

/// Reads a timestamp, taking the API's ways of saying "none" as `None`: an
/// empty string and Go's zero time.
fn lenient_timestamp<'de, D>(deserializer: D) -> Result<Option<Timestamp>, D::Error>
where
    D: Deserializer<'de>,
{
    let text = Option::<String>::deserialize(deserializer)?;
    match text.as_deref() {
        None | Some("") | Some(GO_ZERO_TIME) => Ok(None),
        Some(text) => text.parse().map(Some).map_err(serde::de::Error::custom),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn device(value: Value) -> Device {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn reads_a_device_and_keeps_unknown_fields() {
        let d = device(json!({
            "nodeId": "nABCCNTRL",
            "name": "pangolin.tailfe8c.ts.net",
            "hostname": "pangolin-host",
            "addresses": ["100.87.74.78", "fd7a:115c:a1e0::1"],
            "connectedToControl": true,
            "created": "2022-12-01T05:23:30Z",
            "clientConnectivity": {
                "mappingVariesByDestIP": true,
                "latency": {"Sydney": {"preferred": true, "latencyMs": 12.5}},
                "clientSupports": {"udp": true}
            },
            "somethingNew": {"a": 1}
        }));

        assert_eq!(d.machine_name(), "pangolin");
        assert_eq!(d.dns_suffix(), Some("tailfe8c.ts.net"));
        assert_eq!(d.ipv4(), Some("100.87.74.78"));
        assert_eq!(d.ipv6(), Some("fd7a:115c:a1e0::1"));
        assert!(d.is_connected());
        assert!(
            d.authorized,
            "a device is authorized unless the API says otherwise"
        );
        let connectivity = d.client_connectivity.as_ref().unwrap();
        assert_eq!(connectivity.mapping_varies_by_dest_ip, Some(true));
        assert!(connectivity.latency["Sydney"].preferred);
        assert_eq!(connectivity.client_supports.udp, Some(true));
        assert_eq!(connectivity.client_supports.upnp, None);

        let again = serde_json::to_value(&d).unwrap();
        assert_eq!(again["somethingNew"], json!({"a": 1}));
        assert_eq!(
            again["clientConnectivity"]["mappingVariesByDestIP"],
            json!(true)
        );
    }

    #[test]
    fn empty_and_zero_timestamps_mean_none() {
        let d = device(json!({
            "created": "",
            "expires": "0001-01-01T00:00:00Z",
            "keyExpiryDisabled": true
        }));
        assert_eq!(d.created, None);
        assert_eq!(d.expires, None);
        assert_eq!(d.last_seen, None);
        assert_eq!(d.key_expiry(), KeyExpiry::Disabled);
    }

    #[test]
    fn key_expiry_follows_the_expires_field() {
        let d = device(json!({"expires": "2023-05-30T04:44:05Z"}));
        let expires: Timestamp = "2023-05-30T04:44:05Z".parse().unwrap();
        assert_eq!(d.key_expiry(), KeyExpiry::At(expires));
        assert!(d.key_expired("2024-01-01T00:00:00Z".parse().unwrap()));
        assert!(!d.key_expired("2023-01-01T00:00:00Z".parse().unwrap()));

        assert_eq!(device(json!({})).key_expiry(), KeyExpiry::Unknown);
    }

    #[test]
    fn sorts_routes_and_separates_the_exit_node() {
        let d = device(json!({
            "advertisedRoutes": ["10.0.0.0/16", "10.1.0.0/16", "0.0.0.0/0", "::/0"],
            "enabledRoutes": ["10.0.0.0/16", "192.168.1.0/24"]
        }));
        let routes = d.routes();
        assert_eq!(routes.approved, ["10.0.0.0/16"]);
        assert_eq!(routes.awaiting_approval, ["10.1.0.0/16"]);
        assert_eq!(routes.not_advertised, ["192.168.1.0/24"]);
        assert_eq!(routes.exit_node, ExitNode::AwaitingApproval);

        let approved = device(json!({
            "advertisedRoutes": ["0.0.0.0/0", "::/0"],
            "enabledRoutes": ["0.0.0.0/0", "::/0"]
        }));
        assert_eq!(approved.routes().exit_node, ExitNode::Allowed);
        assert_eq!(device(json!({})).routes().exit_node, ExitNode::No);
    }

    fn fleet() -> Vec<Device> {
        vec![
            device(
                json!({"nodeId": "n1CNTRL", "id": "101", "name": "web.tail1.ts.net",
                          "hostname": "web", "addresses": ["100.64.0.1"]}),
            ),
            device(
                json!({"nodeId": "n2CNTRL", "id": "102", "name": "web-1.tail1.ts.net",
                          "hostname": "web", "addresses": ["100.64.0.2", "fd7a::2"]}),
            ),
            device(
                json!({"nodeId": "n3CNTRL", "id": "103", "name": "database.tail1.ts.net",
                          "hostname": "db-host", "addresses": ["100.64.0.3"]}),
            ),
        ]
    }

    #[test]
    fn finds_a_device_by_each_identifier() {
        let fleet = fleet();
        let found = |query: &str| find_device(&fleet, query).unwrap().node_id.clone();

        assert_eq!(found("n3CNTRL"), "n3CNTRL");
        assert_eq!(found("102"), "n2CNTRL");
        assert_eq!(found("web-1.tail1.ts.net."), "n2CNTRL");
        assert_eq!(found("100.64.0.3"), "n3CNTRL");
        assert_eq!(found("FD7A::2"), "n2CNTRL");
        assert_eq!(found("db-host"), "n3CNTRL");
        assert_eq!(found("data"), "n3CNTRL");
        assert_eq!(found("abas"), "n3CNTRL");
    }

    #[test]
    fn finds_a_device_by_a_hostname_with_capitals_that_are_not_ascii() {
        let mut fleet = fleet();
        fleet[2].hostname = "J\u{dc}RGEN-PC".into();
        for query in ["J\u{dc}RGEN-PC", "j\u{fc}rgen-pc"] {
            assert_eq!(find_device(&fleet, query).unwrap().node_id, "n3CNTRL");
        }
    }

    #[test]
    fn an_exact_machine_name_beats_a_shared_hostname_or_prefix() {
        // "web" is the hostname of two devices and a prefix of "web-1", but
        // the machine name of only one.
        assert_eq!(find_device(&fleet(), "web").unwrap().node_id, "n1CNTRL");
    }

    #[test]
    fn the_most_specific_rule_decides_which_devices_match() {
        let fleet = fleet();
        // Exactly "web" is one machine; the others only share the letters.
        assert_eq!(match_devices(&fleet, "web"), [0]);
        assert_eq!(match_devices(&fleet, "we"), [0, 1]);
        assert_eq!(match_devices(&fleet, "nope"), Vec::<usize>::new());
        // Any source of devices will do, such as the tail of the list.
        assert_eq!(match_devices(fleet.iter().skip(1), "web"), [0]);
    }

    #[test]
    fn reports_ambiguous_and_missing_devices() {
        let fleet = fleet();
        match find_device(&fleet, "we") {
            Err(Error::AmbiguousDevice { candidates, .. }) => assert_eq!(candidates.len(), 2),
            other => panic!("expected an ambiguous match, got {other:?}"),
        }
        assert!(matches!(
            find_device(&fleet, "nope"),
            Err(Error::DeviceNotFound(_))
        ));
        assert!(matches!(
            find_device(&fleet, "  "),
            Err(Error::DeviceNotFound(_))
        ));
    }
}
