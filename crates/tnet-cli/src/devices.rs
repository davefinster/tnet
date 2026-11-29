//! `tnet devices` and `tnet device`: what is on a tailnet.

use std::process::ExitCode;

use anstream::{eprintln, print, println};
use anstyle::Style;
use clap::Args;
use jiff::Timestamp;
use serde_json::{Value, json};
use tnet::model::{ExitNode, KeyExpiry};
use tnet::{Device, Error, PostureAttributes, Tnet, match_devices};

use crate::ui::{self, Cell, Fields, Table};
use crate::{Selection, Subject};

/// A key this close to expiring is worth pointing out in a list.
const EXPIRY_WARNING_DAYS: i64 = 14;

#[derive(Args)]
pub struct ListArgs {
    #[command(flatten)]
    selection: Selection,

    /// Only devices that are connected now
    #[arg(long, conflicts_with = "offline")]
    online: bool,

    /// Only devices that are not connected now
    #[arg(long)]
    offline: bool,

    /// Only devices with this tag. `tag:` may be left off
    #[arg(long, value_name = "TAG")]
    tag: Option<String>,

    /// Print the devices as JSON, as the API describes them: an array, or
    /// with -A an object of arrays by tailnet name
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
pub struct ShowArgs {
    /// The device: its machine name, MagicDNS name, Tailscale address or
    /// node ID. The start of a name is enough if nothing else starts so
    device: String,

    #[command(flatten)]
    selection: Selection,

    /// Print the device as JSON, as the API describes it, with `tailnet`
    /// and `postureAttributes` added
    #[arg(long)]
    json: bool,
}

/// Fetches the device lists of several tailnets at once, in the order given.
fn fetch(tnet: &Tnet, names: &[String]) -> Vec<(String, tnet::Result<Vec<Device>>)> {
    std::thread::scope(|scope| {
        let requests: Vec<_> = names
            .iter()
            .map(|name| scope.spawn(move || tnet.devices(name)))
            .collect();
        names
            .iter()
            .zip(requests)
            .map(|(name, request)| {
                let devices = request
                    .join()
                    .unwrap_or_else(|panic| std::panic::resume_unwind(panic));
                (name.clone(), devices)
            })
            .collect()
    })
}

pub fn list(tnet: &Tnet, args: ListArgs) -> anyhow::Result<ExitCode> {
    let names = args.selection.names(tnet)?;
    let now = Timestamp::now();
    let wanted_tag = args.tag.as_deref().map(crate::full_tag);
    let wanted = |device: &Device| {
        (!args.online || device.is_connected())
            && (!args.offline || !device.is_connected())
            && wanted_tag
                .as_ref()
                .is_none_or(|tag| device.tags.contains(tag))
    };

    let mut failed = false;
    let mut json_out = serde_json::Map::new();
    for (i, (name, result)) in fetch(tnet, &names).into_iter().enumerate() {
        let several = names.len() > 1;
        if several && !args.json {
            if i > 0 {
                println!();
            }
            println!("{}", ui::paint(ui::BOLD, &name));
        }
        let mut devices = match result {
            Ok(devices) => devices,
            Err(err) => {
                failed = true;
                crate::report(tnet, Subject::Tailnet(&name), &err);
                continue;
            }
        };
        let total = devices.len();
        devices.retain(wanted);
        devices.sort_by_key(|device| device.machine_name().to_lowercase());

        if args.json {
            json_out.insert(name, serde_json::to_value(&devices)?);
        } else {
            print_list(&devices, total, now);
        }
    }

    if args.json {
        // With -A the result is keyed by tailnet, however many there are,
        // so that its shape does not depend on the config.
        let value = if args.selection.all {
            Some(Value::Object(json_out))
        } else {
            json_out.into_iter().next().map(|(_, devices)| devices)
        };
        if let Some(value) = value {
            println!("{}", serde_json::to_string_pretty(&value)?);
        }
    }
    Ok(if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    })
}

/// Prints devices as a table, with a line under it that sums them up.
/// `total` is how many devices the tailnet has, of which `devices` may be
/// only some.
pub fn print_list(devices: &[Device], total: usize, now: Timestamp) {
    if total == 0 {
        println!("No devices.");
        return;
    }
    if !devices.is_empty() {
        print!("{}", device_table(devices, now).render());
        println!();
    }
    println!("{}", summary(devices, total, now));
}

fn device_table(devices: &[Device], now: Timestamp) -> Table {
    let mut table = Table::new(&[
        "NAME",
        "ADDRESS",
        "OS",
        "VERSION",
        "OWNER",
        "LAST SEEN",
        "NOTES",
    ]);
    for device in devices {
        let (last_seen, last_seen_style) = last_seen(device, now);
        let notes = notes(device, now);
        let worst = notes
            .iter()
            .map(|(_, style)| *style)
            .find(|style| *style == ui::BAD);
        let warn = notes
            .iter()
            .map(|(_, style)| *style)
            .find(|style| *style == ui::WARN);
        let notes_text: Vec<&str> = notes.iter().map(|(note, _)| note.as_str()).collect();
        table.row(vec![
            Cell::styled(device.machine_name(), ui::BOLD),
            device.ipv4().or(device.ipv6()).unwrap_or_default().into(),
            device.os.as_str().into(),
            short_version(&device.client_version).into(),
            owner(device).into(),
            Cell::styled(last_seen, last_seen_style),
            Cell::styled(notes_text.join(", "), worst.or(warn).unwrap_or(ui::DIM)),
        ]);
    }
    table
}

/// One line on how the listed devices are doing.
fn summary(devices: &[Device], total: usize, now: Timestamp) -> String {
    let connected = devices.iter().filter(|d| d.is_connected()).count();
    let mut parts = vec![
        if devices.len() == total {
            ui::count(total, "device")
        } else {
            format!("{} of {}", devices.len(), ui::count(total, "device"))
        },
        ui::paint(ui::GOOD, format!("{connected} connected")),
    ];
    let mut tally = |n: usize, text: &str, style: Style| {
        if n > 0 {
            parts.push(ui::paint(style, format!("{n} {text}")));
        }
    };
    tally(devices.len() - connected, "offline", ui::PLAIN);
    tally(
        devices.iter().filter(|d| !d.authorized).count(),
        "needing approval",
        ui::WARN,
    );
    tally(
        devices.iter().filter(|d| d.key_expired(now)).count(),
        "expired",
        ui::BAD,
    );
    tally(
        devices.iter().filter(|d| d.update_available).count(),
        "with an update available",
        ui::WARN,
    );
    parts.join(&ui::paint(ui::DIM, " · "))
}

/// Who a device belongs to: its tags if it has any, else its user.
fn owner(device: &Device) -> String {
    if device.is_tagged() {
        device.tags.join(", ")
    } else {
        device.user.clone()
    }
}

/// `1.80.2` out of `1.80.2-t1a2b3c4d5-g6e7f8a9b0`.
fn short_version(version: &str) -> &str {
    version.split('-').next().unwrap_or(version)
}

fn last_seen(device: &Device, now: Timestamp) -> (String, Style) {
    if device.is_connected() {
        ("● connected".to_string(), ui::GOOD)
    } else {
        match device.last_seen {
            Some(at) => (ui::relative(now, at), ui::PLAIN),
            None => ("never".to_string(), ui::DIM),
        }
    }
}

/// The things worth knowing about a device at a glance, in the admin
/// console's words, most pressing first.
fn notes(device: &Device, now: Timestamp) -> Vec<(String, Style)> {
    let mut notes = Vec::new();
    let mut note = |text: &str, style: Style| notes.push((text.to_string(), style));
    let routes = device.routes();

    if !device.authorized {
        note("needs approval", ui::WARN);
    }
    match device.key_expiry() {
        KeyExpiry::At(at) if at <= now => note("expired", ui::BAD),
        KeyExpiry::At(at)
            if now.duration_since(at).as_secs().abs() < EXPIRY_WARNING_DAYS * 86_400 =>
        {
            note(&format!("expires {}", ui::relative(now, at)), ui::WARN);
        }
        _ => {}
    }
    if !device.tailnet_lock_error.is_empty() {
        note("tailnet lock error", ui::BAD);
    }
    if device.multiple_connections {
        note("duplicate node key", ui::BAD);
    }
    if !routes.awaiting_approval.is_empty() {
        note("subnets need approval", ui::WARN);
    }
    if routes.exit_node == ExitNode::AwaitingApproval {
        note("exit node needs approval", ui::WARN);
    }
    if device.update_available {
        note("update available", ui::WARN);
    }
    if !routes.approved.is_empty() {
        note("subnets", ui::DIM);
    }
    if routes.exit_node == ExitNode::Allowed {
        note("exit node", ui::DIM);
    }
    if device.ssh_enabled {
        note("ssh", ui::DIM);
    }
    if device.is_ephemeral {
        note("ephemeral", ui::DIM);
    }
    if device.is_external {
        note("shared in", ui::DIM);
    }
    if device.blocks_incoming_connections {
        note("blocks incoming", ui::DIM);
    }
    if device.key_expiry() == KeyExpiry::Disabled {
        note("expiry disabled", ui::DIM);
    }
    notes
}

pub fn show(tnet: &Tnet, args: ShowArgs) -> anyhow::Result<ExitCode> {
    let names = args.selection.names(tnet)?;

    // Look in every selected tailnet. Their devices go into one list, each
    // with the name of its tailnet, so that a device is matched across
    // tailnets by the same rules as within one: an exact name in one
    // tailnet beats the start of a name in another. A tailnet that cannot
    // be read is reported, and only matters if the device is not found
    // elsewhere.
    let mut pool: Vec<(String, Device)> = Vec::new();
    let mut unreadable = 0;
    for (name, result) in fetch(tnet, &names) {
        match result {
            Ok(devices) => {
                pool.extend(devices.into_iter().map(|device| (name.clone(), device)));
            }
            Err(err) => {
                unreadable += 1;
                crate::report(tnet, Subject::Tailnet(&name), &err);
            }
        }
    }
    // No tailnet could be read. Each has been reported, and that is all
    // there is to say: nothing is known about the device.
    if unreadable == names.len() {
        return Ok(ExitCode::FAILURE);
    }

    let matches = match_devices(pool.iter().map(|(_, device)| device), &args.device);
    let (tailnet, device) = match matches.as_slice() {
        [only] => pool.swap_remove(*only),
        [] if unreadable > 0 => {
            let readable = names.len() - unreadable;
            anyhow::bail!(
                "no device matches '{}' in the {} that could be read",
                args.device,
                ui::count(readable, "tailnet")
            );
        }
        [] => return Err(Error::DeviceNotFound(args.device).into()),
        several => {
            return Err(Error::AmbiguousDevice {
                query: args.device,
                candidates: several
                    .iter()
                    .map(|&i| {
                        let (tailnet, device) = &pool[i];
                        format!("{} in {tailnet}", device.machine_name())
                    })
                    .collect(),
            }
            .into());
        }
    };

    // Posture attributes need a scope of their own, so not having them is
    // not a reason to show nothing.
    let attributes = tnet.tailnet(&tailnet)?.posture_attributes(&device);

    if args.json {
        let mut value = serde_json::to_value(&device)?;
        value["tailnet"] = json!(tailnet);
        match &attributes {
            Ok(attributes) => value["postureAttributes"] = serde_json::to_value(attributes)?,
            // The page has an "Attributes" section to say this in. JSON has
            // no place for it, so it goes to standard error and the output
            // is the device without them.
            Err(err) => eprintln!(
                "{} posture attributes are not available: {}",
                ui::paint(ui::WARN, "warning:"),
                crate::error_chain(err)
            ),
        }
        println!("{}", serde_json::to_string_pretty(&value)?);
    } else {
        print!(
            "{}",
            device_page(&tailnet, &device, attributes.as_ref(), Timestamp::now())
        );
    }
    Ok(ExitCode::SUCCESS)
}

/// Lays a device out the way the admin console's machine page does.
pub fn device_page(
    tailnet: &str,
    device: &Device,
    attributes: Result<&PostureAttributes, &Error>,
    now: Timestamp,
) -> String {
    let yes_no = |flag: Option<bool>| match flag {
        Some(true) => "Yes".to_string(),
        Some(false) => "No".to_string(),
        None => ui::paint(ui::DIM, "—"),
    };
    let mut page = String::new();
    let mut section = |title: &str, body: String| {
        page.push_str(&format!("\n{}\n{body}", ui::paint(ui::BOLD, title)));
    };

    // Header: the name, then the badges the console shows under it.
    let (status, status_style) = if device.is_connected() {
        ("● Connected".to_string(), ui::GOOD)
    } else {
        ("○ Offline".to_string(), ui::DIM)
    };
    let mut badges = vec![ui::paint(status_style, status)];
    badges.extend(
        notes(device, now)
            .into_iter()
            .map(|(note, style)| ui::paint(style, note)),
    );
    let header = format!(
        "{}  {}\n{}\n",
        ui::paint(ui::BOLD, device.machine_name()),
        badges.join(&ui::paint(ui::DIM, " · ")),
        ui::paint(
            ui::DIM,
            format!("{} · tailnet {tailnet}", device.name.trim_end_matches('.'))
        ),
    );

    let mut details = Fields::new();
    if device.is_tagged() {
        details.add("Managed by", device.tags.join(", "));
        details.add("Creator", &device.user);
    } else {
        details.add("Managed by", &device.user);
    }
    details.add("Machine name", device.machine_name());
    details.add("OS hostname", &device.hostname);
    details.add("OS", os(device, attributes.ok()));
    let update = if device.update_available {
        ui::paint(ui::WARN, " (update available)")
    } else {
        String::new()
    };
    details.add_styled(
        "Tailscale version",
        format!("{}{update}", ui::clean(&device.client_version)),
    );
    if let Some(address) = device.ipv4() {
        details.add("Tailscale IPv4", address);
    }
    if let Some(address) = device.ipv6() {
        details.add("Tailscale IPv6", address);
    }
    details.add("ID", &device.node_id);
    if !device.id.is_empty() {
        details.add("Legacy ID", &device.id);
    }
    details.add("Node key", &device.node_key);
    if let Some(created) = device.created {
        details.add_styled("Created", ui::dated(now, created));
    }
    details.add_styled(
        "Last seen",
        match (device.is_connected(), device.last_seen) {
            (true, _) => ui::paint(ui::GOOD, "Connected now"),
            (false, Some(at)) => ui::dated(now, at),
            (false, None) => "Never".to_string(),
        },
    );
    details.add_styled(
        "Key expiry",
        match device.key_expiry() {
            KeyExpiry::Disabled => "Disabled".to_string(),
            KeyExpiry::At(at) if at <= now => {
                format!("{} {}", ui::paint(ui::BAD, "Expired"), ui::dated(now, at))
            }
            KeyExpiry::At(at) => ui::dated(now, at),
            KeyExpiry::Unknown => ui::paint(ui::DIM, "—"),
        },
    );
    if !device.authorized {
        details.add_styled(
            "Approval",
            ui::paint(ui::WARN, "Waiting for an admin to approve this device"),
        );
    }
    if !device.tailnet_lock_error.is_empty() {
        details.add_styled(
            "Tailnet lock",
            ui::paint(ui::BAD, &device.tailnet_lock_error),
        );
        details.add("Tailnet lock key", &device.tailnet_lock_key);
    }
    if let Some(identity) = &device.posture_identity
        && !identity.serial_numbers.is_empty()
    {
        details.add("Serial numbers", identity.serial_numbers.join(", "));
    }
    section("Machine details", details.render());

    let routes = device.routes();
    let mut subnets = Fields::new();
    if !routes.approved.is_empty() {
        subnets.add("Approved", routes.approved.join(", "));
    }
    if !routes.awaiting_approval.is_empty() {
        subnets.add_styled(
            "Awaiting approval",
            ui::paint(ui::WARN, routes.awaiting_approval.join(", ")),
        );
    }
    if !routes.not_advertised.is_empty() {
        subnets.add_styled(
            "Approved, not advertised",
            ui::paint(ui::DIM, routes.not_advertised.join(", ")),
        );
    }
    match routes.exit_node {
        ExitNode::Allowed => subnets.add("Exit node", "Allowed"),
        ExitNode::AwaitingApproval => {
            subnets.add_styled("Exit node", ui::paint(ui::WARN, "Awaiting approval"))
        }
        ExitNode::No => {}
    }
    if !subnets.is_empty() {
        section("Subnets and routing", subnets.render());
    }

    match attributes {
        Ok(posture) if !posture.attributes.is_empty() => {
            let mut fields = Fields::new();
            for (key, value) in &posture.attributes {
                let value = match value {
                    Value::String(text) => text.clone(),
                    other => other.to_string(),
                };
                let lapses = posture
                    .expiries
                    .get(key)
                    .map(|at| format!(" (until {})", ui::absolute(*at)));
                fields.add_styled(
                    key,
                    format!(
                        "{}{}",
                        ui::clean(&value),
                        ui::paint(ui::DIM, lapses.unwrap_or_default())
                    ),
                );
            }
            section("Attributes", fields.render());
        }
        Ok(_) => {}
        Err(err) => section(
            "Attributes",
            format!(
                "  {}\n",
                ui::paint(
                    ui::DIM,
                    format!("Not available: {}", crate::error_chain(err))
                )
            ),
        ),
    }

    if let Some(connectivity) = &device.client_connectivity {
        let supports = &connectivity.client_supports;
        let mut fields = Fields::new();
        fields.add_styled("Varies", yes_no(connectivity.mapping_varies_by_dest_ip));
        fields.add_styled("Hairpinning", yes_no(supports.hair_pinning));
        fields.add_styled("IPv6", yes_no(supports.ipv6));
        fields.add_styled("UDP", yes_no(supports.udp));
        fields.add_styled("UPnP", yes_no(supports.upnp));
        fields.add_styled("PCP", yes_no(supports.pcp));
        fields.add_styled("NAT-PMP", yes_no(supports.pmp));
        section("Client connectivity", fields.render());

        if !connectivity.endpoints.is_empty() {
            let lines: String = connectivity
                .endpoints
                .iter()
                .map(|endpoint| format!("  {}\n", ui::clean(endpoint)))
                .collect();
            section("Endpoints", lines);
        }

        if !connectivity.latency.is_empty() {
            let mut relays: Vec<_> = connectivity.latency.iter().collect();
            relays.sort_by(|a, b| a.1.latency_ms.total_cmp(&b.1.latency_ms));
            let mut fields = Fields::new();
            for (region, relay) in relays {
                let preferred = if relay.preferred {
                    ui::paint(ui::GOOD, "  preferred")
                } else {
                    String::new()
                };
                fields.add_styled(region, format!("{:>7.1} ms{preferred}", relay.latency_ms));
            }
            section("Relays", fields.render());
        }
    }

    format!("{header}{page}")
}

/// The operating system, with what is known of its distribution and version.
fn os(device: &Device, attributes: Option<&PostureAttributes>) -> String {
    let mut text = device.os.clone();
    let version = attributes
        .and_then(|posture| posture.attributes.get("node:osVersion"))
        .and_then(Value::as_str)
        .filter(|version| !version.is_empty());
    if let Some(version) = version {
        text.push_str(&format!(" {version}"));
    }
    if let Some(distro) = device
        .distro
        .as_ref()
        .filter(|distro| !distro.name.is_empty())
    {
        let parts = [
            distro.name.as_str(),
            distro.version.as_str(),
            distro.code_name.as_str(),
        ];
        let parts: Vec<&str> = parts.into_iter().filter(|part| !part.is_empty()).collect();
        text.push_str(&format!(" ({})", parts.join(" ")));
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(value: Value) -> Device {
        serde_json::from_value(value).unwrap()
    }

    fn now() -> Timestamp {
        "2026-11-25T12:00:00Z".parse().unwrap()
    }

    fn plain(text: &str) -> String {
        anstream::adapter::strip_str(text).to_string()
    }

    fn note_texts(device: &Device) -> Vec<String> {
        notes(device, now())
            .into_iter()
            .map(|(note, _)| note)
            .collect()
    }

    #[test]
    fn notes_put_problems_before_features() {
        let d = device(json!({
            "authorized": false,
            "expires": "2026-11-20T00:00:00Z",
            "updateAvailable": true,
            "sshEnabled": true,
            "advertisedRoutes": ["10.0.0.0/24", "10.1.0.0/24", "0.0.0.0/0", "::/0"],
            "enabledRoutes": ["10.0.0.0/24", "0.0.0.0/0", "::/0"]
        }));
        assert_eq!(
            note_texts(&d),
            [
                "needs approval",
                "expired",
                "subnets need approval",
                "update available",
                "subnets",
                "exit node",
                "ssh"
            ]
        );
    }

    #[test]
    fn notes_warn_of_a_key_about_to_expire_only() {
        let soon = device(json!({"expires": "2026-11-30T12:00:00Z"}));
        assert_eq!(note_texts(&soon), ["expires in 5d"]);

        let later = device(json!({"expires": "2027-03-01T00:00:00Z"}));
        assert!(note_texts(&later).is_empty());

        let never = device(json!({"keyExpiryDisabled": true, "expires": "0001-01-01T00:00:00Z"}));
        assert_eq!(note_texts(&never), ["expiry disabled"]);
    }

    #[test]
    fn the_table_shows_status_owner_and_short_version() {
        let devices = [
            device(json!({
                "name": "web.tail1.ts.net", "addresses": ["100.64.0.1", "fd7a::1"], "os": "linux",
                "clientVersion": "1.80.2-t1a2b3c4d5-g6e7f8a9b0", "tags": ["tag:web", "tag:prod"],
                "user": "amelie@example.com", "connectedToControl": true, "keyExpiryDisabled": true
            })),
            device(json!({
                "name": "laptop.tail1.ts.net", "addresses": ["100.64.0.2"], "os": "macOS",
                "clientVersion": "1.78.0", "user": "amelie@example.com",
                "lastSeen": "2026-11-22T12:00:00Z", "expires": "2027-06-01T00:00:00Z"
            })),
        ];
        let expected = "\
NAME    ADDRESS     OS     VERSION  OWNER               LAST SEEN    NOTES
web     100.64.0.1  linux  1.80.2   tag:web, tag:prod   ● connected  expiry disabled
laptop  100.64.0.2  macOS  1.78.0   amelie@example.com  3d ago       -
";
        assert_eq!(plain(&device_table(&devices, now()).render()), expected);
        assert_eq!(
            plain(&summary(&devices, 2, now())),
            "2 devices · 1 connected · 1 offline"
        );
        assert_eq!(
            plain(&summary(&devices[..1], 2, now())),
            "1 of 2 devices · 1 connected"
        );
    }

    #[test]
    fn the_page_shows_what_the_console_shows() {
        let d = device(json!({
            "nodeId": "nABCCNTRL", "id": "12345", "name": "router.tail1.ts.net", "hostname": "router-host",
            "user": "amelie@example.com", "tags": ["tag:infra"], "os": "linux",
            "distro": {"name": "ubuntu", "version": "24.04", "codeName": "noble"},
            "clientVersion": "1.80.2-t1a2b3c4d5", "updateAvailable": true,
            "addresses": ["100.64.0.9", "fd7a::9"], "nodeKey": "nodekey:abc",
            "created": "2026-11-24T12:00:00Z", "lastSeen": "2026-11-25T09:00:00Z",
            "expires": "2026-11-20T12:00:00Z",
            "advertisedRoutes": ["10.0.0.0/24", "10.1.0.0/24"], "enabledRoutes": ["10.0.0.0/24"],
            "clientConnectivity": {
                "endpoints": ["203.0.113.5:41641"],
                "mappingVariesByDestIP": false,
                "latency": {"Sydney": {"latencyMs": 80.25}, "Tokyo": {"latencyMs": 9.5, "preferred": true}},
                "clientSupports": {"ipv6": true, "udp": true, "upnp": false}
            }
        }));
        let posture: PostureAttributes = serde_json::from_value(json!({
            "attributes": {"node:osVersion": "6.8.0", "custom:score": 80},
            "expiries": {"custom:score": "2027-01-01T00:00:00Z"}
        }))
        .unwrap();

        let page = plain(&device_page("production", &d, Ok(&posture), now()));

        for expected in [
            "router  ○ Offline · expired · subnets need approval · update available · subnets",
            "router.tail1.ts.net · tailnet production",
            "Managed by         tag:infra",
            "Creator            amelie@example.com",
            "OS hostname        router-host",
            "OS                 linux 6.8.0 (ubuntu 24.04 noble)",
            "Tailscale version  1.80.2-t1a2b3c4d5 (update available)",
            "Tailscale IPv6     fd7a::9",
            "ID                 nABCCNTRL",
            "(1d ago)",
            "(3h ago)",
            "Key expiry         Expired",
            "Approved           10.0.0.0/24",
            "Awaiting approval  10.1.0.0/24",
            "custom:score    80 (until ",
            "node:osVersion  6.8.0",
            "Varies       No",
            "Hairpinning  —",
            "UPnP         No",
            "203.0.113.5:41641",
            "Tokyo       9.5 ms  preferred\n  Sydney     80.2 ms\n",
        ] {
            assert!(page.contains(expected), "missing {expected:?} in:\n{page}");
        }
    }

    #[test]
    fn the_page_says_when_attributes_cannot_be_read() {
        let err = Error::DeviceNotFound("x".into());
        let page = plain(&device_page(
            "t",
            &device(json!({"name": "a.b.ts.net"})),
            Err(&err),
            now(),
        ));
        assert!(
            page.contains("Attributes\n  Not available: no device matches 'x'"),
            "{page}"
        );
        assert!(!page.contains("Client connectivity"), "{page}");
    }

    /// Every string the API sends is made hostile. Nothing but tnet's own
    /// styling may then reach the terminal as a control character.
    #[test]
    fn control_characters_from_the_api_are_shown_not_sent() {
        // A title change, a bell, a new line, a C1 "erase display" and a
        // "conceal" that looks like one of tnet's own color codes.
        const PAYLOAD: &str = "\u{1b}]0;X\u{7}\r\nINJECTED\u{9b}2J\u{1b}[8m";
        const TIMES: [&str; 3] = ["created", "lastSeen", "expires"];

        fn poison(value: &mut Value) {
            match value {
                Value::String(text) => *text = format!("{PAYLOAD}{text}{PAYLOAD}"),
                Value::Array(items) => items.iter_mut().for_each(poison),
                Value::Object(fields) => {
                    for (key, field) in fields.iter_mut() {
                        if !TIMES.contains(&key.as_str()) {
                            poison(field);
                        }
                    }
                }
                _ => {}
            }
        }
        let region = format!("Sydney{PAYLOAD}");
        let key = format!("custom:tier{PAYLOAD}");
        let mut d = json!({
            "nodeId": "nABCCNTRL", "id": "12345", "name": "router.tail1.ts.net", "hostname": "router-host",
            "user": "amelie@example.com", "tags": ["tag:infra"], "os": "linux",
            "distro": {"name": "ubuntu", "version": "24.04", "codeName": "noble"},
            "clientVersion": "1.80.2", "updateAvailable": true,
            "addresses": ["100.64.0.9", "fd7a::9"], "nodeKey": "nodekey:abc",
            "tailnetLockError": "bad signature", "tailnetLockKey": "tlpub:1",
            "postureIdentity": {"serialNumbers": ["CP74LFQJXM"]},
            "created": "2026-11-24T12:00:00Z", "lastSeen": "2026-11-25T09:00:00Z",
            "expires": "2026-11-20T12:00:00Z",
            "advertisedRoutes": ["10.0.0.0/24", "10.1.0.0/24"], "enabledRoutes": ["10.0.0.0/24", "10.2.0.0/24"],
            "clientConnectivity": {
                "endpoints": ["203.0.113.5:41641"],
                "latency": {region: {"latencyMs": 80.25, "preferred": true}},
                "clientSupports": {"ipv6": true}
            }
        });
        poison(&mut d);
        let tagged = device(d.clone());
        d["tags"] = json!([]);
        let untagged = device(d);
        let posture: PostureAttributes = serde_json::from_value(json!({
            "attributes": {"node:osVersion": format!("6.8.0{PAYLOAD}"), key.clone(): format!("frontend{PAYLOAD}")},
            "expiries": {key: "2027-01-01T00:00:00Z"}
        }))
        .unwrap();
        let err = Error::Api {
            status: 500,
            message: format!("boom{PAYLOAD}"),
            method: "GET",
            path: "/device/x/attributes".into(),
        };

        let outputs = [
            device_table(&[tagged.clone(), untagged.clone()], now()).render(),
            device_page("production", &tagged, Ok(&posture), now()),
            device_page("production", &untagged, Err(&err), now()),
        ];
        // What tnet itself may send: its five styles and their reset.
        let own: Vec<String> = [ui::BOLD, ui::DIM, ui::GOOD, ui::WARN, ui::BAD]
            .iter()
            .flat_map(|style| [format!("{style}"), format!("{style:#}")])
            .collect();
        for output in outputs {
            let mut rest = output.clone();
            for code in &own {
                rest = rest.replace(code, "");
            }
            let stray: Vec<char> = rest
                .chars()
                .filter(|c| c.is_control() && *c != '\n')
                .collect();
            assert!(
                stray.is_empty(),
                "control characters {stray:?} in:\n{output:?}"
            );
            assert!(
                !output.contains("\nINJECTED"),
                "a forged line in:\n{output}"
            );
            assert!(output.contains("INJECTED"), "the text itself stays visible");
        }
    }
}
