//! Runs the built `tnet` binary against a mock of the Tailscale API.
//!
//! The mock is one organization as tnet is meant to meet it: an org-level
//! OAuth client that can list the tailnets and read the original one, and
//! an API-only tailnet that opens only to its own client. Where a test says
//! so, the org-level client may also act in the API-only tailnet.

use std::io::{BufRead, BufReader, Write};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use mockito::{Matcher, Mock, ServerGuard};
use serde_json::{Value, json};

const ORG_SECRET: &str = "tskey-client-kORGCNTRL-orgsecret";
const PROD_SECRET: &str = "tskey-client-kPRODCNTRL-prodsecret";

/// A mock API and an empty tnet home pointed at it.
struct Sandbox {
    api: ServerGuard,
    home: tempfile::TempDir,
    /// Mocks are removed from the server when dropped, so they are kept.
    mocks: Vec<Mock>,
}

impl Sandbox {
    fn new() -> Sandbox {
        let api = mockito::Server::new();
        let home = tempfile::tempdir().unwrap();
        std::fs::write(
            home.path().join("config.toml"),
            format!("api_url = \"{}\"\n", api.url()),
        )
        .unwrap();
        Sandbox {
            api,
            home,
            mocks: Vec::new(),
        }
    }

    /// Makes the token endpoint accept one OAuth client, for its own
    /// tailnet. The body is matched whole, so that asking for another
    /// tailnet does not match.
    fn oauth_client(&mut self, client_id: &str, secret: &str, token: &str) {
        let form =
            format!("grant_type=client_credentials&client_id={client_id}&client_secret={secret}");
        let mock = self
            .api
            .mock("POST", "/oauth/token")
            .match_body(form.as_str())
            .with_body(json!({"access_token": token, "expires_in": 3600}).to_string())
            .create();
        self.mocks.push(mock);
    }

    /// Answers the org-level client when it asks to act in the production
    /// tailnet.
    fn org_asks_for_production(&mut self, status: usize, body: Value) {
        let mock = self
            .api
            .mock("POST", "/oauth/token")
            .match_body(Matcher::AllOf(vec![
                Matcher::UrlEncoded("client_id".into(), "kORGCNTRL".into()),
                Matcher::UrlEncoded("client_secret".into(), ORG_SECRET.into()),
                Matcher::UrlEncoded("tailnet".into(), "TprodCNTRL".into()),
            ]))
            .with_status(status)
            .with_body(body.to_string())
            .create();
        self.mocks.push(mock);
    }

    /// Lets the org-level client act in the production tailnet and create
    /// one OAuth client there. What it gets is the production client the
    /// rest of the mock already knows. The mock is returned for its count
    /// of how often a client was created.
    fn allow_minting(&mut self) -> Mock {
        self.org_asks_for_production(
            200,
            json!({"access_token": "org-in-prod-token", "expires_in": 3600}),
        );
        self.api
            .mock("POST", "/tailnet/TprodCNTRL/keys")
            .match_header("authorization", "Bearer org-in-prod-token")
            .match_body(Matcher::Json(json!({
                "keyType": "client",
                "description": "tnet",
                "scopes": ["devices:core:read", "devices:posture_attributes:read"],
            })))
            .with_body(
                json!({
                    "id": "kPRODCNTRL",
                    "key": PROD_SECRET,
                    "keyType": "client",
                    "created": "2026-11-26T10:00:00Z",
                    "scopes": ["devices:core:read", "devices:posture_attributes:read"],
                    "description": "tnet",
                    "tags": null,
                })
                .to_string(),
            )
            .expect(1)
            .create()
    }

    /// Makes `path` answer requests that carry `token`.
    fn get(&mut self, token: &str, path: &str, status: usize, body: Value) {
        let mock = self
            .api
            .mock("GET", path)
            .match_query(Matcher::Any)
            .match_header("authorization", format!("Bearer {token}").as_str())
            .with_status(status)
            .with_body(body.to_string())
            .create();
        self.mocks.push(mock);
    }

    /// The whole organization described at the top of this file.
    fn with_organization() -> Sandbox {
        let mut sandbox = Sandbox::new();
        sandbox.oauth_client("kORGCNTRL", ORG_SECRET, "org-token");
        sandbox.oauth_client("kPRODCNTRL", PROD_SECRET, "prod-token");
        sandbox.get(
            "org-token",
            "/organizations/-/tailnets",
            200,
            json!({"tailnets": [
                {"id": "ThomeCNTRL", "displayName": "example.org", "orgId": "o1CNTRL", "createdAt": "2024-02-10T03:00:00Z"},
                {"id": "TprodCNTRL", "displayName": "Production", "orgId": "o1CNTRL", "createdAt": "2026-08-31T12:00:00Z"},
            ]}),
        );
        sandbox.get(
            "prod-token",
            "/organizations/-/tailnets",
            403,
            json!({"message": "not permitted"}),
        );
        sandbox.get(
            "org-token",
            "/tailnet/ThomeCNTRL/devices",
            200,
            json!({"devices": [
                device("n1CNTRL", "laptop.tail-home.ts.net", json!({"user": "amelie@example.org", "os": "macOS"})),
            ]}),
        );
        sandbox.get(
            "org-token",
            "/tailnet/TprodCNTRL/devices",
            404,
            json!({"message": "tailnet not found"}),
        );
        sandbox.get(
            "prod-token",
            "/tailnet/TprodCNTRL/devices",
            200,
            json!({"devices": [
                device("n2CNTRL", "web.tail-prod.ts.net", json!({"tags": ["tag:web"], "sshEnabled": true})),
                device("n3CNTRL", "db.tail-prod.ts.net", json!({
                    "tags": ["tag:db"], "connectedToControl": false, "updateAvailable": true,
                })),
            ]}),
        );
        sandbox.get(
            "prod-token",
            "/device/n2CNTRL/attributes",
            200,
            json!({"attributes": {"node:osVersion": "6.8.0", "custom:tier": "frontend"}}),
        );
        sandbox.get(
            "prod-token",
            "/device/n3CNTRL/attributes",
            403,
            json!({"message": "no posture scope"}),
        );
        sandbox
    }

    fn tnet(&self, args: &[&str]) -> Run {
        self.tnet_with_input(args, "")
    }

    /// Runs `tnet` with `input` piped to it.
    fn tnet_with_input(&self, args: &[&str], input: &str) -> Run {
        run_with_input(self.command(args), input)
    }

    /// `tnet` with `args`, ready to be started: with its streams piped, and
    /// with nothing of the caller's environment that could change what it
    /// does.
    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tnet"));
        command
            .args(args)
            .env_clear()
            .env("TNET_HOME", self.home.path())
            .env("PROD_SECRET", PROD_SECRET)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    /// Adds both credentials and discovers the tailnets.
    fn set_up(&self) {
        self.tnet_with_input(&["auth", "add", "org"], ORG_SECRET)
            .expect_success();
        self.tnet(&["discover"]).expect_success();
        self.tnet(&[
            "auth",
            "add",
            "prod",
            "env:PROD_SECRET",
            "--tailnet",
            "production",
        ])
        .expect_success();
    }

    fn config(&self) -> String {
        std::fs::read_to_string(self.home.path().join("config.toml")).unwrap()
    }
}

/// Starts `command`, pipes `input` to it and waits for it to finish.
fn run_with_input(mut command: Command, input: &str) -> Run {
    let mut child = command.spawn().unwrap();
    let written = child.stdin.take().unwrap().write_all(input.as_bytes());
    // A tnet that refuses its arguments exits without reading its input.
    // If it gets there before the write does, the pipe has no reader left
    // and the write fails. That is the command's answer, not an error here.
    match written {
        Err(err) if err.kind() == std::io::ErrorKind::BrokenPipe => {}
        other => other.unwrap(),
    }
    Run::from(child.wait_with_output().unwrap())
}

/// A device as the API lists it, with `overrides` laid over the defaults.
fn device(node_id: &str, name: &str, overrides: Value) -> Value {
    let mut device = json!({
        "nodeId": node_id,
        "name": name,
        "hostname": name.split('.').next().unwrap(),
        "addresses": ["100.64.0.1", "fd7a:115c:a1e0::1"],
        "os": "linux",
        "clientVersion": "1.80.2-t1a2b3c4d5",
        "connectedToControl": true,
        "keyExpiryDisabled": true,
        "expires": "0001-01-01T00:00:00Z",
        "authorized": true,
        "tags": null,
    });
    for (key, value) in overrides.as_object().unwrap() {
        device[key] = value.clone();
    }
    device
}

/// What one run of `tnet` did.
struct Run {
    ok: bool,
    stdout: String,
    stderr: String,
}

impl From<Output> for Run {
    fn from(output: Output) -> Run {
        Run {
            ok: output.status.success(),
            stdout: String::from_utf8(output.stdout).unwrap(),
            stderr: String::from_utf8(output.stderr).unwrap(),
        }
    }
}

impl Run {
    fn expect_success(self) -> Run {
        assert!(
            self.ok,
            "tnet failed.\nstdout:\n{}\nstderr:\n{}",
            self.stdout, self.stderr
        );
        self
    }

    fn expect_failure(self) -> Run {
        assert!(
            !self.ok,
            "tnet succeeded, but should have failed.\nstdout:\n{}",
            self.stdout
        );
        self
    }

    /// Asserts that standard output has this line, whatever the spacing
    /// between its words.
    fn expect_line(&self, line: &str) -> &Run {
        let found = self
            .stdout
            .lines()
            .any(|candidate| candidate.split_whitespace().eq(line.split_whitespace()));
        assert!(found, "no line reads {line:?} in:\n{}", self.stdout);
        self
    }
}

#[test]
fn an_empty_home_says_how_to_start() {
    let sandbox = Sandbox::new();

    let run = sandbox.tnet(&["devices"]).expect_failure();

    assert!(
        run.stderr.contains("no tailnet was named"),
        "{}",
        run.stderr
    );
    assert!(run.stderr.contains("tnet auth add"), "{}", run.stderr);
}

#[test]
fn adding_a_credential_checks_it_and_keeps_the_file_private() {
    let sandbox = Sandbox::with_organization();

    let run = sandbox
        .tnet_with_input(&["auth", "add", "org"], ORG_SECRET)
        .expect_success();
    assert!(
        run.stdout
            .contains("OAuth client kORGCNTRL, accepted by the API"),
        "{}",
        run.stdout
    );
    assert!(
        !run.stdout.contains("orgsecret"),
        "the secret must not be printed"
    );
    assert!(sandbox.config().contains(r#"client_id = "kORGCNTRL""#));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(sandbox.home.path().join("config.toml"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let listed = sandbox.tnet(&["auth", "list"]).expect_success();
    listed.expect_line("org oauth client kORGCNTRL stored in config -");
    assert!(
        !listed.stdout.contains("orgsecret"),
        "the secret must not be printed"
    );
}

#[test]
fn a_credential_the_api_refuses_is_not_saved() {
    let mut sandbox = Sandbox::new();
    sandbox.mocks.push(
        sandbox
            .api
            .mock("POST", "/oauth/token")
            .with_status(401)
            .with_body(r#"{"message":"API token invalid"}"#)
            .create(),
    );

    let run = sandbox
        .tnet_with_input(&["auth", "add", "org"], "tskey-client-kORGCNTRL-wrong")
        .expect_failure();

    assert!(run.stderr.contains("API token invalid"), "{}", run.stderr);
    assert!(!sandbox.config().contains("kORGCNTRL"));
}

#[test]
fn a_secret_of_an_unknown_kind_is_refused() {
    let sandbox = Sandbox::new();
    let run = sandbox
        .tnet_with_input(&["auth", "add", "org"], "hunter2")
        .expect_failure();
    assert!(run.stderr.contains("--client-id"), "{}", run.stderr);
}

#[test]
fn discovery_records_the_organizations_tailnets() {
    let sandbox = Sandbox::with_organization();
    sandbox
        .tnet_with_input(&["auth", "add", "org"], ORG_SECRET)
        .expect_success();

    let run = sandbox.tnet(&["discover"]).expect_success();
    run.expect_line("new example.org ThomeCNTRL example.org")
        .expect_line("new production TprodCNTRL Production");

    sandbox
        .tnet(&["tailnets"])
        .expect_success()
        .expect_line("production TprodCNTRL Production org (discovered it) 2026-08-31");

    // A second look finds nothing new, and a credential that may not list
    // tailnets does not make it fail.
    sandbox
        .tnet(&["auth", "add", "prod", "env:PROD_SECRET"])
        .expect_success();
    let again = sandbox.tnet(&["discover"]).expect_success();
    again.expect_line("production TprodCNTRL Production");
    assert!(
        again.stdout.contains("Could not list tailnets with prod"),
        "{}",
        again.stdout
    );
}

#[test]
fn an_api_only_tailnet_needs_its_own_credential() {
    let mut sandbox = Sandbox::with_organization();
    // The org-level client is one without the `all` scope.
    sandbox.org_asks_for_production(403, json!({"message": "access denied"}));
    sandbox
        .tnet_with_input(&["auth", "add", "org"], ORG_SECRET)
        .expect_success();
    sandbox.tnet(&["discover"]).expect_success();

    // The credential that found the tailnet is tried, and is not let in:
    // not as itself, and not by asking for a token for the tailnet. What is
    // reported is the first of those, with what to do about it.
    let refused = sandbox
        .tnet(&["devices", "-t", "production"])
        .expect_failure();
    assert!(refused.stderr.contains("404"), "{}", refused.stderr);
    assert!(!refused.stderr.contains("403"), "{}", refused.stderr);
    assert!(refused.stderr.contains("`all` scope"), "{}", refused.stderr);
    assert!(
        refused.stderr.contains("tnet auth mint production"),
        "{}",
        refused.stderr
    );
    assert!(
        refused
            .stderr
            .contains("tnet auth add <name> --tailnet production"),
        "{}",
        refused.stderr
    );

    sandbox
        .tnet(&[
            "auth",
            "add",
            "prod",
            "env:PROD_SECRET",
            "--tailnet",
            "production",
        ])
        .expect_success();
    assert!(
        sandbox
            .config()
            .contains(r#"client_secret = "env:PROD_SECRET""#),
        "a reference is stored as one"
    );

    let run = sandbox
        .tnet(&["devices", "-t", "production"])
        .expect_success();
    run.expect_line("NAME ADDRESS OS VERSION OWNER LAST SEEN NOTES")
        .expect_line("web 100.64.0.1 linux 1.80.2 tag:web ● connected ssh, expiry disabled")
        .expect_line("db 100.64.0.1 linux 1.80.2 tag:db never update available, expiry disabled")
        .expect_line("2 devices · 1 connected · 1 offline · 1 with an update available");
}

#[test]
fn devices_can_be_filtered_and_listed_across_tailnets() {
    let sandbox = Sandbox::with_organization();
    sandbox.set_up();

    let offline = sandbox
        .tnet(&["devices", "-t", "prod", "--offline"])
        .expect_success();
    assert!(
        offline.stdout.contains("db") && !offline.stdout.contains("web"),
        "{}",
        offline.stdout
    );
    offline.expect_line("1 of 2 devices · 0 connected · 1 offline · 1 with an update available");

    let tagged = sandbox
        .tnet(&["devices", "-t", "prod", "--tag", "web"])
        .expect_success();
    assert!(
        tagged.stdout.contains("web") && !tagged.stdout.contains("tag:db"),
        "{}",
        tagged.stdout
    );

    let all = sandbox.tnet(&["devices", "-A"]).expect_success();
    all.expect_line("example.org").expect_line("production");
    assert!(
        all.stdout.contains("laptop") && all.stdout.contains("web"),
        "{}",
        all.stdout
    );
}

#[test]
fn devices_print_as_json() {
    let sandbox = Sandbox::with_organization();
    sandbox.set_up();

    let one = sandbox
        .tnet(&["devices", "-t", "production", "--json"])
        .expect_success();
    let one: Value = serde_json::from_str(&one.stdout).unwrap();
    let names: Vec<&str> = one
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["db.tail-prod.ts.net", "web.tail-prod.ts.net"]);
    assert_eq!(one[1]["sshEnabled"], json!(true));

    let all = sandbox.tnet(&["devices", "-A", "--json"]).expect_success();
    let all: Value = serde_json::from_str(&all.stdout).unwrap();
    assert_eq!(all["example.org"][0]["nodeId"], json!("n1CNTRL"));
    assert_eq!(all["production"].as_array().unwrap().len(), 2);
}

#[test]
fn a_device_is_shown_in_detail() {
    let sandbox = Sandbox::with_organization();
    sandbox.set_up();
    sandbox
        .tnet(&["tailnets", "use", "production"])
        .expect_success();

    let run = sandbox.tnet(&["device", "web"]).expect_success();
    run.expect_line("web ● Connected · ssh · expiry disabled")
        .expect_line("web.tail-prod.ts.net · tailnet production")
        .expect_line("Managed by tag:web")
        .expect_line("OS linux 6.8.0")
        .expect_line("Tailscale IPv4 100.64.0.1")
        .expect_line("ID n2CNTRL")
        .expect_line("Last seen Connected now")
        .expect_line("Key expiry Disabled")
        .expect_line("custom:tier frontend");

    // By address, and from JSON.
    let json_run = sandbox
        .tnet(&["device", "fd7a:115c:a1e0::1", "-t", "example.org", "--json"])
        .expect_success();
    // The original tailnet's device has no attributes mocked: it still
    // prints, and says beside the JSON what is missing from it.
    let value: Value = serde_json::from_str(&json_run.stdout).unwrap();
    assert_eq!(value["nodeId"], json!("n1CNTRL"));
    assert_eq!(value["tailnet"], json!("example.org"));
    assert_eq!(value.get("postureAttributes"), None);
    assert!(
        json_run
            .stderr
            .contains("warning: posture attributes are not available"),
        "{}",
        json_run.stderr
    );

    let with_attributes = sandbox
        .tnet(&["device", "n2CNTRL", "--json"])
        .expect_success();
    let value: Value = serde_json::from_str(&with_attributes.stdout).unwrap();
    assert_eq!(
        value["postureAttributes"]["attributes"]["custom:tier"],
        json!("frontend")
    );
}

#[test]
fn a_device_page_survives_unreadable_attributes() {
    let sandbox = Sandbox::with_organization();
    sandbox.set_up();

    let run = sandbox
        .tnet(&["device", "db", "-t", "production"])
        .expect_success();

    run.expect_line("db ○ Offline · update available · expiry disabled");
    assert!(
        run.stdout
            .contains("Not available: the Tailscale API answered 403"),
        "{}",
        run.stdout
    );
}

#[test]
fn a_device_can_be_searched_for_in_every_tailnet() {
    let sandbox = Sandbox::with_organization();
    sandbox.set_up();

    sandbox
        .tnet(&["device", "laptop", "-A"])
        .expect_success()
        .expect_line("laptop.tail-home.ts.net · tailnet example.org");

    let missing = sandbox.tnet(&["device", "nothing", "-A"]).expect_failure();
    assert!(
        missing.stderr.contains("no device matches 'nothing'"),
        "{}",
        missing.stderr
    );

    let without_default = sandbox.tnet(&["device", "laptop"]).expect_failure();
    assert!(
        without_default
            .stderr
            .contains("Known tailnets: example.org, production"),
        "{}",
        without_default.stderr
    );
}

#[test]
fn an_exact_name_in_one_tailnet_beats_a_partial_match_in_another() {
    // Two tailnets that the one credential reads as itself. "web" is a
    // machine in the first, and only part of a name in the second.
    let mut sandbox = Sandbox::new();
    sandbox.oauth_client("kORGCNTRL", ORG_SECRET, "org-token");
    sandbox.get(
        "org-token",
        "/organizations/-/tailnets",
        200,
        json!({"tailnets": [
            {"id": "ThomeCNTRL", "displayName": "home"},
            {"id": "TlabCNTRL", "displayName": "lab"},
        ]}),
    );
    sandbox.get(
        "org-token",
        "/tailnet/ThomeCNTRL/devices",
        200,
        json!({"devices": [device("n1CNTRL", "web.tail-home.ts.net", json!({}))]}),
    );
    sandbox.get(
        "org-token",
        "/tailnet/TlabCNTRL/devices",
        200,
        json!({"devices": [
            device("n2CNTRL", "web-1.tail-lab.ts.net", json!({})),
            device("n3CNTRL", "web-2.tail-lab.ts.net", json!({})),
        ]}),
    );
    for node in ["n1CNTRL", "n2CNTRL"] {
        let path = format!("/device/{node}/attributes");
        sandbox.get("org-token", &path, 200, json!({"attributes": {}}));
    }
    sandbox
        .tnet_with_input(&["auth", "add", "org"], ORG_SECRET)
        .expect_success();
    sandbox.tnet(&["discover"]).expect_success();

    // As in one tailnet, the exact name wins over names that start with it.
    sandbox
        .tnet(&["device", "web", "-A"])
        .expect_success()
        .expect_line("web.tail-home.ts.net · tailnet home");
    sandbox
        .tnet(&["device", "web-1", "-A"])
        .expect_success()
        .expect_line("web-1.tail-lab.ts.net · tailnet lab");

    // The start of several names is still ambiguous, and each candidate is
    // listed with its tailnet.
    let run = sandbox.tnet(&["device", "we", "-A"]).expect_failure();
    assert!(
        run.stderr
            .contains("web in home, web-1 in lab, web-2 in lab"),
        "{}",
        run.stderr
    );
}

#[test]
fn a_tailnet_that_cannot_be_read_is_the_only_error_about_it() {
    let mut sandbox = Sandbox::with_organization();
    sandbox.org_asks_for_production(403, json!({"message": "access denied"}));
    sandbox
        .tnet_with_input(&["auth", "add", "org"], ORG_SECRET)
        .expect_success();
    sandbox.tnet(&["discover"]).expect_success();

    // The tailnet cannot be read, so nothing is known about its devices:
    // saying that none matches would be a second error, and a wrong one.
    let run = sandbox
        .tnet(&["device", "web", "-t", "production"])
        .expect_failure();
    assert!(
        run.stderr.contains("tailnet 'production'"),
        "{}",
        run.stderr
    );
    assert_eq!(run.stderr.matches("error:").count(), 1, "{}", run.stderr);

    // With a tailnet that can be read, what was looked through is said.
    let run = sandbox.tnet(&["device", "web", "-A"]).expect_failure();
    assert!(
        run.stderr
            .contains("no device matches 'web' in the 1 tailnet that could be read"),
        "{}",
        run.stderr
    );
}

#[test]
fn tailnets_can_be_renamed_rebound_and_forgotten() {
    let sandbox = Sandbox::with_organization();
    sandbox.set_up();

    sandbox
        .tnet(&["tailnets", "rename", "production", "prod"])
        .expect_success();
    sandbox
        .tnet(&["tailnets", "use", "TprodCNTRL"])
        .expect_success();
    sandbox
        .tnet(&["tailnets"])
        .expect_success()
        .expect_line("* prod TprodCNTRL Production prod 2026-08-31");
    sandbox
        .tnet(&["devices"])
        .expect_success()
        .expect_line("2 devices · 1 connected · 1 offline · 1 with an update available");

    // Removing the tailnet's credential leaves the one that discovered it.
    sandbox.tnet(&["auth", "remove", "prod"]).expect_success();
    sandbox
        .tnet(&["tailnets"])
        .expect_success()
        .expect_line("* prod TprodCNTRL Production org (discovered it) 2026-08-31");

    sandbox
        .tnet(&["tailnets", "remove", "prod"])
        .expect_success();
    assert!(!sandbox.config().contains("TprodCNTRL"));
    assert!(!sandbox.config().contains("default_tailnet"));
}

#[test]
fn a_rejected_credential_is_told_apart_from_a_missing_scope() {
    let mut sandbox = Sandbox::with_organization();
    sandbox.get(
        "tskey-api-kOLD-expired",
        "/tailnet/-/devices",
        401,
        json!({"message": "API token invalid"}),
    );

    // An API key the API no longer accepts: the advice is to replace it.
    sandbox
        .tnet_with_input(
            &["auth", "add", "old", "--tailnet", "legacy"],
            "tskey-api-kOLD-expired",
        )
        .expect_success();
    let rejected = sandbox.tnet(&["devices", "-t", "legacy"]).expect_failure();
    assert!(
        rejected.stderr.contains("tailnet 'legacy'"),
        "{}",
        rejected.stderr
    );
    assert!(
        rejected.stderr.contains("tnet auth add old --replace"),
        "{}",
        rejected.stderr
    );

    // A working credential without the scope: the advice names the scope.
    sandbox
        .tnet(&["auth", "add", "prod", "env:PROD_SECRET"])
        .expect_success();
    let unscoped = sandbox
        .tnet(&["discover", "--auth", "prod"])
        .expect_failure();
    assert!(
        unscoped.stderr.contains("credential 'prod'"),
        "{}",
        unscoped.stderr
    );
    assert!(
        unscoped.stderr.contains("tailnets:read"),
        "{}",
        unscoped.stderr
    );
    assert_eq!(
        unscoped.stderr.matches("error:").count(),
        1,
        "{}",
        unscoped.stderr
    );
}

#[test]
fn a_credential_is_minted_for_an_api_only_tailnet() {
    let mut sandbox = Sandbox::with_organization();
    let created = sandbox.allow_minting();
    sandbox
        .tnet_with_input(&["auth", "add", "org"], ORG_SECRET)
        .expect_success();
    sandbox.tnet(&["discover"]).expect_success();

    // A dry run finds out whether the credential may act there, by reading
    // the clients the tailnet has, and stops.
    sandbox.get(
        "org-in-prod-token",
        "/tailnet/TprodCNTRL/keys",
        200,
        json!({"keys": [{"id": "kFIRSTCNTRL", "keyType": "client", "scopes": ["all"]}]}),
    );
    let dry = sandbox
        .tnet(&["auth", "mint", "production", "--dry-run"])
        .expect_success();
    assert!(
        dry.stdout
            .contains("'org' may act in tailnet 'production', which has 1 OAuth client now"),
        "{}",
        dry.stdout
    );
    assert!(!sandbox.config().contains("kPRODCNTRL"));

    let run = sandbox
        .tnet(&["auth", "mint", "production"])
        .expect_success();
    assert!(
        run.stdout.contains(
            "Created OAuth client kPRODCNTRL in tailnet 'production', with the scopes \
             devices:core:read, devices:posture_attributes:read."
        ),
        "{}",
        run.stdout
    );
    assert!(
        !run.stdout.contains("prodsecret"),
        "the secret must not be printed"
    );
    created.assert();
    assert!(
        sandbox.config().contains(PROD_SECRET),
        "the config holds the only copy of the secret"
    );

    // The tailnet now opens with the credential that was made for it.
    sandbox
        .tnet(&["tailnets"])
        .expect_success()
        .expect_line("production TprodCNTRL Production production 2026-08-31");
    sandbox
        .tnet(&["devices", "-t", "production"])
        .expect_success()
        .expect_line("2 devices · 1 connected · 1 offline · 1 with an update available");

    // A second client is not made over the first by accident.
    let again = sandbox
        .tnet(&["auth", "mint", "production"])
        .expect_failure();
    assert!(
        again
            .stderr
            .contains("there is already a credential named 'production'"),
        "{}",
        again.stderr
    );
    assert!(again.stderr.contains("--replace"), "{}", again.stderr);
    created.assert();
}

#[test]
fn minting_takes_a_credential_that_may_act_in_the_tailnet() {
    let mut sandbox = Sandbox::with_organization();
    sandbox.org_asks_for_production(403, json!({"message": "access denied"}));
    sandbox
        .tnet_with_input(&["auth", "add", "org"], ORG_SECRET)
        .expect_success();
    sandbox.tnet(&["discover"]).expect_success();
    let before = sandbox.config();

    for args in [
        &["auth", "mint", "production"][..],
        &["auth", "mint", "production", "--dry-run"],
    ] {
        let run = sandbox.tnet(args).expect_failure();
        assert!(
            run.stderr.contains("tailnet 'production'"),
            "{}",
            run.stderr
        );
        assert!(run.stderr.contains("403 access denied"), "{}", run.stderr);
        assert!(run.stderr.contains("`all` scope"), "{}", run.stderr);
    }
    assert_eq!(sandbox.config(), before);

    // An API access token cannot ask for another tailnet at all.
    sandbox
        .tnet_with_input(&["auth", "add", "me"], "tskey-api-kME-secret")
        .expect_success();
    let run = sandbox
        .tnet(&["auth", "mint", "production", "--with", "me"])
        .expect_failure();
    assert!(
        run.stderr.contains("only an OAuth client"),
        "{}",
        run.stderr
    );

    // Nor may the new credential take the place of the one creating it.
    let run = sandbox
        .tnet(&["auth", "mint", "production", "--name", "org", "--replace"])
        .expect_failure();
    assert!(run.stderr.contains("needs another name"), "{}", run.stderr);
}

#[test]
fn minting_for_every_tailnet_leaves_out_those_that_have_a_credential() {
    let mut sandbox = Sandbox::with_organization();
    let created = sandbox.allow_minting();
    // The org-level credential is named like its own tailnet here, as it
    // would be by someone who named both after their domain.
    sandbox
        .tnet_with_input(&["auth", "add", "example.org"], ORG_SECRET)
        .expect_success();
    sandbox.tnet(&["discover"]).expect_success();

    let run = sandbox.tnet(&["auth", "mint", "--all"]).expect_success();
    assert!(
        run.stdout.contains("Skipped 'example.org'"),
        "{}",
        run.stdout
    );
    assert!(
        run.stdout
            .contains("Created OAuth client kPRODCNTRL in tailnet 'production'"),
        "{}",
        run.stdout
    );
    assert!(
        sandbox.config().contains("kORGCNTRL"),
        "the credential that did the creating is still there"
    );

    // Nothing is left to do the second time.
    let again = sandbox.tnet(&["auth", "mint", "-A"]).expect_success();
    assert!(!again.stdout.contains("Created"), "{}", again.stdout);
    created.assert();
}

#[test]
fn an_org_credential_that_may_act_in_a_tailnet_reads_it_directly() {
    // Built by hand rather than from `with_organization`, to count how
    // often the org-level client is turned away as itself.
    let mut sandbox = Sandbox::new();
    sandbox.oauth_client("kORGCNTRL", ORG_SECRET, "org-token");
    sandbox.org_asks_for_production(
        200,
        json!({"access_token": "org-in-prod-token", "expires_in": 3600}),
    );
    sandbox.get(
        "org-token",
        "/organizations/-/tailnets",
        200,
        json!({"tailnets": [{"id": "TprodCNTRL", "displayName": "Production"}]}),
    );
    let turned_away = sandbox
        .api
        .mock("GET", "/tailnet/TprodCNTRL/devices")
        .match_query(Matcher::Any)
        .match_header("authorization", "Bearer org-token")
        .with_status(404)
        .with_body(r#"{"message":"tailnet \"TprodCNTRL\" not found"}"#)
        .expect(1)
        .create();
    sandbox.get(
        "org-in-prod-token",
        "/tailnet/TprodCNTRL/devices",
        200,
        json!({"devices": [device("n2CNTRL", "web.tail-prod.ts.net", json!({"tags": ["tag:web"]}))]}),
    );
    sandbox.get(
        "org-in-prod-token",
        "/device/n2CNTRL/attributes",
        200,
        json!({"attributes": {"custom:tier": "frontend"}}),
    );
    sandbox
        .tnet_with_input(&["auth", "add", "org"], ORG_SECRET)
        .expect_success();
    sandbox.tnet(&["discover"]).expect_success();

    // Turned away as itself, the credential asks for a token for the
    // tailnet and is let in with that.
    sandbox
        .tnet(&["devices", "-t", "production"])
        .expect_success()
        .expect_line("1 device · 1 connected");

    // While that token lasts it is used straight away, for the device's
    // attributes too.
    sandbox
        .tnet(&["device", "web", "-t", "production"])
        .expect_success()
        .expect_line("custom:tier frontend");
    turned_away.assert();

    // Naming the credential for the tailnet outright changes nothing.
    sandbox
        .tnet(&["tailnets", "set-auth", "production", "org"])
        .expect_success();
    sandbox
        .tnet(&["devices", "-t", "production"])
        .expect_success()
        .expect_line("1 device · 1 connected");
    turned_away.assert();
}

#[test]
fn a_command_that_waited_for_its_secret_keeps_what_was_saved_meanwhile() {
    let sandbox = Sandbox::new();

    // The first tnet has read the config and waits for its secret, on a
    // pipe that nothing has been written to yet. The pause is to let it get
    // that far.
    let mut waiting = sandbox.command(&["auth", "add", "first"]).spawn().unwrap();
    std::thread::sleep(Duration::from_millis(300));

    // A second one adds a credential in the meantime, and finishes.
    sandbox
        .tnet(&["auth", "add", "second", "tskey-api-kSECOND-secret"])
        .expect_success();

    // Now the first is given its secret, and saves.
    let mut pipe = waiting.stdin.take().unwrap();
    pipe.write_all(b"tskey-api-kFIRST-secret\n").unwrap();
    drop(pipe);
    Run::from(waiting.wait_with_output().unwrap()).expect_success();

    let config = sandbox.config();
    assert!(config.contains("[auth.first]"), "{config}");
    assert!(
        config.contains("[auth.second]"),
        "the first tnet wrote its old copy of the config over the second's:\n{config}"
    );
}

#[test]
fn a_credential_named_for_a_tailnet_may_ask_for_its_token_whoever_discovered_it() {
    let mut sandbox = Sandbox::new();
    sandbox.oauth_client("kORGCNTRL", ORG_SECRET, "org-token");
    sandbox.org_asks_for_production(
        200,
        json!({"access_token": "org-in-prod-token", "expires_in": 3600}),
    );
    sandbox.get(
        "org-token",
        "/organizations/-/tailnets",
        200,
        json!({"tailnets": [{"id": "TprodCNTRL", "displayName": "Production"}]}),
    );
    sandbox.get(
        "org-token",
        "/tailnet/TprodCNTRL/devices",
        404,
        json!({"message": "tailnet not found"}),
    );
    sandbox.get(
        "org-in-prod-token",
        "/tailnet/TprodCNTRL/devices",
        200,
        json!({"devices": [device("n2CNTRL", "web.tail-prod.ts.net", json!({}))]}),
    );
    sandbox
        .tnet_with_input(&["auth", "add", "org"], ORG_SECRET)
        .expect_success();
    sandbox.tnet(&["discover"]).expect_success();

    // Removing the credential takes the record of who discovered the
    // tailnet with it. Adding it again does not bring that back.
    sandbox.tnet(&["auth", "remove", "org"]).expect_success();
    sandbox
        .tnet_with_input(&["auth", "add", "org"], ORG_SECRET)
        .expect_success();
    let stranded = sandbox
        .tnet(&["devices", "-t", "production"])
        .expect_failure();
    assert!(
        stranded
            .stderr
            .contains("tnet tailnets set-auth production <credential>"),
        "{}",
        stranded.stderr
    );

    // Doing what that says is enough for the credential to be let in.
    sandbox
        .tnet(&["tailnets", "set-auth", "production", "org"])
        .expect_success();
    sandbox
        .tnet(&["devices", "-t", "production"])
        .expect_success()
        .expect_line("1 device · 1 connected");
}

#[test]
fn a_token_endpoint_in_trouble_is_reported_as_that() {
    let mut sandbox = Sandbox::new();
    sandbox.oauth_client("kORGCNTRL", ORG_SECRET, "org-token");
    sandbox.org_asks_for_production(503, json!({"message": "try again later"}));
    sandbox.get(
        "org-token",
        "/organizations/-/tailnets",
        200,
        json!({"tailnets": [{"id": "TprodCNTRL", "displayName": "Production"}]}),
    );
    sandbox.get(
        "org-token",
        "/tailnet/TprodCNTRL/devices",
        404,
        json!({"message": "tailnet not found"}),
    );
    sandbox
        .tnet_with_input(&["auth", "add", "org"], ORG_SECRET)
        .expect_success();
    sandbox.tnet(&["discover"]).expect_success();

    // The credential was not refused a token for the tailnet: the endpoint
    // failed. So that is the error, and there is no advice about scopes.
    let run = sandbox
        .tnet(&["devices", "-t", "production"])
        .expect_failure();
    assert!(
        run.stderr
            .contains("answered 503 to POST /oauth/token: try again later"),
        "{}",
        run.stderr
    );
    assert!(!run.stderr.contains("`all` scope"), "{}", run.stderr);
    assert!(!run.stderr.contains("--replace"), "{}", run.stderr);
}

#[test]
fn an_access_token_is_not_told_to_mint() {
    let mut sandbox = Sandbox::new();
    let key = "tskey-api-kME-secret";
    sandbox.get(
        key,
        "/organizations/-/tailnets",
        200,
        json!({"tailnets": [{"id": "TprodCNTRL", "displayName": "Production"}]}),
    );
    sandbox.get(
        key,
        "/tailnet/TprodCNTRL/devices",
        404,
        json!({"message": "tailnet not found"}),
    );
    sandbox
        .tnet_with_input(&["auth", "add", "me"], key)
        .expect_success();
    sandbox.tnet(&["discover"]).expect_success();

    // It listed the tailnet and is not let into it, but unlike an OAuth
    // client it can neither ask for a token for it nor create a client there.
    let run = sandbox
        .tnet(&["devices", "-t", "production"])
        .expect_failure();
    assert!(
        run.stderr.contains("is not allowed to do this here"),
        "{}",
        run.stderr
    );
    assert!(!run.stderr.contains("tnet auth mint"), "{}", run.stderr);
}

#[test]
fn a_secret_from_the_environment_is_used_without_its_trailing_newline() {
    let mut sandbox = Sandbox::new();
    let key = "tskey-api-kME-secret";
    sandbox.get(key, "/tailnet/-/devices", 200, json!({"devices": []}));

    // As a variable filled from a file would be.
    let with_newline = format!("{key}\n");
    let mut add = sandbox.command(&["auth", "add", "me", "env:ME_SECRET", "--tailnet", "mine"]);
    add.env("ME_SECRET", &with_newline);
    run_with_input(add, "").expect_success();

    let mut devices = sandbox.command(&["devices", "-t", "mine"]);
    devices.env("ME_SECRET", &with_newline);
    run_with_input(devices, "")
        .expect_success()
        .expect_line("No devices.");
}

#[test]
fn minting_for_every_tailnet_says_when_there_are_none() {
    let sandbox = Sandbox::new();
    let run = sandbox.tnet(&["auth", "mint", "--all"]).expect_success();
    assert!(run.stdout.contains("No tailnets yet"), "{}", run.stdout);
}

#[test]
fn a_socks_proxy_from_the_environment_is_used_and_not_passed_by() {
    let mut sandbox = Sandbox::new();
    let key = "tskey-api-kME-secret";
    sandbox.get(key, "/tailnet/-/devices", 200, json!({"devices": []}));
    sandbox
        .tnet_with_input(&["auth", "add", "me", "--tailnet", "mine"], key)
        .expect_success();

    // Nothing listens where the proxy is said to be, so a call that goes
    // through it fails. One that worked would have gone straight to the
    // API, around the proxy it was told to use.
    let mut devices = sandbox.command(&["devices", "-t", "mine"]);
    devices.env("ALL_PROXY", "socks5://127.0.0.1:1");
    let run = run_with_input(devices, "").expect_failure();
    assert!(
        run.stderr
            .contains("could not complete GET /tailnet/-/devices"),
        "{}",
        run.stderr
    );
}

#[test]
fn a_tag_for_a_minted_client_may_be_given_without_its_prefix() {
    let mut sandbox = Sandbox::with_organization();
    sandbox.org_asks_for_production(
        200,
        json!({"access_token": "org-in-prod-token", "expires_in": 3600}),
    );
    // Both tags are sent the way Tailscale writes them, as `devices --tag`
    // takes them either way too.
    let created = sandbox
        .api
        .mock("POST", "/tailnet/TprodCNTRL/keys")
        .match_header("authorization", "Bearer org-in-prod-token")
        .match_body(Matcher::Json(json!({
            "keyType": "client",
            "description": "tnet",
            "scopes": ["devices:core"],
            "tags": ["tag:web", "tag:db"],
        })))
        .with_body(
            json!({
                "id": "kPRODCNTRL",
                "key": PROD_SECRET,
                "keyType": "client",
                "scopes": ["devices:core"],
                "tags": ["tag:web", "tag:db"],
            })
            .to_string(),
        )
        .expect(1)
        .create();
    sandbox
        .tnet_with_input(&["auth", "add", "org"], ORG_SECRET)
        .expect_success();
    sandbox.tnet(&["discover"]).expect_success();

    sandbox
        .tnet(&[
            "auth",
            "mint",
            "production",
            "--scope",
            "devices:core",
            "--tag",
            "web",
            "--tag",
            "tag:db",
        ])
        .expect_success();
    created.assert();
}

#[test]
fn a_secret_given_as_the_name_is_refused_and_not_repeated() {
    let sandbox = Sandbox::new();

    // The name was left out, so the secret is where the name goes. Asked
    // for a secret then, someone would paste it a second time.
    let run = sandbox
        .tnet_with_input(&["auth", "add", ORG_SECRET], ORG_SECRET)
        .expect_failure();

    assert!(run.stderr.contains("looks like a secret"), "{}", run.stderr);
    assert!(!run.stderr.contains("orgsecret"), "{}", run.stderr);
    assert!(!sandbox.config().contains("orgsecret"));
}

#[test]
fn minting_over_a_credential_of_the_tailnets_name_is_advised_against() {
    let mut sandbox = Sandbox::with_organization();
    let created = sandbox.allow_minting().expect(0);
    sandbox
        .tnet_with_input(&["auth", "add", "org"], ORG_SECRET)
        .expect_success();
    sandbox.tnet(&["discover"]).expect_success();
    // The client the tailnet was created with, named like the tailnet.
    sandbox
        .tnet(&[
            "auth",
            "add",
            "production",
            "env:PROD_SECRET",
            "--tailnet",
            "production",
        ])
        .expect_success();

    let run = sandbox
        .tnet(&["auth", "mint", "production", "--with", "org"])
        .expect_failure();

    // What to do is to name the new one, and replacing says what it costs.
    assert!(
        run.stderr
            .contains("tnet auth mint production --name <name>"),
        "{}",
        run.stderr
    );
    assert!(
        run.stderr.contains("is then gone from the config"),
        "{}",
        run.stderr
    );
    created.assert();
}

#[test]
fn minting_for_every_tailnet_covers_one_pointed_back_at_its_discoverer() {
    let mut sandbox = Sandbox::with_organization();
    let created = sandbox.allow_minting();
    // Named like its own tailnet, so that tailnet is left alone and only
    // production is in question.
    sandbox
        .tnet_with_input(&["auth", "add", "example.org"], ORG_SECRET)
        .expect_success();
    sandbox.tnet(&["discover"]).expect_success();
    // As the README says to, to read the tailnet with that credential.
    sandbox
        .tnet(&["tailnets", "set-auth", "production", "example.org"])
        .expect_success();

    let run = sandbox.tnet(&["auth", "mint", "--all"]).expect_success();

    assert!(
        run.stdout
            .contains("Created OAuth client kPRODCNTRL in tailnet 'production'"),
        "{}",
        run.stdout
    );
    created.assert();
}

#[test]
fn the_shell_walks_tailnets_and_devices_as_directories() {
    let sandbox = Sandbox::with_organization();
    sandbox.set_up();

    // Commands are piped in, one to a line. Nothing after `exit` is run.
    let session = "ls\ncd prod\npwd\nls\ncat web\ncd db\npwd\nls -l\nls /example.org\nexit\npwd\n";
    let run = sandbox
        .tnet_with_input(&["shell"], session)
        .expect_success();

    // `ls` at the root: the tailnets.
    run.expect_line("NAME ID DISPLAY NAME CREDENTIAL CREATED")
        .expect_line("example.org ThomeCNTRL example.org org (discovered it) 2024-02-10")
        .expect_line("production TprodCNTRL Production prod 2026-08-31")
        // `cd prod` went to the tailnet whose name starts so.
        .expect_line("/production")
        // `ls` in a tailnet: its devices.
        .expect_line("web 100.64.0.1 linux 1.80.2 tag:web ● connected ssh, expiry disabled")
        .expect_line("2 devices · 1 connected · 1 offline · 1 with an update available")
        // `cat web`: the device in full.
        .expect_line("web ● Connected · ssh · expiry disabled")
        .expect_line("web.tail-prod.ts.net · tailnet production")
        .expect_line("custom:tier frontend")
        // `cd db` and `ls`: the same for the device the shell is in.
        .expect_line("/production/db")
        .expect_line("db ○ Offline · update available · expiry disabled")
        // `ls` of another directory.
        .expect_line(
            "laptop 100.64.0.1 macOS 1.80.2 amelie@example.org ● connected expiry disabled",
        );
    assert_eq!(
        run.stdout.matches("/production").count(),
        2,
        "{}",
        run.stdout
    );
    assert_eq!(run.stderr, "");
}

#[test]
fn the_shell_reads_what_it_shows_and_finds_its_way_from_what_it_read() {
    let mut sandbox = Sandbox::new();
    sandbox.oauth_client("kORGCNTRL", ORG_SECRET, "org-token");
    sandbox.get(
        "org-token",
        "/organizations/-/tailnets",
        200,
        json!({"tailnets": [{"id": "ThomeCNTRL", "displayName": "home"}]}),
    );
    sandbox.get(
        "org-token",
        "/device/n1CNTRL/attributes",
        200,
        json!({"attributes": {}}),
    );
    sandbox
        .tnet_with_input(&["auth", "add", "org"], ORG_SECRET)
        .expect_success();
    sandbox.tnet(&["discover"]).expect_success();
    let devices_are_read = |sandbox: &mut Sandbox, times: usize| {
        sandbox
            .api
            .mock("GET", "/tailnet/ThomeCNTRL/devices")
            .match_query(Matcher::Any)
            .with_body(
                json!({"devices": [device("n1CNTRL", "web.tail-home.ts.net", json!({}))]})
                    .to_string(),
            )
            .expect(times)
            .create()
    };

    // `ls` and `cat` each ask the API. The `cd`s between them do not: they
    // go by the list that `ls` read.
    let read = devices_are_read(&mut sandbox, 3);
    sandbox
        .tnet_with_input(
            &["shell"],
            "cd home\nls\ncd web\ncd ..\ncat web\ncd web\nls\n",
        )
        .expect_success();
    read.assert();
    read.remove();

    // A command that has to read the list to find the device shows the
    // device from that list.
    let read = devices_are_read(&mut sandbox, 1);
    sandbox
        .tnet_with_input(&["shell"], "cat home/web\n")
        .expect_success()
        .expect_line("web.tail-home.ts.net · tailnet home");
    read.assert();
    read.remove();

    // A name that is not in the list the shell has may be new, so the list
    // is read again before the name is given up on.
    let read = devices_are_read(&mut sandbox, 2);
    let run = sandbox
        .tnet_with_input(&["shell"], "cd home/web\ncd /home/new\npwd\n")
        .expect_success();
    assert!(
        run.stderr.contains("no device matches 'new'"),
        "{}",
        run.stderr
    );
    run.expect_line("/home/web");
    read.assert();
}

#[test]
fn the_shell_goes_on_after_an_error_and_ends_with_the_last_result() {
    let sandbox = Sandbox::with_organization();
    sandbox.set_up();

    let session = "cd nowhere\ncat production\ncd production/web/deeper\ncat production/nothing\nfrobnicate\n";
    let run = sandbox
        .tnet_with_input(&["shell"], session)
        .expect_failure();
    for expected in [
        "error: there is no tailnet matching 'nowhere'",
        "hint: Known tailnets: example.org, production.",
        "error: 'production' is not a device; `ls production` lists what is in it",
        "error: 'web' is a device, and there is nothing under a device",
        "error: no device matches 'nothing'",
        "error: there is no command 'frobnicate'; `help` lists the ones there are",
    ] {
        assert!(
            run.stderr.contains(expected),
            "missing {expected:?} in:\n{}",
            run.stderr
        );
    }

    // A command that works after one that did not is what the shell ends on.
    sandbox
        .tnet_with_input(&["shell"], "cd nowhere\npwd\n")
        .expect_success()
        .expect_line("/");
}

#[test]
fn the_shell_sees_a_credential_that_was_added_while_it_was_open() {
    let mut sandbox = Sandbox::with_organization();
    sandbox.org_asks_for_production(403, json!({"message": "access denied"}));
    sandbox
        .tnet_with_input(&["auth", "add", "org"], ORG_SECRET)
        .expect_success();
    sandbox.tnet(&["discover"]).expect_success();

    let mut shell = sandbox.command(&["shell"]).spawn().unwrap();
    let mut input = shell.stdin.take().unwrap();
    let mut errors = BufReader::new(shell.stderr.take().unwrap());

    // The tailnet does not open to the credential that found it. Going into
    // it works all the same, and listing it says what to do. The last line
    // is one that always fails, so that reading up to its error is reading
    // everything the lines before it had to say.
    input.write_all(b"cd production\nls\nfrobnicate\n").unwrap();
    let mut said = String::new();
    while !said.contains("no command 'frobnicate'") {
        let read = errors.read_line(&mut said).unwrap();
        assert_ne!(read, 0, "the shell ended early:\n{said}");
    }
    assert!(said.contains("error: tailnet 'production':"), "{said}");
    assert!(
        said.contains("tnet auth add <name> --tailnet production"),
        "{said}"
    );

    // The hint is followed in another terminal.
    sandbox
        .tnet(&[
            "auth",
            "add",
            "prod",
            "env:PROD_SECRET",
            "--tailnet",
            "production",
        ])
        .expect_success();

    // The shell that gave the hint goes on from there.
    input.write_all(b"ls\n").unwrap();
    drop(input);
    Run::from(shell.wait_with_output().unwrap())
        .expect_success()
        .expect_line("web 100.64.0.1 linux 1.80.2 tag:web ● connected ssh, expiry disabled");
}
