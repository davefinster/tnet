//! `tnet auth`: the credentials used to call the API.

use std::io::{BufRead, IsTerminal};
use std::process::ExitCode;

use anstream::{eprintln, print, println};
use anyhow::{Context, bail};
use clap::{Args, Subcommand};
use tnet::{Credential, NewOAuthClient, Secret, Tnet};

use crate::Subject;
use crate::ui::{self, Cell, Table};

/// What `tnet devices` and `tnet device` need, and no more.
const READ_SCOPES: [&str; 2] = ["devices:core:read", "devices:posture_attributes:read"];

#[derive(Subcommand)]
pub enum Command {
    /// Add a credential: an OAuth client or an API access token
    Add(AddArgs),
    /// Create an OAuth client in a tailnet, and use it for that tailnet
    #[command(
        long_about = "Create an OAuth client in a tailnet, and use it for that tailnet.\n\n\
            This is for API-only tailnets, which have no console to create a client in. The \
            client is created by a credential from the tailnet that created this one: an OAuth \
            client with the `all` scope. The new client gets only the scopes named here, so \
            the `all` credential is needed for this command and nothing after it."
    )]
    Mint(MintArgs),
    /// List the credentials and what each is used for
    #[command(visible_alias = "ls")]
    List,
    /// Remove a credential
    #[command(visible_alias = "rm")]
    Remove {
        /// The credential's name
        name: String,
    },
}

#[derive(Args)]
pub struct AddArgs {
    /// A name to refer to the credential by
    name: String,

    /// Where the secret is: `env:NAME` for an environment variable,
    /// `op://vault/item/field` for 1Password, or the secret itself.
    /// Leave it out to be asked for the secret, or to pipe it in
    #[arg(value_name = "SECRET")]
    secret: Option<String>,

    /// The OAuth client ID, if the secret does not carry it. A
    /// `tskey-client-…` secret does
    #[arg(long, value_name = "ID")]
    client_id: Option<String>,

    /// Use this credential for a tailnet. A tailnet tnet does not know yet
    /// is added under this name
    #[arg(short, long, value_name = "TAILNET")]
    tailnet: Option<String>,

    /// Replace the credential of the same name
    #[arg(long)]
    replace: bool,

    /// Save an OAuth client without checking that the API accepts it
    #[arg(long)]
    no_verify: bool,
}

#[derive(Args)]
pub struct MintArgs {
    /// The tailnet to create the client in, by name, ID or display name
    #[arg(
        value_name = "TAILNET",
        required_unless_present = "all",
        conflicts_with = "all"
    )]
    tailnet: Option<String>,

    /// Every tailnet that has no credential of its own, rather than one
    #[arg(short = 'A', long)]
    all: bool,

    /// The credential to create the client with: an OAuth client with the
    /// `all` scope, from the tailnet that created this one
    /// [default: the credential that discovered the tailnet]
    #[arg(long = "with", value_name = "CREDENTIAL")]
    issuer: Option<String>,

    /// A name for the new credential [default: the tailnet's name]
    #[arg(long, value_name = "NAME", conflicts_with = "all")]
    name: Option<String>,

    /// A scope for the new client; repeat it for more
    /// [default: devices:core:read and devices:posture_attributes:read]
    #[arg(long = "scope", value_name = "SCOPE")]
    scopes: Vec<String>,

    /// A tag for the new client; repeat it for more. `tag:` may be left
    /// off. The scopes `devices:core` and `auth_keys` need one
    #[arg(long = "tag", value_name = "TAG")]
    tags: Vec<String>,

    /// What the client is for, as Tailscale will show it
    #[arg(long, value_name = "TEXT", default_value = "tnet")]
    description: String,

    /// Replace the credential of the same name
    #[arg(long)]
    replace: bool,

    /// Check that the credential may act in the tailnet, and create nothing
    #[arg(long)]
    dry_run: bool,
}

pub fn run(tnet: &mut Tnet, command: Command) -> anyhow::Result<ExitCode> {
    match command {
        Command::Add(args) => add(tnet, args),
        Command::Mint(args) => mint(tnet, args),
        Command::List => list(tnet),
        Command::Remove { name } => remove(tnet, &name),
    }
}

fn add(tnet: &mut Tnet, args: AddArgs) -> anyhow::Result<ExitCode> {
    // The name comes first on the command line. A secret put there by
    // mistake would be kept as the name, unhidden, and shown by every
    // command that lists credentials. It is not repeated in the error
    // either.
    if args.name.starts_with("tskey-") {
        bail!(
            "the first argument is a name for the credential, and that one looks like a secret; \
             give a name first, as in `tnet auth add <name>`"
        );
    }
    // A name that cannot be used is known now, before the secret is asked
    // for and tried out. It is checked again when the credential is saved.
    tnet.config.check_new_credential(&args.name, args.replace)?;

    let secret = Secret::parse(&read_secret(args.secret)?);
    // The secret is resolved now even if it is a reference, to learn what
    // kind of credential it is and to try it out.
    let value = secret.resolve()?;
    let Some(credential) = Credential::detect(secret, &value, args.client_id.as_deref()) else {
        bail!(
            "that is neither an API access token (tskey-api-…) nor an OAuth client secret \
             (tskey-client-…); if it is an OAuth client secret, say whose with --client-id"
        );
    };

    let verified = matches!(credential, Credential::Oauth { .. }) && !args.no_verify;
    if verified {
        tnet.client_with(&credential)?.verify()?;
    }

    let description = match &credential {
        Credential::Oauth { client_id, .. } => format!("OAuth client {client_id}"),
        Credential::ApiKey { .. } => "API access token".to_string(),
    };
    // The secret may have taken a while to arrive, and another tnet may
    // have written to the config in that time. `update` applies this change
    // to the config as it is now. It returns what the closure returns: the
    // name of the tailnet the credential was attached to, if any.
    let bound = tnet.update(|config| {
        config.add_credential(&args.name, credential, args.replace)?;
        match &args.tailnet {
            Some(tailnet) => config.bind(tailnet, &args.name).map(Some),
            None => Ok(None),
        }
    })?;

    let checked = if verified {
        ", accepted by the API"
    } else {
        ""
    };
    println!("Saved '{}': {description}{checked}.", args.name);
    match bound {
        Some(tailnet) => println!("It is now the credential for tailnet '{tailnet}'."),
        None if tnet.config.tailnets.is_empty() => {
            println!("Next: `tnet discover` to find the tailnets it can see.");
        }
        None => {}
    }
    Ok(ExitCode::SUCCESS)
}

/// Takes the secret from the command line, or failing that asks for it: at
/// the terminal without echoing it, otherwise from the first line piped in.
fn read_secret(argument: Option<String>) -> anyhow::Result<String> {
    let secret = match argument {
        Some(secret) => secret,
        None if std::io::stdin().is_terminal() => {
            rpassword::prompt_password("Secret (OAuth client secret or API access token): ")
                .context("could not read the secret from the terminal")?
        }
        None => {
            let mut line = String::new();
            std::io::stdin()
                .lock()
                .read_line(&mut line)
                .context("could not read the secret from standard input")?;
            line
        }
    };
    let secret = secret.trim().to_string();
    if secret.is_empty() {
        bail!("no secret was given");
    }
    Ok(secret)
}

fn mint(tnet: &mut Tnet, args: MintArgs) -> anyhow::Result<ExitCode> {
    let names: Vec<String> = match &args.tailnet {
        Some(tailnet) => vec![tnet.config.find_tailnet(tailnet)?.to_string()],
        None => {
            // A tailnet that was pointed back at the credential that
            // discovered it, with `tnet tailnets set-auth`, has no
            // credential of its own either.
            let without_own = tnet
                .config
                .tailnets
                .iter()
                .filter(|(_, t)| t.auth.is_none() || t.auth == t.discovered_via);
            without_own.map(|(name, _)| name.clone()).collect()
        }
    };
    if names.is_empty() {
        if tnet.config.tailnets.is_empty() {
            println!("No tailnets yet. `tnet discover` asks the API for them.");
        } else {
            println!("Every tailnet has a credential of its own already.");
        }
        return Ok(ExitCode::SUCCESS);
    }

    let scopes = if args.scopes.is_empty() {
        READ_SCOPES.map(String::from).to_vec()
    } else {
        args.scopes
    };
    let scope_list = scopes.join(", ");
    let request = NewOAuthClient {
        description: args.description,
        scopes,
        tags: args.tags.iter().map(|tag| crate::full_tag(tag)).collect(),
    };

    let (mut created, mut failed) = (0, 0);
    for tailnet in &names {
        let new_name = args.name.as_deref().unwrap_or(tailnet);
        let issuer = args
            .issuer
            .clone()
            .or_else(|| tnet.config.tailnets[tailnet].discovered_via.clone());
        let Some(issuer) = issuer else {
            failed += 1;
            eprintln!(
                "{} tailnet '{tailnet}': no credential discovered it, so say which to create \
                 the client with: --with <credential>",
                ui::paint(ui::BAD, "error:")
            );
            continue;
        };

        // With --all, a tailnet whose name is taken as a credential name is
        // most likely the one the credential itself belongs to. Leave it,
        // and say how to do it on purpose.
        if args.all && !args.replace && tnet.config.auth.contains_key(new_name) {
            let note = format!(
                "Skipped '{tailnet}': there is already a credential named '{new_name}'. To \
                 give it one, run `tnet auth mint {tailnet} --name <name>`."
            );
            println!("{}", ui::paint(ui::DIM, note));
            continue;
        }

        let subject = Subject::Delegation {
            credential: &issuer,
            tailnet,
        };
        if args.dry_run {
            match tnet.check_mint(tailnet, &issuer, new_name, args.replace) {
                Ok(existing) => println!(
                    "'{issuer}' may act in tailnet '{tailnet}', which has {} now. This would \
                     create another there with the scopes {scope_list}, and save it as \
                     '{new_name}'.",
                    ui::count(existing.len(), "OAuth client")
                ),
                Err(err) => {
                    failed += 1;
                    crate::report(tnet, subject, &err);
                }
            }
            continue;
        }
        match tnet.mint(tailnet, &issuer, new_name, &request, args.replace) {
            Ok(client) => {
                created += 1;
                println!(
                    "Created OAuth client {} in tailnet '{tailnet}', with the scopes {}.",
                    client.id,
                    client.scopes.join(", ")
                );
                println!("Saved it as '{new_name}', now the credential for tailnet '{tailnet}'.");
            }
            Err(err) => {
                failed += 1;
                crate::report(tnet, subject, &err);
            }
        }
    }

    if created > 0 {
        println!(
            "{}",
            ui::paint(
                ui::DIM,
                format!(
                    "Tailscale does not show a client's secret again: {} holds the only copy.",
                    tnet.config_path().display()
                )
            )
        );
    }
    Ok(if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn list(tnet: &Tnet) -> anyhow::Result<ExitCode> {
    let config = &tnet.config;
    if config.auth.is_empty() {
        println!("No credentials yet. Add one with `tnet auth add <name>`.");
        return Ok(ExitCode::SUCCESS);
    }

    let mut table = Table::new(&["NAME", "TYPE", "CLIENT ID", "SECRET", "USED FOR"]);
    for (name, credential) in &config.auth {
        let (kind, client_id) = match credential {
            Credential::Oauth { client_id, .. } => ("oauth client", client_id.as_str()),
            Credential::ApiKey { .. } => ("api key", ""),
        };
        let used_for: Vec<&str> = config
            .tailnets
            .iter()
            .filter(|(_, tailnet)| tailnet.credential() == Some(name.as_str()))
            .map(|(tailnet_name, _)| tailnet_name.as_str())
            .collect();
        table.row(vec![
            Cell::styled(name, ui::BOLD),
            kind.into(),
            client_id.into(),
            credential.secret().describe().into(),
            used_for.join(", ").into(),
        ]);
    }
    print!("{}", table.render());
    Ok(ExitCode::SUCCESS)
}

fn remove(tnet: &mut Tnet, name: &str) -> anyhow::Result<ExitCode> {
    let stranded = tnet.update(|config| config.remove_credential(name))?;
    println!("Removed '{name}'.");
    if !stranded.is_empty() {
        println!("Left without a credential: {}.", stranded.join(", "));
    }
    Ok(ExitCode::SUCCESS)
}
