//! `tnet`: a command line for Tailscale tailnets that are managed through
//! the API.

mod auth;
mod devices;
mod shell;
mod tailnets;
mod ui;

use std::process::ExitCode;

use anstream::eprintln;
use clap::{Args, Parser, Subcommand};
use tnet::{Credential, Error, Tnet};

#[derive(Parser)]
#[command(
    name = "tnet",
    version,
    about = "Work with Tailscale tailnets through the Tailscale API",
    long_about = "Work with Tailscale tailnets through the Tailscale API.\n\n\
        Made for API-only tailnets, which have no admin console. Add a credential, let tnet \
        discover the organization's tailnets, then look at their devices:\n\n  \
        tnet auth add org\n  \
        tnet discover\n  \
        tnet devices -t <tailnet>\n  \
        tnet device <name> -t <tailnet>\n\n\
        `tnet shell` walks through the same tailnets and devices with ls, cd and cat.\n\n\
        Credentials and the list of tailnets are kept in ~/.tnet (or $TNET_HOME)."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Manage the credentials used to call the API
    Auth {
        #[command(subcommand)]
        command: auth::Command,
    },
    /// Ask the API which tailnets the organization has, and remember them
    Discover(tailnets::DiscoverArgs),
    /// Show and manage the tailnets tnet knows about
    Tailnets {
        #[command(subcommand)]
        command: Option<tailnets::Command>,
    },
    /// List a tailnet's devices and how they are doing
    #[command(visible_alias = "ls")]
    Devices(devices::ListArgs),
    /// Show everything about one device
    Device(devices::ShowArgs),
    /// Walk through the tailnets and their devices with ls, cd and cat
    #[command(
        long_about = "Walk through the tailnets and their devices with ls, cd and cat.\n\n\
            Starts a prompt on a pretend file system. The root directory holds the known \
            tailnets. A tailnet holds its devices, and a device can be shown with `cat` or \
            entered with `cd`:\n\n  \
            ls                    the tailnets\n  \
            cd production         into a tailnet\n  \
            ls                    its devices\n  \
            cat web               a device in full\n  \
            cd web                into the device, where `ls` shows the same\n\n\
            `help` at the prompt lists the commands. Commands can also be piped in, one to a \
            line."
    )]
    Shell,
}

/// Which tailnet a command acts on. Shared by the device commands.
#[derive(Args)]
struct Selection {
    /// The tailnet, by name, ID or display name [default: the one set with `tnet tailnets use`]
    #[arg(short, long, value_name = "TAILNET", conflicts_with = "all")]
    tailnet: Option<String>,
    /// Every known tailnet, rather than one
    #[arg(short = 'A', long)]
    all: bool,
}

impl Selection {
    /// The names of the tailnets selected.
    fn names(&self, tnet: &Tnet) -> tnet::Result<Vec<String>> {
        if self.all {
            if tnet.config.tailnets.is_empty() {
                return Err(Error::NoDefaultTailnet);
            }
            Ok(tnet.config.tailnets.keys().cloned().collect())
        } else {
            let name = tnet.config.select_tailnet(self.tailnet.as_deref())?;
            Ok(vec![name.to_string()])
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut tnet = match Tnet::open() {
        Ok(tnet) => tnet,
        Err(err) => {
            eprintln!("{} {}", ui::paint(ui::BAD, "error:"), error_chain(&err));
            return ExitCode::FAILURE;
        }
    };
    match run(&mut tnet, cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!(
                "{} {}",
                ui::paint(ui::BAD, "error:"),
                ui::clean(&format!("{err:#}"))
            );
            let hint = err
                .downcast_ref::<Error>()
                .and_then(|err| hint(&tnet, Subject::Unknown, err));
            if let Some(hint) = hint {
                eprintln!("{} {hint}", ui::paint(ui::DIM, "hint:"));
            }
            ExitCode::FAILURE
        }
    }
}

fn run(tnet: &mut Tnet, cli: Cli) -> anyhow::Result<ExitCode> {
    match cli.command {
        Command::Auth { command } => auth::run(tnet, command),
        Command::Discover(args) => tailnets::discover(tnet, args),
        Command::Tailnets { command } => {
            tailnets::run(tnet, command.unwrap_or(tailnets::Command::List))
        }
        Command::Devices(args) => devices::list(tnet, args),
        Command::Device(args) => devices::show(tnet, args),
        Command::Shell => shell::run(tnet),
    }
}

/// What a failed API call was about, as far as that is known.
#[derive(Clone, Copy)]
enum Subject<'a> {
    /// Nothing that helps explain the failure.
    Unknown,
    /// A tailnet, by its name in the config.
    Tailnet(&'a str),
    /// The organization's list of tailnets, asked for with this credential.
    Organization { credential: &'a str },
    /// A tailnet that a credential from another tailnet tried to act in.
    Delegation {
        credential: &'a str,
        tailnet: &'a str,
    },
}

const NEEDS_SCOPE: &str = "Listing an organization's tailnets takes an OAuth client with the scope \
    `tailnets:read`, from the organization's original tailnet.";

/// Explains what to do about an error, when there is something to do.
fn hint(tnet: &Tnet, subject: Subject, err: &Error) -> Option<String> {
    let config = &tnet.config;
    let tailnet_names = || {
        config
            .tailnets
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    };
    match err {
        Error::NoDefaultTailnet if config.tailnets.is_empty() && config.auth.is_empty() => Some(
            "No tailnets are known yet. Start with `tnet auth add <name>`, then `tnet discover`."
                .into(),
        ),
        Error::NoDefaultTailnet if config.tailnets.is_empty() => Some(
            "No tailnets are known yet. Run `tnet discover`, or attach a tailnet's own credential \
             with `tnet auth add <name> --tailnet <tailnet>`."
                .into(),
        ),
        Error::NoDefaultTailnet => Some(format!(
            "Name one with -t, use -A for all of them, or set a default with \
             `tnet tailnets use <tailnet>`. Known tailnets: {}.",
            tailnet_names()
        )),
        Error::UnknownTailnet(_) if !config.tailnets.is_empty() => Some(format!(
            "Known tailnets: {}. `tnet discover` looks for more.",
            tailnet_names()
        )),
        Error::UnknownCredential(_) => {
            Some("`tnet auth list` shows the credentials there are.".into())
        }
        // `tnet auth mint` saves a new client under its tailnet's name
        // unless told otherwise, and a credential of that name is likely
        // the one the tailnet was created with. Replacing that one loses a
        // secret that is nowhere else, so the way to keep both comes first.
        Error::AlreadyExists {
            kind: "credential",
            name,
        } if matches!(subject, Subject::Delegation { .. }) => {
            let Subject::Delegation { tailnet, .. } = subject else {
                return None;
            };
            Some(format!(
                "Save the new one under another name with `tnet auth mint {tailnet} --name \
                 <name>`. Passing --replace overwrites '{name}' instead, and the secret it \
                 holds is then gone from the config."
            ))
        }
        Error::AlreadyExists {
            kind: "credential", ..
        } => Some("Pass --replace to overwrite it.".into()),
        Error::WouldReplaceIssuer(_) => {
            Some("Name the new credential with `tnet auth mint <tailnet> --name <name>`.".into())
        }
        Error::NoTailnetId(_) => {
            Some("`tnet discover` records the ID of each tailnet the organization lists.".into())
        }
        Error::NoCredential(name) => Some(format!(
            "Give it one with `tnet auth add <name> --tailnet {name}`, or an existing one with \
             `tnet tailnets set-auth {name} <credential>`."
        )),
        // Whether the token endpoint refuses or the tailnet does, the
        // likely cause is the same.
        err if matches!(subject, Subject::Delegation { .. })
            && (err.is_unauthenticated() || err.is_access_denied()) =>
        {
            let Subject::Delegation { credential, .. } = subject else {
                return None;
            };
            Some(format!(
                "Acting in another tailnet takes an OAuth client with the `all` scope, from the \
                 tailnet that created that one. Check that '{credential}' is one."
            ))
        }
        err if err.is_unauthenticated() => {
            let credential = match subject {
                Subject::Tailnet(name) => config.tailnets.get(name)?.credential()?,
                Subject::Organization { credential } => credential,
                Subject::Delegation { credential, .. } => credential,
                Subject::Unknown => return None,
            };
            Some(format!(
                "The API did not accept the credential '{credential}'. If it has expired or was revoked, \
                 replace it with `tnet auth add {credential} --replace`."
            ))
        }
        err if err.is_access_denied() => match subject {
            Subject::Tailnet(name) => {
                let entry = config.tailnets.get(name)?;
                let credential = entry.credential()?;
                // "Not found" from a tailnet that the credential itself
                // listed means the tailnet is another one than its own, and
                // that it was not given a token for it either. Only an OAuth
                // client can be given one, or create a credential there, so
                // an access token is not told to try.
                let listed_it = entry.discovered_via.as_deref() == Some(credential);
                let is_oauth =
                    matches!(config.auth.get(credential), Some(Credential::Oauth { .. }));
                if listed_it && is_oauth && err.status() == Some(404) {
                    Some(format!(
                        "The credential '{credential}' listed this tailnet but is not let into it. With \
                         the `all` scope it would be, and could also create a narrower credential for \
                         the tailnet: `tnet auth mint {name}`. If you have the OAuth client the tailnet \
                         was created with, add it with `tnet auth add <name> --tailnet {name}`."
                    ))
                } else {
                    Some(format!(
                        "The credential '{credential}' is not allowed to do this here. It may belong to \
                         another tailnet, or lack the scope this needs."
                    ))
                }
            }
            Subject::Organization { .. } => Some(NEEDS_SCOPE.into()),
            Subject::Delegation { .. } | Subject::Unknown => None,
        },
        _ => None,
    }
}

/// Prints an error that came from calling the API, with a hint if there is
/// one.
fn report(tnet: &Tnet, subject: Subject, err: &Error) {
    let about = match subject {
        Subject::Tailnet(name) | Subject::Delegation { tailnet: name, .. } => {
            format!("tailnet '{name}': ")
        }
        Subject::Organization { credential } => format!("credential '{credential}': "),
        Subject::Unknown => String::new(),
    };
    eprintln!(
        "{} {about}{}",
        ui::paint(ui::BAD, "error:"),
        error_chain(err)
    );
    if let Some(hint) = hint(tnet, subject, err) {
        eprintln!("{} {hint}", ui::paint(ui::DIM, "hint:"));
    }
}

/// A tag as Tailscale writes it: `tag:web` for `web`. Every tag carries the
/// prefix, so one given without it gets it.
fn full_tag(tag: &str) -> String {
    if tag.starts_with("tag:") {
        tag.to_string()
    } else {
        format!("tag:{tag}")
    }
}

/// An error and its causes on one line: `outer: cause: root cause`.
fn error_chain(err: &dyn std::error::Error) -> String {
    let mut text = err.to_string();
    let mut source = err.source();
    while let Some(cause) = source {
        text.push_str(&format!(": {cause}"));
        source = cause.source();
    }
    // The text can quote the API or a device, so it is cleaned for printing.
    ui::clean(&text)
}
