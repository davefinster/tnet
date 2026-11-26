//! `tnet discover` and `tnet tailnets`: the tailnets tnet knows about.

use std::process::ExitCode;

use anstream::{print, println};
use anyhow::bail;
use clap::{Args, Subcommand};
use tnet::{Discovery, Tnet};

use crate::ui::{self, Cell, Table};
use crate::{NEEDS_SCOPE, Subject};

#[derive(Args)]
pub struct DiscoverArgs {
    /// Ask with this credential only [default: ask with each]
    #[arg(long, value_name = "CREDENTIAL")]
    auth: Option<String>,
}

#[derive(Subcommand)]
pub enum Command {
    /// List the known tailnets (the default)
    #[command(visible_alias = "ls")]
    List,
    /// Make a tailnet the default for commands that are not given one
    Use {
        /// The tailnet, by name, ID or display name
        tailnet: String,
    },
    /// Choose the credential used for a tailnet
    SetAuth {
        /// The tailnet, by name, ID or display name
        tailnet: String,
        /// The credential's name, as in `tnet auth list`
        credential: String,
    },
    /// Give a tailnet a different name to refer to it by
    Rename {
        /// The tailnet, by name, ID or display name
        tailnet: String,
        /// The new name
        name: String,
    },
    /// Forget a tailnet. The tailnet itself is not touched
    #[command(visible_alias = "rm")]
    Remove {
        /// The tailnet, by name, ID or display name
        tailnet: String,
    },
}

pub fn discover(tnet: &mut Tnet, args: DiscoverArgs) -> anyhow::Result<ExitCode> {
    let credentials: Vec<String> = match args.auth {
        Some(name) => {
            tnet.config.credential(&name)?;
            vec![name]
        }
        None => tnet.config.auth.keys().cloned().collect(),
    };
    if credentials.is_empty() {
        bail!("there are no credentials to ask with; add one with `tnet auth add <name>`");
    }

    // Only a credential with the `tailnets:read` scope can list tailnets. A
    // tailnet's own OAuth client usually cannot. When every credential is
    // asked, being refused is therefore expected of some, and only worth a
    // note; when one was named, it is the error.
    let asking_each = credentials.len() > 1;
    let (mut answered, mut failed) = (0, 0);
    let mut refused = Vec::new();
    for credential in &credentials {
        match tnet.discover(credential) {
            Ok(discovery) => {
                answered += 1;
                print_discovery(tnet, credential, &discovery);
            }
            Err(err) if err.is_access_denied() && asking_each => {
                refused.push(format!("{credential}: {}", crate::error_chain(&err)));
            }
            Err(err) => {
                failed += 1;
                crate::report(tnet, Subject::Organization { credential }, &err);
            }
        }
    }

    for line in &refused {
        println!(
            "{}",
            ui::paint(ui::DIM, format!("Could not list tailnets with {line}"))
        );
    }
    if answered == 0 && failed == 0 {
        bail!("none of the credentials may list the organization's tailnets. {NEEDS_SCOPE}");
    }
    Ok(if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    })
}

fn print_discovery(tnet: &Tnet, credential: &str, discovery: &Discovery) {
    let total = discovery.added.len() + discovery.updated.len() + discovery.unchanged.len();
    println!(
        "{} lists {}:",
        ui::paint(ui::BOLD, credential),
        ui::count(total, "tailnet")
    );

    let mut table = Table::new(&["", "NAME", "ID", "DISPLAY NAME"]);
    let groups = [
        (&discovery.added, "new", ui::GOOD),
        (&discovery.updated, "updated", ui::WARN),
        (&discovery.unchanged, "", ui::PLAIN),
    ];
    for (names, mark, style) in groups {
        for name in names {
            let tailnet = &tnet.config.tailnets[name];
            table.row(vec![
                Cell::styled(mark, style),
                Cell::styled(name, ui::BOLD),
                tailnet.id.clone().unwrap_or_default().into(),
                tailnet.display_name.clone().unwrap_or_default().into(),
            ]);
        }
    }
    if total > 0 {
        print!("{}", table.render());
    }
    for name in &discovery.missing {
        println!(
            "{}",
            ui::paint(
                ui::WARN,
                format!("No longer listed: {name}. `tnet tailnets remove {name}` forgets it.")
            )
        );
    }
}

pub fn run(tnet: &mut Tnet, command: Command) -> anyhow::Result<ExitCode> {
    // Each change is made with `Tnet::update`, which applies it to the
    // config as it is in the file now and writes it back. What was done is
    // said only after that, when it is true.
    match command {
        Command::List => return list(tnet),
        Command::Use { tailnet } => {
            let name = tnet.update(|config| {
                let name = config.find_tailnet(&tailnet)?.to_string();
                config.default_tailnet = Some(name.clone());
                Ok(name)
            })?;
            println!("The default tailnet is now '{name}'.");
        }
        Command::SetAuth {
            tailnet,
            credential,
        } => {
            let name = tnet.update(|config| {
                let name = config.find_tailnet(&tailnet)?.to_string();
                config.bind(&name, &credential)
            })?;
            println!("Tailnet '{name}' now uses the credential '{credential}'.");
        }
        Command::Rename { tailnet, name } => {
            let old = tnet.update(|config| config.rename_tailnet(&tailnet, &name))?;
            println!("Tailnet '{old}' is now called '{name}'.");
        }
        Command::Remove { tailnet } => {
            let name = tnet.update(|config| config.remove_tailnet(&tailnet))?;
            println!("Forgot tailnet '{name}'.");
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn list(tnet: &Tnet) -> anyhow::Result<ExitCode> {
    let config = &tnet.config;
    if config.tailnets.is_empty() {
        println!("No tailnets yet. `tnet discover` asks the API for them.");
        return Ok(ExitCode::SUCCESS);
    }

    // With one tailnet there is nothing to choose between: it is the default.
    let default = config.select_tailnet(None).ok();
    let mut table = Table::new(&["", "NAME", "ID", "DISPLAY NAME", "CREDENTIAL", "CREATED"]);
    for (name, tailnet) in &config.tailnets {
        let credential = match (&tailnet.auth, &tailnet.discovered_via) {
            (Some(own), _) => Cell::from(own),
            (None, Some(finder)) => Cell::from(format!("{finder} (discovered it)")),
            (None, None) => Cell::styled("none", ui::WARN),
        };
        table.row(vec![
            if default == Some(name.as_str()) {
                "*".into()
            } else {
                "".into()
            },
            Cell::styled(name, ui::BOLD),
            tailnet.id.clone().unwrap_or_default().into(),
            tailnet.display_name.clone().unwrap_or_default().into(),
            credential,
            tailnet
                .created_at
                .map(|at| at.strftime("%Y-%m-%d").to_string())
                .unwrap_or_default()
                .into(),
        ]);
    }
    print!("{}", table.render());
    Ok(ExitCode::SUCCESS)
}
