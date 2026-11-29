//! `tnet shell`: the tailnets and their devices as a file system to walk
//! through.
//!
//! The root directory holds the tailnets, and each tailnet holds its
//! devices. A device is a file and a directory at once: `cat` shows it, and
//! so does `ls` after a `cd` into it. Nothing in here changes a tailnet.
//!
//! What a command puts on the screen, it reads from the API itself. Finding
//! the way, which is `cd` and completing a name with Tab, works from what
//! was last read, so that it does not wait for the API at every step.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::process::ExitCode;
use std::time::Instant;

use anstream::{eprintln, print, println};
use jiff::Timestamp;
use rustyline::completion::Completer;
use rustyline::error::ReadlineError;
use rustyline::highlight::Highlighter;
use rustyline::hint::Hinter;
use rustyline::history::DefaultHistory;
use rustyline::validate::Validator;
use rustyline::{CompletionType, Config, Context, Editor, Helper};
use tnet::{Device, Error, Tnet, find_device};

use crate::{Subject, devices, tailnets, ui};

const COMMANDS: [&str; 7] = ["cat", "cd", "exit", "help", "ls", "pwd", "quit"];

const HELP: &str = "\
Tailnets are directories, and each one holds its devices.

  ls [path]     list the tailnets, a tailnet's devices, or a device's details
  cd [path]     go to a tailnet or into a device; `cd` alone goes to /, `cd -` goes back
  cat <device>  show a device in full
  pwd           say where you are
  help          show this
  exit          leave, as do `quit` and Ctrl-D

A path is written as in a file system: web, ../staging, /production/web.
Tailnets and devices are named as everywhere in tnet, so the start of a name
will do, and Tab completes one.
";

/// A place in the pretend file system.
#[derive(Debug, Clone, PartialEq)]
enum Place {
    /// `/`, which holds the tailnets.
    Root,
    /// `/<tailnet>`, by the tailnet's name in the config.
    Tailnet(String),
    /// `/<tailnet>/<device>`.
    Device {
        tailnet: String,
        /// The machine name, which is what the path shows.
        name: String,
        /// The node ID, which is what tells the device from every other.
        id: String,
    },
}

impl Place {
    /// The place as a path: `/`, `/production`, `/production/web`.
    fn path(&self) -> String {
        match self {
            Place::Root => "/".to_string(),
            Place::Tailnet(tailnet) => format!("/{tailnet}"),
            Place::Device { tailnet, name, .. } => format!("/{tailnet}/{name}"),
        }
    }

    /// The directory this one is in. The root is its own.
    fn parent(&self) -> Place {
        match self {
            Place::Root | Place::Tailnet(_) => Place::Root,
            Place::Device { tailnet, .. } => Place::Tailnet(tailnet.clone()),
        }
    }
}

/// Why a command did not do what it was asked.
#[derive(Debug)]
enum Failure {
    /// A tailnet's devices could not be read.
    Unreadable { tailnet: String, err: Error },
    /// The library said no for another reason: a name that matches nothing,
    /// say. `?` turns an [`Error`] into this, through the `From` below.
    Library(Error),
    /// Something only the shell says, such as that `cat` needs a device.
    Usage(String),
}

impl From<Error> for Failure {
    fn from(err: Error) -> Failure {
        Failure::Library(err)
    }
}

/// What the shell does after a command.
#[derive(Debug, PartialEq)]
enum Next {
    /// Asks for another.
    Prompt,
    /// Ends.
    Leave,
}

/// How new a list of devices has to be for it to do.
#[derive(Clone, Copy, PartialEq)]
enum Want {
    /// Read by the command that is running: for what goes on the screen.
    Current,
    /// Read at any time since the shell started: for finding the way.
    Known,
}

/// A tailnet's devices as the API last listed them.
struct Listing {
    /// Sorted by machine name.
    devices: Vec<Device>,
    /// When they were read.
    read: Instant,
}

/// The state of one `tnet shell`: where it is, and what it has read.
struct Shell<'a> {
    tnet: &'a mut Tnet,
    /// The current directory.
    cwd: Place,
    /// The directory before the last `cd`, which `cd -` goes back to.
    previous: Place,
    /// When the command that is running was entered.
    started: Instant,
    /// Each tailnet's devices as last read, by the tailnet's name.
    ///
    /// rustyline hands the completer `&self`, and completing a name can
    /// mean reading a list that is not here yet. A `RefCell` allows the
    /// change through `&self`: it checks at run time, where the compiler
    /// otherwise would, that nothing else is using the map just then.
    listings: RefCell<BTreeMap<String, Listing>>,
}

impl<'a> Shell<'a> {
    fn new(tnet: &'a mut Tnet) -> Shell<'a> {
        Shell {
            tnet,
            cwd: Place::Root,
            previous: Place::Root,
            started: Instant::now(),
            listings: RefCell::new(BTreeMap::new()),
        }
    }

    /// The prompt, plain and as it is shown: `tnet:/production> `.
    fn prompt(&self, colors: bool) -> (String, String) {
        let place = format!("tnet:{}", ui::clean(&self.cwd.path()));
        let shown = if colors {
            ui::paint(ui::BOLD, &place)
        } else {
            place.clone()
        };
        (format!("{place}> "), format!("{shown}> "))
    }

    /// Carries out one line of input.
    fn run(&mut self, line: &str) -> Result<Next, Failure> {
        self.started = Instant::now();
        let mut words = line.split_whitespace();
        let Some(command) = words.next() else {
            return Ok(Next::Prompt);
        };
        let args: Vec<&str> = words.collect();
        if matches!(command, "exit" | "quit") {
            return Ok(Next::Leave);
        }

        // The config may have changed since the last command. An error here
        // comes with a hint to run another tnet, to add a credential for
        // one, and the next command has to see what that did.
        self.tnet.reload()?;
        match command {
            "ls" => self.ls(&args)?,
            "cd" => self.cd(&args)?,
            "cat" => self.cat(&args)?,
            "pwd" => println!("{}", ui::clean(&self.cwd.path())),
            "help" | "?" => print!("{HELP}"),
            other => {
                return Err(Failure::Usage(format!(
                    "there is no command '{other}'; `help` lists the ones there are"
                )));
            }
        }
        Ok(Next::Prompt)
    }

    /// `ls [path…]`: what is in each place, or in the current directory.
    fn ls(&self, args: &[&str]) -> Result<(), Failure> {
        // `ls -l` and its like are typed by habit. There is one way to list
        // a place here, so options are let through and do nothing.
        let paths: Vec<&str> = args
            .iter()
            .copied()
            .filter(|arg| !arg.starts_with('-'))
            .collect();
        if paths.is_empty() {
            return self.show(&self.cwd);
        }
        for (i, path) in paths.iter().enumerate() {
            let place = self.resolve(path, Want::Current)?;
            if paths.len() > 1 {
                if i > 0 {
                    println!();
                }
                println!("{}", ui::paint(ui::BOLD, format!("{}:", place.path())));
            }
            self.show(&place)?;
        }
        Ok(())
    }

    /// `cd [path]`: goes to a place. Without a path that is the root, and
    /// `-` is the place the shell was in before.
    fn cd(&mut self, args: &[&str]) -> Result<(), Failure> {
        let target = match args {
            [] => Place::Root,
            ["-"] => self.previous.clone(),
            [path] => self.resolve(path, Want::Known)?,
            _ => return Err(Failure::Usage("cd takes one place to go to".into())),
        };
        self.previous = std::mem::replace(&mut self.cwd, target);
        Ok(())
    }

    /// `cat <device>…`: each device in full.
    fn cat(&self, args: &[&str]) -> Result<(), Failure> {
        if args.is_empty() {
            return Err(Failure::Usage(
                "cat takes the device to show, as in `cat web`".into(),
            ));
        }
        for (i, path) in args.iter().enumerate() {
            let place = self.resolve(path, Want::Current)?;
            if !matches!(place, Place::Device { .. }) {
                return Err(Failure::Usage(format!(
                    "'{path}' is not a device; `ls {path}` lists what is in it"
                )));
            }
            if i > 0 {
                println!();
            }
            self.show(&place)?;
        }
        Ok(())
    }

    /// Puts a place on the screen: the tailnets, a tailnet's devices, or
    /// everything about a device.
    fn show(&self, place: &Place) -> Result<(), Failure> {
        match place {
            Place::Root => tailnets::print_list(self.tnet),
            Place::Tailnet(tailnet) => {
                let devices = self.devices(tailnet, Want::Current)?;
                devices::print_list(&devices, devices.len(), Timestamp::now());
            }
            Place::Device { tailnet, name, id } => {
                let devices = self.devices(tailnet, Want::Current)?;
                let device = devices
                    .iter()
                    .find(|device| identity(device) == id)
                    .ok_or_else(|| {
                        Failure::Usage(format!(
                            "the device '{name}' is no longer in the tailnet '{tailnet}'"
                        ))
                    })?;
                // As in `tnet device`: posture attributes need a scope of
                // their own, and the page says so if they cannot be read.
                let attributes = self.tnet.tailnet(tailnet)?.posture_attributes(device);
                print!(
                    "{}",
                    devices::device_page(tailnet, device, attributes.as_ref(), Timestamp::now())
                );
            }
        }
        Ok(())
    }

    /// Follows `path` from the current directory, or from the root if it
    /// starts with a slash, and says where it leads.
    fn resolve(&self, path: &str, want: Want) -> Result<Place, Failure> {
        let mut place = if path.starts_with('/') {
            Place::Root
        } else {
            self.cwd.clone()
        };
        for step in path.split('/') {
            place = match step {
                "" | "." => place,
                ".." => place.parent(),
                name => self.enter(&place, name, want)?,
            };
        }
        Ok(place)
    }

    /// The place that `name` means in the directory `place`.
    fn enter(&self, place: &Place, name: &str, want: Want) -> Result<Place, Failure> {
        match place {
            Place::Root => {
                let tailnet = self.tnet.config.find_tailnet(name)?;
                Ok(Place::Tailnet(tailnet.to_string()))
            }
            Place::Tailnet(tailnet) => {
                let device = self.find(tailnet, name, want)?;
                Ok(Place::Device {
                    tailnet: tailnet.clone(),
                    name: device.machine_name().to_string(),
                    id: identity(&device).to_string(),
                })
            }
            Place::Device { name: device, .. } => Err(Failure::Usage(format!(
                "'{device}' is a device, and there is nothing under a device"
            ))),
        }
    }

    /// The device in a tailnet that `query` means, by the rules of
    /// [`tnet::match_devices`].
    fn find(&self, tailnet: &str, query: &str, want: Want) -> Result<Device, Failure> {
        let devices = self.devices(tailnet, want)?;
        match find_device(&devices, query) {
            // The list may be from before the device joined. Look in one
            // that is read now before saying that there is no such device.
            // If the first list was read now, this is that list again.
            Err(Error::DeviceNotFound(_)) => {
                let devices = self.devices(tailnet, Want::Current)?;
                Ok(find_device(&devices, query)?.clone())
            }
            found => Ok(found?.clone()),
        }
    }

    /// A tailnet's devices, sorted by machine name: from the API, or as
    /// they were last read if that is new enough for `want`.
    fn devices(&self, tailnet: &str, want: Want) -> Result<Vec<Device>, Failure> {
        if let Some(listing) = self.listings.borrow().get(tailnet)
            && (want == Want::Known || listing.read >= self.started)
        {
            return Ok(listing.devices.clone());
        }
        let mut devices = self
            .tnet
            .devices(tailnet)
            .map_err(|err| Failure::Unreadable {
                tailnet: tailnet.to_string(),
                err,
            })?;
        devices.sort_by_key(|device| device.machine_name().to_lowercase());
        let listing = Listing {
            devices: devices.clone(),
            read: Instant::now(),
        };
        self.listings
            .borrow_mut()
            .insert(tailnet.to_string(), listing);
        Ok(devices)
    }

    /// What Tab offers for the word that ends at `pos` in `line`: where the
    /// part of it that is being completed starts, and what could stand
    /// there. The first word is a command, and any other is a path.
    fn completions(&self, line: &str, pos: usize) -> (usize, Vec<String>) {
        let typed = &line[..pos];
        let word_start = typed
            .char_indices()
            .rev()
            .find(|(_, c)| c.is_whitespace())
            .map_or(0, |(at, c)| at + c.len_utf8());
        let word = &typed[word_start..];

        if typed[..word_start].trim().is_empty() {
            let commands = COMMANDS
                .iter()
                .filter(|command| command.starts_with(word))
                .map(|command| format!("{command} "))
                .collect();
            return (word_start, commands);
        }

        // Of a path, the name after the last slash is the one being typed.
        // What comes before says which directory to look for it in.
        let (directory, start_of_name) = match word.rfind('/') {
            Some(slash) => word.split_at(slash + 1),
            None => ("", word),
        };
        // A tailnet gets its slash, so that Tab can go on into it.
        let names: Vec<String> = match self.resolve(directory, Want::Known) {
            Ok(Place::Root) => {
                let tailnets = self.tnet.config.tailnets.keys();
                tailnets.map(|name| format!("{name}/")).collect()
            }
            Ok(Place::Tailnet(tailnet)) => self
                .devices(&tailnet, Want::Known)
                .unwrap_or_default()
                .iter()
                .map(|device| device.machine_name().to_string())
                .collect(),
            // Nothing is under a device, and of a directory that cannot be
            // found or read nothing is known. Tab is no place to say why.
            Ok(Place::Device { .. }) | Err(_) => Vec::new(),
        };
        let wanted = start_of_name.to_lowercase();
        let names = names
            .into_iter()
            .filter(|name| can_be_typed(name) && name.to_lowercase().starts_with(&wanted))
            .collect();
        (pos - start_of_name.len(), names)
    }

    /// Says why a command failed, and what to do about it if that is known.
    fn report(&self, failure: &Failure) {
        match failure {
            Failure::Unreadable { tailnet, err } => {
                crate::report(self.tnet, Subject::Tailnet(tailnet), err);
            }
            Failure::Library(err) => crate::report(self.tnet, Subject::Unknown, err),
            Failure::Usage(message) => {
                eprintln!("{} {}", ui::paint(ui::BAD, "error:"), ui::clean(message));
            }
        }
    }
}

/// What tells a device from every other: its node ID, or the older numeric
/// ID where the API gave no node ID.
fn identity(device: &Device) -> &str {
    if device.node_id.is_empty() {
        &device.id
    } else {
        &device.node_id
    }
}

/// Whether a name can be one step of a path that is typed at the prompt. A
/// device reports its own hostname, which can hold anything. One with a
/// space or a slash in it cannot be told from two words or two steps, and a
/// control character must not reach the terminal. Such a device is still
/// reached by its node ID or its address.
fn can_be_typed(name: &str) -> bool {
    let name = name.strip_suffix('/').unwrap_or(name);
    !name.is_empty()
        && !name
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '/')
}

// rustyline calls what it is given to complete, hint, color and check the
// line a helper, and wants all four of one type. Only completion is used:
// the other three keep the behavior the traits come with, which is none.
impl Completer for Shell<'_> {
    type Candidate = String;

    fn complete(
        &self,
        line: &str,
        pos: usize,
        _ctx: &Context<'_>,
    ) -> rustyline::Result<(usize, Vec<String>)> {
        Ok(self.completions(line, pos))
    }
}

impl Hinter for Shell<'_> {
    type Hint = String;
}

impl Highlighter for Shell<'_> {}

impl Validator for Shell<'_> {}

impl Helper for Shell<'_> {}

/// Runs the shell until it is left. Like `sh`, it ends with the result of
/// the last command.
pub fn run(tnet: &mut Tnet) -> anyhow::Result<ExitCode> {
    let config = Config::builder()
        // Tab completes as far as the names agree and then lists them, as
        // in bash. rustyline's default goes through them one by one.
        .completion_type(CompletionType::List)
        .auto_add_history(true)
        .build();
    let mut editor: Editor<Shell, DefaultHistory> = Editor::with_config(config)?;
    // The editor keeps the shell, to ask it for completions while a line is
    // typed, and lends it back between lines.
    editor.set_helper(Some(Shell::new(tnet)));
    const LENT: &str = "the editor was given the shell above";

    // Piped input is a script, which needs no introduction. rustyline shows
    // it no prompt either.
    if std::io::stdin().is_terminal() {
        println!(
            "Tailnets are directories, and each one holds its devices. `help` lists the \
             commands, and `exit` or Ctrl-D leaves."
        );
    }
    let colors = anstream::stdout().current_choice() != anstream::ColorChoice::Never;

    let mut last = ExitCode::SUCCESS;
    loop {
        let prompt = editor.helper().expect(LENT).prompt(colors);
        let line = match editor.readline(&prompt) {
            Ok(line) => line,
            // Ctrl-C drops the line that was being typed, as in a shell.
            Err(ReadlineError::Interrupted) => continue,
            // Ctrl-D, or the end of piped input.
            Err(ReadlineError::Eof) => break,
            Err(err) => return Err(err.into()),
        };
        let shell = editor.helper_mut().expect(LENT);
        match shell.run(&line) {
            Ok(Next::Prompt) => last = ExitCode::SUCCESS,
            Ok(Next::Leave) => break,
            Err(failure) => {
                shell.report(&failure);
                last = ExitCode::FAILURE;
            }
        }
    }
    Ok(last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A home with two tailnets on record.
    fn home() -> (tempfile::TempDir, Tnet) {
        let home = tempfile::tempdir().unwrap();
        let mut tnet = Tnet::open_at(home.path()).unwrap();
        tnet.update(|config| {
            for name in ["production", "staging"] {
                config
                    .tailnets
                    .insert(name.to_string(), tnet::Tailnet::default());
            }
            Ok(())
        })
        .unwrap();
        (home, tnet)
    }

    /// Makes a tailnet's devices known to the shell, as if it had read
    /// them. Each gets a node ID made from its name.
    fn known(shell: &Shell, tailnet: &str, names: &[&str]) {
        let devices = names
            .iter()
            .map(|name| {
                let device = json!({
                    "nodeId": format!("n-{name}"),
                    "name": format!("{name}.tail1.ts.net"),
                });
                serde_json::from_value(device).unwrap()
            })
            .collect();
        let listing = Listing {
            devices,
            read: Instant::now(),
        };
        shell
            .listings
            .borrow_mut()
            .insert(tailnet.to_string(), listing);
    }

    /// Runs `line` and says where the shell is after it.
    fn after(shell: &mut Shell, line: &str) -> String {
        shell.run(line).unwrap();
        shell.cwd.path()
    }

    #[test]
    fn cd_follows_paths_as_a_file_system_would() {
        let (_home, mut tnet) = home();
        let mut shell = Shell::new(&mut tnet);
        known(&shell, "production", &["db", "web"]);

        assert_eq!(after(&mut shell, "cd production"), "/production");
        assert_eq!(after(&mut shell, "cd web"), "/production/web");
        assert_eq!(after(&mut shell, "cd ../db"), "/production/db");
        assert_eq!(after(&mut shell, "cd ../../staging/"), "/staging");
        assert_eq!(after(&mut shell, "cd /production/./web/.."), "/production");
        assert_eq!(after(&mut shell, "cd -"), "/staging");
        assert_eq!(after(&mut shell, "cd -"), "/production");
        assert_eq!(after(&mut shell, "cd"), "/");
        // The root has nothing above it.
        assert_eq!(after(&mut shell, "cd ../.."), "/");
    }

    #[test]
    fn the_start_of_a_name_is_enough_and_the_path_shows_the_whole_name() {
        let (_home, mut tnet) = home();
        let mut shell = Shell::new(&mut tnet);
        known(&shell, "production", &["db", "web"]);

        assert_eq!(after(&mut shell, "cd prod/w"), "/production/web");
        assert_eq!(
            shell.cwd,
            Place::Device {
                tailnet: "production".into(),
                name: "web".into(),
                id: "n-web".into()
            }
        );
        // A device can also be named by its node ID.
        assert_eq!(after(&mut shell, "cd /production/n-db"), "/production/db");
    }

    #[test]
    fn a_cd_that_fails_leaves_the_shell_where_it_was() {
        let (_home, mut tnet) = home();
        let mut shell = Shell::new(&mut tnet);
        known(&shell, "production", &["web"]);
        shell.run("cd production").unwrap();

        let nowhere = shell.run("cd /nowhere");
        assert!(
            matches!(
                nowhere,
                Err(Failure::Library(Error::UnknownTailnet(ref name))) if name == "nowhere"
            ),
            "{nowhere:?}"
        );
        // Nothing is under a device, whatever it is called.
        let under = shell.run("cd web/anything");
        assert!(
            matches!(under, Err(Failure::Usage(ref message)) if message.contains("'web' is a device")),
            "{under:?}"
        );
        let several = shell.run("cd web /staging");
        assert!(matches!(several, Err(Failure::Usage(_))), "{several:?}");

        assert_eq!(shell.cwd.path(), "/production");
        assert_eq!(shell.previous, Place::Root);
    }

    #[test]
    fn a_line_can_leave_do_nothing_or_be_unknown() {
        let (_home, mut tnet) = home();
        let mut shell = Shell::new(&mut tnet);

        assert_eq!(shell.run("exit").unwrap(), Next::Leave);
        assert_eq!(shell.run("  quit  ").unwrap(), Next::Leave);
        assert_eq!(shell.run("   ").unwrap(), Next::Prompt);
        let unknown = shell.run("rm -rf /");
        assert!(
            matches!(unknown, Err(Failure::Usage(ref message)) if message.contains("no command 'rm'")),
            "{unknown:?}"
        );
    }

    #[test]
    fn a_command_sees_what_another_tnet_did_since_the_shell_started() {
        let (home, mut tnet) = home();
        let mut shell = Shell::new(&mut tnet);
        assert!(shell.run("cd lab").is_err());

        // As `tnet discover` in another terminal would.
        let mut other = Tnet::open_at(home.path()).unwrap();
        other
            .update(|config| {
                config
                    .tailnets
                    .insert("lab".to_string(), tnet::Tailnet::default());
                Ok(())
            })
            .unwrap();

        assert_eq!(after(&mut shell, "cd lab"), "/lab");
    }

    #[test]
    fn tab_completes_commands_tailnets_and_devices() {
        let (_home, mut tnet) = home();
        let mut shell = Shell::new(&mut tnet);
        known(&shell, "production", &["db", "web", "web-1"]);
        let complete = |shell: &Shell, line: &str| shell.completions(line, line.len());

        // The first word is a command.
        assert_eq!(
            complete(&shell, "c"),
            (0, vec!["cat ".to_string(), "cd ".to_string()])
        );
        assert_eq!(complete(&shell, "  l"), (2, vec!["ls ".to_string()]));

        // After it come paths. At the root those are the tailnets.
        assert_eq!(
            complete(&shell, "cd "),
            (3, vec!["production/".to_string(), "staging/".to_string()])
        );
        assert_eq!(complete(&shell, "cd PRO"), (3, vec!["production/".into()]));
        assert_eq!(complete(&shell, "cat /st"), (5, vec!["staging/".into()]));
        // In a tailnet they are its devices. Only the name after the last
        // slash is replaced.
        assert_eq!(
            complete(&shell, "cat production/w"),
            (15, vec!["web".to_string(), "web-1".to_string()])
        );
        assert_eq!(complete(&shell, "cat production/web/"), (19, vec![]));
        assert_eq!(complete(&shell, "cat nowhere/"), (12, vec![]));

        // A path is completed from where the shell is.
        shell.run("cd production/db").unwrap();
        assert_eq!(complete(&shell, "cd ../w").1, ["web", "web-1"]);
        assert_eq!(complete(&shell, "ls ../../s").1, ["staging/"]);

        // Only what is before the cursor counts.
        assert_eq!(shell.completions("cat ../we /", 9).1, ["web", "web-1"]);
    }

    #[test]
    fn tab_does_not_offer_a_name_that_cannot_be_typed() {
        let (_home, mut tnet) = home();
        let shell = Shell::new(&mut tnet);
        // A device without a MagicDNS name goes by the hostname it reports,
        // which can be anything.
        let devices = ["good", "two words", "a/b", "bell\u{7}", ""]
            .iter()
            .map(|hostname| serde_json::from_value(json!({"hostname": hostname})).unwrap())
            .collect();
        let listing = Listing {
            devices,
            read: Instant::now(),
        };
        shell
            .listings
            .borrow_mut()
            .insert("production".to_string(), listing);

        assert_eq!(shell.completions("cat production/", 15).1, ["good"]);
    }

    #[test]
    fn the_prompt_shows_the_path_and_no_control_characters() {
        let (_home, mut tnet) = home();
        let mut shell = Shell::new(&mut tnet);
        shell.cwd = Place::Device {
            tailnet: "production".into(),
            name: "web\u{1b}[2J".into(),
            id: "n1".into(),
        };

        let (plain, shown) = shell.prompt(false);
        assert_eq!(plain, "tnet:/production/web\\u{1b}[2J> ");
        assert_eq!(shown, plain);

        let (plain, shown) = shell.prompt(true);
        assert_eq!(anstream::adapter::strip_str(&shown).to_string(), plain);
        assert_ne!(shown, plain);
    }
}
