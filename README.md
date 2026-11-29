# tnet

A command line tool, and the Rust library under it, for Tailscale tailnets
that are managed through the [Tailscale API](https://tailscale.com/api).

It is made for [API-only tailnets](https://tailscale.com/docs/features/tailnet-creation-api):
tailnets an organization creates through the API, which have no users and do
not appear in the admin console. `tnet` finds an organization's tailnets,
remembers which credential opens each one, lists their devices, and shows a
device the way the console's machine page would. `tnet shell` does the same
at a prompt, with the tailnets as directories to `cd` into.

## Getting started

```sh
# 1. Add a credential that can list the organization's tailnets: an OAuth
#    client from the original tailnet with the `tailnets:read` scope.
#    You are asked for the secret; it is not echoed.
tnet auth add org

# 2. Ask the API which tailnets there are.
tnet discover

# 3. Give each API-only tailnet a way in. There are three, and the first
#    two need the credential from step 1 to have the `all` scope:
#    - do nothing, and that credential reads every tailnet itself;
#    - have tnet create a read-only OAuth client for the tailnet;
tnet auth mint production
#    - attach the OAuth client that was returned when the tailnet was created.
tnet auth add prod --tailnet production

# 4. Look around.
tnet tailnets
tnet devices -t production
tnet device web-1 -t production
```

`tnet tailnets use production` makes a tailnet the default, after which `-t`
can be left off.

## Commands

| Command | What it does |
| --- | --- |
| `tnet auth add <name> [secret]` | Adds a credential. `--tailnet` attaches it to a tailnet. |
| `tnet auth mint <tailnet>` | Creates an OAuth client in a tailnet and uses it for that tailnet. `-A` covers every tailnet without a credential of its own. |
| `tnet auth list`, `tnet auth remove <name>` | Shows or removes credentials. Secrets are never printed. |
| `tnet discover` | Lists the organization's tailnets through the API and records them. |
| `tnet tailnets` | Shows the known tailnets and the credential each one uses. |
| `tnet tailnets use\|set-auth\|rename\|remove` | Sets the default, changes a tailnet's credential or name, or forgets it. |
| `tnet devices` (`tnet ls`) | Lists a tailnet's devices with their status. `-A` covers every tailnet. |
| `tnet device <device>` | Shows one device in full. |
| `tnet shell` | Walks through the tailnets and their devices at a prompt, with `ls`, `cd` and `cat`. |

Wherever a tailnet is named, its name, ID, display name, or the start of its
name will do. A device can be named by machine name, MagicDNS name,
Tailscale address or node ID, or by the start of its name.

`tnet devices` takes `--online`, `--offline` and `--tag <tag>`. Both device
commands take `--json`, which prints the devices as the API describes them.

## The shell

`tnet shell` starts a prompt on a pretend file system. The root directory
holds the known tailnets, and each tailnet holds its devices. A device is a
file and a directory at once: `cat` shows it, and so does `ls` after a `cd`
into it.

```
$ tnet shell
tnet:/> ls
  NAME        ID            DISPLAY NAME  CREDENTIAL  CREATED
  production  T123456CNTRL  Production    prod        2026-08-31
  staging     T234567CNTRL  Staging       stage       2026-09-14
tnet:/> cd production
tnet:/production> ls
NAME  ADDRESS     OS     VERSION  OWNER    LAST SEEN    NOTES
db    100.64.0.2  linux  1.80.2   tag:db   3d ago       update available
web   100.64.0.1  linux  1.80.2   tag:web  ● connected  ssh

2 devices · 1 connected · 1 offline · 1 with an update available
tnet:/production> cat web
web  ● Connected · ssh
web.tail1234.ts.net · tailnet production
…
tnet:/production> cd db
tnet:/production/db> ls
db  ○ Offline · update available
db.tail1234.ts.net · tailnet production
…
```

| Command | What it does |
| --- | --- |
| `ls [path]` | Lists the tailnets, a tailnet's devices, or a device's details: whatever the path leads to, or the current directory. |
| `cd [path]` | Goes to a tailnet or into a device. `cd` alone goes to `/`, and `cd -` to where the shell was before. |
| `cat <device>` | Shows a device in full, as `tnet device` does. |
| `pwd`, `help` | Says where the shell is, or lists these commands. |
| `exit`, `quit`, Ctrl-D | Leaves. |

A path is written as in a file system: `web`, `../staging`,
`/production/web`. Each step names a tailnet or a device as the other
commands do, so the start of a name will do, and a device can also be given
by its address or node ID. Tab completes a command, a tailnet or a device,
the arrow keys go through the lines typed before, and Ctrl-C drops the line
being typed.

`ls` and `cat` ask the API each time, so what they show is current. `cd` and
Tab go by the list of devices that was last read, and read it only if there
is none, or if the name is not in it.

The shell reads `config.toml` again before each command. When an error
suggests running another tnet command, such as `tnet auth mint production`,
run it in another terminal and carry on in the shell.

Commands can be piped in, one to a line, and nothing is prompted for then.
Like `sh`, the shell goes on after a command that fails, and exits with the
result of the last one:

```sh
printf 'cd production\nls\n' | tnet shell
```

## Credentials

A credential is an OAuth client or an API access token. `tnet auth add`
tells them apart by the secret: `tskey-client-…` is an OAuth client secret,
which also carries its client ID, and `tskey-api-…` is an access token. An
OAuth client is checked against the API before it is saved.

The secret can be given in three ways:

| Given as | Kept in the config as |
| --- | --- |
| Typed at the prompt, piped in, or passed as an argument | the secret itself |
| `env:NAME` | a reference to the environment variable `NAME` |
| `op://vault/item/field` | a reference to a 1Password item, read with `op read` |

A reference is resolved each time it is needed, so the secret stays out of
the config file.

Which credential is used for a tailnet:

1. the one attached to it with `--tailnet` or `tnet tailnets set-auth`;
2. otherwise, the one that discovered it. That works for the organization's
   original tailnet, if that credential has the scopes to read it, and for
   every other tailnet if it has the `all` scope.

Reading devices takes the `devices:core:read` scope. The posture attributes
on a device's page take `devices:posture_attributes:read`; without it the
page says so and shows the rest.

### Reading every tailnet with one credential

An OAuth client from the organization's original tailnet can act in the
API-only tailnets that tailnet created, if it has the `all` scope. Tailscale
describes this under
[API-only tailnets](https://tailscale.com/docs/features/tailnet-creation-api).
With such a credential nothing more is needed:

```sh
tnet auth add org
tnet discover
tnet devices -A
```

tnet does this for a tailnet whose credential is an OAuth client: the one that
discovered the tailnet, or one named for it with `tnet tailnets set-auth`. It
uses the credential as it is first. If Tailscale answers that the tailnet does
not exist, which is what it says to a credential from another tailnet, tnet
asks for an access token for that tailnet and makes the call again. That token
is kept for its hour, so later commands use it straight away.

A tailnet with a credential of its own uses that one. To read it with the
organization's credential again, name that credential for it:
`tnet tailnets set-auth production org`.

The cost is that every command then runs with a credential that has full
control of every tailnet. Storing its secret as an `env:` or `op://`
reference keeps it out of `config.toml`. The other way is to give each
tailnet a narrow credential, which is the next section.

### Creating a tailnet's credential

An API-only tailnet has no console to create an OAuth client in. A credential
that can act in the tailnet, as in the section above, can create one there
through the API.

```sh
tnet auth mint production --dry-run   # check that it would work; creates nothing
tnet auth mint production             # create the client and use it for the tailnet
tnet auth mint --all                  # the same for every tailnet without its own credential
```

`tnet auth mint` creates the client with the credential that discovered the
tailnet, or the one named with `--with`. It saves the new client under the
tailnet's name, or the one given with `--name`, and makes it the tailnet's
credential.

The new client can read devices and their posture attributes, and nothing
else. `--scope` gives it other scopes, and `--tag` the tags that some scopes
need. Only `tnet auth mint` needs the `all` scope, so the credential that
has it can go back to `tailnets:read` once every tailnet has a client.

Tailscale shows a client's secret once, when the client is created, so
`config.toml` holds the only copy. If it is lost, `tnet auth mint <tailnet>
--replace` creates another. tnet does not delete clients: one that was
replaced stays in its tailnet until it is deleted through the API.

## What is kept, and where

Everything is under `~/.tnet`, or `$TNET_HOME` if that is set. tnet creates
the directory and its files readable by the owner only.

| File | Holds |
| --- | --- |
| `config.toml` | Credentials, known tailnets, and the default tailnet. Safe to edit by hand. |
| `config.lock` | Nothing. tnet locks it while it changes `config.toml`, so that two tnets running at once take turns. Safe to delete. |
| `cache/tokens.json` | OAuth access tokens, which last an hour. Safe to delete. |

## Building

This needs Rust 1.100 or later.

```sh
cargo build                 # compile everything
cargo test                  # run the tests, against a mock of the API
cargo run -- devices        # run the tool from the source tree
cargo install --path crates/tnet-cli --root ~/.local    # install ~/.local/bin/tnet
```

`.github/workflows/ci.yml` runs the build, the tests, clippy and rustfmt on
every push and pull request, and once a week tries the newest compilers and
the newest versions of the dependencies.

## Releases

A tag publishes a version in two places.

**crates.io** has both crates. `cargo install tnet-cli` builds and installs
the `tnet` command, and `cargo add tnet` adds the library to a project. With
`--locked`, `cargo install` uses the dependency versions the release was
built and tested with.

**GitHub** has the command as four binaries on the release, with a
`SHA256SUMS` to check them against:

| File | For |
| --- | --- |
| `tnet-linux-amd64`, `tnet-linux-arm64` | Linux. Linked statically, so any distribution will do. |
| `tnet-darwin-arm64`, `tnet-darwin-amd64` | macOS, on Apple Silicon and on Intel. |

A downloaded binary needs `chmod +x`. On macOS, one that was downloaded
with a browser also needs `xattr -d com.apple.quarantine <file>`.

### Cutting a release

1. Set the version in `Cargo.toml`, in two places: under
   `[workspace.package]`, and in the `tnet` line under
   `[workspace.dependencies]`. Cargo refuses to build while they disagree.
2. Run `cargo build`, so that `Cargo.lock` records the new version, and
   commit.
3. Push a tag of that version with a `v` in front:

   ```sh
   git tag v0.2.0 && git push origin v0.2.0
   ```

`.github/workflows/release.yml` then builds the binaries, publishes both
crates, and makes the GitHub release, in that order. It stops before
publishing anything if the tag and `Cargo.toml` disagree. Run by hand from
the Actions tab, it builds the four binaries and publishes nothing.

A version on crates.io is permanent. `cargo yank` stops new projects from
picking it up, but it can never be changed or removed.

### Setting up crates.io, once

The workflow publishes without a stored token, through crates.io's
[Trusted Publishing](https://crates.io/docs/trusted-publishing). crates.io
offers that only for a crate that already exists, so the first version is
published by hand:

1. Log in to crates.io with GitHub, verify an email address there, and
   create an API token.
2. Run `cargo login`, then `cargo publish --workspace` from this directory.
   `cargo publish --dry-run --workspace` does everything but upload.
3. On crates.io, for `tnet` and again for `tnet-cli`, go to Settings, then
   Trusted Publishing, and add GitHub with the repository owner
   `davefinster`, the repository `tnet` and the workflow file `release.yml`.
4. Run `cargo logout` and revoke the token. Nothing needs it again.

Pushing the tag for that first version afterwards is fine. The workflow
sees that the version is on crates.io already and only makes the GitHub
release.

## Layout

This is a Cargo workspace of two crates:

- `crates/tnet` is the library. `Tnet` opens the config and gives API access
  through it; `api::Client` calls the API with a credential you supply;
  `model` has the API's data types. `cargo doc --open` shows the rest.
- `crates/tnet-cli` is the `tnet` command. It parses arguments and prints;
  everything else is the library's.

```rust
let tnet = tnet::Tnet::open()?;
for device in tnet.devices("production")? {
    println!("{} {}", device.machine_name(), device.is_connected());
}
```

The library's API calls block. `tnet devices -A` reads its tailnets at the
same time by giving each one a thread.
