# Installation

Run one command to set up an HTTPS site on a new server.

```sh
curl -fsSL https://jetgate.io/install.sh | sudo sh
```

The script installs the package for your Linux distribution and starts an interactive setup in the terminal.

```text
  ? What is the domain of your site?
    For example shop.example.com. Press Enter to go without one: the site then answers on the address of this server.
  › shop.example.com
  ? What should it show?
  › Port 3000             node
    A folder              pages, a finished front end, or PHP like WordPress and Laravel
    Another application   a port, or an address like 10.0.0.5:8080

  Write /etc/jetgate/sites/shop.example.com.conf

      shop.example.com {
        app 127.0.0.1:3000
      }

  Start jetgate, now and whenever this machine starts

  ? Go ahead?
  › Yes
    No    Nothing is changed

  ✓ Written      /etc/jetgate/sites/shop.example.com.conf
  ✓ Running      now and whenever this machine starts

  https://shop.example.com is ready.
```

Setup automatically detects applications listening on this machine, PHP-FPM and existing installations of nginx, Apache, HAProxy or Caddy.
It asks for confirmation before writing anything. To add another site, run `sudo jetgate setup`.

When a program listens on both `0.0.0.0:3000` and `[::]:3000`, `setup` lists it once.
The same applies when Docker forwards those two addresses to one address and port in a container.
Applications on specific addresses such as `127.0.0.1:3000` and `127.0.0.2:3000` stay separate.

When you choose an application from the list, `setup` keeps the address it listens on, such as `127.0.0.2:3000`.
For an application that listens on all IPv4 or all IPv6 addresses, jetgate uses `127.0.0.1` or `[::1]` respectively.
When comparing a site, `switch` follows the same rule. `setup` lists up to eight applications. A port alone such as
`3000` means `127.0.0.1:3000`. The menu shows the full address for other destinations and for shared ports,
even if one application is outside the list. Choose **Another application** to enter its address and port.

If the choices do not fit on the screen or there are ten or more, `setup` shows a numbered list. Type a number and press Enter.
For example, when the list shows eight applications, type `10` for **Another application**.

Under **Another application**, you can also enter an [HTTP/2](applications.md#applications-over-http2) address such as
`h2://app.example.com` or `h2c://127.0.0.1:8080`, or a [gRPC](applications.md#grpc) address with `grpc://` or `grpcs://`.
If the address includes a path, `setup` keeps its final slash.

Both `setup` and `switch` check that jetgate reads every new site file. If a file is left out, the command undoes its changes.
For example, if `/etc/jetgate/jetgate.conf` loads only `sites/shop.conf`, replace that line with `include sites/*.conf` and try again.

jetgate obtains a certificate as soon as the domain points to this server and port 80 or 443 is reachable from the internet.
The firewall protects the site from the first request.

## Without questions

To skip the prompts, specify the domain and application port. You can also use this command in a script.

```sh
curl -fsSL https://jetgate.io/install.sh | sudo sh -s shop.example.com 3000
```

After the installation, `jetgate setup` accepts the same details:

| Command | The site serves |
| --- | --- |
| `sudo jetgate setup shop.example.com 3000` | The application on port 3000 |
| `sudo jetgate setup shop.example.com /var/www/shop` | The files of this folder. With an `index.php` in it, PHP is set up as well. |

Each site has its own file at `/etc/jetgate/sites/NAME.conf`. jetgate checks for errors before making changes and never overwrites
an existing file.

## Sites of nginx, Apache, HAProxy or Caddy

To import sites from the previous server's configuration file, run the following command.

```sh
sudo jetgate switch
```

jetgate checks the configuration first and converts all sites into a single jetgate configuration file. With your approval, it stops
the previous server and starts jetgate. If jetgate fails to start, the previous server starts again.

[Switching from another web server](switching.md) lists the configuration paths for each server and explains what to check.

## Supported systems

The packages exist for x86_64 and aarch64.

| System | Package | Tested with |
| --- | --- | --- |
| Debian, Ubuntu and relatives | deb | Debian 12 and 13, Ubuntu 24.04 and 26.04 |
| Red Hat, Rocky, Alma, Fedora | rpm | Rocky Linux 9 and 10, Fedora 44 |
| openSUSE, SUSE | rpm | openSUSE Leap 15.6 and 16.0 |
| Alpine | apk | Alpine 3.22 and 3.24 |
| Arch Linux | pacman | The current state of Arch Linux |
| [Docker, Podman, Kubernetes](running.md#operation-in-a-container) | container image | Docker |
| [Every other Linux](#program-without-a-package) | tar.gz | |

The script adds the signed repository of jetgate and installs the package `jetgate`. New versions then arrive together with the updates of
the system.

## First site by hand

On Debian and Ubuntu, the server runs as soon as the package is installed. On the other systems with systemd, this command starts it now and at
every boot:

```sh
systemctl enable --now jetgate
```

On Alpine, the command is `rc-update add jetgate && rc-service jetgate start`. The start page on port 80 shows a sample
configuration and the commands to check it and reload jetgate.
Create the file `/etc/jetgate/sites/shop.conf`:

```jetgate
shop.example.com {
  files /var/www/shop
  /api/* app 127.0.0.1:3000
}
```

Apply the change while clients stay connected. On Alpine, run `rc-service jetgate reload`. On systems with systemd, run
`systemctl reload jetgate`. Both commands check the configuration first.

The start page is the site `:80` in `/etc/jetgate/jetgate.conf`: remove it when your own sites are ready.

| Path | Content |
| --- | --- |
| `/etc/jetgate/jetgate.conf` | The configuration, which includes every file `*.conf` in `/etc/jetgate/sites` |
| `/var/lib/jetgate` | Certificates, keys and the current rules of the firewall. [Back up this folder](running.md#backup-and-move-to-another-machine). |
| `/var/log/jetgate` | Log files, with their [rotation](running.md#log-rotation) set up |

## Updates

The package manager installs a new version like any other update. jetgate then passes the open ports and the running requests on to the new
version, and [no request is lost](running.md#zero-loss-upgrades). If the new version does not start, the current one continues.

Your configuration files are never replaced. [Versions and compatibility](compatibility.md) describes what stays the same within a major
version, and [what to do when you update from version 1](compatibility.md#from-version-1-to-version-2).

## Installation by hand

To reproduce the installation script in a configuration management system, follow the steps for your distribution.
[Keys of the packages](../SECURITY.md#keys-of-the-packages) lists the fingerprints, so that you can check the key before you install it.

**Debian and Ubuntu**

```sh
mkdir -p /etc/apt/keyrings
curl -fsSL https://jetgate.io/packages/jetgate.gpg -o /etc/apt/keyrings/jetgate.gpg
echo "deb [signed-by=/etc/apt/keyrings/jetgate.gpg] https://jetgate.io/packages/apt stable main" >/etc/apt/sources.list.d/jetgate.list
apt-get update && apt-get install jetgate
```

**Red Hat, Rocky, Alma and Fedora**

```sh
cat >/etc/yum.repos.d/jetgate.repo <<'LIST'
[jetgate]
name=jetgate
baseurl=https://jetgate.io/packages/rpm/$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://jetgate.io/packages/jetgate.asc
LIST
dnf install jetgate
```

For openSUSE, the file belongs in `/etc/zypp/repos.d`, and the command is `zypper install jetgate`.

**Alpine**

```sh
wget -O /etc/apk/keys/jetgate.rsa.pub https://jetgate.io/packages/jetgate.rsa.pub
echo "https://jetgate.io/packages/apk" >>/etc/apk/repositories
apk add --update-cache jetgate
```

**Arch Linux**

```sh
curl -fsSL https://jetgate.io/packages/jetgate.asc | pacman-key --add -
pacman-key --lsign-key 577E9004746E496AA747974865A4017EA3FFFDFB
printf '[jetgate]\nServer = https://jetgate.io/packages/pacman/$arch\n' >>/etc/pacman.conf
pacman -Sy jetgate
```

## Program without a package

Each [release](https://github.com/blackshrub/jetgate/releases) includes binaries for x86_64 and aarch64. Files marked `linux-static` run
on any Linux distribution. Files marked `linux` use the system C library and require glibc 2.28 or later.

```sh
curl -fsSLO https://github.com/blackshrub/jetgate/releases/latest/download/SHA256SUMS
curl -fsSLO https://github.com/blackshrub/jetgate/releases/latest/download/SHA256SUMS.asc
curl -fsSL https://jetgate.io/packages/jetgate.asc | gpg --import
gpg --verify SHA256SUMS.asc SHA256SUMS && sha256sum --check --ignore-missing SHA256SUMS
```

`gpg` has to report `Good signature` and the fingerprint `577E 9004 746E 496A A747  9748 65A4 017E A3FF FDFB`. It also warns that the key is
not certified. This is normal for a key that you have not signed yourself. If the fingerprint differs, do not use the files and
[report it](../SECURITY.md#reporting-a-vulnerability).

The file `jetgate-VERSION-parts.json` of each release lists all libraries in jetgate with their versions, in the format CycloneDX. Programs that
search for known vulnerabilities can read it.

The program runs without installation: `./jetgate /var/www/shop` shows the files of a folder on `http://localhost:8080`.
[Operation with systemd](running.md#operation-with-systemd) describes the service.

## Build from source

On Linux, install a C compiler, Git and [Cargo](https://rustup.rs) 1.88 or later. To install the latest changes from `main`
between releases, run

```sh
cargo install --locked --git https://github.com/blackshrub/jetgate jetgate
```

To build the revision you have checked out, run the following commands from the repository root. The second command checks the
program in Cargo's default output directory.

```sh
cargo build --locked --release -p jetgate
./target/release/jetgate -V
```

The `Source` line of `jetgate -V` names the commit of a release build. Compare it with the commit in a security advisory.
In a Git checkout, `with changes` means that Git reported changes to tracked files at build time. For example, if you edit
the README, build, restore it and build again, the second build drops `with changes`. Untracked files do not count.
Moving a file away and back also clears `with changes` when the tree is clean. While a tracked file is missing,
Cargo rechecks the label on every build until you restore the file or stage the deletion.
If a tracked name contains a line break, ends in whitespace or uses an encoding other than UTF-8, Cargo watches the file
through a link in its build folder. If it cannot make that link, it watches the enclosing folder. This can cause extra builds.

Cargo uses modification times to decide what to rebuild. If you only changed an execute bit, run
`touch crates/jetgate/COMMIT` before building to refresh the label. If you restored source files with their old timestamps,
build in an empty target directory to compile those files again.

A source archive made by Git or GitHub names its original commit even if you edit the extracted files. Extract each
version into its own empty directory. If you set `CARGO_TARGET_DIR`, choose a fresh directory for each version too.

The archive created by [`packaging/source.sh`](../packaging/source.sh) includes the locked dependencies for jetgate and the client used for
[profile-guided optimization](numbers.md#test-method). From the extracted folder, use `cargo build --frozen --release -p jetgate`
to build without downloading dependencies. When you create a program archive outside Git, `packaging/build.sh packages`
uses the timestamp of the extracted `Cargo.toml`.

The training client has its own lockfile in `bench/compare`. To check its dependencies before training, run the following
command from the root of the extracted archive. It works offline and leaves both lockfiles unchanged.

```sh
cargo metadata --frozen --manifest-path bench/compare/Cargo.toml --format-version 1 >/dev/null
```

The [source directory guide](../CONTRIBUTING.md#where-things-are) lists the crates that make up the server.
When you change the dependencies of a shared crate such as `tls`, another workspace can need a lockfile update too.
From the root of a Git checkout, check all five workspaces without compiling them.

```sh
(
    set -e
    for manifest in Cargo.toml bench/compare/Cargo.toml bench/pingora/Cargo.toml fuzz/Cargo.toml models/Cargo.toml
    do
        cargo metadata --locked --manifest-path "$manifest" --format-version 1 >/dev/null
    done
)
```

If Cargo reports that `fuzz/Cargo.lock` needs an update, for example, run
`cargo metadata --manifest-path fuzz/Cargo.toml --format-version 1 >/dev/null` and review the changes to that lockfile.

### Check a package

To test the questions in `jetgate setup`, run `packaging/try-setup.sh PROGRAM leave` with the path of the program on a Linux
machine with Docker. This checks that an interruption or a final 'No' leaves the configuration untouched. The test terminal
accepts UTF-8 input and keeps the final line as printed. If the program has not finished after 120 seconds, the terminal
shows the output so far and exits with status 124.

For example, `packaging/build.sh programs x86_64-gnu` builds the program for Linux on x86-64 with glibc.
After [building the packages](../packaging/build.sh), run `packaging/try.sh debian:12` to check installation, an upgrade
under load and removal in a fresh Docker container. To check installation from a package repository, use
`packaging/try-repository.sh FOLDER debian:12` with the folder created by [the repository script](../packaging/repository.sh).

`packaging/repository.sh FOLDER` compares the new packages with those already in the folder before copying any of them.
If a package has the same file name and different contents, give the new build a new version and run the command again.

The scripts check every target and image name before starting work. Without an image name, `packaging/try.sh` checks the
distributions for which packages are available. It fails if it finds none. With programs in `$OUT/programs`, it builds a fresh
upgrade in a temporary folder. A machine without the programs needs both packages in `$OUT/files` and `$OUT/next/files`.
By default, `OUT` is `target/packages`.

The container image and the packages carry the same license declaration for the program and the included firewall model.
For the third-party notices, read `/usr/share/doc/jetgate/LICENSE.dependencies` in a package or container,
or `LICENSE.dependencies` beside the program in a binary archive.

## Removal

`apt-get remove jetgate`, `dnf remove jetgate` and the like stop the server and keep the configuration you have changed, certificates and logs.
[Removing the package](running.md#removing-the-package) describes what remains and how to delete it.
