# Installation

One command leads from an empty server to a finished HTTPS site:

```sh
curl -fsSL https://jetgate.io/install.sh | sudo sh
```

It installs the package for your Linux distribution and opens a guided setup in the terminal:

```text
  ? What is the domain of your site?
    For example shop.example.com. Press Enter to go without one: the site then answers on the address of this server.
  › shop.example.com
  ? What should it show?
  › The application on port 3000   node
    A folder                       pages, a finished front end, or PHP like WordPress and Laravel
    Another application            a port, or an address like 10.0.0.5:8080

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

The setup finds the applications that listen on this machine, PHP-FPM and an existing nginx, Apache, HAProxy or Caddy by itself. It writes
nothing before you agree. To add another site, run `sudo jetgate setup`.

The certificate arrives as soon as the domain leads to this server and port 80 or 443 can be reached from the internet. The firewall is active
from the first request.

## Without questions

For scripts, or if you already know what the site serves, name the domain and the port of the application:

```sh
curl -fsSL https://jetgate.io/install.sh | sudo sh -s shop.example.com 3000
```

After the installation, `jetgate setup` accepts the same details:

| Command | The site serves |
| --- | --- |
| `sudo jetgate setup shop.example.com 3000` | The application on port 3000 |
| `sudo jetgate setup shop.example.com /var/www/shop` | The files of this folder. With an `index.php` in it, PHP is set up as well. |

Each site has a file of its own, `/etc/jetgate/sites/NAME.conf`. jetgate finds a mistake before anything changes, and an existing file is
never overwritten.

## Sites of nginx, Apache, HAProxy or Caddy

The setup takes over the sites of the previous server from its configuration file:

```sh
sudo jetgate switch
```

jetgate checks the file first and writes the sites as one file in its own language. With your consent, it then stops the previous server and
starts in its place. If jetgate does not start, the previous server comes back.

[Switching from another web server](switching.md) lists the paths for the other servers and what to observe.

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

On Alpine, the command is `rc-update add jetgate && rc-service jetgate start`. A start page answers on port 80 until a site takes its place.
Create the file `/etc/jetgate/sites/shop.conf`:

```jetgate
shop.example.com {
  files /var/www/shop
  /api/* app 127.0.0.1:3000
}
```

Apply it while clients stay connected:

```sh
systemctl reload jetgate
```

The start page is the site `:80` in `/etc/jetgate/jetgate.conf`: remove it when your own sites are ready.

| Path | Content |
| --- | --- |
| `/etc/jetgate/jetgate.conf` | The configuration, which includes every file `*.conf` in `/etc/jetgate/sites` |
| `/var/lib/jetgate` | Certificates, keys and the current rules of the firewall. [Back up this folder](running.md#backup-and-move-to-another-machine). |
| `/var/log/jetgate` | Log files, with their [rotation](running.md#log-rotation) set up |

## Updates

The package manager installs a new version like any other update. jetgate then passes the open ports and the running requests on to the new
version, and [no request is lost](running.md#zero-loss-upgrades). If the new version does not start, the current one continues.

Your configuration files are never replaced. [Versions and compatibility](compatibility.md) describes what stays the same within version 1.

## Installation by hand

These are the steps of the script, for example for a configuration management system.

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
pacman-key --lsign-key "jetgate packages"
printf '[jetgate]\nServer = https://jetgate.io/packages/pacman/$arch\n' >>/etc/pacman.conf
pacman -Sy jetgate
```

## Program without a package

Each [release](https://github.com/blackshrub/jetgate/releases) contains the program for x86_64 and aarch64. The files with `linux-static` run on
every Linux. Those with `linux` use the C library of the system and need glibc 2.28 or later.

```sh
curl -fsSLO https://github.com/blackshrub/jetgate/releases/latest/download/SHA256SUMS
sha256sum --check --ignore-missing SHA256SUMS
```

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
./target/release/jetgate --version
```

## Removal

`apt-get remove jetgate`, `dnf remove jetgate` and the like stop the server and keep the configuration you have changed, certificates and logs.
[Removing the package](running.md#removing-the-package) describes what remains and how to delete it.
