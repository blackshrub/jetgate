#!/bin/sh
# Installs jetgate with the package manager of this system, so that its updates come with those of the system.
#   curl -fsSL https://jetgate.io/install.sh | sudo sh
# Then it asks what the first site is. With a domain and what it shows, it asks nothing:
#   curl -fsSL https://jetgate.io/install.sh | sudo sh -s shop.example.com 3000
# It adds the repository of jetgate and the key that signs it, and installs the package "jetgate". Nothing else is changed. To do the
# same by hand: https://jetgate.io/docs/install/
set -eu

main() {
  from=${JETGATE_PACKAGES:-https://jetgate.io/packages}
  [ "$(id -u)" = 0 ] || stop "This needs root: curl -fsSL https://jetgate.io/install.sh | sudo sh"
  [ "$(uname -s)" = Linux ] || stop "jetgate runs on Linux."
  cpu=$(uname -m)
  case $cpu in x86_64 | aarch64) ;; *) stop "There are packages for x86_64 and aarch64, and this machine is $cpu. Build from source: https://github.com/blackshrub/jetgate" ;; esac

  if command -v apt-get >/dev/null; then with_apt
  elif command -v dnf >/dev/null; then with_rpm /etc/yum.repos.d "dnf install -y jetgate"
  elif command -v yum >/dev/null; then with_rpm /etc/yum.repos.d "yum install -y jetgate"
  elif command -v zypper >/dev/null; then with_rpm /etc/zypp/repos.d "zypper --non-interactive install jetgate"
  elif command -v apk >/dev/null; then with_apk
  elif command -v pacman >/dev/null; then with_pacman
  else stop "No known package manager was found. Programs for every Linux: https://github.com/blackshrub/jetgate/releases"
  fi

  echo
  jetgate version
  if [ $# -gt 0 ]; then
    jetgate setup "$@"
  elif [ -t 1 ] && (: </dev/tty) 2>/dev/null; then
    # Whoever does not want to go on has jetgate all the same.
    jetgate setup </dev/tty || true
  else
    echo "Set up the first site with: jetgate setup"
  fi
}

stop() { echo "$*" >&2; exit 1; }
say() { echo "==> $*"; }

# Writes what an address answers into a file, or leaves the file alone.
fetch() {
  new=$(mktemp)
  if command -v curl >/dev/null; then curl -fsSL "$1" -o "$new"
  elif command -v wget >/dev/null; then wget -qO "$new" "$1"
  else stop "curl or wget is needed."
  fi || stop "$1 cannot be fetched."
  cat "$new" >"$2" && chmod 644 "$2" && rm "$new"
}

with_apt() {
  say "Adding the repository of jetgate to /etc/apt/sources.list.d/jetgate.sources"
  mkdir -p /etc/apt/keyrings
  fetch "$from/jetgate.gpg" /etc/apt/keyrings/jetgate.gpg
  cat >/etc/apt/sources.list.d/jetgate.sources <<LIST
Types: deb
URIs: $from/apt
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/jetgate.gpg
LIST
  say "Installing jetgate"
  apt-get update -qq
  DEBIAN_FRONTEND=noninteractive apt-get install -y jetgate
}

with_rpm() {
  say "Adding the repository of jetgate to $1/jetgate.repo"
  mkdir -p /etc/pki/rpm-gpg
  fetch "$from/jetgate.asc" /etc/pki/rpm-gpg/RPM-GPG-KEY-jetgate
  cat >"$1/jetgate.repo" <<LIST
[jetgate]
name=jetgate
baseurl=$from/rpm/\$basearch
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=file:///etc/pki/rpm-gpg/RPM-GPG-KEY-jetgate
LIST
  rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-jetgate
  say "Installing jetgate"
  $2
}

with_apk() {
  say "Adding the repository of jetgate to /etc/apk/repositories"
  fetch "$from/jetgate.rsa.pub" /etc/apk/keys/jetgate.rsa.pub
  grep -qxF "$from/apk" /etc/apk/repositories || echo "$from/apk" >>/etc/apk/repositories
  say "Installing jetgate"
  apk add --update-cache jetgate
}

with_pacman() {
  say "Adding the repository of jetgate to /etc/pacman.conf"
  key=$(mktemp)
  fetch "$from/jetgate.asc" "$key"
  gpg --homedir /etc/pacman.d/gnupg --list-secret-keys 2>/dev/null | grep -q . || pacman-key --init
  pacman-key --add "$key"
  pacman-key --lsign-key "$(gpg --show-keys --with-colons "$key" | sed -n 's/^fpr:*\([0-9A-F]*\):*$/\1/p' | head -n 1)"
  rm "$key"
  # shellcheck disable=SC2016
  grep -qx '\[jetgate\]' /etc/pacman.conf || printf '\n[jetgate]\nServer = %s/pacman/$arch\n' "$from" >>/etc/pacman.conf
  say "Installing jetgate"
  pacman -Sy --noconfirm --needed jetgate
}

# The last line, so that a download that was cut off does nothing.
main "$@"
