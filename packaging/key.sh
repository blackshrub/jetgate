#!/bin/sh
# Makes the keys that sign the packages, once. KEYS is the folder for them. It never belongs into the repository.
#   openpgp   for apt, dnf, zypper and pacman. RSA, because the rpm of Red Hat 8 and openSUSE 15 knows nothing newer.
#   jetgate.rsa, jetgate.rsa.pub   for apk
set -eu
keys=${KEYS:?The folder for the keys}
umask 077
mkdir -p "$keys/openpgp"
export GNUPGHOME="$keys/openpgp"
if ! gpg --batch --list-secret-keys 'jetgate packages' >/dev/null 2>&1; then
  gpg --batch --quiet --generate-key <<'KEY'
%no-protection
Key-Type: RSA
Key-Length: 4096
Key-Usage: sign
Name-Real: jetgate packages
Expire-Date: 0
KEY
fi
[ -f "$keys/openpgp.key" ] || gpg --batch --export-secret-keys --armor 'jetgate packages' >"$keys/openpgp.key"
[ -f "$keys/jetgate.rsa" ] || openssl genrsa -out "$keys/jetgate.rsa" 4096 2>/dev/null
openssl rsa -in "$keys/jetgate.rsa" -pubout -out "$keys/jetgate.rsa.pub" 2>/dev/null
gpg --batch --with-colons --fingerprint 'jetgate packages' | sed -n 's/^fpr:*\([0-9A-F]*\):*$/The key that signs: \1/p' | head -n 1
