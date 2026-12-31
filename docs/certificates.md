# Zero-Touch Certificates

jetgate obtains, installs and renews the TLS certificate of every host name in the configuration by itself. It also accepts existing certificates,
for example from certbot or from a certificate authority of your organization.

```jetgate
example.com, www.example.com {
  files /var/www/example
}
```

jetgate obtains the certificate from Let's Encrypt, renews it for as long as the site is configured, and redirects clients from `http://` to
`https://`. No additional program, timer or reload is required. The host names have to resolve to this server, and port 80 or port 443 has
to be reachable from the internet. One of the two ports is sufficient.

The first certificate takes a few seconds. Until then, the site is available with `http://`.

## Automatic renewal

- **Time of renewal:** jetgate asks the certificate authority for the recommended time. If it does not specify one, the renewal takes place
  after two thirds of the lifetime. Existing connections are not affected.
- **Failed renewals:** the current certificate stays in use. Further attempts follow after 1 minute, 5 minutes, 30 minutes, 2 hours and 6
  hours, and then once a day. For a certificate with a lifetime of 90 days, this leaves more than 30 attempts.
- **Several names:** if `www.example.com` no longer resolves to this server, the certificate for both names stays in use. Shortly before it
  expires, `example.com` receives a certificate of its own.
- **Restart:** certificates and the time of the next attempt are stored, so a restart does not order new certificates.

## Quantum-Safe Encryption

An attacker can record encrypted traffic today and decrypt it when a sufficiently large quantum computer exists. jetgate prevents this with a
key exchange that combines an elliptic curve with ML-KEM ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)). An attacker would have to
break both. It is active by default for every host name, for every client that supports it, and over HTTP/1.1, HTTP/2 and HTTP/3.

| Client | Key exchange |
| --- | --- |
| Current versions of Chrome, Edge, Firefox and Safari | X25519MLKEM768 |
| Other clients that support ML-KEM | SecP384r1MLKEM1024 or SecP256r1MLKEM768 |
| Older clients | X25519 or P-256, without protection against quantum computers |

jetgate contains these methods itself, so the version of OpenSSL on the operating system does not matter. The signatures in the certificates
are still conventional, because public certificate authorities do not issue others yet. They protect the connection while it is
established, and a recording cannot be decrypted by forging them later.

## Certificate status

```sh
jetgate certificates
```

```text
  Name              Days  Good until  Renewed
  new.example.com      -  not there   by jetgate
  shop.example.com     9  2027-01-05  not by jetgate, in /etc/ssl/shop.pem
  example.com         73  2027-03-10  by jetgate, about 2027-02-08
  www.example.com     73  2027-03-10  by jetgate, about 2027-02-08

new.example.com: new.example.com has no address in DNS yet. Add an A or AAAA record that points to this server. Next try: Sun, 27 Dec 2026 10:32:00 GMT.

shop.example.com: the certificate ends soon. Put a new one into /etc/ssl/shop.pem, and it is in use within a minute. See how jetgate can do that by itself with: jetgate words certificate

2 of 4 names without a good certificate.
```

The command queries the running server and therefore shows the certificates that clients receive. It returns exit code 0 if all certificates
are valid, and 1 if a certificate is missing, has expired or expires soon. Monitoring systems can evaluate this exit code.

## Migrating from certbot, acme.sh or Angie

Add `renew` to the line of the existing certificate. jetgate uses this certificate and obtains its successor:

```jetgate
example.com, www.example.com {
  certificate /etc/letsencrypt/live/example.com/fullchain.pem /etc/letsencrypt/live/example.com/privkey.pem renew
  files /var/www/example
}
```

The migration itself does not order any certificate, regardless of the number of sites. The previous program can remain installed: if it
renews a certificate first, jetgate uses that certificate. After the program and its files have been removed, jetgate continues with its own
copy.

**Configurations of nginx and Angie require no change.** jetgate recognizes the folders of certbot, acme.sh, dehydrated, lego and the ACME
client of Angie, and applies the same procedure.

A `location` for `/.well-known/acme-challenge/` is kept if it leads to another program, for example with `proxy_pass`, or if the certificate
comes from a folder that jetgate does not recognize. The other program then obtains the certificate and receives the requests of the
certificate authority. jetgate answers only for certificates that it has ordered itself.

## Certificates through DNS

A certificate can also be proven with a TXT record. This covers wildcard names, and servers that cannot be reached on ports 80 and 443.
jetgate sets the record at Cloudflare, Hetzner or DigitalOcean itself, or calls a program that changes the DNS of your domain:

| Your DNS | Line |
| --- | --- |
| Cloudflare | `certificates letsencrypt me@example.com dns cloudflare /etc/jetgate/cloudflare.token` |
| Hetzner | `certificates letsencrypt me@example.com dns hetzner /etc/jetgate/hetzner.token` |
| DigitalOcean | `certificates letsencrypt me@example.com dns digitalocean /etc/jetgate/digitalocean.token` |
| Any other | `certificates letsencrypt me@example.com dns run /usr/local/bin/my-dns` |

```jetgate
certificates letsencrypt me@example.com dns cloudflare /etc/jetgate/cloudflare.token

example.com, *.example.com {
  files /var/www/example
}
```

In all cases jetgate waits up to two minutes until the name servers of the domain show the record, and removes it when the check is over.
Other records under the same name stay as they are. If a record cannot be removed, the log names it.

**Cloudflare.** Create an API token with the permissions Zone:Read and DNS:Edit, limited to this one zone.

**Hetzner.** Create an API token with the permission Read & Write in the Hetzner Console, in the project that contains the zone. The token is
valid for the whole project, so keep the zone in a project without servers. A token of the former DNS Console (dns.hetzner.com) does not work.

**DigitalOcean.** Create a personal access token with the custom scopes `domain:read`, `domain:create` and `domain:delete`.

**The token file.** Write the token into a file and close the file with `chmod 600`. jetgate reads it before each use, so a new token needs
no reload.

**A program.** jetgate calls it with `add NAME VALUE` and later with `remove NAME VALUE`. `NAME` is complete, such as
`_acme-challenge.example.com`. Two records may have the same name at the same time. The program reports success with exit status 0, and
its error output appears in the log of jetgate.

`jetgate check` reports a program that cannot be run, and a token file that is missing or that every user of the machine can read.

## Existing certificates

A certificate from another source, such as an internal certificate authority, is named in the site:

```jetgate
example.com, *.example.com {
  certificate /etc/ssl/example.com.pem /etc/ssl/example.com.key
  files /var/www/example
}
```

The first file contains the certificate of the site, followed by the intermediate certificates. The second file contains the private key. A
second `certificate` line adds another certificate to the site, for example an RSA certificate for very old clients.

If the private key is protected by a password, name a file that contains the password. The file can contain several passwords, one on
each line, and jetgate uses the first one that opens the key:

```jetgate
shop.example.com {
  certificate /etc/ssl/shop.pem /etc/ssl/shop.key password /etc/ssl/shop.password
  files /var/www/shop
}
```

With `renew` at the end of the line, jetgate uses this key until the next certificate is due and does not store a copy of it. The keys that
jetgate creates itself have no password. They are in a folder that only its own user can read.

**When the files are replaced, clients receive the new certificate within one minute, without a reload.** jetgate verifies
the new files first. If the key does not belong to the certificate, the certificate has expired, or it lacks a name that the current one
contains, the current certificate stays in use. The log and `jetgate certificates` state the reason.

## Client certificates

A company can issue certificates to its staff and admit nobody else. When a device is lost, the authority revokes its certificate and writes a
list of all revoked certificates (CRL). jetgate refuses every certificate on this list:

```jetgate
intranet.example.com {
    app 127.0.0.1:3000
    client-certificates /etc/ssl/ca.pem revoked /etc/ssl/revoked.pem
}
```

The first file contains the certificates of the authorities that jetgate accepts, the second one their lists in PEM or DER format. A PEM file can
contain several lists, because every authority between a visitor and the root needs its own. With `optional` after the first file, visitors
without a certificate are admitted as well.

**A new list takes effect within one minute, without a reload.** It also ends the sessions that were opened before. If the new file is damaged,
the previous list stays in use and the log states the reason.

When a list has expired, jetgate refuses every certificate of its authority until the next list is there, because later revocations are unknown.
The log announces this in advance: up to seven days before, or in the last tenth of the period of a shorter list.

These values describe the certificate of the client, for example for the [access log](running.md#access-log) or for the application, with
`app-header X-Client {tls.client.name}`:

| Value | Content |
| --- | --- |
| `{tls.client}` | `SUCCESS` for a valid certificate, `NONE` if the client has sent none |
| `{tls.client.name}` | The name, such as `CN=alice,O=Example` |
| `{tls.client.issuer}` | The authority that signed it, such as `CN=Example CA,O=Example` |
| `{tls.client.serial}` | The serial number in hexadecimal digits |
| `{tls.client.print}` | The SHA-1 fingerprint in hexadecimal digits |

## Certificates for other services

Other programs, such as a mail server, find the certificate of each name under a fixed path:

```text
/var/lib/jetgate/certificates/live/mail.example.com/chain.pem
/var/lib/jetgate/certificates/live/mail.example.com/key.pem
```

Only root can read these files. Two systemd units notify the other program after each renewal. The first is
`/etc/systemd/system/mail-certificate.path`:

```ini
[Path]
PathChanged=/var/lib/jetgate/certificates/live/mail.example.com/chain.pem
PathChanged=/var/lib/jetgate/certificates/live

[Install]
WantedBy=multi-user.target
```

The second is `/etc/systemd/system/mail-certificate.service`:

```ini
[Service]
Type=oneshot
ExecStart=/usr/bin/systemctl reload postfix
```

Activate them with `systemctl enable --now mail-certificate.path`.

## Certificate authorities

```jetgate
certificates zerossl me@example.com account KEY-ID KEY
```

jetgate supports `letsencrypt`, `zerossl`, `google` and `buypass` by name, and any other certificate authority with ACME by its `https://`
address. The email address is optional. `account` contains the key ID and the key for certificate authorities that require an existing
account. For a certificate authority in your own network, start jetgate with `SSL_CERT_FILE=/etc/ssl/own-root.pem`.

## Storage

Certificates are stored in `/var/lib/jetgate/certificates`, readable only by root. `JETGATE_STATE=/another/folder` sets a folder other than
`/var/lib/jetgate`.

**In a container, keep this folder on a volume.** Otherwise each new container orders new certificates, and Let's Encrypt issues only five
certificates a week for the same names.
