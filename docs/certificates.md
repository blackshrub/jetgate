# Zero-Touch Certificates

Add a host name to your configuration and jetgate automatically obtains, installs and renews its TLS certificate. You can also use
existing certificates from certbot or your organization's certificate authority.

```jetgate
example.com, www.example.com {
  files /var/www/example
}
```

Point each host name at this server and make either port 80 or port 443 reachable from the internet. Only one port needs to be open.
jetgate obtains the certificate from Let's Encrypt, renews it while the site remains configured and redirects clients from `http://`
to `https://`. You need no additional program, timer or reload.

Issuing the first certificate takes a few seconds. In the meantime, the site is available over `http://`.

## Automatic renewal

- **Time of renewal:** jetgate asks the certificate authority when to renew. If the authority gives no recommendation, jetgate renews the certificate two
  thirds of the way through its lifetime. Existing connections stay open.
- **Failed renewals:** the current certificate stays in use. Further attempts follow after 1 minute, 5 minutes, 30 minutes, 2 hours and 6
  hours, and then once a day. For a certificate with a lifetime of 90 days, this leaves more than 30 attempts.
  After a failed order, jetgate first tries the order at the test server of Let's Encrypt and asks for the real certificate only when that
  works. Repeated failures therefore do not use up the [limits of Let's Encrypt](https://letsencrypt.org/docs/rate-limits/).
- **Checks of each order:** jetgate stores a new certificate only if it belongs to the key of the order and contains all ordered names. It
  gives a proof only for a name that it has ordered. An order that is not complete after 15 minutes counts as failed, so that it does not
  delay the certificates of other sites. The time that a new DNS record needs is not included.
- **Several names:** if `www.example.com` no longer resolves to this server, the certificate for both names stays in use. Shortly before it
  expires, `example.com` receives a certificate of its own.
- **Restart:** jetgate saves the certificates and the time of the next attempt, so restarting the server does not trigger new orders.

## Quantum-Safe Encryption

An attacker can record encrypted traffic today and decrypt it when a sufficiently large quantum computer exists. jetgate prevents this with a
key exchange that combines an elliptic curve with ML-KEM ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)). An attacker would have to
break both. It is active by default for every host name, for every client that supports it, and over HTTP/1.1, HTTP/2 and HTTP/3.

| Client | Key exchange |
| --- | --- |
| Current versions of Chrome, Edge, Firefox and Safari | X25519MLKEM768 |
| Other clients that support ML-KEM | SecP384r1MLKEM1024 or SecP256r1MLKEM768 |
| Older clients | X25519 or P-256, without protection against quantum computers |

jetgate implements these methods directly, so they work regardless of the operating system's OpenSSL version. The signatures in the certificates
are still conventional, because public certificate authorities do not issue others yet. They protect the connection while it is
established, and a recording cannot be decrypted by forging them later.

### Keys for returning clients

A returning client resumes its earlier TLS session with an encrypted ticket, which makes the connection faster. jetgate replaces the key for
these tickets every six hours and discards it six hours after that. An earlier key cannot be calculated from a later one, so a person who
obtains the keys of a server today cannot decrypt the tickets of the day before.

No configuration is required. All sites and CPU cores use the same keys, and a new version of jetgate receives them from the previous one, so
clients can also resume their sessions after an [upgrade](running.md). jetgate does not write the keys to disk.

### Fast and safe start of a connection

The following also works without configuration.

- **First packet:** jetgate sends the first 64 KB of a response in TLS records that each fit into one packet. A browser can display what the
  first packet contains without waiting for the next ones. Large records follow, which need less work, and after a pause of one second the
  small ones begin again.
- **Short handshake:** clients that support it receive the certificate compressed with Brotli or zlib, if that is shorter.
- **No recorded requests:** TLS 1.3 permits a request in the very first bytes of a connection (early data, 0-RTT). Someone who records such a
  request can send it again, for example an order. jetgate does not accept early data, so the client sends the request after the handshake.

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

The command asks the running server which certificates it serves to clients. For monitoring, check the exit code. It returns 0 if all
certificates are valid and 1 if any certificate is missing, has expired or expires soon.

## Migrating from certbot, acme.sh or Angie

Add `renew` to the existing certificate line. jetgate uses the current certificate until it obtains a replacement.

```jetgate
example.com, www.example.com {
  certificate /etc/letsencrypt/live/example.com/fullchain.pem /etc/letsencrypt/live/example.com/privkey.pem renew
  files /var/www/example
}
```

Migrating sites places no certificate orders, regardless of how many sites you move. You can leave the previous program installed. If
it renews a certificate first, jetgate picks up the new certificate. If you remove the program and its files, jetgate continues to use
its own copy.

**Configurations of nginx and Angie require no change.** jetgate recognizes the folders of certbot, acme.sh, dehydrated, lego and the ACME
client of Angie, and applies the same procedure.

A `location` for `/.well-known/acme-challenge/` is kept if it leads to another program, for example with `proxy_pass`, or if the certificate
comes from a folder that jetgate does not recognize. The other program then obtains the certificate and receives the requests of the
certificate authority. jetgate answers only for certificates that it has ordered itself.

## Sites behind a CDN

When a CDN such as Cloudflare answers for your host name, the certificate authority reaches the CDN and not this server. jetgate can still
renew the certificate if the CDN passes on all requests for `/.well-known/acme-challenge/`. It may send them over `http://` or `https://`, or
redirect them to another host name that leads to this server. Exclude this path from the cache and from pages that check the visitor.

The first certificate needs a CDN that connects to port 80, because this server cannot answer over `https://` yet. If yours only
uses `https://`, or if you do not want to depend on its settings, use [DNS](#certificates-through-dns).

## Certificates through DNS

Use a DNS TXT record to prove control of your domain when you need a wildcard certificate or when neither port 80 nor port 443 is
reachable. jetgate can set the record directly at Cloudflare, Hetzner, DigitalOcean or Amazon Route 53, on a DNS server of your own, or call
a program that updates your domain's DNS records.

| Your DNS | Line |
| --- | --- |
| Cloudflare | `certificates letsencrypt me@example.com dns cloudflare /etc/jetgate/cloudflare.token` |
| Hetzner | `certificates letsencrypt me@example.com dns hetzner /etc/jetgate/hetzner.token` |
| DigitalOcean | `certificates letsencrypt me@example.com dns digitalocean /etc/jetgate/digitalocean.token` |
| Amazon Route 53 | `certificates letsencrypt me@example.com dns route53 /etc/jetgate/route53.key` |
| Your own server: BIND, Knot DNS, PowerDNS | `certificates letsencrypt me@example.com dns rfc2136 192.0.2.53 /etc/jetgate/update.key` |
| Any other | `certificates letsencrypt me@example.com dns run /usr/local/bin/my-dns` |

```jetgate
certificates letsencrypt me@example.com dns cloudflare /etc/jetgate/cloudflare.token

example.com, *.example.com {
  files /var/www/example
}
```

jetgate waits up to two minutes for the record to appear on the domain's name servers. It asks at most twelve addresses, all at the same
time. Once verification ends, jetgate removes the record and leaves other records with the same name intact. It also does so if you stop the
server during an order. If removal fails, the log identifies the record.

**Cloudflare.** Create an API token with the permissions Zone:Read and DNS:Edit, limited to this one zone.

**Hetzner.** Create an API token with the permission Read & Write in the Hetzner Console, in the project that contains the zone. The token is
valid for the whole project, so keep the zone in a project without servers. A token of the former DNS Console (dns.hetzner.com) does not work.

**DigitalOcean.** Create a personal access token with the custom scopes `domain:read`, `domain:create` and `domain:delete`.

**The token file.** Save the token in a file and restrict access with `chmod 600`. jetgate reads the file before each use, so you can replace the token
without reloading. `jetgate check` refuses a file that is missing or that every user can open. A start or a reload goes on and writes a
warning, because the other sites need no token. The same applies to the key files below.

### Amazon Route 53

Create an access key for a user who may only change this zone, and save it in the format of `~/.aws/credentials`:

```ini
[default]
aws_access_key_id = AKIA…
aws_secret_access_key = …
```

The user needs this policy. Replace `ZONEID` with the ID of your hosted zone:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow", "Action": "route53:ListHostedZonesByName", "Resource": "*" },
    {
      "Effect": "Allow",
      "Action": ["route53:ListResourceRecordSets", "route53:ChangeResourceRecordSets"],
      "Resource": "arn:aws:route53:::hostedzone/ZONEID"
    }
  ]
}
```

Temporary keys also need the line `aws_session_token`. jetgate uses the public hosted zone of the domain. It does not change records with a routing policy,
and the AWS partitions for China and GovCloud are not supported.

### Your own DNS server

jetgate changes records with signed messages (RFC 2136, TSIG), which BIND, Knot DNS and PowerDNS accept. Name the primary server of the zone, with a port if
it is not 53. Create a key that both servers know:

```sh
tsig-keygen acme > /etc/jetgate/update.key
chmod 600 /etc/jetgate/update.key
```

In BIND, copy this file to the DNS server, include it in `named.conf`, and let the key change TXT records of the zone:

```text
include "/etc/bind/update.key";

zone "example.com" {
    type primary;
    file "/var/lib/bind/example.com.zone";
    update-policy { grant acme zonesub TXT; };
};
```

BIND needs write access to the folder of the zone file. To limit the key to one record, write
`grant acme name _acme-challenge.example.com. TXT;` instead. It covers `example.com` and `*.example.com`. Every other name has a record of its own, such as
`_acme-challenge.shop.example.com`.

The key has to use `hmac-sha224` or stronger. `tsig-keygen` uses `hmac-sha256` by default.

### Any other DNS

**A program.** jetgate calls it with `add NAME VALUE` and later with `remove NAME VALUE`. `NAME` is the full record name, such as
`_acme-challenge.example.com`. Two records can share the same name at the same time. The
program must exit with status 0 on success. jetgate logs its error output.
It has 2 minutes to add a record and 30 seconds to remove one.

`jetgate check` reports a program that cannot be run, and a file with a token or key that is missing or that every user of the machine can read.

## Names inside your network

Public certificate authorities issue no certificates for `localhost`, `nas.lan` or `192.168.1.10`. Begin such a name with `https://`, and
jetgate makes the certificate itself and renews it:

```jetgate
https://shop.localhost, https://nas.lan, https://192.168.1.10 {
  app 127.0.0.1:3000
}
```

This works for `localhost`, for names that end in `.localhost`, `.local`, `.internal`, `.test`, `.lan`, `.home`, `.corp` or `.home.arpa`, and for
private addresses. Give these names a block of their own, separate from public names such as `example.com`.

A browser shows a warning until it trusts the certificate authority of your server. On the server itself, one command is enough:

```sh
sudo jetgate trust
```

```text
   jetgate trust   For local names such as shop.localhost and nas.lan, never for sites on the internet.

  ✓ System       trusts certificates from jetgate, and so do programs such as curl
  ✓ Firefox      trusts certificates from jetgate, for the user ana
  ✓ Chrome       trusts certificates from jetgate, for the user ana. Chromium, Edge and Brave use the same list

  Close the browser and open it again. It reads its list only at the start.
  Your site     https://shop.localhost
  Other devices install this file there: sudo jetgate trust show > jetgate.crt
```

`sudo jetgate trust remove` removes the authority from all these lists.

On Linux, the command changes the lists of the browsers with the program `certutil`. It is in the package `libnss3-tools` (Debian, Ubuntu),
`nss-tools` (Fedora, Red Hat, Alpine), `mozilla-nss-tools` (openSUSE) or `nss` (Arch). LibreWolf is included, and so are browsers that were
installed with Snap or Flatpak.

**What you trust:** the authority can only sign certificates for the names and addresses above. Browsers reject one that it signs for any
other name, so it cannot be used to imitate a site on the internet. Its key never leaves the server, where only root can read it.

**Which server counts:** `jetgate trust` asks a server that runs as root or as the user who owns `/var/lib/jetgate`. Every user of the machine
can start a server, so the command refuses the one of anybody else and names this user. If you know that server, add its process ID:
`sudo jetgate trust 4200`.

### Phones and other computers

Every device that opens the site needs the certificate of the authority once. Write it into a file:

```sh
sudo jetgate trust show > jetgate.crt
```

If jetgate runs in a container, use `docker exec NAME jetgate trust show > jetgate.crt`. Copy the file to the device, or put it into the folder of a site
that the device can open over `http://`. Then install it there:

| Device | What to do |
| --- | --- |
| Windows | In a terminal with administrator rights: `certutil -addstore -f ROOT jetgate.crt`. This also applies if jetgate runs in WSL and the browser in Windows |
| macOS | `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain jetgate.crt` |
| iPhone, iPad | Open the file and install the profile in Settings. Then switch it on under General, About, Certificate Trust Settings |
| Android | In Settings, search for "CA certificate" and choose the file. Chrome uses it, while some other apps have a list of their own |
| Debian, Ubuntu | Copy the file to `/usr/local/share/ca-certificates/` and run `sudo update-ca-certificates` |
| Fedora, RHEL | Copy the file to `/etc/pki/ca-trust/source/anchors/` and run `sudo update-ca-trust` |
| Node.js | Set `NODE_EXTRA_CA_CERTS=/path/to/jetgate.crt` |

In a terminal, `jetgate trust show` also prints the SHA-256 fingerprint, so you can compare it with the one that the device shows.

The authority is valid for ten years and lies in `/var/lib/jetgate/authority`. **In a container, keep `/var/lib/jetgate` on a volume.**
Otherwise a new container has a new authority, and every device has to trust that one again.

A wrong clock does not replace the authority. If the clock stands before the day on which the authority begins, jetgate keeps the authority and
writes a warning with both dates. If the clock stands after its end, jetgate makes a new one and returns to the one before as soon as the
clock is right.

## Existing certificates

To use a certificate from another source, such as an internal certificate authority, specify the files in the site block.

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
The same applies to a new certificate that is not valid yet. If you have removed a name on purpose, `jetgate reload` accepts the file as it
is.

### If a file is missing or damaged

One site does not prevent the others from starting. This applies to the files in `certificate`, `client-certificates`, `app-certificate` and
`app-client-certificate`. Each of them must be a regular file of at most 4 MB. A list of revoked certificates can have up to 256 MB.

- **At the start:** jetgate starts without this file, names it and states the reason. A site without a certificate then accepts no connection
  over HTTPS, and neither does a site whose file for `client-certificates` cannot be read. An application whose certificate cannot be
  checked is not contacted, and its clients receive status 502. If every site is affected, jetgate does not start.
- **After the repair:** the site opens within one minute, without a reload.
- **With `jetgate reload` and `jetgate restart`:** the command reports the mistake, and the running server continues with the certificate
  that it has. Nothing of the change is taken over then, also not for other sites.

`jetgate check` reports such a file as an error.

## Client certificates

You can restrict access to employees by issuing client certificates and requiring one for each connection. If someone loses a device,
the certificate authority revokes its certificate and adds it to a certificate revocation list (CRL). jetgate rejects every
certificate on that list.

```jetgate
intranet.example.com {
    app 127.0.0.1:3000
    client-certificates /etc/ssl/ca.pem revoked /etc/ssl/revoked.pem
}
```

The first file contains the certificates of the authorities you trust. The second contains their revocation lists in PEM or DER
format. Each authority between the client and the root needs its own list. A single PEM file can hold several lists. To admit clients
without a certificate as well, add `optional` after the first file.

**A new list takes effect within one minute, without a reload.** It also ends the sessions that were opened before. If the new file is damaged,
the previous list stays in use and the log states the reason.

After a list expires, jetgate rejects all certificates from that authority until a new list arrives because it cannot check for later
revocations. The log warns you up to seven days before expiration, or during the last tenth of the validity period for a shorter list.

**An expired client certificate is rejected**, also if the client resumes an earlier TLS session. A connection that is open when the
certificate expires is closed after the next response. A WebSocket connection stays open until one of the two sides closes it.

With [`cache`](cache.md), a page for a client that the application is told about is stored only if the key contains the certificate as well:
`cache-key {host}{uri}{tls.client.print}`.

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

Other services, such as a mail server, can read each host's certificate and key at fixed paths.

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
account. `letsencrypt-staging` is the test environment of Let's Encrypt. Use it to try a configuration without reaching the limits for real
certificates. Browsers do not trust its certificates. For a certificate authority in your own network, start jetgate with `SSL_CERT_FILE=/etc/ssl/own-root.pem`.

## Storage

Certificates are stored in `/var/lib/jetgate/certificates`, readable only by root. `JETGATE_STATE=/another/folder` sets a folder other than
`/var/lib/jetgate`.

The folder must belong to root or to the user who starts jetgate, because its owner can replace the keys. jetgate reports a folder of another
user when it starts and in `jetgate check`. Files and folders that the server creates there cannot be changed by other users, even if it was
started with `umask 0`.

If the folder cannot be written, the log says that no certificate can be ordered. Ordering begins by itself as soon as the folder can be
written again.

**In a container, keep this folder on a volume.** Otherwise each new container orders new certificates, and Let's Encrypt issues only five
certificates a week for the same names.
