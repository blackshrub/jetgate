# Certificates in jetgate

Write the name of your site, and it has a certificate:

```jetgate
example.com, www.example.com {
  files /var/www/example
}
```

jetgate gets it from Let's Encrypt, renews it for as long as the site is there, and sends visitors from `http://` to `https://`. There is no
other program, no timer and no reload. The names have to lead to this server, and port 80 or port 443 has to be open to the world. One of
the two is enough.

The first time this takes a few seconds, and until then visitors get the site with `http://`.

## It does not run out

- **The new one comes early.** jetgate asks the issuer when it is time, and takes two thirds of the lifetime if it does not say. Whoever is
  connected notices nothing.
- **One failure is not the end.** The certificate in use stays, and the next tries come after a minute, 5 minutes, half an hour, 2 hours,
  6 hours, and then every day. A certificate for 90 days leaves room for more than 30 of them.
- **One name does not hold up the others.** If `www.example.com` no longer leads here, the certificate for both stays in use. Shortly before
  it ends, `example.com` gets one of its own.
- **A restart orders nothing.** Certificates are stored, and so is the time of the next try.

## How long each one is good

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

The command asks the running server, so this is what your visitors get. It ends with 0 if all is well, and with 1 if a certificate is missing,
has ended or ends soon. That is all a monitoring program needs.

## From certbot, acme.sh or Angie

Add `renew` to the certificate that is there. jetgate uses it now, and gets the next one:

```jetgate
example.com, www.example.com {
  certificate /etc/letsencrypt/live/example.com/fullchain.pem /etc/letsencrypt/live/example.com/privkey.pem renew
  files /var/www/example
}
```

Nothing is ordered on the day of the move, however many sites you have. The other program may stay for as long as you like: if it renews
first, jetgate uses that certificate. Once you remove it with all its files, jetgate goes on with its own copy.

**With the files of nginx or Angie there is nothing to add.** jetgate knows the folders of certbot, acme.sh, dehydrated, lego and the client
in Angie, and does the same by itself.

A `location` for `/.well-known/acme-challenge/` stays if it leads to another program, for example with `proxy_pass`. It also stays if the
certificate comes from a folder that jetgate does not know. Then somebody else gets the certificate and needs the question of the issuer.
jetgate answers only for certificates that it has ordered itself.

## Certificates of your own

A name with a star, and an authority in your company, take a certificate that you bring:

```jetgate
example.com, *.example.com {
  certificate /etc/ssl/example.com.pem /etc/ssl/example.com.key
  files /var/www/example
}
```

The first file has the certificate of the site, followed by those of the authorities between it and the root. The second one has the key. With
another such line, the site has two certificates, for example RSA for very old visitors.

**Replace the files, and visitors get the new certificate within a minute.** In nginx that takes a reload, and the old one runs out if
nobody thinks of it. jetgate looks before it changes anything: if the key belongs to another certificate, or the new one has ended, or
lacks a name that the one in use has, visitors keep what they had. The log and `jetgate certificates` say why.

## For your mail server and others

Other programs find the certificate of each name at a place that stays the same:

```text
/var/lib/jetgate/certificates/live/mail.example.com/chain.pem
/var/lib/jetgate/certificates/live/mail.example.com/key.pem
```

Only root may read them. Two units of systemd tell the other program after each renewal. This is `/etc/systemd/system/mail-certificate.path`:

```ini
[Path]
PathChanged=/var/lib/jetgate/certificates/live/mail.example.com/chain.pem
PathChanged=/var/lib/jetgate/certificates/live

[Install]
WantedBy=multi-user.target
```

And this is `/etc/systemd/system/mail-certificate.service`:

```ini
[Service]
Type=oneshot
ExecStart=/usr/bin/systemctl reload postfix
```

Start them with `systemctl enable --now mail-certificate.path`.

## Another issuer

```jetgate
certificates zerossl me@example.com account KEY-ID KEY
```

jetgate knows `letsencrypt`, `zerossl`, `google` and `buypass`, and takes the `https://` address of any other that speaks ACME. The mail
address is optional. `account` is for issuers that want to know you first. For an authority in your own network, start jetgate with
`SSL_CERT_FILE=/etc/ssl/own-root.pem`.

## Where they are kept

In `/var/lib/jetgate/certificates`, readable for root only. `JETGATE_STATE=/another/folder` names another place than `/var/lib/jetgate`.

**In a container, keep this folder on a volume.** Otherwise each new container orders its certificates anew, and Let's Encrypt gives five a
week for the same names.
