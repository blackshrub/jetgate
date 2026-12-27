# Connections that do not speak HTTP

With `tcp://` or `tls://` in the head of a site, its connections go on to your application, whatever is spoken in them. With `tcp://` they go
on as they came. With `tls://`, jetgate takes the encryption off.

## TLS that ends at jetgate

```jetgate
# Visitors come with RTMPS, and the application gets RTMP.
tls://live.example.com:1936 {
  certificate /etc/ssl/live.pem /etc/ssl/live.key
  app 127.0.0.1:1935
}
```

- If you name no certificate, jetgate gets one and renews it, as it does for websites. The proof that the name is yours goes over port 80,
  or over 443 if the site is there. A website opens port 80. If you have none, write the line `http://live.example.com respond 404` beside
  the site. Nobody gets in until the certificate is there.
- With `certificate CHAIN KEY` you use one of your own. Put a new one into the same files, and it is in use within a minute.
- Several names can share a port, also with websites that have HTTPS there. Each name gets its own certificate and its own application.
- Whoever asks for another name, or for none, is turned away before a certificate is shown. Some programs that send video give no name. For
  them, write `tls://:1936`, which takes everybody who comes to this port.
- From jetgate to your application, nothing is encrypted. Keep both on one machine, or in a network of your own.
- The firewall reads HTTP, so it does not look into these connections. `allow` and `deny` say who gets in.

## Reload and restart

Open connections stay when you reload or restart jetgate, even if you have removed their site. They keep the application they have. Your
changes count for connections that come afterwards. After a restart, the old process ends with its last connection.
