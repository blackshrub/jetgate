# Running jetgate

Change the configuration, install a new version, move the logs. Nobody who is on your site notices, and nobody gets an error.

```sh
jetgate /etc/jetgate    # starts it
jetgate reload          # takes over a changed configuration
jetgate restart         # has a new version take over
jetgate status          # says how it is
jetgate apps            # says how the applications behind it are
jetgate stop            # ends it
```

These commands find the running server by themselves. They come back when the work is done, say what happened, and end with 0 only if it
worked. `jetgate help` lists all of them.

## A new configuration

`jetgate reload` reads the files again. The same connections go on with the new configuration, also those of HTTP/2, HTTP/3 and
WebSocket. Pages in the cache stay, and so do the counts of all limits. What you no longer listen on closes once everybody there has the
last answer.

**A mistake changes nothing.** The command names the file, the line and what to write instead, and the server goes on as before. So
nobody has to say `jetgate check` first, although you can.

Two lines count from the next `jetgate restart` on: `workers` and `user`. The command tells you when you have changed one of them.

## A new version

Install it over the old one, then:

```sh
jetgate restart
```

The new program starts next to the old one and gets all its open ports. From then on it answers whoever comes. The old one stays until
the last visitor who is still there has everything.

| What is under way | What becomes of it |
| --- | --- |
| A download or an upload | The old server finishes it. |
| A connection that waits | It gets one more answer, and hears that it should come anew. |
| HTTP/3 | The new server passes the packets on that belong to the old one. |
| WebSocket | It stays open until one of the two sides ends it, or for as long as `finish-within` says. |
| A visitor who comes back | TLS goes on without another full handshake. The new server has the keys. |

**A new version that does not work does no harm.** If it does not start, the command says why, and the old server never stopped
answering. If it falls over in the first ten seconds, the old server takes its place back by itself. `jetgate status` tells you about it.

A supervisor sees one process all the time. systemd hears which process it should look at from now on. If that one is killed
while the old server still finishes its connections, the old server ends at once, and systemd starts the service again. For everything
else, the first process stays as a small stand-in, passes signals on, and ends when the last server has ended.

## With systemd

Write this into `/etc/systemd/system/jetgate.service`:

```ini
[Unit]
Description=jetgate, a web server
Wants=network-online.target
After=network-online.target

[Service]
Type=notify
ExecStart=/usr/bin/jetgate /etc/jetgate
ExecReload=/usr/bin/jetgate reload /etc/jetgate
WatchdogSec=30
Restart=on-failure
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
```

Then start it, now and at every boot:

```sh
systemctl enable --now jetgate
```

`systemctl reload jetgate` fails with a message if the configuration has a mistake. With `WatchdogSec`, systemd starts the server again
if one of its workers has not answered for half a minute. For a new version say `jetgate restart`, because `systemctl restart` ends the
old server first.

## In a container

jetgate can be the first process of a container. `docker stop` gives visitors five seconds for the rest of their answers, and
`docker exec NAME jetgate reload` works as everywhere else. Where the container may not use `io_uring`, jetgate uses `epoll`. There is
nothing to set.

In an image that starts nginx, put jetgate at `/usr/sbin/nginx`. Called nginx, angie or openresty, it goes to the background as soon as it
is ready, as the start scripts in such an image expect. It stays in the foreground with `daemon off;` in the configuration or after `-g`,
as the first process of a container, and in a service of systemd with `Type=notify`. In the background, it writes its messages to the
first file that `error_log` names, as nginx does, and `jetgate reopen` opens this file again too. Without this line, they go to the standard
error of the command that has started the server.

## Logs

A program that moves the logs has to tell the server. In a file of logrotate:

```logrotate
/var/log/jetgate/*.log {
    daily
    rotate 14
    compress
    sharedscripts
    postrotate
        jetgate reopen
    endscript
}
```

When `jetgate reopen` is done, nobody writes to the old file any more, so `delaycompress` is not needed.

## Rights

Ports below 1024 take root, or this command once for each version:

```sh
sudo setcap cap_net_bind_service=+ep /usr/bin/jetgate
```

If root starts it, one thread keeps the rights, to open ports and logs, and it never talks to visitors. All others become the user
`jetgate` if there is one, otherwise `www-data`, or the one that you name:

```jetgate
user jetgate
```

Give that user nothing else to do on the machine. jetgate says so at the start if a folder of your sites is closed to it.

That keeps visitors away from files they should not see. Threads share their memory, though. If nothing at all should have the rights
of root, add these lines to the unit of systemd, and let certificates and logs belong to that user:

```ini
[Service]
User=jetgate
AmbientCapabilities=CAP_NET_BIND_SERVICE
```

## The end

`jetgate stop` closes the doors and gives visitors five seconds. `jetgate quit` gives them all the time they need, or as much as this line
allows:

```jetgate
finish-within 1h
```

It counts for the old server after a `jetgate restart` too.

## Signals

They are those of nginx, so scripts for nginx work.

| Signal | The same as |
| --- | --- |
| `HUP` | `jetgate reload` |
| `USR1` | `jetgate reopen` |
| `USR2` | `jetgate restart`. In nginx it takes two more signals to end the old server, and here none. |
| `QUIT` | `jetgate quit` |
| `TERM`, `INT` | `jetgate stop`. A second one ends it at once. |

## All lines

They stand above the sites.

| Line | What it does | Without it |
| --- | --- | --- |
| `workers 4` | How many cores to use. | all of them, or as many as the container or service may use (`--cpus`, `CPUQuota=`) |
| `user www-data` | Who the server becomes once its ports are open, if root has started it. | the first of `jetgate`, `www-data` and `nobody` that exists |
| `pid-file /run/jetgate.pid` | Where scripts find the number of the process. | none |
| `finish-within 1h` | How long the last answers may take. | as long as they need |
