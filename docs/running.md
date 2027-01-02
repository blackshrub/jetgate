# Operation and updates

You can reload the configuration, upgrade jetgate and rotate log files without interrupting service or causing errors for clients.
Use the following commands to manage the running server.

```sh
jetgate /etc/jetgate    # starts the server
jetgate reload          # applies a changed configuration
jetgate restart         # switches to a new version
jetgate status          # shows the state of the server
jetgate top             # shows what each site does at this moment
jetgate apps            # shows the state of the application servers
jetgate stop            # stops the server
```

Each command locates the running server automatically, waits for the operation to finish and reports the result.
An exit code of 0 means the operation succeeded. Run `jetgate help` for the full command list.
[Configuration language](configuration.md) explains how to write a configuration.

Use [When something is wrong](help.md) to trace a problem from the symptoms visitors see.

## All sites at a glance

Site and service names in `jetgate top` and the lists in `jetgate setup` align by terminal columns. For example, `東京` and
`shop` each use four columns.

Run `jetgate top` to see server health within a second. The display lists problems first, including unavailable application servers,
sites with errors and certificate issues. Below that, you can see requests per second, errors and response times for the busiest sites.
[TCP](tcp.md) and [UDP](udp.md) services have a table of their own with open connections, new connections per second and traffic.
The "Errors" column counts connections that failed to reach an application during the interval, even if they opened earlier.
"Refused" counts clients that an access rule kept out.
The last three refusals of the day are listed, each with a reference number for `jetgate why`. The display covers the last 10 seconds and refreshes every second.
If a refresh shows that a site or service has disappeared or its counters have started over, `top` counts only the new
requests or connections for it.
Press `q` or Ctrl+C to quit.

No configuration is required. jetgate counts the requests of sites only while you monitor it. Use `jetgate top --once` for a single snapshot
or `--json` for the same data in JSON. Both return exit code 0 when all checks pass and 1 otherwise.

## Fail-Safe Configuration

`jetgate reload` reads the configuration files again. Existing connections continue with the new configuration, including those over HTTP/2,
HTTP/3 and WebSocket. The pages in the cache and the counters of all limits are retained. A port that is no longer configured is closed when
all clients connected to it have received their last response. When jetgate frees the old configuration, workers using `epoll` keep their
list of connections that are ready to read or write.

Workers can reuse open files, compressors and connections to unchanged applications after a reload. A worker that receives
no further requests still releases idle files and compressors. The [time limit](applications.md#directive-reference) in
`keep` still applies to idle connections.

**A mistake changes nothing.** jetgate checks the entire configuration before applying it. If a check fails, the command identifies
the file and line and explains how to fix the error. The server keeps its current configuration. Running `jetgate check` first is optional.

`jetgate check -q` and `jetgate -tq` say nothing when the configuration is valid. A mistake still shows the line and how to fix it.
`-Tq` prints the files without the success message. With `--json` you get only the result in JSON, even with `-q` or `-T`.

For a file named `check`, use `jetgate check check` or `jetgate -t -c check`. Adding `-t` or `-T` to `jetgate check` keeps the file you named.
A plain `jetgate check` warns when a file or folder called `check` exists. The warning stays out of `-q` and `--json`.
To start the server with such a file, write `jetgate ./check`.

Changes to the lines `workers` and `user` take effect with the next `jetgate restart`. If you change either line and run `jetgate reload`, the command tells you to restart.

If several servers run on the machine, name the one you mean by its process ID or its configuration: `jetgate reload 4200` or
`jetgate reload /etc/jetgate`. All commands for a running server look for servers of root and of the user who runs the command. They address
the server of another user only if there is no other, or if you name it. `jetgate setup`, `jetgate switch` and
[`jetgate trust`](certificates.md#names-inside-your-network) never choose such a server themselves.

If the server does not answer a command within 10 seconds, the command says so and names its process ID. The server of another user
has 60 seconds to carry out a command. After that, the command ends with an error.

## Returning to an Earlier Configuration

`jetgate changes` lists saved configurations with the time, user and files that changed. Use `jetgate back` to restore a configuration
and put it into use immediately.

```text
$ jetgate changes
Change  Time (UTC)           By     Files
    12  2026-12-29 14:05:31  maria  shop.conf
    11  2026-12-28 09:12:04  root   jetgate.conf, shop.conf
$ jetgate changes 12
$ jetgate back 11 --try
$ jetgate back 11
```

`jetgate changes 12` shows the lines that change 12 altered. If a change number is invalid or no longer available, the suggested
command lists the saved changes for that configuration, even when several servers are running.

With `--try`, `jetgate back` shows what it would alter and leaves everything as it is. If the earlier configuration no longer works,
for example because a certificate is missing, the command states the reason, all files are as before, and the server continues as before.

If a crash or a power failure interrupts `jetgate back`, the next start completes the return before it reads the configuration. The log says so.

If the files on disk differ from the running configuration, jetgate saves those edits before restoring the selected change.
This backup can include edits that failed a reload. The command prints `jetgate changes` with the backup number for inspection
and `jetgate back` with the number of the previous running configuration when available. Both commands include the process ID
so they select the same server when several are running. For example, `jetgate back 11 4200` restores change 11 on process 4200.
After a restart, use the new process ID or the configuration path in its place. For a server started with `jetgate /etc/jetgate`,
`jetgate changes /etc/jetgate` and `jetgate changes /etc/jetgate/` list the same history.
The final slash also makes no difference when you stop the server and start it again. For example, an application you
paused before the stop stays paused.

jetgate always keeps the five newest changes. Older entries expire after 90 days or when the history exceeds 200 changes or
100 MB of distinct file contents. jetgate records and compares the times of changes in whole seconds.

The history contains the files of the configuration only. Keys, password files and files behind `secret file` are never copied: jetgate
records only that they changed, and a return leaves them as they are. **A secret written directly into a configuration file is kept with that
file.** Store it in a file of its own instead. The history is in `/var/lib/jetgate/history`, which only the user that runs jetgate can open.
`JETGATE_STATE=/another/folder` moves it together with the certificates. If jetgate cannot write there, a new configuration still takes
effect, and the log says that it was not kept and how to correct this. Behind `sudo`, the column `By` names the person who has logged in.

## Zero-Loss Upgrades

A new version takes over while requests run, and none of them is lost. Install it over the old one and run:

```sh
jetgate restart
```

The [packages](install.md) handle this automatically. After `apt upgrade`, `dnf upgrade`, `pacman -Syu` or `apk upgrade`, the new version
takes over from every instance started from `/usr/bin/jetgate`, regardless of its configuration. If an instance cannot restart,
the previous version keeps running. The package identifies the process, explains why the restart failed and shows which command to run.
Instances in containers use their own copy of jetgate and remain unchanged.

The new process starts beside the old one and receives all of its open ports. From then on it answers all new connections. The old process
remains until its last client has received everything.

| Activity during the change | Result |
| --- | --- |
| Download or upload | The old process completes it. |
| Idle connection | It receives one more response and the instruction to connect again. |
| HTTP/3 | The new process forwards the packets that belong to the old one. |
| WebSocket | The connection remains open until one of the two sides closes it, or for as long as `finish-within` permits. |
| Returning client | TLS continues without another full handshake, because the new process has the keys. |
| Pages in the cache | The new process receives them, so the applications do not have to generate them again. [More](cache.md#upgrades-and-restarts) |

**A new version that does not work causes no outage.** If it does not start, the command states the reason, and the old process has answered
requests without interruption. If it fails within the first ten seconds, the old process takes over again automatically. `jetgate status`
reports this.

The new version has 60 seconds to start and take over. The ten seconds begin after that.

In a [test of one minute](numbers.md#zero-loss-upgrades-under-load) with 17 takeovers and 51 configuration reloads, jetgate answered
1,880,880 requests and lost none.

A process supervisor sees one process at all times. systemd is told which process to monitor from now on. If that process is killed while
the old one is still completing its connections, the old one ends immediately and systemd starts the service again. For every other
supervisor, the first process remains as a small placeholder that passes signals on and ends when the last server process has ended.

## Operation with systemd

jetgate sends `READY=1` to `NOTIFY_SOCKET` once it can accept requests. The socket can have a file name or an abstract name
starting with `@`. Both work even when the name contains bytes outside UTF-8.
If the other program does not read and the socket is full, jetgate waits two seconds for each message and then goes on without it.

The packages install both files of this page: the unit for systemd as `/usr/lib/systemd/system/jetgate.service` and the rules for
logrotate as `/etc/logrotate.d/jetgate`. Nothing has to be created. A unit of your own in `/etc/systemd/system` would replace the one from
the package, and updates of the package would no longer reach it. To change single settings, use `systemctl edit jetgate`.

If you have built jetgate from source, create the file `/etc/systemd/system/jetgate.service`:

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
StateDirectory=jetgate
LogsDirectory=jetgate
CapabilityBoundingSet=CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_SETGID CAP_SETUID CAP_NET_BIND_SERVICE CAP_IPC_LOCK CAP_SYS_RESOURCE
NoNewPrivileges=yes
ProtectSystem=full
PrivateDevices=yes
ProtectClock=yes
ProtectControlGroups=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
```

Start the service now and at every boot:

```sh
systemctl enable --now jetgate
```

- **Reload:** `systemctl reload jetgate` fails with a message if the configuration contains an error.
- **Monitoring:** with `WatchdogSec`, systemd starts the server again if one of its workers has not responded for half a minute.
- **Folders:** systemd creates `/var/lib/jetgate` and `/var/log/jetgate` if they do not exist.
- **Restrictions:** the lines from `CapabilityBoundingSet` on limit what an attacker could do with a fault in the server. It cannot change
  `/usr`, `/boot` or `/etc`, load kernel modules, change kernel settings, open devices or create programs with more permissions.
- **New versions:** use `jetgate restart`, because `systemctl restart` ends the old process first.

## Operation in a container

The `ghcr.io/blackshrub/jetgate` image supports `amd64` and `arm64`. Run the following command, then open `http://localhost`
to see the start page.

```sh
docker run --detach --name jetgate --publish 80:80 --publish 443:443 --publish 443:443/udp \
  --volume jetgate-state:/var/lib/jetgate ghcr.io/blackshrub/jetgate:1
```

Commands such as `docker exec jetgate jetgate reload` also work in a container with a read-only file system, because jetgate needs no file for
them.

### Sites from labels

A container receives its site through a label. This `compose.yaml` requires no configuration file:

```yaml
services:
  jetgate:
    image: ghcr.io/blackshrub/jetgate:1
    restart: unless-stopped
    ports:
      - "80:80"
      - "443:443"
      - "443:443/udp" # HTTP/3
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - state:/var/lib/jetgate
  shop:
    image: registry.example.com/shop:1.4
    restart: unless-stopped
    labels:
      jetgate.site: shop.example.com
volumes:
  state:
```

`docker compose up --detach` starts both, and jetgate orders the certificate. Each further container with this label receives its site when it
starts, without a reload.

| Label | Meaning | Without the label |
| --- | --- | --- |
| `jetgate.site` | The names of the site, separated by commas, also with a wildcard such as `*.example.com`. For a trial without a certificate: `http://shop.localhost` | The container has no site |
| `jetgate.port` | The port inside the container | The port that the image names, if there is only one |
| `jetgate.profile` | The application, for the [exceptions of the firewall](firewall.md#application-profiles) | All rules apply |

- **Several containers of one service** share the requests. A container with a health check receives requests when it is healthy. If
  none of them is healthy, all receive requests, so that visitors get the response of the application. The containers of a Docker Swarm
  service on this machine count as one service too. Keep the first name in `jetgate.site` the same across
  replicas. You can list the other names in any order.
- **New versions:** `docker compose up` stops the old container before the new one starts, and visitors receive the error 502 in between.
  Without this gap: `docker compose up --detach --no-recreate --scale shop=2`, then stop the old container.
- **A container that stops** keeps its site for 60 seconds. A new version that starts within this time takes it over. After that, the site is
  removed, and the log says so.
- **Docker does not answer:** the sites stay as they are, and jetgate asks again after 1 second and then at intervals of up to 30 seconds. They
  are also saved in a file, so they are there after a restart of jetgate before Docker has answered.
- **Spelling:** a label beginning with `jetgate.` that does not exist, or a profile with an unknown name, is reported in the log together with
  the names that exist. If the label reads `jetgate.siet`, for example, change it to `jetgate.site` for the site to appear.
  If `jetgate.profile` names an unknown profile, the site works without that profile.
- **Priority:** a name in your configuration files always comes before the same name in a label. If two services ask for one name, the older
  container keeps it. A label that contains an error affects only its own container, and `docker compose logs jetgate` shows the reason.
- **Networks:** jetgate and the application need a common network, as in every `compose.yaml` without `networks`.
  A container with `network_mode: host` is reached at 127.0.0.1 if jetgate runs on the machine itself or has the same setting.
- **Access to the socket:** anyone who can write to the Docker socket controls the entire machine, even if you mount the socket with
  `:ro`. jetgate reads only the container list, and with Podman the port of a container without `jetgate.port`. Threads that handle client
  connections cannot access the socket. For stronger isolation, put a proxy in front of the socket that allows only `GET /containers/json`
  and `GET /events`. Point jetgate at the proxy with `docker tcp://socket-proxy:2375`. With Podman, such a proxy also needs
  `GET /containers/ID/json`, or each container `jetgate.port`.
- **jetgate directly on the system** reads the labels as well. Write the line `docker` above the sites, or `docker /run/podman/podman.sock`
  for Podman.

### Containers as applications

With the line `docker`, a site can also name the container of its application. The container needs no label and no published port:

```nginx
docker

shop.example.com {
    app shop:3000
}
```

jetgate looks for a container with this name first, then for a service of Docker Compose, and last for a computer in the network. Requests
go to the new address as soon as jetgate learns of a replacement. This also works when a `map` selects the name for each request. A request already under way can finish at the old address. When
Docker renames a container, jetgate looks up the old name again. If nothing else has that name, a request for it gets `502 Bad Gateway`.
If two Compose projects have a service with the same name, write the full name of the container, as in `web-shop-1`.

A command started with `docker compose run` has its own container. For example, while `docker compose run shop migrate`
updates the database, requests for `shop:3000` still go only to the service. You can address the temporary container by its
own name.

### With a configuration file

For everything that a label cannot say, mount a folder with a configuration. The application of this example listens on port 3000 of its
container:

```yaml
services:
  jetgate:
    image: ghcr.io/blackshrub/jetgate:1
    restart: unless-stopped
    depends_on: [shop]
    ports:
      - "80:80"
      - "443:443"
      - "443:443/udp" # HTTP/3
    volumes:
      - ./jetgate:/etc/jetgate:ro
      - state:/var/lib/jetgate
  shop:
    image: registry.example.com/shop:1.4
    restart: unless-stopped
volumes:
  state:
```

The configuration is the file `jetgate/jetgate.conf` in the same folder. It names the application after its service:

```jetgate
log /dev/stdout

example.com {
  app shop:3000
}
```

`docker compose up --detach` starts both.

- **State:** the volume contains the certificates with their private keys and the key for sticky sessions. They stay when the container is
  replaced. Without a volume, every new container orders its certificates again, and certificate authorities limit the number of orders.
- **Reload:** `docker compose exec jetgate jetgate reload` applies a changed configuration. If it contains an error, nothing changes
  ([Fail-Safe Configuration](#fail-safe-configuration)). Mount the folder instead of the single file: many editors save a new file in its
  place, and the container would keep the old one.
- **Messages:** `docker compose logs jetgate` shows the messages of the server, and the line `log /dev/stdout` adds the requests.
- **Monitoring:** `docker compose ps` shows `healthy` while the server runs.
- **New versions:** `docker compose pull` and `docker compose up --detach` replace the container. The old one has five seconds for the
  remaining responses before the new one starts. [Zero-Loss Upgrades](#zero-loss-upgrades) require an installation on the system itself.
- **Permissions:** `--privileged` is not necessary. The threads that communicate with clients change to the user `jetgate`, which has the
  number 10001. If you mount files of a site, this user must be able to read them. Docker does not permit `io_uring` by default,
  and jetgate then uses `epoll`, as in all [published measurements](numbers.md).
- **Speed:** the network of Docker takes part of the speed. The table shows how many fewer requests per second jetgate answered than
  the same program directly on the system. For a server with heavy traffic, install the [package](install.md) or use `--network host`. jetgate then opens its ports on
  the host itself, and an application is reached at a port of the host instead of the name of its service.

  | 16 cores, two runs | `--publish` | `--network host` |
  | --- | --- | --- |
  | File of 1 KB, firewall on | 7% | 3% |
  | File of 1 KB, firewall off | 8 to 18% | 6 to 14% |
  | File of 64 KB, firewall off | 26 to 34% | 12 to 27% |

  The load came from other cores of the same machine, with version 1.0.0 and Docker 29.10.2. The row with the firewall on is from one run.
- **Your own image:** `COPY --from=ghcr.io/blackshrub/jetgate:1 /usr/bin/jetgate /usr/bin/` adds the program to it. jetgate can be the first
  process there as well.

## Log rotation

A program that rotates the log files must inform the server. The packages install the rules for logrotate. If you have built jetgate from
source, create the file `/etc/logrotate.d/jetgate`:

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

When `jetgate reopen` has finished, nothing is written to the old file any more, so `delaycompress` is not necessary.

### If a log cannot be opened

This happens, for example, when a folder has the name of the log, or when its own folder is missing. The sites continue to answer.

- **At the start:** jetgate starts without this log and states the reason. The number of lost lines is in the
  [metric](metrics.md) `jetgate_log_lines_lost_total`.
- **With `jetgate reload` and `jetgate reopen`:** a log that is already in use goes on in the old file. `jetgate reopen` then ends with an
  error. A reload that adds a log which cannot be opened is refused, like every other mistake.
- **After the repair:** type `jetgate reload`.

`jetgate check` reports such a log as an error.

If the server runs as `root`, the owner of a folder must not be able to lead a log to another place. jetgate follows a symbolic link in the
place of the log only if `root` or the user of the server has created it. A link to one of the folders above the log counts if it leads to
something that belongs to the user who created the link.

A log can be a named pipe. Start the program that reads it before jetgate. If it does not read fast enough, lines are lost, and requests do
not wait.

## Access log

A `log` line writes one line for each request to a file. It is valid above the sites, in a site and in a path. Without a format, the lines
have the combined format that Apache and nginx use as well, so existing evaluation programs continue to work.
In one entry, `{time}`, `{time.iso}` and `{time.unix}` all refer to the same moment, even when a field occurs twice.
Lines are written together, at least once a second, so `tail -f` can be up to one second late.

Use `log off` to disable the access log. On sites that serve static files, each worker can keep recently requested files
open for reuse. Even with logging off, it releases idle files after about a minute. This also works if you reload the
configuration and the worker receives no further requests. Downloads in progress can finish.

```jetgate
log-format json '\{"time":"{time.iso}","client":"{client}","host":"{host}","request":"{method} {path}","status":{status},"bytes":{sent.body},"seconds":{seconds}}'

shop.example.com {
  log /var/log/jetgate/shop.json json
  files /var/www/shop

  /health {
    log off
    respond 204
  }
}
```

A format that begins with `\{` is JSON, and every value is escaped accordingly. To write a JSON array or string, add
`escape=json` after the format. For example, `log-format row '["{header.x-title}",{status}]' escape=json` writes
`["The \"Plan\"",200]` when the title is `The "Plan"`. Use `escape=default` for ordinary text. Both settings carry over
from `log_format` in nginx. With `escape=none`, jetgate still escapes special characters to keep each request on one line.
`jetgate values` lists all values.

In a text log, a missing header appears as `-` and an empty header stays empty. This also holds for headers such as
`X_Label` when `underscores_in_headers on` allows them.

With `if` and a condition at the end, a request is logged only if it meets the condition. The condition is judged when the line is
written, so it can ask for values of the answer, such as `{status}`, `{seconds}` or `{cache}`. A value alone is enough: it must be
neither empty nor `0`. This example writes errors to a file of their own:

```jetgate
shop.example.com {
  log /var/log/jetgate/access.log
  log /var/log/jetgate/errors.log if {status} ~ ^[45]
  files /var/www/shop
}
```

jetgate evaluates an `if` block before the response is available. If the block uses one of these values outside an error page block,
`jetgate check` reports an error.

## Messages as JSON

Add `messages json` above the site definitions to write each server message as a single line of JSON.
Loki and Elasticsearch can read these messages without a custom pattern.

```json
{"time":"2026-12-28T04:35:24.530Z","level":"error","client":"203.0.113.9","site":"example.com","request":"GET /cart","text":"10.0.0.5:8080: nobody listens there. Start the application, or correct its address (GET example.com/cart)"}
```

- `time`, `level` and `text` are always present. The level is `info`, `warning` or `error`.
- `client`, `site` and `request` are present in a message about a request. The request has its method and its path, without the query.
- `copy` is present with the value `yes` in a message about [a copy of a request](copy.md). It concerns no visitor.
- `firewall` is present in a message of the firewall, with the value `refused` or `noticed`.

With and without this line, a line break or another control character in the address of a request appears as a code such as `\u000a`, so each
message stays on one line.

The access log has [formats of its own](#access-log).

## User and permissions

Ports below 1024 require root, or this command once for each version:

```sh
sudo setcap cap_net_bind_service=+ep /usr/bin/jetgate
```

If root starts jetgate, it gives up the permissions of root that a web server never needs, before it opens the first port. Neither the server
nor a program that it starts can get them back. It keeps eight of 41: ports below 1024, the change to another user, and access to files of
other users. This also applies without systemd and in a container.

On x86_64 and ARM64, the kernel then also refuses calls that a web server never needs: namespaces, mounts, another root folder, tracing of
other programs, kernel modules, BPF, kernel keys, sockets other than those for the network and for programs on this machine, and changes to
the clock, the host name or swap space. You do not have to switch anything on. Where the kernel or a container does not allow such a filter,
the server starts without it.

- **Programs that the server starts**, such as a [file inspector](firewall.md#custom-rule-limits), are under the same filter. A 32-bit
  program and one that creates containers or namespaces of its own do not work there.
- **If another user than root starts jetgate,** the filter needs a service that allows no new permissions: `NoNewPrivileges=yes` of systemd,
  or `--security-opt no-new-privileges` for a container. The permission of `setcap` then no longer counts. For ports below 1024, add
  `AmbientCapabilities=CAP_NET_BIND_SERVICE` to the service.
- **What it does not do:** it makes an attack harder, but it does not separate the threads from each other, because they share their memory.
  It covers calls only. A thread with the permissions of root can still change the host name through a file in `/proc`, and `io_uring` can
  still open other kinds of sockets. A user of its own for jetgate remains necessary to keep the server away from other programs.

The threads that open ports and log files and renew certificates keep these eight permissions. None of them communicates with clients. All
other threads have none of them and change to the user `jetgate` if it exists, otherwise to `www-data`, or to the user that you name:

```jetgate
user jetgate
```

`ps` shows two processes of a server that root has started. The first one is known to systemd, to `jetgate status` and to the `pid-file`.
It receives signals and commands, and starts the new version for `jetgate restart`. It has one thread and reads nothing that a client
sends. The second process serves the clients, so look there for the memory and the processor time. If one of them ends, the other ends too,
and systemd starts the service again. If another user than root starts jetgate, there is only one process.

The first process also keeps the permission to go beyond limits (`CAP_SYS_RESOURCE`). Without it, another program of root that has many open
files on their way to other programs could keep commands such as `jetgate reload` from the server. The command then says so.

This user should have no other purpose on the machine. jetgate reports at the start if the user has no access to a folder of a site.

When a worker runs a program such as a [file inspector](firewall.md#custom-rule-limits), the worker collects its result.
The main thread leaves that result for the worker even if the program ends first.

Sometimes other programs have the same user, for example the PHP scripts of a site as `www-data`. They cannot stop or pause jetgate, or reduce
the number of files that it may open. They can still change the pages in a [cache on disk](cache.md#cache-on-disk) and the priority of the
threads, so a separate user remains the better choice.

On Debian and Ubuntu, the first installation of the package adds the user to the group `www-data`, because only this group may open the
socket of PHP-FPM. jetgate can then also read files that are open to this group only, for example a configuration with the password of a
database. If your sites do not need this, type `gpasswd --delete jetgate www-data` and `jetgate restart`. No later update repeats it.
On Red Hat Enterprise Linux and Fedora, [one line for PHP-FPM](php.md#access-to-the-socket-of-php-fpm) gives this access.

This separation keeps clients away from files that are not intended for them. The threads share their memory, however. If no part of the
server may have root permissions, let systemd start it as the user `jetgate`. Type `systemctl edit jetgate` and add these lines:

```ini
[Service]
User=jetgate
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
```

Then stop the server, make this user the owner of what the server writes and of your private keys, and start it again. Clients cannot
connect between these commands. Replace `/etc/jetgate/keys` with the folder of your own certificates, or leave it out if jetgate orders all
of them:

```sh
systemctl stop jetgate
chown -R jetgate: /var/lib/jetgate /var/log/jetgate /etc/jetgate/keys
systemctl start jetgate
```

- **What works as before:** ports below 1024, also new ones after a reload, `jetgate restart`, log rotation, renewed certificates, and the
  commands of `jetgate` as root.
- **What needs one more step:** `jetgate back` writes files of the configuration, which this user may not change. Type
  `chown -R jetgate: /etc/jetgate` if you want to use it. An attacker who takes over the server can then change the configuration too.
- **Certificates of certbot:** their private keys can only be read by root. Let jetgate [order the certificates](certificates.md) itself.

## Memory limit

When all workers are idle, jetgate asks the allocator to release unused memory. This also works when several old
configurations finish their last requests together after a reload, or when an idle worker finishes a request
just before the cleanup ends.

jetgate checks how much memory is available: on the machine, and in its container or control group if that has a limit. No configuration is
required. If jetgate shares the machine with other programs, for example a database, set a limit of its own:

```jetgate
memory 2G
```

After a peak, jetgate returns memory that it no longer needs to the system, so the use falls again.

The limit includes the memory of the [caches](cache.md) and what the system keeps for the connections. It has to leave at least 64 MB for
visitors. jetgate compares what is still available with what it uses without the caches:

| Available memory | Measure |
| --- | --- |
| Less than half of it | A response ends if its client has accepted less than 1 KB per second for 5 seconds, or for 2 seconds if its connection has more than 8 requests in progress. New responses are not compressed. They are buffered on disk if [`temporary-files`](applications.md#slow-clients) is set, and otherwise the application waits for the client. |
| Less than a quarter of it | The same applies after 2 seconds, or after half a second if the connection has more than 8 requests in progress. Such a connection receives the status 503 for further requests, and jetgate closes new connections. All other clients that are already connected are still served. |

Both measures end as soon as enough memory is available again. The log reports the beginning and the end. If ordinary visitors need more
memory than this, increase the limit or the memory of the machine. If a few addresses cause the shortage, limit how many requests each of
them can have in progress, for example with [`limit 50 connections per client`](access.md#rate-limits).

Regardless of the available memory, the responses of one connection wait in memory only for as many bytes as the client has accepted before,
and at least 256 KB.

With HTTP/2 and HTTP/3, a client can send many requests at once over one connection. jetgate expects that each of them needs up to 128 KB while
an application answers it, most of it in the buffers of the system. A connection can always have 8 requests in progress. Further requests of
the same connection wait if all requests in progress together could need more than half of the available memory, unless the client has
accepted as many bytes before. As soon as the first measure of the table applies, a new client starts with a single request at a time. If there
is still no memory after 5 seconds, the next request begins anyway, and then one more every 5 seconds. If a client accepts nothing and its
response ends for this reason, its waiting requests end as well.

## Backup and move to another machine

| Folder | Content |
| --- | --- |
| `/etc/jetgate` | The configuration, and the files with passwords and keys that you keep there |
| `/var/lib/jetgate` | The certificates with their private keys, the key for [sticky sessions](applications.md#sticky-sessions), and the servers that are paused |

Save both folders, and store the backup in a safe place, because it contains private keys. The subfolder `cache` is not required. The files
of the sites and the applications need a backup of their own.

To move to another machine, [install jetgate](install.md) there and copy both folders as `root`:

```sh
systemctl stop jetgate
rsync -a old.example.com:/etc/jetgate/ /etc/jetgate/
rsync -a --exclude /cache old.example.com:/var/lib/jetgate/ /var/lib/jetgate/
jetgate check /etc/jetgate && systemctl start jetgate
```

The new machine then has valid certificates before the first visitor arrives. Change the DNS entries afterwards.

## Removing the package

Your sites in `/etc/jetgate/sites`, the certificates in `/var/lib/jetgate`, the logs in `/var/log/jetgate` and the user `jetgate` remain
when the package is removed. On Debian and Ubuntu, `apt purge jetgate` also deletes the certificates, the logs and what
[`jetgate switch`](switching.md#change-over) has saved in `/var/lib/jetgate-switch`.

## Stopping the server

`jetgate stop` accepts no further connections and allows five seconds for the remaining responses. `jetgate quit` allows as much time as
they need, or as much as this line permits:

```jetgate
finish-within 1h
```

The line also applies to the old process after `jetgate restart`.

If a certificate is being ordered through [DNS](certificates.md#certificates-through-dns) at that moment, jetgate waits up to 10 seconds more
to remove its records there.

## Signals

| Signal | Equivalent command |
| --- | --- |
| `HUP` | `jetgate reload` |
| `USR1` | `jetgate reopen` |
| `USR2` | `jetgate restart` |
| `QUIT` | `jetgate quit` |
| `TERM`, `INT` | `jetgate stop`. A second signal ends the server immediately. |

## Environment variables

| Variable | Effect |
| --- | --- |
| `JETGATE_STATE=/another/folder` | Keeps certificates, the history and other data of the server there and not in `/var/lib/jetgate`. |
| `JETGATE_WITHOUT_IO_URING=1` | Uses epoll and not io_uring for the connections. jetgate also does so by itself where io_uring is not available, as in most containers. |
| `SSL_CERT_FILE=/etc/ssl/own-root.pem` | Trusts the certificate authorities in this file, for example [the one of your own network](certificates.md#certificate-authorities). |
| `NO_COLOR=1` | Any nonempty value turns off colours in the guided commands. An empty value leaves colours on if the terminal supports them. |

With systemd, `systemctl edit jetgate` and the lines `[Service]` and `Environment=JETGATE_WITHOUT_IO_URING=1` set a variable.

## Manual page and shell completion

`man jetgate` describes all commands, options, signals and files. In bash, zsh and fish, the Tab key completes commands, options and file
names, including configuration files for `jetgate try` and `jetgate switch`. The packages contain both the manual and the completion scripts.
If you have built jetgate from source, run these commands as root, with the line of your shell:

```sh
install -D -m 644 packaging/files/jetgate.8 /usr/local/share/man/man8/jetgate.8
jetgate completion bash > /etc/bash_completion.d/jetgate
jetgate completion zsh > /usr/local/share/zsh/site-functions/_jetgate
jetgate completion fish > /etc/fish/completions/jetgate.fish
```

For example, type `jetgate -t --j` and press Tab to complete `--json`. The options after `-t` and `-T` come from `check`.
After `-h` or `--help`, Tab offers the command names.

The completion is available in every new shell. bash needs the package `bash-completion` for it.

## Directive reference

These lines are valid above the sites.

| Line | Description | Default |
| --- | --- | --- |
| `workers 4` | Sets the number of cores to use. The highest number is 1,024. | all of them, or as many as the container or service may use (`--cpus`, `CPUQuota=`) |
| `memory 2G` | Limits the [memory](#memory-limit) of the server, including its caches. | as much as the machine or the container provides |
| `user www-data` | Sets the user of the server after its ports are open, if root has started it. | the first of `jetgate`, `www-data` and `nobody` that exists |
| `messages json` | Writes each message as [a JSON object](#messages-as-json). | `messages text` |
| `pid-file /run/jetgate.pid` | Sets the file in which scripts find the process ID. | none |
| `finish-within 1h` | Limits the time for the last responses. | as long as they need |

## Migrating from nginx

- **Signals:** they are the same as in nginx, so existing scripts continue to work. After `USR2`, nginx needs two more signals to end the
  old process, and jetgate needs none.
- **Container images:** in an image that starts nginx, install jetgate as `/usr/sbin/nginx`. Under the name nginx, angie or openresty it
  moves to the background as soon as it is ready, as the start scripts in such an image expect. It remains in the foreground with
  `daemon off;` in the configuration or after `-g`, as the first process of a container, and in a systemd service with `Type=notify`.
- **Messages:** in the background, jetgate writes its messages to the first file that `error_log` names outside any block.
  Write `daemon` at most once in the file and end both settings with a semicolon. Neither takes a block.
  `jetgate check` points out a misspelled level in `error_log`. For example, change `notcie` to `notice`.
  jetgate uses the destination and keeps its own choice of messages and format even when the line names a level or format.
  It skips `stderr`, `syslog:` and `memory:` when looking for a file. A path given with `-g` at startup comes first.
  Both `jetgate reload` and `jetgate restart` keep those arguments. To change that path, use `jetgate quit`, then run
  the original start command with the new path.
  `jetgate reopen` opens the file again. Without a file, messages go to the standard error of the command that started the server.
  When the configuration sets the path, edit `error_log` and run `jetgate reload`. Remove the line and reload to return
  to the original file or terminal.
  If a script captured the output through a pipe
  that has since closed, messages stay in the current log. Even after a restart, `jetgate reopen` opens that file again
  after rotation. Name another file in `error_log` to move them.

  When upgrading from a version that passes on only the open file, keep `error_log` in place for the first `jetgate restart`.
  The new server needs the name to reopen the file after rotation. If you removed the line during the upgrade, put it back
  and run `jetgate reload`.
