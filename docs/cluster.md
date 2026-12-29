# Act-as-One Cluster

Several jetgate servers act as one. A rate limit counts the requests of all servers together, and a page that is purged on one server is
removed from the caches of all others. One line is sufficient:

```jetgate
cluster 10.0.0.1 10.0.0.2 10.0.0.3 { key /etc/jetgate/cluster.key }
```

The servers communicate directly with each other. No database, no message queue and no main server is required, and every server continues
to work if the others fail.

## Setup

1. Create a key on one server:

   ```sh
   umask 077
   jetgate cluster-key > /etc/jetgate/cluster.key
   ```

2. Copy this file to all other servers, for example with `scp -p`.
3. Add the line `cluster` with the addresses of all servers to the configuration of each server. The line is the same everywhere, and each
   server recognizes its own address.
4. Open UDP port 7443 between the servers, and only between them.
5. Check and apply the configuration on each server with `jetgate check` and `jetgate reload`.

If a server does not hear one of the others for ten seconds, its log names this server and its address. `jetgate_cluster_member_up` reports
the same to a [monitoring system](metrics.md).

## What the servers share

| Function | Effect in a cluster |
| --- | --- |
| [Rate limits](access.md#rate-limits) | The requests of a client count together, whichever server receives them. |
| [Brute-force protection](access.md#brute-force-protection) | Failed logins count together. A client that is blocked on one server is blocked on all. |
| [Sticky sessions](applications.md#sticky-sessions) | A client stays on its application server, whichever server receives the request. |
| [Cache purges](cache.md#cache-purge) | A purge applies to all servers: with `jetgate purge`, with the method `PURGE` and with `purge`. |
| [Certificate orders](certificates.md) | The certificate authority can request the proof from any server, for example if a name leads to all of them. |

Everything else belongs to each server:

| Function | What applies |
| --- | --- |
| Stored pages | Each server has a cache of its own. |
| Connection limits | Each server counts its own connections. |
| Health of applications, `jetgate pause` | Each server checks its applications itself. Run `jetgate pause` on every server. |
| Configuration | Distribute the files with the tool that you already use, for example Ansible, Git or `rsync`. |
| Certificates | Each server orders its own. Let's Encrypt issues at most five certificates per week for the same names. For more servers, distribute one certificate with `certificate`. |
| Sessions of [One-Line Sign-On](access.md#one-line-sign-on) | The session is stored in the browser. Use the same `key file` on every server. |

Limits of different servers belong together if they have the same rate and count by the same value, for example `20/s per client`. If a
configuration contains several such lines, their order determines which ones belong together. A name behind `as` makes this independent of
the order:

```jetgate
example.com {
  app 127.0.0.1:3000
  limit 20/s per client burst 40 as pages
}
```

## Accuracy

Each server informs the others ten times per second. Between two messages, a server decides with the figures that it has. A client that sends
its requests to all servers at the same time can therefore exceed a limit slightly. In a measurement with three servers and 300 requests
within one second, 70 to 78 requests were admitted, compared with 70 on a single server.

A purge reaches the other servers with the next message, within about a tenth of a second.

## Failures

- **A server fails:** the others continue without waiting for it.
- **A server was unreachable or has been restarted:** as soon as it hears the others again, it asks them for their counts. A client that has
  been blocked in the meantime is blocked on this server as well, about one second after its return. If the servers have counted separately,
  the higher count applies. If there are more than 16,000 clients, it receives the highest counts.
- **A message is lost:** a purge is repeated until every server has confirmed it, for 62 seconds.
- **A server was unreachable for more than one minute:** it may have missed a purge. As soon as it is heard again, the caches on both sides
  are emptied, so that no client receives a page that has been purged. This also applies to a server that joins later.
- **A server is stopped or updated:** it informs the others. They empty nothing when it returns. A server that was stopped for more than one
  minute begins with an empty cache, because it may have missed a purge.
- **Many purges at once:** up to 10,000 purges wait for their confirmation. If there are more, the oldest ones are omitted, and
  `jetgate_cluster_purges_lost_total` counts them. For a large number of pages, use one purge with an asterisk at the end.

Purges that are not confirmed when a server ends are not repeated after its next start.

## Security

- **Encryption:** every message is encrypted and authenticated with AES-256-GCM. The keys are derived from the key file. A sender without
  this file can neither read nor create a message.
- **Replay:** each message is accepted once. A recorded message has no effect.
- **Addresses:** messages from addresses that are not listed in the line `cluster` are discarded.
- **Key file:** it contains at least 32 characters and must not be readable by all users of the system. Otherwise, jetgate rejects the
  configuration and states the reason.
- **Clocks:** the clocks of the servers may differ by at most 30 seconds. Messages with a larger difference are refused, and
  `jetgate_cluster_messages_refused_total` counts them. Use a time service such as chrony or systemd-timesyncd.

To replace the key, copy the new file to all servers and reload them. Until the last one is reloaded, servers with different keys do not
exchange messages. Replacing the key also assigns the clients of [sticky sessions](applications.md#sticky-sessions) again.

## Directive reference

| Directive | Description | Default |
| --- | --- | --- |
| `cluster 10.0.0.1 10.0.0.2` | The addresses of all servers, including this one. 2 to 64 servers, all with IPv4 or all with IPv6. | no cluster |
| `key /etc/jetgate/cluster.key` | The file with the common key. | required |
| `port 7443` | The UDP port of the servers. | `7443` |

jetgate finds its own address among the addresses of the machine. If several servers of a cluster run on one machine, or if
`net.ipv4.ip_nonlocal_bind` is set, `listen` with the address of the server determines which one it is.

## Migrating from nginx

jetgate reads `zone_sync` of the commercial edition of nginx. The servers named with `zone_sync_server` become the line `cluster`, with the
same addresses and the same port. Three steps remain:

1. Create the key and copy it to all servers, as described under [Setup](#setup). jetgate expects it in `/etc/jetgate/cluster.key`.
2. Open the port for UDP between the servers. nginx uses TCP.
3. Migrate all servers of the cluster. Servers with nginx and servers with jetgate do not exchange messages.

| nginx | jetgate |
| --- | --- |
| `zone_sync_server 10.0.0.2:12345` | A server of the line `cluster`. A host name is reported as a mistake: write one line with an address for each server. |
| `limit_req_zone … sync` | Every rate limit applies to the whole cluster. A zone without `sync` is reported as a mistake, because it would count differently. |
| `sticky learn … sync` | Sticky sessions apply to the whole cluster. |
| `zone_sync_ssl`, `zone_sync_ssl_…` | Not required: every message is encrypted and authenticated with the key. |
| `zone_sync_buffers`, `zone_sync_interval`, `zone_sync_timeout` and others | Not required. |
| `keyval_zone … sync` | Not available. |
