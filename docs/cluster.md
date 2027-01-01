# Act-as-One Cluster

Use a cluster to enforce a single rate limit across several jetgate servers. Each server counts requests handled by the whole group.
Purge a page on one server and the others remove it from their caches too. One configuration line connects the servers.

```jetgate
cluster 10.0.0.1 10.0.0.2 10.0.0.3 { key /etc/jetgate/cluster.key }
```

Servers communicate directly, without a database, message queue or central server. Each server keeps working if the others fail.

## Setup

1. Create a key on one server:

   ```sh
   umask 077
   jetgate cluster-key > /etc/jetgate/cluster.key
   ```

2. Copy this file to all other servers, for example with `scp -p`.
3. Add the same `cluster` line to every server's configuration. List all server addresses, including the server's own address. Each
  server identifies its own address automatically.
4. Open UDP port 7443 between the servers, and only between them.
5. Check and apply the configuration on each server with `jetgate check` and `jetgate reload`.

After ten seconds without a message from another server, jetgate logs the missing server's name and address. The
`jetgate_cluster_member_up` metric reports the same condition to a [monitoring system](metrics.md).

## What the servers share

| Function | Effect in a cluster |
| --- | --- |
| [Rate limits](access.md#rate-limits) | The requests of a client count together, whichever server receives them. |
| [Brute-force protection](access.md#brute-force-protection) | Failed logins count together. A client that is blocked on one server is blocked on all. |
| [Sticky sessions](applications.md#sticky-sessions) | A client stays on its application server, whichever server receives the request. |
| [Cache purges](cache.md#cache-purge) | A purge applies to all servers: with `jetgate purge`, with the method `PURGE` and with `purge`. |
| [Certificate orders](certificates.md) | The certificate authority can request the proof from any server, for example if a name leads to all of them. |

Each server manages the remaining data independently.

| Function | What applies |
| --- | --- |
| Stored pages | Each server has a cache of its own. |
| Connection limits | Each server counts its own connections. |
| Health of applications, `jetgate pause` | Each server checks its applications itself. Run `jetgate pause` on every server. |
| Configuration | Distribute the files with the tool that you already use, for example Ansible, Git or `rsync`. |
| Certificates | Each server orders its own. Let's Encrypt issues at most five certificates per week for the same names. For more servers, distribute one certificate with `certificate`. |
| Sessions of [One-Line Sign-On](access.md#one-line-sign-on) | The session is stored in the browser. Use the same `key file` on every server. A sign-out applies to all servers. |

jetgate matches rate limits across servers by rate and by the value used to count requests, for example `20/s per client`. If several
rules use the same rate and value, jetgate matches them in configuration order. To match a rule regardless of its position, give it a
name with `as`.

```jetgate
example.com {
  app 127.0.0.1:3000
  limit 20/s per client burst 40 as pages
}
```

## Accuracy

Each server shares its counts ten times per second. Between updates, it uses the most recent counts available. A client sending
simultaneous requests to all servers can therefore exceed a limit slightly. In a measurement with three servers and 300 requests
within one second, 70 to 78 requests were admitted, compared with 70 on a single server.

A purge reaches the other servers with the next message, within about a tenth of a second.

## Failures

- **A server fails:** the others continue without waiting for it.
- **A server was unreachable or has been restarted:** when communication resumes, the returning server requests the other servers'
  counts. Within about a second, it also blocks clients
  that the others blocked during the interruption. If counts differ, the higher count applies. For more than 16,000 clients, the
  server receives the highest counts.
- **A message is lost:** jetgate repeats a purge until every server acknowledges it or 62 seconds have elapsed. The servers number their
  purges. A purge that arrives before the first count from the sender still counts as received. A server that still lacks a purge
  after 62 seconds clears its caches and logs a warning. The sender names that server
  in its log, and `jetgate_cluster_purges_lost_total` counts the messages of the purge, up to three for one. The usual cause is a network
  that drops large packets, for example a tunnel. UDP packets of up to 1248 bytes must get through between the servers.
- **A server was unreachable for more than one minute:** the server may have missed a purge. When it reconnects, both sides clear
  their caches to avoid serving a purged page. This also
  applies when a new server joins the cluster.
- **A server is stopped or updated:** it notifies the other servers, which keep their caches when it returns. A server stopped for
  more than one minute starts with an empty
  cache because it may have missed a purge.
- **Many purges at once:** up to 10,000 messages can wait for confirmation. Purges share this queue with other messages.
  When the queue fills up, `jetgate_cluster_purges_lost_total` counts only the purge messages that have to make room.
  Servers that miss a purge clear their caches. For a large number of pages, use one purge with an asterisk at the end.

After a restart, a server does not repeat purges that were still awaiting confirmation when it stopped. The servers that lack one of them
clear their caches.

Servers with version 1.0.0 and with later versions work together, so you can update them one after the other. Version 1.0.0 does not notice
that it lacks a purge.

## Security

- **Encryption:** every message is encrypted and authenticated with AES-256-GCM. The keys are derived from the key file. A sender without
  this file can neither read nor create a message.
- **Replay:** each message is accepted once. A recorded message has no effect.
- **Addresses:** messages from addresses that are not listed in the line `cluster` are discarded before they are decrypted, and
  `jetgate_cluster_messages_refused_total` counts them. An address translation (NAT) between the servers must not change the address of the
  sender.
- **A server that is taken over:** all servers have the same key and trust each other. Whoever controls one of them can speak for every
  server of the cluster. They can block any client on all servers, empty all caches, and have every server show a false proof to a
  certificate authority. With such a proof they can get a certificate for every name that leads to one of the servers, also for names that
  the server under their control does not serve. They also know the key for the cookies of sticky sessions. No message of the cluster reads
  files, private keys or stored pages of another server, or changes its configuration. Connect only servers that you protect equally well.
  When a server hands on a proof, the other servers write its address to their logs, at most once a minute. After a break-in, remove the
  server from the line `cluster`, replace the key on all others, and look for unknown certificates for your names, for example at crt.sh.
- **Key file:** it contains at least 32 characters and must not be readable by all users of the system. Otherwise, jetgate rejects the
  configuration and states the reason.
- **Clocks:** the clocks of the servers may differ by at most 30 seconds. Messages with a larger difference are refused, and
  `jetgate_cluster_messages_refused_total` counts them. Use a time service such as chrony or systemd-timesyncd. If the clock of one server
  is ahead, its messages from this span of time can count twice after another server restarts, provided that somebody has recorded them.

To replace the key, copy the new file to all servers and reload them. Until the last one is reloaded, servers with different keys do not
exchange messages. Changing the key also reassigns clients with [sticky sessions](applications.md#sticky-sessions) to application servers.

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
