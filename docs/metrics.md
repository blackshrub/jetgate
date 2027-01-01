# Prometheus metrics

Add one line to let Prometheus read traffic and response times for each site, application server health,
cache use, firewall activity and certificate status. Only metrics with data appear in the response.

```jetgate
status.example.com {
  /metrics {
    metrics
  }
}
```

[Prometheus](https://prometheus.io) reads this endpoint at regular intervals. jetgate includes every site and application automatically,
so you can skip declaring zones.

## Access

The metrics include the names of all sites and applications. By default, only local clients can read them.
The following example also grants access to a network.

```jetgate
status.example.com {
  /metrics {
    metrics
    allow 10.0.0.0/8
  }
}
```

- Every other client receives status 403, with the line that would admit it.
- You can also grant access with [a login](access.md), a signed link or a client certificate. Each works like `allow`.
- If a proxy sits in front of jetgate, use [`trust`](behind.md) to identify the original client address.
  Without `trust`, jetgate treats forwarded requests as remote.
- A load balancer that forwards entire connections makes all clients appear local. Enable the [PROXY protocol](behind.md) on the
  load balancer or specify which addresses to allow.

## Configuration of Prometheus

```text
scrape_configs:
  - job_name: jetgate
    static_configs:
      - targets: ["status.example.com:443"]
    scheme: https
```

Use the name of the site as the target. With `rules owasp`, the firewall reports requests that address the server by its IP address. If
this cannot be avoided, write `rules off` in the block with the metrics.

## Recommended alerts

```text
groups:
  - name: jetgate
    rules:
      - alert: TooManyErrors
        expr: >
          sum by (site) (rate(jetgate_requests_total{code=~"5.."}[5m]))
          / sum by (site) (rate(jetgate_requests_total[5m])) > 0.05
        for: 5m
      - alert: ApplicationIsSlow
        expr: >
          histogram_quantile(0.95, sum by (application, le)
          (rate(jetgate_application_answer_seconds_bucket[5m]))) > 3
        for: 10m
      - alert: ApplicationFails
        expr: sum by (application) (increase(jetgate_application_failures_total[5m])) > 10
      - alert: CertificateEnds
        expr: jetgate_certificate_expiry_timestamp_seconds - time() < 7 * 86400
      - alert: CertificateTrouble
        expr: jetgate_certificate_trouble == 1
        for: 1h
      - alert: ConfigurationRefused
        expr: jetgate_configuration_accepted == 0
      - alert: RulesNotUpdated
        expr: jetgate_rules_trouble == 1
        for: 3d
      - alert: FaultOfJetgate
        expr: increase(jetgate_faults_total[1h]) > 0
      - alert: ClusterMemberSilent
        expr: jetgate_cluster_member_up == 0
        for: 1m
```

For programs that use the `alerts` crate, a Telegram message can list up to five commands. Only whole commands that fit in the
[message limit](https://core.telegram.org/bots/api#sendmessage) are included. The library shortens descriptions after 300 characters.
A command may be longer. If it does not fit, a shorter one can still follow. For email, the library encodes the body in base64
when a line would exceed the [SMTP limit](https://www.rfc-editor.org/rfc/rfc5321.html#section-4.5.3.1.6).

The library sends at most ten messages to each address in ten minutes. If the clock goes back, the next message in the queue can
leave as soon as the limit allows. A failed delivery still has to wait for its retry.

## Reference

`jetgate_requests_total` counts event streams. The request duration histogram excludes application responses with the media type
`text/event-stream`, including `text/event-stream; charset=utf-8`. It includes responses with other types such as `text/event-stream-log`.

| Name | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `jetgate_info` | gauge | `version` | Version of the server. |
| `jetgate_workers` | gauge | | Worker threads that serve requests. |
| `jetgate_configuration_accepted` | gauge | | 1 if the configuration that was read last is in use, 0 if it contained a mistake and the previous one remains in use. |
| `jetgate_configuration_timestamp_seconds` | gauge | | Time at which the current configuration took effect, in seconds since 1970. |
| `jetgate_faults_total` | counter | | Faults of jetgate itself since this server process started. Each one ended only the request, connection or job that met it, is described in the log, and is worth a report. |
| `jetgate_log_lines_lost_total` | counter | | Log lines that could not be written, for example because the disk was full. |
| `jetgate_connections` | gauge | | Open client connections. |
| `jetgate_connections_total` | counter | | Client connections accepted. |
| `jetgate_tls_handshakes_total` | counter | `version`, `resumed` | Completed TLS handshakes, by version. A resumed handshake is that of a returning client. |
| `jetgate_tls_handshake_failures_total` | counter | | TLS handshakes over TCP that were not completed, including those that the client abandoned. |
| `jetgate_requests_total` | counter | `site`, `protocol`, `code` | Answered requests. |
| `jetgate_requests_in_progress` | gauge | `site` | Requests that are being answered. |
| `jetgate_request_duration_seconds` | histogram | `site` | Time from the header of a request to the end of its response, without WebSocket connections and event streams. |
| `jetgate_received_bytes_total` | counter | `site` | Bytes received with answered requests, without encryption. |
| `jetgate_sent_bytes_total` | counter | `site` | Bytes sent in responses, without encryption. |
| `jetgate_cache_requests_total` | counter | `site`, `cache`, `result` | Requests for which a cache was consulted, by result. |
| `jetgate_cache_bytes` | gauge | `cache` | Memory used by the responses in a cache. |
| `jetgate_cache_limit_bytes` | gauge | `cache` | Memory that a cache may use. |
| `jetgate_cache_pages` | gauge | `cache` | Responses in a cache. |
| `jetgate_cache_disk_bytes` | gauge | `cache` | Bytes that a cache takes on the disk. |
| `jetgate_cache_disk_pages` | gauge | `cache` | Responses that a cache has on the disk. |
| `jetgate_cache_disk_hits_total` | counter | `cache` | Responses that came back from the disk. |
| `jetgate_firewall_requests_total` | counter | `site`, `verdict` | Requests inspected by the firewall, by verdict. |
| `jetgate_firewall_messages_total` | counter | `site`, `verdict` | WebSocket messages inspected by the firewall, by verdict. |
| `jetgate_rules_info` | gauge | `set`, `version`, `state` | Versions of the rules of the firewall: the one in use and, during a trial, the new one. |
| `jetgate_rules_trial_refusals` | gauge | `set` | Requests that only the rules on trial would have refused, since the trial began. |
| `jetgate_rules_asked_timestamp_seconds` | gauge | `set` | Time of the last query for newer rules, in seconds since 1970. |
| `jetgate_rules_trouble` | gauge | `set` | 1 if the last query for newer rules failed. The log states the reason. |
| `jetgate_cluster_member_up` | gauge | `member` | 1 if another server of the cluster was heard within the last 5 seconds, otherwise 0. |
| `jetgate_cluster_messages_refused_total` | counter | | Messages that were not accepted, because the sender has another key, another time or no place in the cluster. |
| `jetgate_cluster_purges_lost_total` | counter | | Messages about purges that did not reach every server of the cluster, because more than 10,000 were waiting or a server that is there did not confirm them. One purge has up to three. |
| `jetgate_stream_connections` | gauge | `site` | Open connections of tcp:// and tls:// services, and sessions of udp:// services. |
| `jetgate_stream_connections_total` | counter | `site`, `end` | Closed connections and sessions of these services, by the way they ended. |
| `jetgate_stream_received_bytes_total` | counter | `site` | Bytes forwarded from clients to the applications of tcp://, tls:// and udp:// services. |
| `jetgate_stream_sent_bytes_total` | counter | `site` | Bytes forwarded from the applications of tcp://, tls:// and udp:// services to clients. |
| `jetgate_application_requests_total` | counter | `application`, `member`, `code` | Responses of the application servers, by status. |
| `jetgate_application_failures_total` | counter | `application`, `member`, `reason` | Requests that an application server did not answer properly, by reason. |
| `jetgate_application_copy_requests_total` | counter | `application`, `member`, `code` | Responses of the application servers to copies of requests, by status. |
| `jetgate_application_copy_failures_total` | counter | `application`, `member`, `reason` | Copies of requests that an application server did not answer properly, by reason. |
| `jetgate_application_answer_seconds` | histogram | `application`, `member` | Time from the delivery of a request to an application server until the header of its response. |
| `jetgate_application_copy_answer_seconds` | histogram | `application`, `member` | Time from the delivery of a copy to an application server until the header of its response. |
| `jetgate_application_busy` | gauge | `application`, `member` | Requests in progress on an application server, and connections forwarded to it. |
| `jetgate_application_idle_connections` | gauge | `application`, `member` | Open connections to an application server that are waiting for a request. |
| `jetgate_application_up` | gauge | `application`, `member` | 0 while an application server receives no requests because it has failed, otherwise 1. |
| `jetgate_application_paused` | gauge | `application`, `member` | 1 for an application server that was paused with: jetgate pause |
| `jetgate_certificate_expiry_timestamp_seconds` | gauge | `name` | Time at which a certificate expires, in seconds since 1970. |
| `jetgate_certificate_trouble` | gauge | `name` | 1 if there is a problem with a certificate. This command names it: jetgate certificates |
| `process_cpu_seconds_total` | counter | | Processor time used. |
| `process_resident_memory_bytes` | gauge | | Memory in use. |
| `process_virtual_memory_bytes` | gauge | | Reserved address space, most of it not in use. |
| `process_open_fds` | gauge | | Open files and connections. |
| `process_max_fds` | gauge | | Maximum number of open files and connections. |
| `process_threads` | gauge | | Threads of the server. |
| `process_start_time_seconds` | gauge | | Time at which the server started, in seconds since 1970. |

After a fault, a background job such as the renewal of certificates begins again by itself: after 1 second, then after twice as long each
time, up to one hour.

### Labels

- **`site`:** the first name that the configuration gives the site, or `_` for a site without a name. For a [TCP, TLS](tcp.md) or
  [UDP](udp.md) service it is the first address as written, for example `tcp://:3306`.
- **`code`:** the status that the client received. Two values are not sent to a client: 444 is a request that was dropped without a
  response, and 499 is a request whose client disconnected before the response.
- **`application`, `member`:** the name of the group, or the address after `app` or `php`, and the address of the server that received the
  request.
- **`result`:** the work of the cache. With `hit`, `stale`, `updating` and `revalidated`, the application did not have to produce the
  response again. With `miss`, `expired` and `bypass`, it did.
- **`verdict`:** `passed`, `noticed` if a rule has written to the log, or `refused`.
- **`set`:** `engine` for the rules of the engine of jetgate, `owasp` for the OWASP rules. Only the sets that a site uses are listed.
- **`state`:** `used` for the rules that decide, `trial` for [new ones that are being tested](firewall.md#self-updating-protection).

The label `end` states how the connection of a TCP or TLS service ended, or the session of a UDP service. The access log uses the same
words. Bytes are counted while the connection is open:

| End | Meaning |
| --- | --- |
| `visitor` | The client closed the connection first. |
| `application` | The application closed the connection first. |
| `visitor-lost` | The connection to the client broke. |
| `application-lost` | The connection to the application broke. |
| `idle` | No data was transferred during the time that `idle` permits, 1 hour by default. |
| `unreachable` | No server of the application accepted the connection. |
| `denied` | `allow` and `deny` do not permit this client. |
| `handshake` | The TLS handshake with the client failed, for example because the client does not trust the certificate. |

The label `reason` states why an application server did not answer properly:

| Reason | Meaning |
| --- | --- |
| `unreachable` | Nothing accepts connections at the address, or the connection took too long. |
| `timeout` | No response within `timeout answer`. |
| `closed` | The connection was closed without a response. |
| `invalid` | The response does not conform to HTTP or FastCGI. |
| `status` | The response had a status for which `retry` asks the next server. |
| `cut` | The response ended early, so the client may have received only a part of it. |

The error log contains a line for each of these cases, with the address of the server and the correction. Counters are retained when the
[configuration changes](running.md). They start at 0 when a new process takes over.

## Short form

For monitoring tools that expect nginx's `stub_status` format, use `metrics short` to return the same seven values.

```text
Active connections: 291
server accepts handled requests
 16630948 16630948 31070465
Reading: 0 Writing: 4 Waiting: 287
```

`Writing` counts each connection with at least one request in progress. If one HTTP/2 or HTTP/3 connection carries three requests at once,
it adds one to `Writing` and three to `jetgate_requests_in_progress`. The request for the metrics also counts.

`Waiting` counts the remaining open connections. `Reading` is always 0 because a connection still waiting for its first complete request
header counts as waiting.

## Directives

| Line | Effect |
| --- | --- |
| `metrics` | Responds with all metrics in the format of Prometheus. |
| `metrics short` | Responds with the seven values of `stub_status`. |

## Coming from nginx

jetgate reads `stub_status`, and `prometheus` and `api` of Angie. As in nginx, every client can read the values there unless `allow` and
`deny` restrict the access, and `jetgate check` reports this.

The metrics have the names on this page, so dashboards and alerts that use the `angie_...` names have to be adapted. `api` responds with
the same text as `metrics` and not with JSON, so the Angie Console Light cannot be used.
