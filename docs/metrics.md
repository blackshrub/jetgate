# Numbers for Prometheus

One line shows how your server is doing: how many visitors come and what they get, how fast your applications answer and why they fail,
what the cache saves, what the firewall stops, and when each certificate ends.

```jetgate
status.example.com {
  /metrics {
    metrics
  }
}
```

[Prometheus](https://prometheus.io) reads this address every few seconds and keeps what it finds. Grafana draws it, and an alert wakes you
when something is wrong. Everything counts by itself, for every site and every application: there are no zones to declare.

## Who may read them

Only this machine, until you say who else. The numbers name all your sites and applications, so they are not for everybody:

```jetgate
status.example.com {
  /metrics {
    metrics
    allow 10.0.0.0/8
  }
}
```

- Everybody else gets 403, with the line that would let them in.
- [A login](access.md), a signed link or a certificate of the visitor does the same as `allow`.
- With another server in front, tell jetgate with [`trust`](behind.md) who really asks. A request that somebody has passed on without that
  does not count as one from this machine.
- A server in front that passes on whole connections, without a word about the visitor, makes everybody look like this machine. Let it
  speak the [PROXY protocol](behind.md), or write who may read the numbers.

## Prometheus

```text
scrape_configs:
  - job_name: jetgate
    static_configs:
      - targets: ["status.example.com:443"]
    scheme: https
```

Ask by the name of the site. The OWASP rules note every request that asks by an IP address. If Prometheus has to do that, write `rules off`
in the block with the numbers.

## What to be woken for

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
```

## All numbers

| Name | Kind | Labels | What it says |
| --- | --- | --- | --- |
| `jetgate_info` | gauge | `version` | The version of the server. |
| `jetgate_workers` | gauge | | Workers that serve visitors. |
| `jetgate_configuration_accepted` | gauge | | 1 if the configuration that was read last is in use, 0 if something was wrong with it and the one before goes on. |
| `jetgate_configuration_timestamp_seconds` | gauge | | Since when the configuration is in use, in seconds since 1970. |
| `jetgate_connections` | gauge | | Visitors that are connected. |
| `jetgate_connections_total` | counter | | Visitors that have connected. |
| `jetgate_tls_handshakes_total` | counter | `version`, `resumed` | Handshakes of TLS, by its version. A resumed one is that of a visitor who was here before. |
| `jetgate_tls_handshake_failures_total` | counter | | Handshakes of TLS over TCP that came to nothing, also because the visitor left. |
| `jetgate_requests_total` | counter | `site`, `protocol`, `code` | Requests that were answered. |
| `jetgate_requests_in_progress` | gauge | `site` | Requests that are being answered. |
| `jetgate_request_duration_seconds` | histogram | `site` | Time from the head of a request to the end of its answer, without WebSocket and event streams. |
| `jetgate_received_bytes_total` | counter | `site` | Bytes of the requests that were answered, without encryption. |
| `jetgate_sent_bytes_total` | counter | `site` | Bytes of the answers, without encryption. |
| `jetgate_cache_requests_total` | counter | `site`, `cache`, `result` | Requests for which a cache was asked, and what came of it. |
| `jetgate_cache_bytes` | gauge | `cache` | Memory that the pages of a cache take. |
| `jetgate_cache_limit_bytes` | gauge | `cache` | Memory that a cache may take. |
| `jetgate_cache_pages` | gauge | `cache` | Pages in a cache. |
| `jetgate_firewall_requests_total` | counter | `site`, `verdict` | Requests that the firewall has looked at, and what it said. |
| `jetgate_stream_connections` | gauge | `site` | Open connections of sites with tcp:// or tls://. |
| `jetgate_stream_connections_total` | counter | `site`, `end` | Connections of sites with tcp:// or tls:// that have ended, and how. |
| `jetgate_stream_received_bytes_total` | counter | `site` | Bytes that went from visitors to the applications of sites with tcp:// or tls://. |
| `jetgate_stream_sent_bytes_total` | counter | `site` | Bytes that went from the applications of sites with tcp:// or tls:// to visitors. |
| `jetgate_application_requests_total` | counter | `application`, `member`, `code` | Answers of the applications, by their status. |
| `jetgate_application_failures_total` | counter | `application`, `member`, `reason` | Requests for which an application had no good answer, and why. |
| `jetgate_application_answer_seconds` | histogram | `application`, `member` | Time from the moment an application has the request to the head of its answer. |
| `jetgate_application_busy` | gauge | `application`, `member` | Requests that an application is working on, and connections that were sent on to it. |
| `jetgate_application_idle_connections` | gauge | `application`, `member` | Open connections to an application that wait for a request. |
| `jetgate_application_up` | gauge | `application`, `member` | 0 while an application is left out because it has failed, otherwise 1. Meanwhile others get its requests, if there are any. |
| `jetgate_application_paused` | gauge | `application`, `member` | 1 for an application that gets no requests because of: jetgate pause |
| `jetgate_certificate_expiry_timestamp_seconds` | gauge | `name` | When a certificate ends, in seconds since 1970. |
| `jetgate_certificate_trouble` | gauge | `name` | 1 if something is wrong with a certificate. See what with: jetgate certificates |
| `process_cpu_seconds_total` | counter | | Time on a processor. |
| `process_resident_memory_bytes` | gauge | | Memory in use. |
| `process_virtual_memory_bytes` | gauge | | Memory that is laid out, most of it not in use. |
| `process_open_fds` | gauge | | Open files and connections. |
| `process_max_fds` | gauge | | Files and connections that may be open. |
| `process_threads` | gauge | | Threads of the server. |
| `process_start_time_seconds` | gauge | | When the server was started, in seconds since 1970. |

What stands in the labels:

- `site` is the first name that the configuration gives the site, and `_` for one without a name. With [`tcp://` or `tls://`](tcp.md) it is the
  first head as you wrote it, such as `tcp://:3306`.
- `code` is the status that the visitor got. Two of them never left the server: 444 is a request that was dropped without an answer, and
  499 one whose visitor left before there was an answer.
- `application` is the name of a group, or the address that stands behind `app` or `php`. `member` is the address that got the request.
- `result` says what the cache did. With `hit`, `stale`, `updating` and `revalidated` your application did not have to make the page again.
  With `miss`, `expired` and `bypass` it did.
- `verdict` is `passed`, `noticed` if a rule has written something down, or `refused`.
- `end` is how a connection came to its end that was sent on. The log has the same words. Bytes of such a connection count as soon as they
  have moved, not only when it ends:

| End | What happened |
| --- | --- |
| `visitor` | The visitor was done first. |
| `application` | The application was done first. |
| `visitor-lost` | The visitor was gone all at once. |
| `application-lost` | The application was gone all at once. |
| `idle` | Nothing has moved for as long as the line `idle` allows, usually 1 hour. |
| `unreachable` | No server of the application has taken the connection. |
| `denied` | `allow` and `deny` keep this visitor out. |
| `handshake` | A visitor of a site with `tls://` did not get through the handshake, for example because it does not trust the certificate. |

- `reason` is why an application had no good answer:

| Reason | What happened |
| --- | --- |
| `unreachable` | Nobody listens at its address, or it took too long to connect. |
| `timeout` | No answer within `timeout answer`. |
| `closed` | It closed the connection without an answer. |
| `invalid` | What came is not an answer as HTTP or FastCGI has it. |
| `status` | It answered with a status for which `retry` asks the next one. |
| `cut` | The answer broke off in the middle, so the visitor may have got only a part. |

The log has a line for each of them, with the address that was asked and what to do. Numbers that count go on through a
[change of the configuration](running.md), and begin at 0 when another process takes over.

## The short form

`metrics short` gives the seven numbers of nginx's `stub_status`, in the same words, for the programs that read those:

```text
Active connections: 291
server accepts handled requests
 16630948 16630948 31070465
Reading: 0 Writing: 4 Waiting: 287
```

`Reading` is always 0: a visitor whose request has not come completely counts as waiting.

## All lines

| Line | What it does |
| --- | --- |
| `metrics` | Answers with all numbers, for Prometheus. |
| `metrics short` | Answers with the seven that nginx has. |

## Coming from nginx

jetgate reads `stub_status`, and Angie's `prometheus` and `api`. As in nginx, everybody can read them there unless `allow` and `deny` say
something else, and `jetgate check` tells you if that is so.

The names are those of jetgate, so dashboards and alerts for Angie need them in place of `angie_...`. `api` gives JSON in Angie, and the
same text as `metrics` here: the Angie Console Light does not work with it.
