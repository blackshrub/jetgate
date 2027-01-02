# Contributing to jetgate

A correction to a sentence is welcome. So is a guide to running your application with jetgate, a benchmark on your hardware or a new feature.

## Find something to do

- [Issues for a first contribution](https://github.com/blackshrub/jetgate/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) are
  small and need no knowledge of the whole project. Some of them need no programming.
- [Issues where we need help](https://github.com/blackshrub/jetgate/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22) are larger, or
  need hardware or experience that we do not have.

Each issue lists the files to start with and what a complete fix should do. Leave a comment when you start so others know who is working on it.

Have an idea that has no issue yet? Open one before you start coding. If the work is already listed in the
[README](README.md#project-status), check with the maintainers to avoid duplicating work.

Please report vulnerabilities privately. Follow the [security policy](SECURITY.md).

We focus on Linux. We do not accept runtime modules, application code inside the server or mail features.

## Build and test

You need Linux, Cargo 1.88 or later, a C compiler, `openssl` and `curl`.

```sh
git clone https://github.com/blackshrub/jetgate
cd jetgate
cargo test --profile quick
```

The tests start servers on available local ports without root privileges. To test one area at a time, run the command for that area.

```sh
cargo test --profile quick -p config
cargo test --profile quick -p jetgate --test cache
```

The full check before merge and release requires every test to pass. A plain `cargo test` runs the local subset.
It builds the server and the tests with optimizations for the timing checks. Debug assertions and overflow checks stay on.

The remaining tests need an isolated Linux environment. Run the [Pebble](https://github.com/letsencrypt/pebble)
tests with the setup in [pebble.rs](crates/certificates/tests/pebble.rs). Allow at least three minutes for the idle
gRPC connection. The UDP test needs its own network namespace and a limit of 100,000 file descriptors.
The [disk tests](crates/disk/tests/disk.rs) need a private 2 MiB filesystem for the full-disk case and more than
4 GB of shared memory for the large store.

For the [PHP test](crates/fastcgi/tests/php_fpm.rs), set `PHP_FPM` to the socket of a test pool and run
`cargo test -p fastcgi --test php_fpm`. The test writes `jetgate-test.php` beside the socket. PHP must be able
to read the script at that same path. A pool with one worker is enough.

The [upstream rules test](crates/rules/tests/newest.rs) fetches the latest signed release. For an offline run, set
`CRS_RELEASE` to a directory containing `version` (for example, `4.32.0`), the matching
`coreruleset-4.32.0-minimal.tar.gz` and its `.asc` signature. Both paths use the project's public key.
Set `JETGATE_MEASURE=1` only on a quiet machine dedicated to timing the workloads.

To try your change by hand, write a configuration, check it, and start the server with it:

```sh
cargo build --profile quick
target/quick/jetgate check example.conf
target/quick/jetgate example.conf
```

## Where things are

| Folder | Content |
| --- | --- |
| `crates/jetgate` | The server: connections, routing, load balancing, limits, logs and commands |
| `crates/config` | The configuration language, and the readers for the files of other servers |
| `crates/firewall` | The firewall, which runs rules in the language of ModSecurity |
| `crates/lookaround` | Regular expressions with look-around, which run with PCRE2 and a time limit |
| `crates/http` | HTTP/2 and HTTP/3 |
| `crates/quic` | The QUIC transport for HTTP/3 |
| `crates/tls` | TLS |
| `crates/handshake` | The TLS 1.3 handshake for TCP and QUIC |
| `crates/certificates` | Ordering and renewing certificates |
| `crates/cache` | The cache |
| `crates/disk` | Disk cache storage |
| `crates/cluster` | Sharing limits and cache purges between servers |
| `crates/countries` | Country, city and network lookups in MMDB files |
| `crates/includes` | Server-side includes, such as `<!--#include virtual="/menu.html" -->` |
| `crates/compress` | Compression |
| `crates/fastcgi` | FastCGI, SCGI and uwsgi |
| `crates/dav` | WebDAV requests and XML responses |
| `crates/grpcweb` | Translation between gRPC-Web and gRPC |
| `crates/messages` | WebSocket messages, including compressed ones |
| `crates/tokens`, `crates/passwords`, `crates/signin` | JSON Web Tokens, password files and OpenID Connect |
| `crates/rules` | Updates of the OWASP Core Rule Set |
| `crates/history` | Saved configurations and backups for `jetgate changes` and `jetgate back` |
| `crates/plain` | Reading regular files such as certificates and saved configurations with a size limit |
| `crates/events` | Records of rejected requests, errors and changes, indexed by event number |
| `crates/alerts` | Notifications when a problem starts or ends |
| `docs` | The documentation, which [jetgate.io](https://jetgate.io/docs/) shows as well |
| `fuzz` | [Fuzz targets](docs/security-testing.md#fuzzing) for everything that reads what strangers send |
| `checks` | [Rules](docs/security-testing.md#source-code) for places in the code that need a second look |
| `models` | [Models for Loom](docs/security-testing.md#source-code) of what threads share without a lock |
| `packaging` | Packages for the Linux distributions |
| `bench` | The benchmarks |

Only `crates/jetgate` and `crates/lookaround` use `unsafe` in the server. The other libraries forbid it.
Integration tests and examples compile separately.

## Pull requests

- **Keep each pull request focused.** We can review two small changes sooner than one large one.
- **Include a regression test.** For a bug fix, use the request or configuration that triggered the bug. The test should fail without your fix.
- **Tests for new functions.** A new function, a new directive and a change of behavior come with tests for the usual case, for its limits and
  for input that is wrong. Without them we cannot merge a larger change.
- **Update the documentation in the same pull request.** The test suite checks every configuration example in `docs`.
- **Error messages that help.** A message names the file and the line, states in everyday words what is wrong, and says what to write
  instead. `WRITE=1 cargo test -p config --test mistakes` updates the list of messages. The difference in
  `crates/config/tests/mistakes.txt` then shows what users will read.
- **No new dependency without a reason.** Distributions have to package and maintain each one.
- **Bounded work.** Processing time and memory use must grow at most linearly with request size, even in the worst case.

Before you send it:

```sh
cargo fmt --all
cargo clippy --workspace --all-targets
cargo test --profile quick
```

Clippy should not print a single warning. Outside tests it refuses `unwrap`: write `expect` with the reason why the value is there, or
handle the case. In the server, each `unsafe` block needs a `SAFETY` comment that says why it is sound.

If you change a dependency, also run `cargo deny check bans licenses sources` with [cargo-deny](https://github.com/EmbarkStudios/cargo-deny).
[`deny.toml`](deny.toml) lists the accepted licenses, and refuses two versions of one library and every source other than crates.io.

## Dependencies

- **Choice:** a library needs a reason that a few lines of our own could not meet, a license on the list in `deny.toml`, and maintainers who
  answer. We read what it does with input from outside.
- **Source:** only crates.io. `Cargo.lock` fixes the version and the checksum of each library, and a build with `--locked` accepts no other.
- **Updates:** [Renovate](renovate.json) proposes new versions once they are seven days old, so that a manipulated version can be noticed
  first. An update that closes a vulnerability does not wait.
- **Known vulnerabilities:** `cargo audit` compares all libraries with the list of RustSec. The [security policy](SECURITY.md#findings-of-our-own-checks)
  says how soon a finding has to be closed.

## Review and merge

GitHub runs no automatic checks for this project. A maintainer reads your change and runs the whole set of tests before merging it, together
with the official test suites of the OWASP Core Rule Set and of ModSecurity.
[Running the tests](docs/firewall.md#running-the-tests) explains how to run these suites yourself.

## Contribution terms

Contribute only code and documentation you have the right to license, including any approval required by your employer.
Identify third-party material and its terms separately. You keep your copyright.

By intentionally submitting your own work for inclusion in jetgate, you license it to the public under
[LGPL-3.0-only](LICENSE). You also grant the maintainer, [blackshrub](https://github.com/blackshrub), a worldwide, perpetual,
irrevocable, nonexclusive, royalty-free right to use, reproduce, modify, distribute, sell and sublicense your contribution as
part of jetgate and its derivatives, including under a [separate commercial license](COMM-LICENSE.txt). This includes a patent license for
claims you control that are necessarily infringed by your contribution alone or in combination with the project as submitted.

Two lines record your consent. Please include this statement in the pull request:

> I have the right to submit this work and agree to the jetgate contribution terms.

Add a line `Signed-off-by` with your name to every commit as well. `git commit -s` writes it. With it you confirm the
[Developer Certificate of Origin](https://developercertificate.org/) for this commit.

Questions, bug reports and benchmark results do not require this statement.
