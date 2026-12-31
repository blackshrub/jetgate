# Contributing to jetgate

Contributions of every size are welcome: a corrected sentence, a guide for an application, a benchmark on your hardware, or a new function.

## Find something to do

- [Issues for a first contribution](https://github.com/blackshrub/jetgate/issues?q=is%3Aissue+is%3Aopen+label%3A%22good+first+issue%22) are
  small and need no knowledge of the whole project. Some of them need no programming.
- [Issues where we need help](https://github.com/blackshrub/jetgate/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22) are larger, or
  need hardware or experience that we do not have.

Every issue states what is missing, in which files to begin, and when it counts as finished. Please leave a comment when you begin, so that
nobody does the same work twice.

If there is no issue for your idea, open one before you write the code. This also applies to the points under "In development" in the
[README](README.md#project-status), because work on them has already begun.

Vulnerabilities are the exception. Please report them confidentially, as the [security policy](SECURITY.md) describes, and never in an issue.

Out of scope are systems other than Linux, modules that are loaded at run time, application code inside the server, and mail.

## Build and test

You need Linux, Cargo 1.88 or later, a C compiler, `openssl` and `curl`.

```sh
git clone https://github.com/blackshrub/jetgate
cd jetgate
cargo test --profile quick
```

The tests start real servers on free ports of your computer. They do not need root. Tests for one area are quicker:

```sh
cargo test --profile quick -p config
cargo test --profile quick -p jetgate --test cache
```

The full check before merge and release requires every test to pass. A plain `cargo test` runs the local subset.
The remaining tests need an isolated Linux environment. Run the [Pebble](https://github.com/letsencrypt/pebble)
tests with the setup in [pebble.rs](crates/certificates/tests/pebble.rs). Allow at least three minutes for the idle
gRPC connection. The UDP test needs its own network namespace and a limit of 100,000 file descriptors.
The [disk tests](crates/disk/tests/disk.rs) need a private 2 MiB filesystem for the full-disk case and more than
4 GB of shared memory for the large store.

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
| `crates/http` | HTTP/2 and HTTP/3 |
| `crates/tls` | TLS |
| `crates/certificates` | Ordering and renewing certificates |
| `crates/cache` | The cache |
| `crates/disk` | The place of the cache on the disk |
| `crates/includes` | The reader for commands in pages, such as `<!--#include virtual="/menu.html" -->` |
| `crates/compress` | Compression |
| `crates/fastcgi` | FastCGI, SCGI and uwsgi |
| `crates/tokens`, `crates/passwords`, `crates/signin` | JSON Web Tokens, password files and OpenID Connect |
| `crates/rules` | Updates of the OWASP Core Rule Set |
| `crates/history` | The configurations that were in use, for `jetgate changes` and `jetgate back` |
| `crates/events` | The store for refused requests, errors and changes, where a number leads back to each |
| `docs` | The documentation, which [jetgate.io](https://jetgate.io/docs/) shows as well |
| `packaging` | Packages for the Linux distributions |
| `bench` | The benchmarks |

Only `crates/jetgate` contains `unsafe` code. All other crates forbid it.

## Pull requests

- **One subject for each pull request.** Two small ones are reviewed sooner than a large one.
- **A test that fails without your change.** For a corrected error, this is the request or the configuration that showed it.
- **Documentation in the same pull request.** A test checks every configuration example in `docs`, so an example that does not work is
  noticed.
- **Error messages that help.** A message names the file and the line, states in everyday words what is wrong, and says what to write
  instead. `WRITE=1 cargo test -p config --test mistakes` renews the list of all messages. The difference in
  `crates/config/tests/mistakes.txt` then shows what users will read.
- **No new dependency without a reason.** Distributions have to package and maintain each one.
- **Bounded work.** The time and memory that a request costs must not grow faster than the request itself. Anybody on the internet can send
  the worst one.

Before you send it:

```sh
cargo fmt --all
cargo clippy --workspace --all-targets
cargo test --profile quick
```

Clippy should not print a single warning.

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

Please include this statement in the pull request so the maintainer can record your consent before merging.

> I have the right to submit this work and agree to the jetgate contribution terms.

Questions, bug reports and benchmark results do not require this statement.
