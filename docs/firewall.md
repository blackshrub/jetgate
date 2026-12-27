# The firewall in jetgate

It reads rules in the language of ModSecurity, and is made for the [OWASP Core Rule Set](https://coreruleset.org). The speed comes
from how it runs the rules, and not from being a part of the server: ModSecurity runs inside nginx too.

## Why the check costs so little

- **Rules that always end the same way run once, at the start.** Most settings of the Core Rule Set are such rules. Of 652
  rules, 392 are done before the first request.
- **One pass over a value finds the rules that could match it.** The others are skipped. A regular expression runs only
  when the value contains a piece of text that every match needs.
- **Values are remembered.** A browser sends the same headers again and again. The firewall keeps a keyed 128-bit hash of a
  value with the rules it matched. It never keeps the value.
- **Two steps are done as one.** Some rules put a part of a value into a variable and look that up in a list. When no other
  rule can see the variable, both steps are done at once, and the answer is remembered with the value.
- **Regular expressions are compiled when a value first needs them,** and each core uses at most 4 MB for them. Those that
  ordinary requests need are ready before the server listens, so the first visitor does not wait.

None of this may change a result. Each request in the tests goes through the firewall twice, with the shortcuts and
without them, and both logs must be the same.

## How we know it is right

- The Core Rule Set 4.32.0 comes with 5,478 regression tests, which send 5,484 requests. Here 5,471 end as the tests ask.
  The other thirteen are listed with the reason in [`crates/firewall/tests/crs.rs`](../crates/firewall/tests/crs.rs). Twelve
  of them are requests that a strict parser refuses before any rule runs.
- About 43,000 changed copies of those requests give the same log with and without the shortcuts.
- Random rule sets with random requests look for a shortcut that changes a result. `cargo test` tries 6,000 sets, and
  `SETS` and `SEED` make it try others.
- The operators and transformations give the right result for the 4,482 test vectors of ModSecurity 2 and 3, except for
  those listed in [`crates/firewall/tests/language.rs`](../crates/firewall/tests/language.rs).
- Of the 1,736 regression tests of ModSecurity 3.0.19, 1,350 run here. 1,320 of them end the same way, and 30 differ on
  purpose: [`crates/firewall/tests/modsecurity.rs`](../crates/firewall/tests/modsecurity.rs) says why. The other 386 need
  something that this firewall leaves out.
- The detectors for SQL and script injection use the method and the tables of
  [libinjection](https://github.com/libinjection/libinjection), which ModSecurity also uses, in code of our own. They pass
  its tests, and of its 173,000 sample texts they get no more wrong than those tests allow.
- The time for a request grows with its size and no faster, also for text that is made to be difficult. The slowest of 182
  kinds of such text takes less than 40 ms for 128 KB. To see them all:
  `cargo run --release -p firewall --example hostile RULES`.

## What it leaves out

A rule file that needs one of these does not load, and the message names the line:

- Lua scripts, external programs, `@inspectFile`, GeoIP and remote rules.
- Look-around and backreferences in regular expressions. All others run in linear time, so `SecPcreMatchLimit` has nothing
  to limit and `MSC_PCRE_LIMITS_EXCEEDED` is always 0.
- XML paths other than `XML:/*` and `XML://@*`, the two that the Core Rule Set uses.
- Some variables, operators and settings, such as `ENV`, `@verifyCPF` and `SecUploadFileLimit`. 386 of ModSecurity's own 1,736
  tests need something from this list. The Core Rule Set needs none. `NOT_SUPPORTED` in
  [`crates/firewall/tests/modsecurity.rs`](../crates/firewall/tests/modsecurity.rs) lists all that the tests of ModSecurity use.

Settings that have no effect here are printed at the start. Two of them matter most:

- There is no audit log yet. What the firewall finds goes to standard error.
- `IP`, `SESSION` and the other collections live as long as the request, so rules cannot count over several requests.

Where versions 2 and 3 of ModSecurity differ, the firewall follows version 2, for which the Core Rule Set is written, or
the stricter of the two. One difference matters for rules of your own: `^` and `$` stand for the start and the end of the
whole value. ModSecurity 3 also matches them at every line.

## Rules of your own

The OWASP rules are a part of the program, and every site has them without a line. A line with `rules` changes that for all sites, for
one, or for a path:

```jetgate
rules on exceptions.conf   # the OWASP rules, and after them the file
rules watch                # writes down what would be refused, and lets it pass
rules own.conf             # only the file
rules off
```

The files are written as for ModSecurity. This one leaves out a rule for one field of a form, and another one everywhere:

```modsecurity
SecRuleUpdateTargetById 942100 "!ARGS:comment"
SecRuleRemoveById 920350
```

A mistake in such a file stops the start, and the message names the line.

## Tests

`cargo test` runs what needs nothing else. The official tests run too when you say where they are:

```sh
git clone --depth 1 -b v4.32.0 https://github.com/coreruleset/coreruleset
git clone --depth 1 https://github.com/owasp-modsecurity/secrules-language-tests
git clone --depth 1 -b v3.0.19 https://github.com/owasp-modsecurity/ModSecurity
git clone --depth 1 -b v4.0.3 https://github.com/libinjection/libinjection
export CRS_DIR=$PWD/coreruleset SECLANG_TESTS=$PWD/secrules-language-tests
export MODSECURITY_DIR=$PWD/ModSecurity LIBINJECTION=$PWD/libinjection
cargo test --profile quick
```
