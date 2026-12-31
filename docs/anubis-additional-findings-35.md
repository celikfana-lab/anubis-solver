# Anubis v1.29.1: Additional Finding 35 (`logging: null` and `store: null` in policy YAML bypass defaults and panic the policy loader)

**Target:** `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`, 2026-12-20)  
**Class:** Config-validation nil-pointer dereference / local startup and health-check crash  
**Severity:** Low (requires a local policy file containing an explicit YAML `null`; not remotely triggerable, but turns invalid operator input into a panic instead of a validation error, including during `--health-check`)

| Field | Value |
|---|---|
| Target | `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`) |
| Affected component | `lib/config/config.go` (`fileConfig.Valid` lines 352-360, `Load` defaults lines 397-401), `lib/config/logging.go` (`Logging.Valid` lines 28-31), `lib/policy/policy.go` (`ParseConfig` line 134, called from `lib/config.go:88`), `cmd/anubis/main.go` (`healthCheckMetricsConfig` line 124) |
| Root cause | `config.Load` seeds non-nil defaults for `Logging` and `Store`, then decodes YAML on top of them. An explicit `logging: null` or `store: null` nulls the pointer. `fileConfig.Valid` calls `c.Logging.Valid()` unconditionally (dereferencing `l.Sink` on a nil receiver), and guards `Store.Valid()` with `if c.Store != nil` so validation is skipped entirely; `policy.ParseConfig` then dereferences `c.Store.Backend` unconditionally. |
| Prerequisite | An operator-supplied policy YAML file containing `logging: null` (for the `config.Load` panic) or `store: null` (for the `ParseConfig` panic). The shipped policies do not contain either. |
| Verified effect | `policy.ParseConfig` on a minimal valid policy plus `logging: null` panics with `runtime error: invalid memory address or nil pointer dereference` at `lib/config/logging.go:31` (`(*Logging).Valid`) via `fileConfig.Valid` (`lib/config/config.go:352`) and `config.Load` (`lib/config/config.go:408`). The same policy plus `store: null` panics at `lib/policy/policy.go:134` (`c.Store.Backend`) after `config.Load` accepts the config. `store: {}` does not panic because JSON decoding into the pre-populated `Store` pointer preserves the default `Backend: "memory"`. `logging: {sink: file, parameters: null}` returns a normal validation error for the missing parameters. Other `null` fields (`metrics`, `honeypot`, `geoip`, `impressum`, `thresholds`) return without panicking. |
| Impact | Malformed-but-parseable policy files crash the process (or `anubis --health-check`) with an unhandled panic and stack trace instead of rejecting the configuration. In a supervised deployment a bad config restart-loops instead of failing cleanly with a validation message. No remote attacker control over the policy file is assumed, so this is a robustness/config-validation finding rather than a remote vulnerability. |

## Root cause

`config.Load` installs default pointers before decoding:

```go
// lib/config/config.go:389-401 (excerpt)
c := &fileConfig{
    // ...
    Store: &Store{
        Backend: "memory",
    },
    Logging:  (Logging{}).Default(),
    Honeypot: new((Honeypot{}).Default()),
}

if err := yaml.NewYAMLToJSONDecoder(fin).Decode(&c); err != nil {
```

Decoding an explicit YAML `null` overwrites a pointer field with `nil`, whereas omitting the field keeps the seeded default. Validation then mishandles both nil pointers:

```go
// lib/config/config.go:352-360
if err := c.Logging.Valid(); err != nil {
    errs = append(errs, err)
}

if c.Store != nil {
    if err := c.Store.Valid(); err != nil {
        errs = append(errs, err)
    }
}
```

`Logging.Valid` immediately reads `l.Sink` without a nil-receiver guard:

```go
// lib/config/logging.go:28-31
func (l *Logging) Valid() error {
    var errs []error

    switch l.Sink {
```

For `store: null`, validation is skipped because of the `c.Store != nil` guard, and `Load` returns a `Config` with `Store: nil`. `policy.ParseConfig` then assumes the pointer is valid:

```go
// lib/policy/policy.go:134
stFac, ok := store.Get(c.Store.Backend)
```

## Verification

Temporary audit test `/tmp/opencode/anubis-audit/lib/policy/null_panic_test.go` (removed after verification; target checkout left clean). It calls `policy.ParseConfig` with a minimal valid policy plus each field:

```go
const minimalPolicyPrefix = `
bots:
  - name: allow-all
    user_agent_regex: ".*"
    action: ALLOW
`
```

Run:

```shell
cd /tmp/opencode/anubis-audit
GOTOOLCHAIN=go1.27.5 go test ./lib/policy \
  -run 'TestLoggingNullPanics|TestStoreNullPanics|TestLoggingFileParamsNull|TestOtherNulls' \
  -v -count=1
```

Observed traces (trimmed to the relevant frames):

```text
=== RUN   TestLoggingNullPanics
panic: runtime error: invalid memory address or nil pointer dereference
github.com/TecharoHQ/anubis/lib/config.(*Logging).Valid(...)
    /tmp/opencode/anubis-audit/lib/config/logging.go:31
github.com/TecharoHQ/anubis/lib/config.(*fileConfig).Valid(...)
    /tmp/opencode/anubis-audit/lib/config/config.go:352
github.com/TecharoHQ/anubis/lib/config.Load(...)
    /tmp/opencode/anubis-audit/lib/config/config.go:408
github.com/TecharoHQ/anubis/lib/policy.ParseConfig(...)
    /tmp/opencode/anubis-audit/lib/policy/policy.go:81

=== RUN   TestStoreNullPanics
panic: runtime error: invalid memory address or nil pointer dereference
github.com/TecharoHQ/anubis/lib/policy.ParseConfig(...)
    /tmp/opencode/anubis-audit/lib/policy/policy.go:134

=== RUN   TestLoggingFileParamsNull
no panic, err: config is not valid:
config.Logging: missing value parameters in logging block
logging file config is nil, why are you calling this?
```

The controls show the panics are specific to explicit `null` pointer replacement:

* `store: {}` preserves the default memory backend (`Backend: "memory"`) and returns `err: <nil>`.
* `logging: {sink: file, parameters: null}` fails validation normally because `LoggingFileConfig.Valid` has a nil-receiver check (`lib/config/logging.go:64-66`).
* `metrics: null`, `honeypot: null`, `geoip: null`, `impressum: null`, and `thresholds: null` all returned without panicking (their validation is guarded by non-nil checks or uses value types).

`cmd/anubis/main.go:110-133` (`healthCheckMetricsConfig`) also calls `config.Load` directly when `--policy-fname` is set, so a policy with `logging: null` panics the health-check path as well.

## Distinctness from earlier findings

* No earlier `anubis-additional-findings*.md`, `anubis-dependency-findings*.md`, or `anubis-challenge-policy-binding.md` documents nil-pointer panics or explicit YAML `null` handling for `logging`/`store`.
* Earlier config-related findings concern policy semantics (for example imported client rules and `StatusCodes.Valid` range behavior), not decoding `null` over a seeded non-nil default followed by an unchecked pointer dereference.

## Remediation

1. Guard `(*Logging).Valid` against a nil receiver (return a validation error) and call `c.Logging.Valid()` through a nil check in `fileConfig.Valid`, or default a decoded `nil` `Logging` back to `(Logging{}).Default()` in `Load` (same for `Store`).
2. Validate nil `Store` in `fileConfig.Valid` instead of silently skipping validation, and either restore the default `memory` store on `null` or reject `store: null` with `ErrNoStoreBackend`. Add a defense-in-depth nil check in `policy.ParseConfig` before dereferencing `c.Store`.
3. Add regression tests asserting that `logging: null` and `store: null` return validation errors (or clean defaults) rather than panicking, in both `config.Load` and `policy.ParseConfig`/`--health-check`.
