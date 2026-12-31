# Anubis v1.29.1: Additional Finding 37 (threshold validation gaps: nil-`Challenge` panic in the legacy threshold upgrade and unvalidated threshold challenge algorithms)

**Target:** `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`, 2026-12-20)  
**Class:** Config-validation defects: local nil-pointer panic and missing algorithm validation causing request-time HTTP 500  
**Severity:** Low (requires an operator-authored threshold with a reserved name or an unknown challenge algorithm; not remotely triggerable by a client that has no control over the policy file, but valid-looking policy input either crashes the loader or produces a permanently broken rule instead of a validation error)

| Field | Value |
|---|---|
| Target | `TecharoHQ/anubis` `v1.29.1` (`1b50fc19`) |
| Affected component | `lib/policy/policy.go` (`ParseConfig` lines 273-280), `lib/config/threshold.go` (`Threshold.Valid` lines 64-72), `lib/config.go` (`LoadPoliciesOrDefault` lines 94-107), `lib/anubis.go` (`RenderIndex` lines 372-383) |
| Root cause (1) | `ParseConfig` has a legacy-upgrade branch triggered by the threshold name `legacy-anubis-behaviour` and expression string `true` that unconditionally writes `t.Challenge.Difficulty = defaultDifficulty`. `Threshold.Valid` only requires `Challenge` for `action: CHALLENGE`, so a valid threshold with `action: DENY`, `ALLOW`, or `DEBUG_BENCHMARK` passes `config.Load` with `Challenge == nil` and then panics in `ParseConfig`. |
| Root cause (2) | `ChallengeRules.Valid` checks that `Algorithm` is non-empty but not that it names a registered challenge method. `LoadPoliciesOrDefault` checks `challenge.Get(b.Challenge.Algorithm)` for every bot rule (lines 94-101) but its threshold loop (lines 103-107) checks only extensions, never the algorithm. A threshold with `action: CHALLENGE` and `algorithm: bogus` loads successfully; the first matching request issues a challenge record and then fails `challenge.Get(chall.Method)` in `RenderIndex`, returning HTTP 500 instead of showing a challenge. |
| Prerequisite | An operator-supplied threshold entry: for (1), name `legacy-anubis-behaviour`, `expression: "true"`, and a non-`CHALLENGE` action (`DENY`/`ALLOW`/`DEBUG_BENCHMARK`) without a `challenge` block; for (2), `action: CHALLENGE` with any unregistered algorithm name. The shipped default policy is unaffected. |
| Verified effect | (1) `LoadPoliciesOrDefault` on a minimal policy with a `legacy-anubis-behaviour` `DENY` threshold and `expression: "true"` panics with `runtime error: invalid memory address or nil pointer dereference` at `lib/policy/policy.go:279`, reached through `ParseConfig` at `lib/policy/policy.go:273-280` and `LoadPoliciesOrDefault` at `lib/config.go:88`. (2) `LoadPoliciesOrDefault` accepts a threshold with `action: CHALLENGE`, `algorithm: bogus`, `difficulty: 1` and returns no error; a request matching that threshold returns HTTP 500 (`can't get algorithm`, `algorithm=bogus`) with no challenge page. A bot rule with the same unknown algorithm is rejected at startup with `ErrChallengeRuleHasWrongAlgorithm`. |
| Impact | Defect (1) turns a policy that passes all validation into an unhandled panic during policy loading (normal startup, `--health-check`, or any embedding calling `LoadPoliciesOrDefault`), causing a crash/restart loop instead of a clear validation error. Defect (2) silently accepts an unusable threshold challenge; every request that reaches that threshold gets a 500 error and an unused `challenge:<uuid>` store entry is written per request before the failure, with no operator-visible startup error. Both require control of the policy file, so they are configuration-robustness/validation findings rather than remote exploits. |

## Root cause

### 1. Legacy threshold upgrade assumes `Challenge` is non-nil

`Threshold.Valid` permits a nil `Challenge` unless the action is `CHALLENGE`:

```go
// lib/config/threshold.go:64-72
if t.Action == RuleChallenge && t.Challenge == nil {
    errs = append(errs, ErrThresholdChallengeMustHaveChallenge)
}

if t.Challenge != nil {
    if err := t.Challenge.Valid(); err != nil {
        errs = append(errs, err)
    }
}
```

`ParseConfig` then matches on the threshold's name and expression text alone and dereferences `t.Challenge` without checking it:

```go
// lib/policy/policy.go:273-280
if t.Name == "legacy-anubis-behaviour" && t.Expression.String() == "true" {
    if !warnedAboutThresholds.Load() {
        lg.WarnContext(ctx, "configuration file does not contain thresholds, ...")
        warnedAboutThresholds.Store(true)
    }

    t.Challenge.Difficulty = defaultDifficulty
}
```

The name `legacy-anubis-behaviour` is not reserved in validation, and the branch also does not check `t.Action == config.RuleChallenge`. An operator choosing that name for a non-challenge threshold with `expression: "true"` passes `config.Load` and crashes policy loading.

### 2. Threshold challenge algorithms are never validated

`LoadPoliciesOrDefault` validates challenge algorithms for bot rules but not thresholds:

```go
// lib/config.go:94-107
for _, b := range anubisPolicy.Bots {
    if _, ok := challenge.Get(b.Challenge.Algorithm); !ok {
        validationErrs = append(validationErrs, fmt.Errorf("%w %s", policy.ErrChallengeRuleHasWrongAlgorithm, b.Challenge.Algorithm))
    }
    if err := checkExtensions(b.Name, b.Challenge); err != nil {
        validationErrs = append(validationErrs, err)
    }
}

for _, t := range anubisPolicy.Thresholds {
    if err := checkExtensions(t.Name, t.Challenge); err != nil {
        validationErrs = append(validationErrs, err)
    }
}
```

`ChallengeRules.Valid` only rejects an empty algorithm (`lib/config/config.go:217-241`). At request time, `RenderIndex` calls `issueChallenge`, which stores the challenge with `Method: bogus`, and then fails the registry lookup:

```go
// lib/anubis.go:372-383
impl, ok := challenge.Get(chall.Method)
if !ok {
    algorithm := "unknown"
    if rule.Challenge != nil {
        algorithm = rule.Challenge.Algorithm
    }
    lg.ErrorContext(r.Context(), "check failed", "err", "can't get algorithm", "algorithm", algorithm)
    s.ClearCookie(w, CookieOpts{Name: anubis.TestCookieName, Host: r.Host})
    s.respondWithError(w, r, fmt.Sprintf("%s: %s", localizer.T("internal_server_error"), algorithm), makeCode(err))
    return
}
```

The stored challenge is never presented to the client, so the matching threshold can never be satisfied.

## Proof of concept

Temporary test `/tmp/opencode/anubis-audit/lib/zzz_probe_test.go` (removed after verification; the checkout was left clean). Policy for the panic:

```yaml
bots:
  - name: allow-all
    path_regex: ^/only$
    action: ALLOW
thresholds:
  - name: legacy-anubis-behaviour
    expression: "true"
    action: DENY
```

Policy for the unvalidated algorithm:

```yaml
bots:
  - name: allow-all
    path_regex: ^/only$
    action: ALLOW
thresholds:
  - name: bad-threshold
    expression: "true"
    action: CHALLENGE
    challenge:
      algorithm: bogus
      difficulty: 1
```

Run:

```shell
cd /tmp/opencode/anubis-audit
GOTOOLCHAIN=go1.27.5 go test ./lib -run 'TestProbeThreshold' -v -count=1
```

Observed (trimmed):

```text
=== RUN   TestProbeThresholdUnknownAlgorithm
    accepted threshold alg="bogus", bots=1 thresholds=1
--- PASS

=== RUN   TestProbeThresholdNilChallengePanic
panic: runtime error: invalid memory address or nil pointer dereference
github.com/TecharoHQ/anubis/lib/policy.ParseConfig(...)
    /tmp/opencode/anubis-audit/lib/policy/policy.go:279
github.com/TecharoHQ/anubis/lib.LoadPoliciesOrDefault(...)
    /tmp/opencode/anubis-audit/lib/config.go:88

=== RUN   TestProbeThresholdUnknownAlgRuntime
    INFO new challenge issued ... challenge=01a2cb76-...
    ERROR check failed ... err="can't get algorithm" algorithm=bogus
    status=500 body_snippet="<!doctype html>...<title>Oh noes!</title>..."
--- PASS
```

Control: a bot rule with `algorithm: bogus` is rejected by `LoadPoliciesOrDefault` with `config.Bot.ChallengeRules: algorithm is invalid`, confirming the check exists on the bot path and was omitted only from the threshold loop.

## Distinctness from earlier findings

* [Additional finding 35](anubis-additional-findings-35.md) covers explicit YAML `null` values (`logging: null`, `store: null`) which overwrite seeded pointers before validation. Finding 37(1) uses a fully valid, non-null policy where YAML decoding succeeded and every field passed `fileConfig.Valid`/`Threshold.Valid`; the panic occurs in `ParseConfig`'s legacy-threshold upgrade code. Finding 35's own control list even notes `thresholds: null` does not panic; it does not examine a populated threshold with a nil `challenge`.
* [Additional finding 3](anubis-additional-findings-3.md) documents missing GeoIP/ASN and empty-import validation gaps, `StatusCodes.Valid`, and S3 key normalization, but none of the threshold upgrade or threshold algorithm validation paths.
* [Challenge-policy-binding.md](anubis-challenge-policy-binding.md) and [additional finding 32](anubis-additional-findings-32.md) concern cross-rule challenge binding and nondeterministic bot-rule hashes; neither documents threshold validation accepting an unknown method or the nil `Challenge` panic. The unknown-algorithm issue is a validation omission, not a method-confusion bypass: no solicitable challenge is produced for the bogus threshold at all.

## Remediation

1. In `ParseConfig`, guard the legacy upgrade on `t.Action == config.RuleChallenge && t.Challenge != nil` (or better, key the upgrade only on the absence of an explicit threshold block, never on an arbitrary user-chosen threshold name/expression). If the legacy name is ever matched without a challenge block, append a validation error instead of dereferencing nil.
2. In `LoadPoliciesOrDefault`, run the same `challenge.Get(...)` validation on every non-nil threshold `Challenge` (including `action: CHALLENGE` thresholds) that currently runs on bot rules; alternatively move the algorithm check into `ChallengeRules.Valid` so both paths share it.
3. Add regression tests for: (a) a `legacy-anubis-behaviour` threshold with `action: DENY`/`ALLOW` and no `challenge` returns a validation error without panicking; (b) a threshold with an unknown `challenge.algorithm` is rejected at load time with `ErrChallengeRuleHasWrongAlgorithm`, matching the bot-rule behavior.
