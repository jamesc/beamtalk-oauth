# Changelog

## Unreleased

Declared types and visibility only, no change in behaviour.

- `tokenInfo:client:token:`, `revoke:client:token:` and `revoke:client:token:hint:`, on `OAuthFlows` and `TokenRevocation`, take `TokenSet | String`, the two values they always documented, instead of any `Object`. If your code passes a value declared `Object`, the compiler reports the place; declare it with the same type (BT-7150).
- The ETS tables inside `SessionStore` are declared as `Symbol | EtsTid`, which the next Beamtalk type checker needs (BT-7150).
- The description of a `transport` error is a `String` for the Beamtalk type checker too, which now compares the fields of `new:` with their declared types (BT-7390).
- `TokenRevocation` is now `internal`: the compiler refuses its name in another package (E0401). `OAuthFlows` offers what it does, with `revoke:client:token:`, `revoke:client:token:hint:` and `tokenInfo:client:token:`. The next release therefore needs a new series, 0.3.0 (BT-7390).

## 0.2.4

It needs Beamtalk 0.10.0 or later (`min-beamtalk`), because http 0.4.0 does.

Depends on http 0.4.0 instead of 0.3.11, and through it on Buccaneer 0.1.13,
Catalina 0.2.11, Mint 0.2.4 and hpack 0.1.2. No API change in this package. An
application that also uses `http` must move to 0.4.0, whose
[changelog](https://github.com/jamesc/beamtalk-http/blob/main/CHANGELOG.md)
lists its changes, such as a 60 s limit for receiving a request body.

## 0.2.3

Patch release. Depends on http 0.3.11 instead of 0.3.7, and through it on Buccaneer 0.1.11, Catalina 0.2.10, Mint 0.2.3 and hpack 0.1.2, so OAuth can be combined with the current versions of those packages. It builds and tests with the current Beamtalk type checker: a test helper that narrowed `Object>>show:` was renamed. No API change.
