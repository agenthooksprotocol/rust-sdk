# Changelog

## Unreleased

- Check original structural descriptors at generated Serde decode boundaries, preserving the richer `parse_*` diagnostics API. Direct decoding is stricter; primitive constrained aliases can become transparent newtypes.
- Add schema-derived `EffectId` and typed, allocation-free `Capabilities::supports` effect-family membership queries, including custom identifiers, without changing authorization or admission policy. `capability::EffectType` aliases `EffectId`; `as_str()` is retained, but the identifier is no longer a closed `Copy` enum.

## [0.19.0](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.18.1...v0.19.0) (2026-12-13)


### Features

* **oauth:** allow an explicit RFC 8707 resource indicator ([#74](https://github.com/agenthooksprotocol/rust-sdk/issues/74)) ([da06bf7](https://github.com/agenthooksprotocol/rust-sdk/commit/da06bf726a74d917cb9d7e8ecfba5bf53d1588ed))

## [0.18.1](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.18.0...v0.18.1) (2026-12-13)


### Bug Fixes

* **oauth:** keep machine token futures Send ([#72](https://github.com/agenthooksprotocol/rust-sdk/issues/72)) ([781d867](https://github.com/agenthooksprotocol/rust-sdk/commit/781d86744b4177cc9620181afeabea06e07e9662))

## [0.18.0](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.17.0...v0.18.0) (2026-12-13)


### ⚠ BREAKING CHANGES

* **oauth:** AuthError adds TokenEndpoint and AuthorizationMetadata adds authorization_response_iss_parameter_supported. Update exhaustive matches and struct literals.

### Features

* **oauth:** expose token failures and support host-owned refresh ([#70](https://github.com/agenthooksprotocol/rust-sdk/issues/70)) ([b4915b9](https://github.com/agenthooksprotocol/rust-sdk/commit/b4915b9678136a70ef87decbb337f2a21a437f4c))

## [0.17.0](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.16.0...v0.17.0) (2026-12-12)


### Features

* **oauth:** add private_key_jwt, workload identity grants, and SSRF guard ([#68](https://github.com/agenthooksprotocol/rust-sdk/issues/68)) ([f1259db](https://github.com/agenthooksprotocol/rust-sdk/commit/f1259dbab9ebd51e57231d9c43489fec0193e868))

## [0.16.0](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.15.0...v0.16.0) (2026-12-11)


### ⚠ BREAKING CHANGES

* **oauth:** align client and server OAuth with MCP SDK ([#66](https://github.com/agenthooksprotocol/rust-sdk/issues/66))

### Features

* **oauth:** align client and server OAuth with MCP SDK ([#66](https://github.com/agenthooksprotocol/rust-sdk/issues/66)) ([bbae67b](https://github.com/agenthooksprotocol/rust-sdk/commit/bbae67b0584a1d5def50080f92e30c97b8c8716c))

## [0.15.0](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.14.0...v0.15.0) (2026-11-22)


### ⚠ BREAKING CHANGES

* **auth:** SDK scope handling follows the spec decide/complete/classify procedure. Only host-required, explicit and 403-challenged scopes are required; a 401 scope is a hint only; scoped errors carry the full required set, sorted, and host errors carry none; outcomes that need no authorization-server request make none; client credentials always reissue; renewal and complete() error codes follow the spec mapping; complete() validates the callback and runs host policy before claiming the login; forced re-registration applies only to a client-credentials DCR client. Preset scopes are requested, not required; OAuthPolicy::select receives the required scopes and is called once per operation.

### Bug Fixes

* **auth:** route every scope decision through one decide and classify ([#64](https://github.com/agenthooksprotocol/rust-sdk/issues/64)) ([b2a75d3](https://github.com/agenthooksprotocol/rust-sdk/commit/b2a75d39f2f89b9b8bbe4a8e58967f566c2088ea))

## [0.14.0](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.13.1...v0.14.0) (2026-11-19)


### ⚠ BREAKING CHANGES

* **auth:** grants are keyed by the configured client identity, so stored grants from earlier versions are not found and users sign in again. PKCE logins register per login with their own redirect; pending logins are process-owned unless persisted, capped, and completed by state; loopback CIMD redirects match without the port and localhost is rejected. Client-credentials registration re-registers on invalid_client with a growing backoff and is replaced on host prepare only when forced. Options for removed mechanisms (PKCE registration records, proactive renewal, stable redirects, supersede) are gone.

### Features

* **auth:** align client registration and pending logins with MCP clients ([#62](https://github.com/agenthooksprotocol/rust-sdk/issues/62)) ([f103212](https://github.com/agenthooksprotocol/rust-sdk/commit/f103212fe5af768f4e9d074e50123d6b54fd2e45))

## [0.13.1](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.13.0...v0.13.1) (2026-11-18)


### Bug Fixes

* **auth:** treat blank token scopes as omitted and retry skipped configuration backends ([#60](https://github.com/agenthooksprotocol/rust-sdk/issues/60)) ([89ec734](https://github.com/agenthooksprotocol/rust-sdk/commit/89ec734df79ec70d80d259353d36dc521e3d76ac))

## [0.13.0](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.12.0...v0.13.0) (2026-11-17)


### ⚠ BREAKING CHANGES

* **auth:** add OAuth client registration via CIMD and DCR ([#58](https://github.com/agenthooksprotocol/rust-sdk/issues/58))

### Features

* **auth:** add OAuth client registration via CIMD and DCR ([#58](https://github.com/agenthooksprotocol/rust-sdk/issues/58)) ([aedb96d](https://github.com/agenthooksprotocol/rust-sdk/commit/aedb96d406308c37815cc6d60767f3a27bc24d5a))

## [0.12.0](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.11.0...v0.12.0) (2026-11-17)


### ⚠ BREAKING CHANGES

* **auth:** add composable providers and managed OAuth ([#55](https://github.com/agenthooksprotocol/rust-sdk/issues/55))

### Features

* **auth:** add composable providers and managed OAuth ([#55](https://github.com/agenthooksprotocol/rust-sdk/issues/55)) ([6c62d2c](https://github.com/agenthooksprotocol/rust-sdk/commit/6c62d2c3fe0f066eb1168fef92d688c37e260dd4))

## [0.11.0](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.10.1...v0.11.0) (2026-11-04)


### ⚠ BREAKING CHANGES

* remove ConfigurationAuthorizer and

### Features

* admit discovered uploads without separate approval ([#53](https://github.com/agenthooksprotocol/rust-sdk/issues/53)) ([5857051](https://github.com/agenthooksprotocol/rust-sdk/commit/58570517252ca2a097f17ddd2bc19e4acf66fe97))

## [0.10.1](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.10.0...v0.10.1) (2026-10-24)


### Bug Fixes

* support dynamic configuration through typed server builders ([#51](https://github.com/agenthooksprotocol/rust-sdk/issues/51)) ([77e11b6](https://github.com/agenthooksprotocol/rust-sdk/commit/77e11b64bfa8d62f6b0396eebe0cfd148d97e6f6))

## [0.10.0](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.9.0...v0.10.0) (2026-10-24)


### Features

* discover server-driven subscription configuration ([#49](https://github.com/agenthooksprotocol/rust-sdk/issues/49)) ([12cc07f](https://github.com/agenthooksprotocol/rust-sdk/commit/12cc07f32c7d7274c1593ad56e70b64013abeb02))

## [0.9.0](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.8.0...v0.9.0) (2026-10-17)


### Features

* add intercepts static lookup ([#47](https://github.com/agenthooksprotocol/rust-sdk/issues/47)) ([c8fd6de](https://github.com/agenthooksprotocol/rust-sdk/commit/c8fd6de47e5979ed7ff2ed660e0d721562173b35))

## [0.8.0](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.7.1...v0.8.0) (2026-10-17)


### Features

* apply registration headers to HTTP events and uploads ([#44](https://github.com/agenthooksprotocol/rust-sdk/issues/44)) ([653b44f](https://github.com/agenthooksprotocol/rust-sdk/commit/653b44f93c6335a7c6ade1af94ab984c256195e8))

## [0.7.1](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.7.0...v0.7.1) (2026-10-16)


### Bug Fixes

* **ci:** gate releases on PR checks without duplicate runs ([#42](https://github.com/agenthooksprotocol/rust-sdk/issues/42)) ([6df95f4](https://github.com/agenthooksprotocol/rust-sdk/commit/6df95f43ab35e46dc7b5d019b3921e352101835e))

## [0.7.0](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.6.0...v0.7.0) (2026-10-13)


### ⚠ BREAKING CHANGES

* report harness identity on every event ([#39](https://github.com/agenthooksprotocol/rust-sdk/issues/39))

### Features

* report harness identity on every event ([#39](https://github.com/agenthooksprotocol/rust-sdk/issues/39)) ([1836119](https://github.com/agenthooksprotocol/rust-sdk/commit/1836119f0f30b130b2f2d0fa1dceec4a215bf61d))


### Bug Fixes

* classify silently rejected content notifications in lifecycle fixture ([#36](https://github.com/agenthooksprotocol/rust-sdk/issues/36)) ([652f949](https://github.com/agenthooksprotocol/rust-sdk/commit/652f94984ee67b5a1ffa592de557fcc23920f9bb))

## [0.6.0](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.5.0...v0.6.0) (2026-10-13)


### ⚠ BREAKING CHANGES

* conform server to JSON-RPC, route stdio frames by id, and adopt spec e0fc643 ([#34](https://github.com/agenthooksprotocol/rust-sdk/issues/34))

### Features

* conform server to JSON-RPC, route stdio frames by id, and adopt spec e0fc643 ([#34](https://github.com/agenthooksprotocol/rust-sdk/issues/34)) ([1d7c9b6](https://github.com/agenthooksprotocol/rust-sdk/commit/1d7c9b627380ba8c2a2daf3f0223a41829268bd1))

## [0.5.0](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.4.1...v0.5.0) (2026-10-12)


### ⚠ BREAKING CHANGES

* replace draft compatibility surfaces with typed event APIs

### Features

* replace draft compatibility surfaces with typed event APIs ([6a465e5](https://github.com/agenthooksprotocol/rust-sdk/commit/6a465e5576cf39bcb08b353545a3c38aecea15de))


### Bug Fixes

* sync merged canonical provenance and pre-major release policy ([cb81f84](https://github.com/agenthooksprotocol/rust-sdk/commit/cb81f84567e2cbb0a3d68bc26e8ddad45b1af237))

## [0.4.1](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.4.0...v0.4.1) (2026-10-11)


### Bug Fixes

* decode typed consumer settlements ([9bb61cb](https://github.com/agenthooksprotocol/rust-sdk/commit/9bb61cb2614e46bd2400233a214af4a200991106))

## [0.4.0](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.3.0...v0.4.0) (2026-10-11)


### ⚠ BREAKING CHANGES

* Consumer input and result APIs use domain names, and internal SDK assembly helpers are no longer exported.

### Features

* enforce typed operation contracts and clean public APIs ([25292e5](https://github.com/agenthooksprotocol/rust-sdk/commit/25292e5d1790cc9ee432481c802feb0dffb6c145))

## [0.3.0](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.2.0...v0.3.0) (2026-10-10)


### Features

* support canonical inline messages and direct owned attachments ([#17](https://github.com/agenthooksprotocol/rust-sdk/issues/17)) ([38179d7](https://github.com/agenthooksprotocol/rust-sdk/commit/38179d723810b08510caef7cf7c2d372bb80ffe6))

## [0.2.0](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.1.2...v0.2.0) (2026-10-09)


### Features

* own attachments without harness content stores ([#14](https://github.com/agenthooksprotocol/rust-sdk/issues/14)) ([0d9ad7c](https://github.com/agenthooksprotocol/rust-sdk/commit/0d9ad7c297eb05237e2bdaedbe84713a91bed6a2))

## [0.1.2](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.1.1...v0.1.2) (2026-10-09)


### Bug Fixes

* generate semantic typed Rust composition models ([#11](https://github.com/agenthooksprotocol/rust-sdk/issues/11)) ([ea7cb1b](https://github.com/agenthooksprotocol/rust-sdk/commit/ea7cb1ba7b34122d8b50bec0b1dc20f685c900eb))

## [0.1.1](https://github.com/agenthooksprotocol/rust-sdk/compare/v0.1.0...v0.1.1) (2026-10-07)


### Bug Fixes

* expose models and codecs at the crate root ([#9](https://github.com/agenthooksprotocol/rust-sdk/issues/9)) ([9567fe9](https://github.com/agenthooksprotocol/rust-sdk/commit/9567fe9ade3d08a0033ee540b5fe6f525a49dbc6))

## 0.1.0 (2026-10-07)


### Features

* bootstrap Rust SDK ([c042aa4](https://github.com/agenthooksprotocol/rust-sdk/commit/c042aa4ba08ac667e8cb9362b5b2e898e41854bf))
* implement draft boundary runtimes and authenticated adapters ([#3](https://github.com/agenthooksprotocol/rust-sdk/issues/3)) ([6e7922c](https://github.com/agenthooksprotocol/rust-sdk/commit/6e7922c3afd7b9bcad042c8c73b350ddd4c9f357))
* provide the public Rust SDK and lazy event runtime ([#5](https://github.com/agenthooksprotocol/rust-sdk/issues/5)) ([782881d](https://github.com/agenthooksprotocol/rust-sdk/commit/782881d12ccdc7de4023afe805973a9766cd9562))


### Bug Fixes

* add SDK usage documentation ([ab47b1d](https://github.com/agenthooksprotocol/rust-sdk/commit/ab47b1d27a206ddb8a55b27e5a9f7595901f3108))
* align portable authentication with bearer and OAuth ([#4](https://github.com/agenthooksprotocol/rust-sdk/issues/4)) ([0c4579b](https://github.com/agenthooksprotocol/rust-sdk/commit/0c4579bce64108f2521870b1f9e58b07d9c38629))
* keep SDK documentation focused ([4d776fc](https://github.com/agenthooksprotocol/rust-sdk/commit/4d776fc473803d75c51942c3148cde047153cfac))
* preserve exact JSON numbers ([89198b4](https://github.com/agenthooksprotocol/rust-sdk/commit/89198b4a1d86513a8bba85ee3ef014dd315525f4))
