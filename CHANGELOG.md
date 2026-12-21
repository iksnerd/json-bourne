# Changelog

All notable changes are listed here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project follows [Semantic Versioning](https://semver.org/). Before 1.0, the Go API (packages `jb` and `sdk`) and the CLI flags may change between minor versions.

## [Unreleased]

## [0.13.4] - 2026-12-21

### Fixed
- Reading a window of events from the DuckDB store is now linear in the window instead of quadratic. `Events` re-ran the whole dedupe (a join to `runs` and two window functions) for every 2,000-row page and, from the second page on, re-fingerprinted the whole window, so a window of N events cost about N^2/2000. It now computes the dedupe once into a connection-local scratch table and reads pages of it. Same events, order, dedupe winner and returners (checked on a 45,000-event fixture by digest, and by new characterisation tests of order, ties across page edges, winners, window edges, and change detection). On synthetic data a read of 600,000 distinct events went from 16.8 s to 1.3 s. The `store changed during the read` check keeps its error (`ErrEvidenceChanged`) and its trigger (the window's row count and identity hash differ), with one change in when it fires: the window is fingerprinted when the scratch table is built and once more after the last page is fetched, before that page is yielded, instead of after every page; a page that no longer matches its stored rows is still reported at once. A save that only adds rows to the window is therefore reported at the end of the read, not before the next page, so the events of earlier pages have already been yielded by then; every detector discards a read that ends in an error. No change to the `jb` or `sdk` API surface, flags, config, the store schema or the MCP tools.

## [0.13.3] - 2026-12-20

### Added
- Three keys on a `loki` source, both opt-in, so a Loki hunt can answer what a Kibana one does. `empty_is_quiet: true` lets an empty window be quiet (complete, exit 0) when the same selector, without line filters, returned an entry in a lookback ending at the window's end (`quiet_lookback`, default `24h`, `1m` to `7d`, needs `empty_is_quiet`); with no entry in the lookback the window stays `no_records` (a dead selector is never clean) and a failed request is `unavailable`. A detector's `empty_is_quiet` is now accepted over a `loki` source that sets the key and refused, naming the source, over one that does not; a `newkey` `history` block is still refused for Loki. `contains_fold: true` writes each `contains` phrase as the RE2 line filter `|~ "(?i)<phrase>"` (the phrase through `regexp.QuoteMeta`, then LogQL quoting) so matching ignores letter case, as Kibana's `match_phrase` does; phrases are still ANDed, the default stays the case-sensitive substring, and it needs `contains`. Three new config keys, no change to the `jb` or `sdk` API surface, the store schema, the plugin wire or the MCP tools. Documented in `docs/config/loki.md` and RFC 0020; the query-builder fuzz target covers the folded filter.

## [0.13.2] - 2026-12-20

### Added
- `selector_regex` on a `loki` source (the maintainer's exception for the Loki source is extended to it): regex label matchers, `name: regex` pairs written as `name=~"regex"`, so a source can pick pods that differ by a name prefix and a restart hash (`pod: 'external-controller-.*'`) where equality breaks at every rollout. Same label-name rule and 512-character cap as `selector`; the regex is compiled as RE2 at load and a bad one is a load error; `selector` and `selector_regex` together hold at most 8 matchers; a label is in one of them, not both; `selector_regex` without a `selector` pair is refused, because a regex can match the empty value. The regex is quoted like every other value, so it cannot end the LogQL string (the query-builder fuzz target now covers it). The default source label includes the regex pairs (`loki:namespace=ingress-nginx,pod=~external-.*`), so two sources that differ in a regex do not share a label. One new config key; no change to the `jb` or `sdk` API surface, the store schema, the plugin wire or the MCP tools. Documented in `docs/config/loki.md`, which also says why `contains` cannot choose a controller: its name is not in the line.

## [0.13.1] - 2026-12-20

### Added
- Two built-in mappers so a `loki` source can read what a `kibana` source reads (the maintainer's exception for the Loki source is extended to them; no new config key, they are registry names with a `mapper_config`). `cri_unwrap` removes a container-runtime prefix (`<time> stdout F `) and optionally a JSON envelope, then runs a named built-in mapper (`inner`, with `inner_config`) on the text: `cri_unwrap` with `inner: keycloak` and `envelope_field: message` reads Keycloak in Loki with the output of the `keycloak` mapper, and `inner: nginx_ingress` reads nginx lines behind a prefix. A partial runtime line (flag `P`) is counted unparsable. `json_line` lifts named dotted paths of a JSON-per-line record (APISIX, ECS, .NET) into event fields (`fields: {client_ip: client_ip, status: response.status, ...}`); a credential-bearing path is a load error, `Raw` holds only the lifted fields, and a line that is not JSON or holds none of the paths is counted unparsable. `nginx_ingress` is unchanged and reads plain ingress-nginx lines from Loki as it does from Kibana. New packages `internal/logmap/criunwrap` and `internal/logmap/jsonline` (pure, with archtest rules and a corpus for `json_line`); tests run synthetic lines through a fake Loki and the config for all three families. A `mapper_config` that is required (`json_line`, `cri_unwrap`) no longer makes the registry report the name as unknown. Documented in `docs/config/mappers.md`.

## [0.13.0] - 2026-12-19

### Added
- A `loki` source type (RFC 0020, accepted; the feature freeze is lifted for this change only). It reads log lines from a Loki, or from a Loki data source behind a Grafana, with one read-only request, `GET <url>/loki/api/v1/query_range`. Keys: `url`, `token_env`, `tenant`, `datasource_uids`, `selector`, `contains`, `mapper`, `mapper_config`, `page_size`, `name`; ten new config keys, no raw LogQL. The token comes from the variable `token_env` names, never the file. A Grafana proxy `url` needs `datasource_uids` listing the UID it names, checked at load and again before every request. Paging is forward by timestamp; a full page that cannot move the cursor is an error. An entry's document identity is the SHA-256 of its stream labels, nanosecond timestamp and line. An empty window is `no_records`, except that a source with `contains` that returns a line without the filter is `ok` and alive (Loki gives no count, so no document total is shown). `empty_is_quiet` and a `newkey` `history` block are refused for it at load. A Grafana `Viewer` token is not read-only (RFC 0020): see `docs/config/loki.md`. New `internal/adapters/loki` with an archtest rule; `net/http` is allowed there.
- Config-key golden (`internal/config/testdata/config-keys.golden`) gains the `loki` section. No change to the `jb` or `sdk` API surface, the store schema, the plugin wire or the MCP tools.

### Changed
- `jb hunt` says "the source returned a line in the window without the filter; it does not count them" for a no-match source that cannot count, instead of "0 document(s)". `jb db rename-source` and the label-overlap warning treat `loki:<selector>` as a default label like `kibana:<index>`. The check that a detector's field is emitted by a source's mapper now covers a `loki` source too.

## [0.12.4] - 2026-12-16

### Added
- Keycloak: the mapper emits `email_domain`, the text after the last `@` of `email` (else of `username`), lower-cased, trailing dots removed, only when that text is a plausible domain. A `behaviour` rule with `key_field: email_domain` can now count registrations per mail domain, for example three `REGISTER` events on one domain in a window, with `ignore_keys` for large providers. The field holds no local part, so it is not in the personal-field list (`internal/piiguard`) and needs no `hash_keys`; `email`, `username` and `user_id` still do. The domain is shown in a finding. New field in stored events and in `docs/config/mappers.md`; no new config key. Three corpus cases gain the field; a config test runs a source and a `behaviour` rule end to end.

## [0.12.3] - 2026-12-16

### Fixed
- Kibana: a search whose connection is refused or reset (or closed before any reply) is retried inside the same call, 3 attempts in all, after waits of 250 ms and 1 s. A one-off refusal no longer makes every watcher report `watch-incomplete` for a cycle; a persistent one still does, with "after 3 attempts" in the error. HTTP statuses, partial or malformed replies, client timeouts and a cancelled context are not retried. Each retry writes one line to stderr, because the cause on the Kibana side is not known and the retry must not hide it. Documented in `docs/config/sources.md`.

## [0.12.2] - 2026-11-30

### Fixed
- Detectors: a finding summary's noun now agrees with its count ("1 request from 1 distinct key", not "1 requests from 1 distinct keys"). This covers `signature`, `fingerprint` (genuine events, filtered events, grant requests), `signup` (accounts, attempts), `newkey` (requests and events, with and without the history probe) and `behaviour`, whose "time(s)", "key(s)" and "event(s)" are now real plurals too. Only the summary text changes; tags, severities and `Detail` keys and values do not. A rule that matches a summary by its text may need its pattern updated. One helper writes the count (`internal/plural`, standard library only, with an archtest rule).
- Keycloak: the mapper emits `user_id` (Keycloak's `userId`) when the line has a real one, so a lockout rule can count accounts. `null` (no account matched) is absent, not emitted. It is personal data: `key_field: user_id` already needs `hash_keys: true` (`internal/piiguard`). `userId` is a header key, so one typed into a detail value is ignored; a corpus case pins it. New field in stored events; no new config key.
- Keycloak: the mapper emits `reason` (Keycloak's `reason` detail, for example on a token or code error) when present. It is a detail, so a username can supply it (documented, a corpus case pins it); a reason with a control character is omitted and the event kept.

### Docs
- A glossary (`docs/GLOSSARY.md`), a data-flow diagram and a "Start here" section in `docs/ARCHITECTURE.md`. The package table now lists every `internal/` package. A test (`TestArchitectureDocMatchesCode`) keeps the table, the glossary links and the operation and command counts equal to the code. The checkers also run a shared, language-neutral conformance corpus (`internal/archtest/testdata/docs-code-links-corpus/`). The README no longer says the project is private and now shows how to download and verify a release binary. The example endpoint paths in RFC 0014 and the account-abuse config page are generic.
- RFC 0020 (draft, parked): a Loki source, reachable through a Grafana data source proxy. Nothing is built.
- `behaviour`: `min_events` counts the action's events across all keys (unkeyed events included, ignored ones not); `min_events_per_key` is the per-key threshold. The config page now says so, and `TestMinEventsCountsAcrossKeysPerKeyDoesNot` pins it.

## [0.12.1] - 2026-11-09

### Fixed
- Keycloak: the client-registration rejection mapping added in 0.12.0 (`CLIENT_REGISTRATION_REJECTED`, `outcome=error`) matched any `KC-SERVICES0099` line that named the client-registration service. It now needs the phrase ` rejected request to client-registration service` on a single line; any other such line stays unparsable. A corpus case pins it. An event with no `client_ip` counts toward the whole population in `authspike` but belongs to no key (documented). No detector counts the rejection by type yet.

### Docs
- RFCs 0001-0004 and 0017-0019 match the code: 0001 and 0019 are `implemented`; moved paths, counts and test names corrected.

## [0.12.0] - 2026-11-08

### Breaking
- The evidence store has one identity rule. A store that holds an event with no document identity (every event written by jb before 0.11) is refused at open with `ErrLegacyStore` ("delete the file and hunt again"); there is no migration and no fallback read. `jb db usage` no longer reports `events_without_doc_ident` (added in 0.11.0, removed here: nothing is left to count).

### Changed
- Internal only: one parse of an HTTP status (`internal/httpstatus`), one per-indicator lookup loop for the `greynoise` and `sansisc` feeds (`internal/feedloop`), one guarded HTTP client for `bgp`, `rdap` and `crtsh` (`internal/guardedhttp`), and one checked marshal sequence for the estate and its snapshot. The three packages have archtest rules. No behaviour change is intended.
- Docs: RFC statuses match what shipped; long paragraphs in the config and command pages are lists; the README has a "Set it up with your agent" section.

## [0.11.0] - 2026-11-08

### Breaking
- The public Go package moved from the module root to its own directory: import `github.com/iksnerd/json-bourne/jb` (the package name is still `jb`). The module path and `go get github.com/iksnerd/json-bourne` are unchanged; only the import line changes. The repo root now holds no Go files. The API surface goldens moved to `jb/testdata/api/` (`go test ./jb -run TestAPISurface -update-api`).
- Layout: `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md` and `SECURITY.md` moved to `.github/`; `schemas/` to `docs/schemas/`; the example plugins to `examples/plugins/` (import path `github.com/iksnerd/json-bourne/examples/plugins/<name>`); `docs/CONFIG.md` is an index and its sections are pages under `docs/config/`; the README reference moved to `docs/COMMANDS.md`, `docs/LIBRARY.md`, `docs/MCP.md` and `docs/COMPONENTS.md`.

### Fixed
- `jb estate promote` refuses a snapshot whose baseline changed since `jb estate refresh` ("baseline changed since the snapshot; refresh again"), touching no file. Snapshots record the SHA-256 of the baseline they were taken against in a new optional field, `based_on_sha256`; promote checks it before archiving and again just before the replace. A snapshot written by an earlier version has no digest and must be refreshed again before it can be promoted. `jb estate facts import` changes the baseline, so it invalidates open snapshots: refresh again after an import. Before, an edit made between refresh and promote was silently overwritten (the existing facts test had this bug and now asserts the refusal).
- The watcher lock file and its PID read no longer block or misread when the path is a FIFO, device or directory; they fail with a clear "not a regular file" error, a PID file over 64 bytes is ignored, and a directory at the lock path is refused (`Probe` used to report it free). The archtest rule for the lock package now allows `internal/safefile` and nothing else.

### Changed
- The evidence store refuses to save an event that has no document identity (`core.ErrNoDocIdentity`, error text "event N of run R has no document identity"). The source that produced it ends the hunt incomplete and nothing of its run is stored; the previous contents of the run stay. The Kibana source is unaffected (it always names a document scope and key). A custom source must implement `core.DocScoped` and set `Event.DocKey`. Rows written before store schema 4 keep the old label-dependent read rule; the reader's fallback for them can be deleted once `jb db usage` reports no such rows.
- `jb db usage` reports `events_without_doc_ident`, the number of stored events written before schema 4 (a row count, not recent data: only prune or compaction removes them).
- Removed six functions nothing called (`inspectCase`, `chooseCaseConfig`, `insideDir`, `casePlan.keepOut`, `loadCaseConfig` in `cmd/jb`; `mcp.Sanitize`; `config.CaseCommands`). `make deadcode` lists what no command reaches (informational, not a gate: the public Go API and test helpers show up in it by design).
- `go.mod` lists `templ`, `graph` and `pflag` as direct dependencies, as the code uses them.

## [0.10.5] - 2026-11-07

### Fixed
- `jb db rename-source` also rewrites the returners list of a document (a sorted set that includes the owner), renames labels that appear only as returners, and keeps membership when `--merge` drops duplicate rows.
- `jb db compact` copies `events.returners` and `events.doc_ident` and verifies a content digest of every copied column, not only row counts and raw bytes. A guard test fails when a migration adds an `events` column that the copier does not copy.
- Re-saving a run's events clears the run's `pruned_at` marker. Stored returners are normalised on save (sorted, deduplicated, owner included) and an empty label is refused.
- Hunt: a document shared by overlapping sources is one event across hunts, even when the source that stores it changes (store schema 4, `events.doc_ident`; rows written before schema 4 are not backfilled). When ownership falls back, the stored copy is the owner's own normalisation. The shared-scope buffer limit counts mapped fields, returners and every retained copy, and clones what it keeps.
- Hunt: a source that is not part of a shared scope also stores its document identity as a digest of the cluster scope and the document key, so two clusters that hold the same index and `_id` are two documents. The same documents stored under a renamed source label are counted once, and `jb db usage` and the hunt warning no longer report that pair as double-counted.
- A paged `Events` read that spans a write now returns an "evidence changed" error (`core.ErrEvidenceChanged`) instead of silently dropping rows; a detector read that hits it is incomplete.
- `jb hunt`, `activity`, `search` and `watch` refuse a window that is not a whole number of seconds (usage error, exit 2). Before, two different historical windows could share one run id.
- The Kibana adapter reads every count (`doc_count`, `hits.total`) as an exact integer; a fractional, negative, non-numeric or over-int64 count is a malformed reply that makes the source INCOMPLETE. It was silently truncated before.
- The watch state, watch status and alert log readers refuse anything that is not a regular file (a FIFO no longer hangs them) and cap how much they read.
- Opening a store fails with a named error when the migration ledger has gaps or the `events` or `runs` columns do not match the recorded schema version, read-only opens included. Saving a finding with a severity outside the defined range is an error.

### Docs
- Trust model notes for plugin pins and case paths (`docs/PLUGINS.md`, `docs/CASE-SPEC.md`).

## [0.10.4] - 2026-11-07

### Fixed
- Watch: a remembered outage is no longer reported as recovered when its component is missing from the hunt result (for example removed from the config). It recovers only when the component finishes OK.
- Watch: if the `watch-gap` alert is not delivered, the coverage edge no longer advances, so the unexamined time is reported on the next completed cycle.
- Plugin host: `Close` no longer waits for a request in flight; it ends the child and the request fails ("host closed during the request", not counted as a breaker fault). `Breaks()` and `Manifest()` no longer block behind a request. The open-breaker error now says it stays open for the rest of the run.
- SDK: a panic in `Plugin.New` is a response error instead of a crash of the plugin process.
- MCP: a `tools/call` whose id is still in flight is refused with -32600 instead of orphaning the first call's cancellation. `jb mcp` ends and returns the error when its output cannot be written, instead of continuing.
- `jb estate promote`: if the old baseline was archived but could not be replaced, the error names the archive and says the baseline is unchanged. Promoting again reuses an identical archive instead of failing or writing a duplicate.

- MCP: request ids are matched by their raw JSON token, so `1`, `1.0` and `"1"` are different ids and large ids that differ only in low digits no longer collide; a cancel can no longer hit the wrong call.
- Estate: saving a baseline syncs the file before the rename and the directory after it; archive and snapshot writes also sync their directory.
- Hunt: re-running a historical hunt (`--until`) where a source now returns nothing but its index is alive keeps the earlier events stored under that run id, as before, and the report now says so ("no match in this fetch; kept N event(s) stored under this run id earlier; index alive"). The status is unchanged. `SourceResult` gained `Kept` and `NoMatchText()`.
- `jb watch --every` (and `WatchOptions.Every`) refuses an interval below 5s. Run ids have one-second resolution, so faster cycles shared a run id, replaced each other's stored run and shared the webhook cap.
- `jb watch`: when only an optional alert sink (a webhook) refuses the end-of-cycle heartbeat, the single CYCLE line in `watch.log` now says FAILED, matching the report and exit code; before it said QUIET or FINDINGS. The webhook now receives the heartbeat before the log line is written, and an optional sink may receive it even when the required log then refuses it.

### Changed
- Tests: sequence tests for repeated hunts on the real store, watch cycles and restarts, the plugin host, the MCP session and estate promotion. Internal: the MCP call table is a small type with documented ownership.

## [0.10.3] - 2026-11-07

### Fixed
- Hunt: a document two sources of one cluster both returned is stored once, and the store now keeps which sources returned it (store schema 3, a new `events.returners` column, migrated on first open). A detector scoped to a source reads the documents that source returned from the stored evidence, so a later hunt whose own fetch does not return them again no longer makes it read nothing. Across runs the set is the union of what the stored runs recorded.
- Hunt: the stored copy of a shared document is owned by the smallest source among those that read cleanly. A source that failed (its run is rolled back) no longer takes a document with it that a healthy source also returned; the hunt is still incomplete.

## [0.10.2] - 2026-11-07

### Fixed
- Hunt: the events of sources that share a cluster are held in memory until every source is read (the stored copy is chosen by the smallest source name). That buffer is now bounded (256 MiB estimated); past it the source fails and the run is incomplete, with an error that says what to change, instead of the process running out of memory on a large window.
- The `newkey` history probe used the first source's `key_match` and time field for every source on a cluster, so a known key could count as new depending on source order. Sources with the same settings still share one request; sources with different settings are probed separately and their counts add, in a fixed order.
- Hunt: a document two sources of one cluster both return is stored under the smallest source name that returned it, not under whichever source read it first, so hunting twice with the sources in the other order, or with concurrent reads, stores the same rows instead of doubling them.
- Hunt: a detector scoped to a source reads the documents that source returned by document identity, not by content, so two different documents with identical contents are two documents and a document with no identity is attributed only to its own source.

## [0.10.1] - 2026-11-07

### Added
- `jb serve` Timeline: `gaps=1` hides plain cycles (QUIET or FINDINGS, no reported gap) and keeps the "no cycle recorded" markers, the findings and every INCOMPLETE, FAILED or gap-reporting cycle, with one summary line per watcher (plain cycles not listed, retention horizon); a link switches back to all cycles. Render only, no new query; every notice stays. The default view is unchanged.

## [0.10.0] - 2026-11-07

### Added
- `jb serve`, RFC 0019: a Timeline page (`GET /timeline`) shows the saved findings and the cycles of every watcher of the case, named or not, newest first on one page, as a table and as server-rendered SVG lanes. Filters: `w` (`1h`, `6h`, `24h`, `7d`; window ending now), `watcher` (repeatable; `_` is the unnamed watcher) and `sev` (repeatable). A "no cycle recorded" row marks a span between two cycle lines, or after the last one, longer than 3 intervals of the watcher (the factor and the strict comparison of `jb watch status`); it says that lines are absent and not why. A watcher with no readable `watch-status` record has no interval, so no gap is judged and the page says so. Cut results (500 findings, 500 cycles per watcher, 16 watchers, the 256 KiB log read bound) are shown as INCOMPLETE before the table. Severity and verdict are text and shape, never colour. No new script, file format or config key; the store question has a 3 second limit and the cycles still render if it fails. Not covered by a test: rendering in a real browser beyond the smoke test described in RFC 0019.

### Fixed
- The built-in Keycloak mapper counted Keycloak's one-line client-registration policy rejection (`KC-SERVICES0099: ... rejected request to client-registration service ...`) as unparsable, which raised a false HIGH unparsable-share warning. It now maps to a typed event, `event_type` `CLIENT_REGISTRATION_REJECTED` with `outcome` `error` and the log time. The type is a constant, so no text from the line reaches a field, and `client_ip` is absent because the line carries none. A `KC-SERVICES0099` line without the registration service name stays unparsable.
- `jb serve`: the Watch page read the words `CYCLE QUIET` inside the text of an `ALERT` line as the last cycle and could show a healthy verdict. It now reads a cycle only from an anchored end-of-cycle line.

## [0.9.0] - 2026-11-07

### Breaking
- Go API (RFC 0017, step 6): `jb.Config` is opaque and `jb.EstatePorts` is removed. `Config` had been an alias of an internal type, so its fields and its `Build*` methods (which return internal types) were public by accident. It now has no exported field or method; `LoadConfig` and every function that takes a `*Config` keep their signatures. Migration: build a `Config` with `LoadConfig` and pass it on; a program that read a field or called a method of `Config` must read the YAML file itself. `EstateOptions.Ports` and `EstatePorts` are gone: they could only be set by code inside this module, so the zero value, which builds the real adapters, is the only value an outside program could use. The `estate.external` switch is enforced as before. `--output json` and the CLI do not change.

### Fixed
- A YAML file with one mapping of many keys stalled the loader (yaml.v3 decodes a mapping in time quadratic in its key count: about 45 s for 100,000 keys, a 1 MiB file). Case, actor, estate, snapshot, config and plugin allowlist files with a mapping of more than 1000 keys are now refused at load, before the decode.

## [0.8.0] - 2026-11-07

### Added
- `jb serve`, render-only (no new route, store query or data source): a node's record shows the assessments (opinion) that cite each fact group next to it, and every basis entry `node#key` as an in-page or cross-node link, or as "unresolved" when it names nothing in the map; which estate files (by estate `id`) and which layer hold the node, so a node id in two files shows both; the node's edges grouped by relation with direction, other node, source, method, confidence and time; a fixed order for facts (key, time, value), assessments (decided time, id), edges and absences, so two loads of unchanged data are byte-identical; and a "copy this record as plain text" button, built in the browser from what the page shows by one new script file (`sheet-copy.js`) served from the binary. Not covered by tests: the copy, the anchor scroll and the button reveal in a real browser. An edge's index in its `/estate/edge` link still follows file order.

## [0.7.1] - 2026-11-07

### Added
- `jb serve`, render-only (no new route, store query or data source): a node's record groups its facts by key, each value with its source, method and time; it lists the assessments that cite the node in their basis, under the same opinion notice; the estate graph shows an edge-kind legend with a count per relation and an edge-confidence filter (`?confidence=stated|inferred`, repeatable) that works with the node-kind filter; a search box finds nodes by id or label (`/`, Escape, arrow keys); and two buttons save the drawn graph as SVG or JSON, built in the browser. Two new script files are served from the binary; there is still no inline script. Not covered by tests: the behaviour of the search keys and the export in a real browser.

### Fixed
- The `newkey` history probe grouped sources by their literal index expression, so two sources on one cluster with overlapping patterns (`logs-*`, `logs-web-*`) counted the same documents twice and a new key could read as known. It now probes each cluster once over the union of its sources' index expressions and sums across clusters.
- A detector scoped to one source (`sources:`) could read none of the documents an overlapping source on the same cluster had returned first, and the hunt still reported complete. A shared document is still stored once, and every detector whose scope includes any source that returned it now reads it, once.
- A Kibana search reply with `timed_out: true` or a failed shard (`_shards.failed` > 0) was read as complete, so low counts could hide activity. Fetch pages, the liveness probe, `CountKeys` and `CountAll` now fail with a partial-response error that marks the run incomplete and echoes no body.
- An estate, snapshot, case or actor file with a self-referencing alias crashed `jb` with an unrecoverable stack overflow, and an alias expansion bomb hung it, in the credential scan before strict validation. The scan now refuses a cyclic alias, nesting deeper than 64 levels and more than 100000 expanded nodes with a load error.

## [0.7.0] - 2026-11-07

### Added
- `newkey` takes an optional `history: {lookback, min_events, max_candidates}`: for the keys that meet `min_hits`, jb asks each distinct index one unfiltered count of every candidate over `[window.From - lookback, window.From)`, and a key under `min_events` is a finding (the history replaces the preceding-window baseline). A failed probe, a candidate beyond `max_candidates` or an index with no events in the lookback makes the run incomplete, never quiet. A kibana source takes `key_match: {field, mode: term|phrase}` (no default mode) and implements the new optional port `core.KeyCounter`; `core.KeyHistory` and `core.HistoryDetector` are the other new ports. Config accepts `history` only when every source the detector reads is a kibana source with `key_match` (RFC 0014).
- `newkey` takes `min_severity` (`high` or `critical`) and `note`: a floor applied after the empty-baseline drop that can only raise a finding, with the parse and apply logic shared with `behaviour` in `internal/severityfloor` (RFC 0011 amendment).
- An estate file takes an optional top-level `subject`, `operated` or `adversary` (absent is unclassified). Snapshots copy it and `promote` keeps it, `jb estate diff` refuses two files of different subjects with a usage error, and the Estate page groups maps under "Operated", "Adversary and third-party" and "Unclassified" without merging nodes, edges or corroboration across files (RFC 0015).
- `jb estate facts import` reads standard input when the file is `-`, and accepts JSON lines (a header object, then one entry object per line) as well as the single document, so a tool's output can be piped in. The library takes `EstateFactsImportOptions.Input`. The 1 MiB and 5000 fact caps apply to the stream, and an entry error names the entry by number.

### Fixed
- `jb watch` reported `gap=false` through an outage. An incomplete cycle advanced the edge of what counted as examined, so a source down for longer than the window left the span between the last completed window and the first completed window after the outage unexamined, with no gap reported. The edge now moves only on a cycle where nothing failed. A gap is raised once, on the first cycle that completes after the outage, and says how much time was never examined and between which times. An outage shorter than the window still gives no gap. The gap state is in memory, so a restart during an outage forgets it.

### Changed
- Behaviour change: the recovery cycle after an outage longer than the window can now be `INCOMPLETE` with a `gap` and a `watch-gap` alert. An incomplete cycle never carries a gap. The gap text no longer reports time since the last cycle.
- The `last activity` time of a `jb activity` ACTIVE line now names the subject that holds it, for example `(pago-actor, 18h0m ago)` or `(password-reset, rare action, 2h0m ago)`. The time is still the newest of any active subject, so a rare action's time (another party's password reset) read as "the actor was last seen then"; the table shows each subject's own time. `ActivityResult.Last` and the JSON are unchanged.

## [0.6.0] - 2026-11-06

### Added
- The Estate page filters nodes by kind (an htmx fragment with a repeatable `kind` parameter) and draws edge weight from the number of distinct corroborating sources (line width) and the age of the newest claim (dashed after 90 days), computed at load with nothing stored in the file. The record of an `ip` node loads, on demand, its latest reputation per source and the last time the address appeared in stored events (30 days, 3 second limit, four distinct states, no verdict colour); loading the map never queries the store (RFC 0001). `core.DashboardStore` gains `LastSeen`; `estategraph.Build` takes an `Options` struct.
- A config whose `commands:` is exactly `[intel]` may omit `sources` and `detectors` and hold only `feeds:`, `intel:` and optionally `store:`, since `jb intel` reads no source. It needs at least one feed, and `jb case check` accepts it. Every other config, including `commands: [intel, hunt]` and one without `commands:`, still fails with `sources: at least one source is required`. `jb hunt`, `jb watch`, `jb activity` and `jb actor status` refuse such a config with a usage error that names the config and the command.

### Changed
- `jb hunt` and `jb activity` now run through `jb.Hunt`, `jb.HuntCase` and `jb.Activity`, so the command line and the Go package share one implementation. The results carry the operator advice as `Notes`, and `HuntOptions.Notice` and `ActivityOptions.Notice` stream it while the call runs. CLI flags, output and exit codes are unchanged, with one ordering exception: `jb hunt --case ... --until T` with `--window` over 31d now reports that usage error before any case note or case error (RFC 0013).

## [0.5.0] - 2026-11-06

### Breaking
- `jb.estate/v1` and `jb.estate-snapshot/v1` files are refused with a message that names both versions. To migrate, change `apiVersion` to `jb.estate/v2` in each estate file (nothing else changes). Rewrite snapshot files the same way (`jb.estate-snapshot/v2`, and `jb.estate/v2` in the body), or regenerate them with `jb estate refresh`. `diff --output json` gains keys (`facts`, `value`, `subject`); none is removed (RFC 0001).
- `jb.WatchStatus` returns a `*WatchStatusResult` (`Checked` and `Watchers`) in place of a slice of `WatcherStatus`. `jb watch status --output json` is unchanged.
- `jb db status` accepts `--case DIR`, and `--config` is no longer required with it. Its `--config` help text changed.
- Errors returned by the Go package no longer start with `jb: `; the command line adds its own. A caller that matched that prefix matches the message instead, or uses `jb.IsUsage` (RFC 0013).
- The address errors of the dashboard no longer name `--addr` or `--allow-remote`. Match `web.ErrNotLoopback` and `web.ErrBadAddr`; `jb serve` still prints the flag hints.
- `jb db usage` reports a failed overlap check instead of "no overlap", and `jb db status` on a missing store says so before opening it (same exit code, nothing created).

### Added
- `jb operations [--tool]`, `jb.Operations()`, `jb.Call()` and `jb.CallTool()`: every operation is defined once from its option struct (`jb:` tags), one check validates the arguments for every surface, and the committed `docs/operations.json` lists all 22 (RFC 0010). 13 commands register their flags from their operation; a test pins every command's flags.
- `jb mcp [--allow NAME ...]`: an MCP server (revision 2025-11-25) on standard input and output. It lists only read-only operations; a mutating one needs `--allow NAME` and `apply=true`. `hunt` and `activity` run with the store off. Strings from evidence are cut at 256 characters and stripped of control characters (RFC 0010).
- Estate v2 (RFC 0001): `service` nodes, `facts` and `assessments`; drift compares facts; `jb estate facts import [--apply] FILE` reads one neutral JSON file under the source role `scan-cache` and never the network; the dashboard shows facts, and assessments marked as opinion.
- The results of `hunt`, `activity` and `watch_status` marshal to the same document `--output json` prints, so they carry the CLI keys over `jb.Call` and `jb mcp`.
- Go API, one function per command (RFC 0013): `CaseCheck`, `Doctor`, `ActorStatus`, `DBStatus`, `DBUsage`, `DBPrune`, `DBCompact`, `DBRenameSource`, `Intel`, `EstateIP`, `EstateASN`, `EstateDNS`, `EstateCT`, `EstateRefresh`, `EstateDiff`, `EstatePromote`, `DashboardHandler` and `Serve`. The JSON result types of those commands now belong to the package, and the commands print them. The mutating `DB*` functions are a dry run unless `Apply` is set. See the README table.
- `jb.Reputation` and `jb db reputation (--config FILE | --case DIR) [--indicator IP ...] [--source NAME] [--since TIME] [--until TIME] [--limit N] [--latest] [--output table|json]`: a read-only reader for the stored reputation rows (indicator, verdict, observed, source), capped at 10000 rows; a result cut at the cap is marked `truncated` and exits 1. `--latest` keeps the newest row per indicator and source.
- `HuntOptions.Search` and `SearchField` (the `jb hunt --search` options); refusals are `jb.UsageError` and send nothing. `Result.SearchAbsent()` says a term is absent from a live index; `Result.Complete()` is unchanged.
- `DashboardOptions.AllowedHosts`: an exact list of Host values for a handler behind a reverse proxy, so the Host check stays on (RFC 0003).
- `jb case check` notes a command that two configs of the case declare, since `jb COMMAND --case` will then ask for `--config`.
- `jb activity` prints the age of the last genuine event beside the verdict, for example `last activity 2026-11-05T11:09:00Z (51m ago)`; JSON is unchanged.

## [0.4.0] - 2026-11-06

### Breaking
- `jb hunt` can list findings while a detector's status is not `ok`; read `complete` first. `jb activity` can read ACTIVE with `complete` false, and then exits 1; before, ACTIVE with an incomplete source exited 0. `jb watch` alerts an incomplete detector's findings (RFC 0012).
- `jb case check DIR` is now `jb case check --case DIR`; the positional directory is removed (RFC 0007).
- A config file may declare `commands:`; a case with several configs picks the one that declares the command, and the error otherwise lists every config with its commands. A config with `commands:` is refused by an older `jb` as an unknown key (RFC 0008). `examples/case` now lists two configs.
- `config.UsageError` is removed (internal); use `core.IsUsage`. The unset-credential error now continues after "is not set" with a hint (RFC 0005).
- `jb watch --output json` without `--once` is a usage error. `evidence/` gains a `watch-status[.NAME].json` file per watcher, and `runlock.Acquire` retries a refusal for up to 40 ms (RFC 0006).
- The mapper protocol and the file formats carry no compatibility promise before a public release (CONTRIBUTING.md); RFC 0004 is withdrawn.

### Added
- hunt, activity, watch: findings a detector returns beside an error are now kept and reported, and the run stays incomplete; `activity` reads ACTIVE and incomplete (RFC 0012).
- behaviour: rare actions take `min_severity` (a floor; `critical` needs a `note`), `note` and `min_events_per_key`; keys dropped at `max_keys` with no key at the threshold make the run incomplete, not quiet (RFC 0011).
- `jb.UsageError` and `jb.IsUsage` tell a Go caller a caller mistake from a failure; the CLI's exit 2 uses the same type. `--output table|json` on `watch --once` (cycle report), `db status`, `db rename-source`, `db compact` and `estate promote`. `jb activity --help` explains its fixed 24h window (RFC 0005).
- `jb watch` writes a machine-readable status record (`watch-status[.NAME].json`, `jb.watch-status/v1`); `jb watch status` and `jb.WatchStatus` report each watcher as running, stale, stopped or unknown (RFC 0006).
- `jb case show --case DIR` and `jb.CaseShow` print what one config of a case would run, without reading the environment (RFC 0007).
- `jb hunt` and `jb activity` gain `--no-store` (Go: `NoStore`): the same run over a private temporary store that is deleted on return; the output says `not stored`, and hunt and activity JSON gain a `stored` field (RFC 0009).
- docs/rfcs/0005 to 0009 (drafts) and 0010 (operations, draft).
- docs/rfcs/README.md, docs/spec/README.md and docs/rfcs/0000-template.md: the RFC process, the index of specs and the RFC template. A test in `internal/archtest` checks the form of every RFC.
- docs/rfcs/0001-estate-v2.md: a draft RFC for `jb.estate/v2` (per-host facts, separate assessments, a `service` node kind, live overlays in the dashboard). Not accepted; nothing in it is implemented.
- docs/rfcs/0002-mapper-plugin-protocol-v1.md: back-fill RFC for the mapper plugin protocol at `v: 1` (scope, reasons, limits, trust model, drawbacks, conformance). The normative text stays in docs/PLUGINS.md.
- docs/rfcs/0003-dashboard-security-model.md: back-fill RFC for the security model of `jb serve` (read-only, loopback and Host check, the Content-Security-Policy, vendored pinned scripts, escaping rules), with each rule's test and the rules that have none.

## [0.3.1] - 2026-11-06

### Fixed
- `--config` with `--case` (and `Config` in `jb.HuntCase`, `jb.Watch`, `jb.Activity`) now accepts a relative path to a file inside the case, such as `config/drafts/x.yaml`: it is tried against the case directory, then the working directory, and must still resolve inside the case. Before, only an absolute path or a listed config worked.

### Added
- `jb db prune --run ID` (repeatable, at most 20) removes the events of exactly the named hunt, activity or search runs, whatever their age, for a one-off run that `--keep-latest` would keep. The id is matched whole, watch ids and unknown ids are refused (an unknown id deletes nothing), and it cannot be combined with `--kind`, `--older-than` or `--keep-latest`. Same dry run, one transaction and checked counts as the existing prune.

## [0.3.0] - 2026-11-06

### Changed
- **The dashboard (`jb serve`) is rebuilt** with templ components, htmx partial updates and Tailwind, from design tokens (shadcn/ui names, a neo-industrial dark theme with sharp edges). The Estate page draws an interactive d3 graph with a label on every connection; selecting a node or a connection opens its record and its connections in a sheet. Findings can be filtered by text and severity; the Watch panel refreshes itself. New Go packages: `internal/estategraph` (built on `dominikbraun/graph`) and the dashboard's primitives (card, alert, badge, sheet).
- **The Content-Security-Policy changes** from `default-src 'none'` (no script at all) to `script-src 'self'; connect-src 'self'; form-action 'self'`. Scripts are the vendored, hash-pinned htmx and d3 and two small files of this project; there is still no inline script, no eval and no other origin, and the dashboard stays GET-only and read-only. See docs/ARCHITECTURE.md and docs/THIRD-PARTY.md.
- New dependencies: `github.com/a-h/templ` and `github.com/dominikbraun/graph`. The `jb` and `sdk` packages do not import them.

### Added
- `GET /favicon.ico` answers 204 with the security headers, so a browser's first visit no longer logs a 404.
- `jb.DefaultWindow`, `jb.DefaultActivityWindow` and `jb.DefaultWatchEvery`: the defaults of the Go functions, now constants. A test fails if they differ from the defaults of the CLI commands of the same name.
- docs/adr/0001-relationship-to-other-plugin-specifications.md: `jb` is independent of the maintainer's draft plugin specifications, its mapper protocol is frozen at `v: 1` as its own, it has no action role, and what it would take to change that.

### Known gaps
- The Go functions lack some CLI options. `Hunt` and `HuntCase` have no equivalent of `--search` and `--search-field`, and no JSON or table output (a caller has the `Result` value). They are added when a caller needs them.

## [0.2.1] - 2026-11-06

### Security
- Release binaries are built with the current Go 1.26 patch release. Built with the latest Go 1.25 patch release, v0.1.0 and v0.2.0 carry 12 standard-library vulnerabilities that `govulncheck` reports (one path is the HTTP client of the certificate-transparency lookup). `go.mod` still allows Go 1.25 for library users; build from source with a current Go.

## [0.2.0] - 2026-11-06

### Added
- `jb.HuntCase(ctx, caseDir, opts)`: hunt inside a case with the rules of `jb hunt --case` (case checks, evidence-directory git guard, actor files for the fingerprint detector, store under the case's evidence directory, the case's default window).

- `jb.Watch(ctx, caseDir, opts)`: the named watcher loop of `jb watch` (own state, log and lock per name, TTL dedupe, retention only of its own runs, one watcher per name). A cycle that did not finish is `CycleIncomplete`, never quiet.
- `jb.Activity(ctx, caseDir, opts)`: `jb activity --case`: ACTIVE, QUIET or INCOMPLETE over a window (default 24h); INCOMPLETE is never QUIET.

### Fixed
- Release workflow uploaded `jb_test.go` as a release asset; it now uploads only the archives and checksums.

## [0.1.0] - 2026-11-06

First tagged release.

### Added
- `jb` CLI: `hunt`, `activity`, `actor status`, `watch`, `intel`, `estate`, `case check`, `doctor`, `db` and `serve`.
- Go package `github.com/iksnerd/json-bourne` (`jb`): `LoadConfig` and `Hunt`.
- Go package `github.com/iksnerd/json-bourne/sdk`: the plugin side for writing mapper plugins, standard library only.
- Example mapper plugins under `plugins/`: `jsondoc`, `kvlines`, `regexlines`.
