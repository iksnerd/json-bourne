# RFC 0020: A Loki source, reachable through Grafana
Status: implemented
Scope: how `jb` reads log lines from Loki, directly or through the data source proxy of a Grafana, as a source that obeys every rule the Kibana source obeys. The maintainer lifted the feature freeze for this one change on 2026-12-19; every other command, port, file format and config key stays frozen. Unreleased.

Accepted: 2026-12-19 by the maintainer

## Summary

Grafana stores no logs. It queries data sources, and the logs an incident responder wants sit in the backend behind it, most often Loki. This RFC adds one source type, `type: loki`. It sends one kind of request, a read-only `GET <url>/loki/api/v1/query_range`, to a base `url`. The `url` is a Loki, or the data source proxy of a Grafana (`https://grafana.example.com/api/datasources/proxy/uid/<uid>`). Nothing in `jb` is specific to Grafana.

The config is data, as it is for the Kibana source: a label selector and optional line filters. `jb` compiles them to LogQL. There is no raw LogQL key. Log lines go through the mapper registry that the Kibana source already uses, plugin mappers included.

A Loki source keeps the Kibana-source rules from [WRITING-A-SOURCE.md](../WRITING-A-SOURCE.md): zero lines is `ErrNoRecords`, an unreachable or refusing backend is `ErrSourceUnavailable`, a line that cannot be parsed is counted and never dropped, and a number that was not fetched is never reported.

## Motivation

An operator keeps ingress logs in Loki and looks at them in Grafana. Today `jb hunt` has one log-store source, `kibana`, so that operator cannot hunt with `jb` at all. A second backend also shows whether the source contract in `core.Source` is as narrow as the docs claim.

The request says "Grafana". Grafana is the door and Loki is the source. A user with Loki and no Grafana needs the same code, so the type is named for what it reads.

## Conventions

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC 2119] [RFC 8174] when, and only when, they appear in all capitals, as shown here.

A *stream* is one set of Loki labels and its entries. An *entry* is a nanosecond timestamp and one log line. The *base url* is the `url` key.

## How this design was made

1. **Workflow first.** The operator writes a URL, the name of a token variable, which streams to read and which lines to keep. Those are the keys. No LogQL, no data source id and no Grafana version appears in them.
2. **One URL, no `via: grafana` switch.** A Grafana proxy path and a Loki root differ only in the prefix before `/loki/api/v1/query_range`. A mode key would add a branch for no new behaviour.
3. **Config is data.** `filterClause` in the Kibana source says why: the config is data a case carries, not a query language. A raw LogQL key would let a case file run any query the token allows and would need its own escaping rules.
4. **Reuse the mapper registry.** The Loki source builds the same raw document the Kibana mappers read and calls the same mappers. Plugin mappers work unchanged.
5. **Say what Loki cannot do.** Loki returns no total hit count and no document id. The design records that and does not invent either.

## The design

### Config

Ten keys, all new (the nine below and `datasource_uids`, added at acceptance; see Changes).

```yaml
sources:
  - type: loki
    name: loki:ingress                  # optional; default "loki:" + the selector
    url: https://grafana.example.com/api/datasources/proxy/uid/abc123
    token_env: JB_LOKI_TOKEN            # the NAME of a variable; sent as "Authorization: Bearer <value>"
    tenant: team-a                      # optional; sent as X-Scope-OrgID
    selector: {app: ingress-nginx, env: prod}
    contains: ["/login"]                # optional; every string must appear in the line (AND)
    mapper: nginx_ingress               # same registry as kibana; default "default"
    datasource_uids: [abc123]           # Grafana proxy only: the UIDs this source may read; the UID in url must be listed
    mapper_config: {}                   # only with mapper: plugin:<name>, as for kibana
    page_size: 1000
```

| Key | Type | Rule |
|---|---|---|
| `url` | string | Required. `https` unless the host is loopback. No query string, no userinfo. |
| `token_env` | string | Optional. Upper-case letters, digits, underscore, as `api_key_env`. A pasted token is refused, not echoed. |
| `tenant` | string | Optional. One tenant. The `a\|b` multi-tenant form is not supported. |
| `selector` | map | Required. 1 to 8 pairs. Names match `[a-zA-Z_][a-zA-Z0-9_]*`. Values are non-empty strings. Equality only. |
| `selector_regex` | map | Optional (added 2026-12-20, see Changes). Regex matchers `name=~"re"`; same name rule; 1 to 512 characters; compiles as RE2; a label in `selector` or here, not both; with `selector` at most 8 matchers; refused without a `selector` pair. |
| `contains` | list | Optional. At most 8 strings, each 1 to 256 characters, no control characters. |
| `datasource_uids` | list | Required when `url` names a Grafana data source (`/api/datasources/proxy/uid/<uid>`), and it must list that UID; refused when `url` names none. 1 to 16 UIDs of `[A-Za-z0-9_-]{1,64}`. The adapter checks it again before every request. |
| `page_size` | int | Optional. 1 to 5000. Default 1000. |
| `name`, `mapper`, `mapper_config` | | As for `kibana`. |

`jb` refuses an unknown key (strict decode, as today) and a duplicate source `name` (as today).

### The request

For a window `[From, To)` the source sends

```
GET <url>/loki/api/v1/query_range?query=<logql>&start=<From ns>&end=<To ns>&limit=<page_size>&direction=forward
```

and builds `<logql>` as `{name="value",...}` followed by one `|= "text"` per `contains` entry. Label values and filter text are written as LogQL double-quoted strings: `\` and `"` are escaped, and a value with a control character is refused at load time. The Loki page says `start` is inclusive and `end` is exclusive ("Loki returns results with timestamp greater or equal to this value" and "lower than this value"), so the request matches the half-open window of `core.Window` exactly.

### Paging

One request returns at most `page_size` entries. A page is the earliest `page_size` entries across all matching streams, grouped by stream: inside one stream the entries are in time order, but the streams follow each other in the result, so the flattened page is not in time order (measured, see Conformance). The source sorts each page by timestamp before it yields.

When a page holds exactly `page_size` entries, the next request sets `start` to the greatest timestamp in the page. That entry, and any other with the same timestamp, is returned again, and the source drops it by its document key. If a whole page has the same timestamp as `start`, the cursor cannot advance. The fetch then yields an error that names the timestamp and the `page_size`, and stops. It does not loop and it does not skip. A timestamp with more entries than `page_size` therefore needs a larger `page_size`, up to the server's cap.

### Document identity

Loki gives an entry no id. The source sets `Event.DocKey` to `loki:` plus the SHA-256 of the stream's labels (sorted by name), the nanosecond timestamp and the line. Two entries with the same labels, timestamp and line are one document. Loki also returns such entries once (measured), so the key loses nothing that Loki itself kept.

### The raw document and the event

The source builds this document for the mapper, and stores it as `Raw`:

```json
{"@timestamp": "<RFC 3339 with nanoseconds>", "message": "<the line>", "labels": {"app": "ingress-nginx"}}
```

Each label is also copied to a top-level key `label.<name>`. The names `@timestamp` and `message` are the ones the Kibana mappers read from a Filebeat document; Open question 8 asks that the mappers are checked before the keys are fixed.

### Empty, dead and quiet

A fetch that yields no entry returns `core.ErrNoRecords`. The source then sends the same request with `contains` removed and `limit=1`. A result there is recorded as `Probed`, as the Kibana source does, so the status can tell a quiet filter from a dead selector. Loki gives no total, so `Stats.HitsTotal` and `Stats.IndexTotal` stay unset. The source MUST NOT put an estimate in either field.

In this RFC as accepted, a Loki source is refused by `empty_is_quiet` and by a `newkey` `history` block (since 2026-12-20 `empty_is_quiet` can be accepted by an opt-in on the source: see the decision log), with a load-time error that names the source. Both need a count that Loki's `query_range` does not return. A hunt over a quiet Loki window therefore ends `INCOMPLETE`, never clean. Open question 7 covers counting later.

### Errors

| Condition | Result |
|---|---|
| Connection error, timeout (120 s, as the Kibana client), 401, 403, 429, 5xx | `core.ErrSourceUnavailable`. The message has the status code and no response body. |
| 400 | `core.ErrSourceUnavailable` with "loki refused the request; check page_size and selector". No body. Loki answers 400 with a plain-text reason, for example when `limit` is above the server's cap or the query does not parse. |
| 2xx with a content type that is not JSON, or a body that is not the `streams` shape | `core.ErrSourceUnavailable`. A guard: the local run saw a JSON 401 for a missing or wrong token, not an HTML login page, but a proxy or SSO gateway in front of Grafana can return one. |
| A redirect | Not followed. `core.ErrSourceUnavailable`. |
| `resultType` other than `streams` | Unavailable. |
| One entry that the mapper cannot parse | Counted in `Stats.Unparsable`, as for Kibana. |

### Read-only and credentials

The source sends only `GET` to the one path above, and a probe to the same path. It MUST NOT call any other route. The token is read from the environment, is redacted in `String()` and `%+v`, and never appears in an error or a log line. The token's own rights are the operator's to limit: see Security considerations.

## Non-goals

- Dashboards, panels, alert rules, annotations or any Grafana API other than the data source proxy path.
- Backends other than Loki. Elasticsearch, OpenSearch, Prometheus and Tempo behind a Grafana are out.
- Raw LogQL, metric queries, `count_over_time` and live tail.
- `history` and `empty_is_quiet` for Loki sources (see Open question 7).
- Several tenants in one source.
- Writing to Loki or Grafana. `jb` sends no push, no annotation and no alert.
- A Grafana sink. A webhook sink exists already.

## Drawbacks

- **Ten new config keys after the freeze.** Each is a contract. Pre-1.0 they can change, after 1.0 they cannot.
- **A weaker identity.** Entries with equal labels, timestamp and line collapse into one. A burst of identical lines at one nanosecond counts once.
- **Less than Kibana.** No total, no `history`, no `empty_is_quiet`. A quiet Loki window is `INCOMPLETE` where a quiet Kibana window can be clean.
- **A second adapter to keep.** The Kibana source is 318 lines in `source.go` and 246 in `keycount.go`, the second of which this source skips. I expect a Loki source of the same order plus its tests. I have not measured it.
- **The Grafana path is not tested here.** The proxy route is listed in Grafana's docs, but nothing in `jb` has run against one.
- **A route that may move.** Grafana's page says that, starting in Grafana 13, `/api` endpoints are being deprecated in favour of `/apis`, and that legacy APIs stay available. Because the design takes a base URL, a new path is a config change.

## Alternatives and prior art

Read on 2026-11-09: the Loki HTTP API reference (`/loki/api/v1/query_range`) and Grafana's data source HTTP API page.

- **Loki `query_range`.** The page gives `limit` (default 100), `start` (inclusive), `end` (exclusive), `direction` (`forward` or `backward`, default `backward`), and the `streams` result shape with `[ "<ns timestamp>", "<line>" ]` values. It says multi-tenancy uses `X-Scope-OrgID`. It states no maximum `limit`.
- **Grafana data source proxy.** The page lists `GET /api/datasources/proxy/uid/:uid/*` and says it "proxies all calls to the actual data source identified by the uid". It does not mention Loki on that route, and it shows no request example.
- **`POST /api/ds/query`.** Documented for "a data source having a backend implementation", with `from`, `to` and `queries[].datasource.uid`. It would also reach Elasticsearch behind Grafana. It is not chosen here: each data source has its own query model, the page does not show the response frames, and a column-oriented frame needs a second parser. It is the likely route for Open question 6.
- **A source plugin protocol.** [RFC 0002](0002-mapper-plugin-protocol-v1.md) lets a mapper run out of process, and the core adds no format. The same argument says a new backend belongs behind a source protocol, not in `internal/`. That is a new wire protocol and a new trust surface ([docs/PLUGINS.md](../PLUGINS.md)), larger than this RFC. It is Open question 5.
- **Raw LogQL in config.** Rejected for the reason in "How this design was made", item 3.
- **The Kibana source.** [`internal/adapters/kibana/source.go`](../../internal/adapters/kibana/source.go) is the model for paging, probing, stats and errors. This RFC differs where Loki differs: no id, no total.

## Compatibility

Additive. A config without `type: loki` is unchanged. An older `jb` that reads a `type: loki` source rejects it as an unknown source type, because sources are picked by `type:` and decoded strictly. Before 1.0 no backward compatibility is promised ([CONTRIBUTING.md](../../.github/CONTRIBUTING.md)). After 1.0 the ten keys would be part of the supported config surface ([RFC 0018](0018-stability-policy.md)). The goldens for config keys and the docs schema change with the code.

## Security considerations

- **Passive and read-only.** One `GET` route, to the operator's own URL. This is inward-facing: it is not third-party reconnaissance, so [docs/POLICY.md](../POLICY.md) is not the rule that applies. The URL comes from the case file, so a case from an untrusted source could point `jb` at an internal host. The Kibana source has the same exposure, and the same answer: the operator reads the config.
- **Redirects.** Not followed. An SSO redirect cannot send the token to another host.
- **Plain HTTP.** A token over `http://` to a non-loopback host is refused at load time.
- **The token's rights.** `jb` sends only `GET query_range`, but the token is a Grafana credential, and the data source proxy forwards what the data source accepts. In the local run (Grafana 12.1.0, Loki 3.5.0) a service account with the `Viewer` role sent `POST /loki/api/v1/push` through the proxy and got `204`: a read-only Grafana role did not make the proxy read-only. `jb` cannot enforce this. The operator SHOULD NOT treat a `Viewer` token as read-only, and SHOULD reach Loki through a gateway that allows only `GET` on the query routes. The docs should say so in the first screen of the Loki page. Per-data-source permissions were not tested (Open question 6).
- **Log content is untrusted.** Lines go to mappers and into `Raw`. The dashboard's strict CSP and the rule against raw HTML apply as for every source. The 120 s timeout and the page limit bound a hostile server.
- **No secrets in output.** The token is redacted in `String()` and `%+v`, absent from errors, and covered by the redaction test that the Kibana client has.

## Conformance

Implemented, except where noted: the fuzz test covers the LogQL quoting (`FuzzBuildQueryNeverEscapesTheString`), the mapper corpus is not run through the Loki path, and the redirect case is covered by the status check, not a dedicated hop test.

- A fake Loki server (`httptest`) drives the source: exact window bounds, a full page then a short page, a page whose entries all share one timestamp, two streams interleaved in time, a repeated boundary entry, zero entries with a live probe and with a dead probe, 401, 403, 429, 400, a 200 HTML page, a redirect, a non-`streams` result type.
- A fuzz test on LogQL assembly: no input makes a label value or a filter string end the quoted string.
- A document-key test: the same entry gives the same key; any change in labels, timestamp or line changes it.
- A redaction test, as in `internal/adapters/kibana/redact_test.go`.
- `internal/archtest`: the Loki adapter imports `core` and the standard library only.
- The mapper corpus runs through a Loki-shaped document and gives the same events as through the Kibana path.
- Config tests: unknown key, bad selector name, `empty_is_quiet` and `history` refusals, `http://` to a non-loopback host.
- The config-key golden and the docs schema are updated and read.

### Findings from a local run, 2026-11-09

Grafana 12.1.0 and Loki 3.5.0 in containers on loopback, a `Viewer` service account token, synthetic entries only (6000 in two interleaved streams, 50 with one timestamp, 4 identical). The run was torn down afterwards.

| Question | Observed |
|---|---|
| Does `<proxy>/loki/api/v1/query_range` work? | Yes: `200`, `application/json`, `resultType` `streams`. The same query direct to Loki returned the same entries. |
| Page size ceiling | `limit` 5000 returned 5000 entries. 5001, 6000 and 10000 returned `400`, `text/plain`: `max entries limit per query exceeded, limit > max_entries_limit_per_query (5001 > 5000)`. The cap is a server setting, so 5000 is Loki's default, not a constant. |
| Order across streams, `direction=forward`, `limit=100` | The page was the 100 earliest entries across both streams (50 from each), returned as one list per stream. Flattened, it is not in time order. `direction=backward` gave the 100 latest the same way. |
| Cursor by greatest timestamp | 61 pages of 100 gave 6060 entries, 6000 unique, 0 missing. The 60 extra are the repeated boundary entries. |
| Entries with one timestamp | `limit=10` on 50 entries with one timestamp returned 10 entries with 1 distinct timestamp: a cursor on that timestamp cannot advance. `limit=100` returned all 50. |
| Identical entries | 4 identical entries (same stream, timestamp, line) pushed in 3 requests came back as 1. |
| Window bounds | `start` is inclusive and `end` exclusive: an entry at `t0` is found with `start=t0`, and not with `end=t0`. |
| Missing or wrong token | `401`, `application/json`, no redirect. |
| Bad selector | `400`, `text/plain`: a parse error with line and column. |
| A write through the proxy | `POST /loki/api/v1/push` with the `Viewer` token returned `204`. |

Not tested: other Grafana or Loki versions, multi-tenant Loki (`X-Scope-OrgID`), basic auth, Grafana Cloud, an SSO gateway, per-data-source permissions. The probe script is not in the repository.

Before acceptance, repeat the run on the versions the maintainer runs.

## Reference implementations

Shipped (unreleased, 2026-12-19):

- `internal/adapters/loki/` (client, source, stats), with an archtest rule.
- `internal/config/register_loki.go`, following `register_kibana.go`; the mapper build is shared (`buildMapper`).
- [docs/config/loki.md](../config/loki.md).

## Open questions

1. **The proxy path.** Answered 2026-11-09 on Grafana 12.1.0 and Loki 3.5.0: it works (Conformance, findings). Open only for other versions.
2. **The page size ceiling.** Answered: the cap is a server setting (`max_entries_limit_per_query`, 5000 by default), and a larger `limit` gets a `400` with a plain-text reason. The 5000 upper bound of `page_size` is Loki's default, so a server with a lower cap makes the source unavailable until `page_size` is lowered.
3. **Order across streams.** Answered: a page is the earliest entries across streams, grouped by stream, so the cursor by greatest timestamp skips nothing. The source sorts each page.
4. **Identical entries.** Answered: Loki returns them once, so the document key loses nothing.
5. **In-tree source or a source protocol.** Add `loki` to `internal/adapters`, as `kibana` is, or define a source plugin protocol first and ship Loki as its first plugin. The second matches the extension argument of RFC 0002 and costs a protocol. Decided 2026-12-19: in-tree, `internal/adapters/loki`.
6. **Token rights and other auth.** A `Viewer` token can write through the proxy (measured). Do per-data-source permissions close that, and which role is the minimum for reads? Grafana Cloud and some Loki setups use basic auth. Is `/api/ds/query` the better route for them? Decided 2026-12-19: the data source proxy route only; a token is a bearer token read from the variable `token_env` names (jb has no Keychain path); `datasource_uids` limits which data source a case may name; the read-only warning is the first screen of `docs/config/loki.md`. Per-data-source permissions and other auth stay untested.
7. **Counting.** Could `history` and `empty_is_quiet` come from `count_over_time` in a later RFC? Still open, for a later RFC; `empty_is_quiet` and `history` are refused for Loki.
8. **Mapper input.** Do the shipped mappers read exactly `@timestamp` and `message`, and does `nginx_ingress` accept a bare line there? Settled 2026-12-19 by reading `internal/adapters/kibana/mappers.go`: the default and `nginx_ingress` mappers read `@timestamp` and `message`, and `TestLokiEndToEndThroughConfig` runs `nginx_ingress` over a Loki-shaped document. The shared mapper corpus is not run through the Loki path.
9. **The name.** `loki` or `grafana`. Decided 2026-12-19: `loki`.
10. **The freeze.** Ten config keys need the feature freeze lifted for this one change. Decided 2026-12-19: lifted for the Loki source only.

## Changes

- 2026-11-09: first draft. Not accepted.
- 2026-11-09: Open questions 1 to 4 answered by a local run; paging, identity, error and security text changed to match. A `Viewer` token wrote through the proxy.
- 2026-12-19: accepted by the maintainer and implemented. The freeze is lifted for this change only. Decisions: type name `loki`; in-tree adapter; token from the variable `token_env` names; a tenth key, `datasource_uids`, checked at load against the UID in `url`; forward paging, the liveness probe, and the refusal of `empty_is_quiet` and `history` stay as written. Details fixed in the build: a liveness probe that finds a line ends the fetch `ok` with no events (as for Kibana) and reports `IndexTotal` 0, meaning not counted, and the hunt note then says so; there is no retry; the source is not searchable (`jb hunt --search` refuses it); a plugin mapper works; an entry outside the requested window is an error; the default label is `loki:` and the selector as sorted `name=value` pairs.
- 2026-12-20: two built-in mappers added to the registry so a Loki source can replace a Kibana one: `cri_unwrap` (runtime prefix and JSON envelope, then a named inner mapper) and `json_line` (named paths of a JSON line). The maintainer's exception for this RFC is extended to them; they add no config key (each takes a `mapper_config`) and change no contract. See `docs/config/mappers.md`, "On a Loki source".
- 2026-12-20: `selector_regex` added (one optional key, the maintainer's exception extended). Measured need: one namespace held two ingress controllers whose pods differ by a name prefix and a restart hash, so neither equality on `pod` nor a `contains` filter (the controller's name is not in the line) picks one. Decision: positive regex matchers only; no `selector_not_regex`, because the controllers are told apart by a prefix each has, and a negative matcher adds a second key for a case a positive prefix covers. The regex is compiled with Go `regexp` at load (Loki's RE2 is anchored by the server), quoted like every value, counted in the 8-matcher cap, and never alone: at least one `selector` equality pair stays required, because a regex can match the empty value and select every stream. The default label gains `,name=~regex` pairs after the equality ones.

- 2026-12-20: two opt-in keys added (the exception extended again), from proving Loki returns what Kibana returns. (1) Quiet windows: a `loki` source may set `empty_is_quiet: true`; an empty window is then quiet when one `limit=1` request for the same selector, without line filters, over `[To - quiet_lookback, To)` returns an entry (`quiet_lookback` default `24h`, bounds `1m` to `7d`, refused without `empty_is_quiet`). No entry keeps `no_records`; a failed request is `unavailable`; unparsable lines are never quiet. The lookback ends at the window's end so a backfill checks the days before that day. A detector's `empty_is_quiet` is accepted over a Loki source only with the source key. This is a weaker proof than Kibana's index count (it proves the selector was alive recently, not that the window was fully ingested), which is why it is opt-in. The `newkey` `history` refusal stays: it needs a count. (2) `contains_fold: true` writes `|~ "(?i)<regexp.QuoteMeta(phrase)>"` for each phrase instead of `|= "<phrase>"`; the default stays the case-sensitive substring. Kibana's `match_phrase` is token-based as well as case-insensitive; the fold covers case only, so a phrase that is a fragment of a token still matches in Loki and not in Kibana.
