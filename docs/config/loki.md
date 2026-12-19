# Loki source

This page covers the `loki` source: one Loki, or one Loki data source behind a Grafana. Design and measurements: [RFC 0020](../rfcs/0020-loki-source.md).

**Read this first: a Grafana token is not read-only.** `jb` sends only `GET <url>/loki/api/v1/query_range`, but a Grafana service account with the `Viewer` role could `POST /loki/api/v1/push` through the data source proxy and got `204` (RFC 0020, local run on Grafana 12.1.0 and Loki 3.5.0). `jb` cannot enforce what the token may do. Give it a token scoped to the one data source, or reach Loki through a gateway that allows only `GET` on the query routes.

## `type: loki`

| Key | Default | Rules |
|---|---|---|
| `url` | none, required | The base. A Loki root, or a Grafana data source proxy base: `https://grafana.example.com/api/datasources/proxy/uid/<uid>`. `https`; `http` for loopback only. No credentials, no query string, no fragment. A path with `%` or `..` is refused. |
| `token_env` | none | The *name* of an environment variable holding the bearer token, sent as `Authorization: Bearer <value>`. Same name rule as `api_key_env` (`^[A-Z][A-Z0-9_]{0,63}$`); a pasted token is refused without being echoed. Required when `url` is a Grafana proxy; optional for a Loki that needs none. `jb` has no Keychain path: put the value in the variable, as for Kibana (for example `GRAFANA_SERVICE_ACCOUNT_TOKEN="$(security find-generic-password -s ... -w)" jb hunt ...`). |
| `datasource_uids` | none | The Grafana data source UIDs this source may read. Required, and must list the UID in `url`, when `url` is a proxy base; refused when `url` names no data source (a list that guards nothing is an error). 1 to 16 entries of `[A-Za-z0-9_-]{1,64}`. The adapter checks it again before every request. |
| `selector` | none, required | The stream labels to read: 1 to 8 `name: value` pairs. Names match `[a-zA-Z_][a-zA-Z0-9_]*`; values are 1 to 512 characters without control characters. Equality only. |
| `contains` | none | Up to 8 line filters, 1 to 256 characters each, no control characters; every one must appear in the line (AND). |
| `tenant` | none | One tenant, sent as `X-Scope-OrgID`. The `a\|b` multi-tenant form is refused. |
| `name` | `loki:<selector>` | As for `kibana`. The default is `loki:` and the selector as sorted `name=value` pairs, for example `loki:app=ingress-nginx,env=prod`. |
| `mapper`, `mapper_config` | `default` | The same registry as `kibana`, plugin mappers included; see [Mappers](mappers.md). `cri_unwrap` and `json_line` read what the shipper wrote (a runtime prefix, a JSON envelope, JSON per line): see "On a Loki source" there. |
| `page_size` | `1000` | `0` to `5000`. `0` takes the default. 5000 is Loki's default `max_entries_limit_per_query`; a server with a lower cap answers 400 and the source is `unavailable` until `page_size` is lowered. |

```yaml
sources:
  - type: loki
    name: loki:ingress
    url: https://grafana.example.com/api/datasources/proxy/uid/abc123
    token_env: GRAFANA_SERVICE_ACCOUNT_TOKEN
    datasource_uids: [abc123]
    selector: {app: ingress-nginx, env: prod}
    contains: ["/login"]
    mapper: nginx_ingress
```

There is no raw LogQL key. `jb` writes `{app="ingress-nginx",env="prod"} |= "/login"` itself and quotes every value, so a value cannot end the string. The source is not searchable: `jb hunt --search` refuses a config that holds one.

### What the source does

- **One route, GET only.** `GET <url>/loki/api/v1/query_range` with `query`, `start`, `end` (nanoseconds), `limit` and `direction=forward`. The window is half-open, `start` inclusive and `end` exclusive, as `[From, To)` is. A redirect is not followed; the environment's proxy variables are ignored; a response over 64 MiB is an error.
- **Paging.** A page is the earliest `page_size` entries across the matching streams, grouped by stream. The source sorts it and, when it is full, asks again from its greatest timestamp (inclusive), dropping what it already has. A full page whose entries all share the cursor timestamp cannot move on: the fetch stops with an error that names `page_size`, and never skips or loops. A timestamp that holds more entries than `page_size` needs a larger `page_size`.
- **Document identity.** Loki gives an entry no id. `Event.DocKey` is `loki:` and the SHA-256 of the stream labels (sorted), the nanosecond timestamp and the line. Identical lines at different nanoseconds are different documents; identical lines in one stream at one nanosecond are one (Loki returns them once as well). `DocScope` is the base `url`.
- **The document a mapper reads** is `{"@timestamp": <RFC 3339, nanoseconds>, "message": <the line>, "labels": {...}}`, with each label also at `label.<name>`. It is stored as `Raw`.

### Complete, quiet and failed

| Situation | Result |
|---|---|
| Entries returned | `ok`. |
| No entry, no `contains` | `no_records` (`core.ErrNoRecords`): a dead selector, never a clean answer. |
| No entry with `contains`, but one entry without it in the same window | `ok`, no events, `IndexAlive`. The source proves the selector alive with one `limit=1` request. Loki gives no count, so the document count shown is 0 and the hunt note says the source does not count. |
| No entry with `contains`, and none without | `no_records`. |
| Lines that no mapper parses | Counted in `unparsable`; if nothing parsed at all, `no_records`. |
| Connection error, timeout, 401, 403, 429, 5xx, 400, a redirect, a non-JSON reply, a result type other than `streams`, an entry outside the window, a data source outside `datasource_uids` | `unavailable`. The error has the status and never the body, the token or the data source reply. |

Loki returns no total, so no number of "documents in the index" is ever reported. `empty_is_quiet` and a `newkey` `history` block both need a count and are refused at load for a Loki source, naming it; a hunt whose detectors find nothing in a quiet Loki window therefore ends incomplete, never clean. A request is sent once: there is no retry.

`jb doctor` lists the source with what leaves the machine: the query (selector, filters, window) and the token, to the host.
