# Contributing to failover-probe

A small, sharp tool: **~350 lines of stdlib-only Go**. The contribution bar is
"keeps it that way".

## Ground rules

1. **Stdlib only.** No DNS library, no Prometheus client, no flag parser beyond
   `flag`. The hand-rolled DNS packet exists because stdlib's `LookupHost`
   discards TTLs — the one thing this tool measures. If your change can't be
   done with `net`, `encoding/binary`, and `net/http`, open an issue first and
   make the case.
2. **Every wire-format change gets a test.** If you touch `dnsQuery` or
   `dnsParse`, add a case to `main_test.go` (see the synthetic-response builder
   in `TestDNSParse` for the pattern — including compressed names and non-A
   records).
3. **Metrics are append-only.** Renaming or re-labeling
   `failover_probe_*` metrics breaks every dashboard using them. Add new ones;
   deprecate old ones in the README before removal.
4. **The budget line is the product.** `probe + worst remaining TTL` must stay
   in every log output. If your feature changes how recovery is computed,
   update the README's formula the same PR.

## Local checks (same as CI)

```bash
go vet ./...
go test -count=1 ./...
go build -o failover-probe .
./failover-probe -domain github.com -resolvers 8.8.8.8,1.1.1.1 -once
```

The CI smoke test probes a public domain — if you add flags, keep `-once`
working: it's what cron and the CI use.

## Good first contributions

See the issue tracker for `good first issue`. Typical shapes:

- A new metric (e.g., CNAME chain length, NXDOMAIN vs SERVFAIL distinction)
- A resolver source (file, dnsmasq lease, Kubernetes endpoints)
- An output format (JSON for alerting webhooks)

## Commit style

- Present-tense, imperative: `probe: distinguish NXDOMAIN from SERVFAIL`
- No sign-off required (MIT, no DCO gate)
- One logical change per PR; CI runs vet + tests + build + live smoke test
