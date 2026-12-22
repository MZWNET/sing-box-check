# sing-box-check

`sing-box-check` probes proxy subscriptions and local nodes through a temporary `sing-box` sandbox, records the measured results in a JSON state file, and builds `sing-box` selectors, Hiddify balancers, formatted node tags, and passthrough entries from that state.

## Usage

Run `check` to ingest subscriptions and local configs, run liveness/speed/geo/unlock/SSE/SSH probes, and write the state file:

```sh
sing-box-check check \
  -c check.yaml \
  --subs-config subs-config.yaml \
  --entry-geo-db dbip-country-lite.mmdb \
  --state check-state.json \
  --sing-box-bin sing-box \
  --clash2sing-box-bin clash2sing-box \
  --self-clash self-clash.yaml \
  --self-singbox self-singbox.json
```

Run `build` to turn the state file into `outbounds.json` for `sing-box`:

```sh
sing-box-check build \
  --state check-state.json \
  --passthrough warp.json \
  --no-urltest warp \
  -o outbounds.json
```

`--passthrough` preserves the fragment's `outbounds` and `endpoints` entries verbatim, and `--no-urltest` keeps matching tags selectable in selectors while excluding them from `auto-*` balancers.

## License

MIT. See [LICENSE](LICENSE).
