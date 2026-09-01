# README visuals

**Real captures** of the running IdentityAttackGraph web console, taken against the synthetic demo
environment (the `demo` compose profile). These are the actual UI: the "SUBSTRATE" design system in
[`web/src/index.css`](../web/src/index.css), not mockups or renderings.

Stills are captured at `deviceScaleFactor: 2` and downscaled, so they stay crisp on HiDPI displays.

| File | Shows |
|------|-------|
| [`dashboard.png`](dashboard.png) | The **Overview** console: inventory stat readouts, risk distribution, and the risk-ranked top-risk queue |
| [`attack-graph.png`](attack-graph.png) | The **Attack Graph**: a hierarchical (dagre) kill-chain projection flowing exposed entry point → identity → role → crown jewel |
| [`crown-jewel-paths.png`](crown-jewel-paths.png) | The same graph filtered to **crown-jewel paths only**: five distinct routes to a crown jewel across AWS, GCP, and Kubernetes |
| [`hover-attack-path.gif`](hover-attack-path.gif) | The kill chain igniting: the `svc-billing-export → billing-admin → s3:prod-billing` crown-jewel path lights up as the graph dims around it |
| [`hover-blast-radius.gif`](hover-blast-radius.gif) | Hovering the exposed entry point `svc-billing-export`: the HUD reads `0 upstream · 2 downstream — blast radius`, with the 2-hop reach to the crown jewel in amber |
| [`attack-paths.png`](attack-paths.png) | An identity's **attack-path panel**: the ranked crown-jewel paths (`assumes → binds_to`) plus the open findings and their one-click remediations with risk deltas |
| [`triage.png`](triage.png) | The **Triage queue**: findings ranked by severity then confidence, with SARIF/CSV/JSON export |
| [`risk-breakdown.png`](risk-breakdown.png) | An identity's **explainable 6-factor risk breakdown**: the gauge plus per-factor scores and the signals behind them (privilege 100, blast-radius 70, exposure 85, trust 40, usage 0, freshness 15 → composite 62) |
| [`kill-chain.png`](kill-chain.png) | The crown-jewel view with the leaked key hovered: the estate dims and the `svc-billing-export -> billing-admin -> s3:prod-billing` chain stays lit, HUD reading `0 upstream / 2 downstream` |
| [`blast-radius.png`](blast-radius.png) | Hovering the Kubernetes identity `prod/deployer`: `1 upstream / 4 downstream`, reaching two crown jewels and federating into an AWS role |
| [`attack-simulation.png`](attack-simulation.png) | The `simulate` CLI narrating the worst path end-to-end: foothold → hops → crown jewel, the detections that caught it, and the single fix that severs it (risk 62→24) |

Everything shown is the live demo dataset, computed end-to-end by the collector → graph → score →
detect pipeline. The graph layout is deterministic (the API orders its node/edge reads), so a
re-capture reproduces the same arrangement. To reproduce — Docker is the only prerequisite:

```bash
docker compose -f ../deploy/docker-compose.yml --profile demo up --build -d
```

then open <http://localhost:5173>. The `attack-simulation.png` capture is
`docker compose -f ../deploy/docker-compose.yml exec api simulate`.
