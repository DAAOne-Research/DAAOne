# Earlier measurements

These reports accompany the original release. For the updated Figure 4, Table II and paper timings, see [the current measurements](../measurements/README.md). The first three rounds in `demand.json` also contribute to the current five-round comparison.

| File | Original report | Measurement and repetitions |
| --- | --- | --- |
| `issuer.json` | `issuer-stability-unified-n-mcl-win-20261123.json` | Issuer computation. 100 measured issuances after 20 warmups per scheme and token count. |
| `generation.json` | `standard-at-unified-n-mcl-win-20261123.json` | Client generation. Five measured batches after one warmup batch per scheme and token count. |
| `updates.json` | `control-targeted-six-scale-mcl-optimized-win.json` | Authorization updates. Three runs per scheme and population size for each update case. |
| `client.json` | `client-cold-epoch-unified-n-mcl-win-20261123.json` | First use and amortized client cost. Five measured epochs per scheme, with 100 redemptions in each. Token counts are nested prefixes of those trajectories. |
| `token-use.json` | `standard-at-mcl-final-win.json` | Individual token operations and communication in the original release. 100 measured executions after five warmups per operation and scheme. |
| `demand.json` | `control-on-demand-mcl-win.json` | Reissuance as users return. Three runs per scheme and return load, with 16, 160, or 1,599 returning users. |
| `opening.json` | `micro-public-reconstruction-after-win.json` | Open and public opening verification. Ten measured executions after one warmup per wire operation. |

Only absolute Node executable and script paths in `command` metadata have been normalized to `node` and script basenames. Timing samples, statistics, hardware information, and all other report content are unchanged.

`checksums.sha256` records SHA-256 hashes of the seven JSON files.

Source hashes in each report identify the code used for that archived run.
