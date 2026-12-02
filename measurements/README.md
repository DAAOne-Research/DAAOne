# Measurements used in the paper

From the repository root, run the following command with Node.js 24.22.1. It uses Node's standard library and reads saved observations without starting any timing experiments.

```sh
node measurements/rebuild-paper.mjs results/paper
```

| Output in `results/paper/` | Contents |
| --- | --- |
| `evaluation-performance-data.csv` | 66 scheme–workload points, with units, sample counts, and dispersion. |
| `token-cost-table-data.json` | Computation and serialized payloads for issuance, token generation and redemption. |
| `paper-values.json` | Figure and text values, comparisons, crossover points, and opening costs. |
| `sources.json` | Input hashes, sampling scopes, output hashes, and panel mapping. |

The rebuild checks each distributed input and reconstructs the merged eager and on-demand reports. Their uncompressed hashes must match the manuscript archive. The resulting four files must also match the manuscript outputs byte for byte.

## Data layout

| Experiment | Inputs and scope |
| --- | --- |
| Ordinary operations and batch generation | `standard-at-*.json.gz` contains 1,000 repetitions per timed operation and 30 batches per scheme and token count. |
| Eager updates | `eager/plan.json` gives the block order. `eager/raw/` contains 27 blocks. `eager/control-index.json.gz` links each sample to the corresponding row in its block. Each scheme has 10 suspension/restoration rounds per population through 800 and 20 at 1,600. |
| Client work after an update | `client-cold-epoch-*.json.gz` contains 10 epochs per scheme and 100 consecutive redemptions per epoch. The plotted token counts are prefixes of each trajectory. |
| Simultaneous returns | `../data/demand.json` provides the original 27 trials. `pressure/pressure-new.json.gz` provides 18 additional trials. `pressure/pressure-index.json` records the mapping to the two sessions and the aggregation across five runs per scheme and load. |
| Opening | `opening/samples.jsonl.gz` and `opening/summary.json` cover 1,000 timed opening and public verification pairs across 10 accepted records. Each timed opening generated fresh evidence. |

`archive-manifest.json` pins the distributed files and the reconstructed paper inputs. The historical and additional burst reports use portable command metadata in this distribution. Their recorded trials are unchanged. The pressure index retains the source hashes from the original measurement sessions.
