# DA²One

Implementation of DA²One, a GVRF-based anonymous token scheme with individual
authorization updates and accountable opening. The experiments compare it
with the original GVRF token scheme, GVRF with key rotation, and an
epoch-signature baseline.

## Setup

Requires Node.js 24 or later. BLS12-381 arithmetic uses `@noble/curves` 2.0.1
and `mcl-wasm` 2.6.0. SQLite is included in Node.js.

```sh
npm ci
npm test
npm run check
```

`npm test` runs the correctness tests. `npm run check` runs small instances
of all experiments. Paper measurements used Node.js 24.22.1 on Windows,
an Intel Core i5-14490F, and 16 GB RAM.

## Experiments

```sh
npm run bench -- all
```

To run one experiment, use its name, for example `npm run bench -- updates`.
The runner enables the WASM backend and saves measurements to `results/`.

| Name | Measurement |
| --- | --- |
| `tokens` | Individual token operations, communication, and local generation |
| `issuer` | Pre-token issuance at each token count |
| `updates` | One-client suspension as the registered population grows |
| `client` | First use and amortized client computation after an update |
| `demand` | Replacement issuance as clients return |
| `opening` | Opening and public verification of an accepted record |

Experiment parameters are set in `run.mjs`. The paper's measurements are
in [`data/`](data/README.md). Summarize them and draw the performance figure
with Python 3.13:

```sh
python -m pip install -r requirements.txt
python summarize.py
python plot.py
```

Figures are saved to `figures/`. Add `--data-dir results` to either script
to process a new full run.

The GVRF baseline is reimplemented in the same JavaScript/WASM stack.
Epoch-key proofs encrypt witness scalars in 16-bit chunks. GVRF group-key
proofs encrypt individual bits. Update times measure local execution and
exclude waiting for the next scheduled epoch. Opening times assume the
corresponding epoch material has already been authenticated.
