# DA²One

DA²One is a GVRF-based anonymous token scheme with per-client authorization updates and publicly verifiable opening. The prototype includes Original GVRF for ordinary token operations and compares authorization updates with Epoch signatures and GVRF with key rotation.

[Read the full paper (PDF)](./DAAOne-full-version.pdf)

## Reproduce the paper results

Use Node.js 24.22.1 and Python 3.13. From the repository root:

```sh
node measurements/rebuild-paper.mjs results/paper
python -m pip install -r requirements.txt
python summarize.py
python plot.py
```

The first command checks the archived samples and regenerates the inputs for Figure 4 and Table II. The plotting command writes the single-column figure to `figures/evaluation-performance.pdf`. It uses Times New Roman when available and supports Liberation Serif. See [measurements](measurements/README.md) for the source of each result and the sampling details.

## Run the implementation

```sh
npm ci
npm test
npm run check
```

To collect new timings, run `npm run bench -- all` or select a workload, for example `npm run bench -- updates`. Workloads run serially. The paper measurements used Node.js 24.22.1 on Windows with an Intel Core i5-14490F, 16 GB RAM, BLS12-381, `@noble/curves` 2.0.1 and `mcl-wasm` 2.6.0. New measurements depend on the host.

| Workload | Measurement |
| --- | --- |
| `tokens` | Individual operations, wire sizes and batch token generation |
| `updates` | Suspension and restoration as the registered population grows |
| `client` | First-use and amortized client work after an update |
| `demand` | Simultaneous returns under on-demand reissuance |
| `opening` | Opening an accepted record and publicly verifying the evidence |
| `issuer` | Additional issuer timing experiment |

The [earlier measurements](data/README.md) include the first session of the simultaneous-return experiment reused in the paper.
