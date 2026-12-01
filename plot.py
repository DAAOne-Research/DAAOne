"""Plot the six evaluation panels from raw benchmark reports.

Timing panels use arithmetic means without error bars. The CSV retains
sample counts, dispersion, medians, and observed extrema.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import os
from pathlib import Path
import statistics as stats

root = Path(__file__).resolve().parent
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--data-dir", type=Path, default=root / "data")
parser.add_argument("--output-dir", type=Path, default=root / "figures")
args = parser.parse_args()
out = args.output_dir.resolve()
out.mkdir(parents=True, exist_ok=True)
os.environ.setdefault("MPLCONFIGDIR", str(out / ".mpl-config"))

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D
from matplotlib.ticker import NullLocator
import numpy as np
import fitz


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


source_paths = [args.data_dir.resolve() / name for name in
                ("generation.json", "updates.json", "client.json", "issuer.json")]
ordinary, control, cold, issuer_stability = (
    json.loads(path.read_text(encoding="utf-8")) for path in source_paths)
source_names = [path.name for path in source_paths]
for report in (ordinary, control, cold, issuer_stability):
    assert report["backend"] == "bls12-381", "Plot real cryptographic measurements only"
    assert report["usable_for_performance"]
    assert report.get("completed", True), "Incomplete benchmark report"

COUNTS = ordinary["config"]["batch_sizes"]
assert COUNTS and COUNTS == sorted(set(COUNTS)) and COUNTS[0] == 1
assert cold["config"]["prefix_counts"] == COUNTS
assert issuer_stability["config"]["token_counts"] == COUNTS
assert [batch["tokens"] for batch in ordinary["batches"]] == COUNTS
assert [case["tokens"] for case in issuer_stability["cases"]] == COUNTS
assert cold["config"]["requests_per_epoch"] == max(COUNTS)
assert len(cold["trials"]) == cold["config"]["runs_per_scheme"] > 0
populations = sorted(case["registered"] for case in control["cases"])
assert populations and populations[0] > 1 and len(populations) == len(set(populations))
rows = []


def append_mean(panel, scheme, x, metric, values, unit, source, field):
    assert values and all(math.isfinite(value) and value >= 0 for value in values)
    rows.append(dict(
        panel=panel, scheme=scheme, x=x, metric=metric, value=stats.mean(values),
        lower=min(values), upper=max(values), population_sd=stats.pstdev(values),
        population_variance=stats.pvariance(values), median=stats.median(values),
        sample_count=len(values), units=unit,
        aggregation=("exact protocol byte count" if panel == "d"
                     else "arithmetic mean of all measured samples"),
        source=source, source_field=field,
    ))


def check_ms_summary(summary, values, expected_samples):
    assert summary["samples"] == len(values) == expected_samples > 0
    assert all(math.isfinite(value) and value >= 0 for value in values)
    assert math.isclose(stats.mean(values), summary["mean_ms"], rel_tol=0, abs_tol=1e-7)
    assert math.isclose(stats.pstdev(values), summary["stddev_ms"], rel_tol=0, abs_tol=1e-7)
    assert min(values) == summary["min_ms"] and max(values) == summary["max_ms"]


validated_issuer_samples = 0
for case in issuer_stability["cases"]:
    n = case["tokens"]
    for scheme in ("da2one", "gvrf"):
        summary = case["schemes"][scheme]
        values = summary["samples_ms"]
        check_ms_summary(summary, values, issuer_stability["config"]["samples"])
        validated_issuer_samples += len(values)
        append_mean("a", scheme, n, "issuer", values, "ms", source_names[3],
                    f"cases[tokens={n}].schemes.{scheme}.samples_ms")
issuer_warmup_samples = len(COUNTS) * 2 * issuer_stability["config"]["warmup"]
assert issuer_stability["correctness"]["validated_issuances"] == (
    validated_issuer_samples + issuer_warmup_samples)

validated_generation_samples = 0
for batch in ordinary["batches"]:
    n = batch["tokens"]
    for scheme in ("da2one", "gvrf"):
        measured = batch["schemes"][scheme]
        for field in ("client_accept", "client_expand", "client_total"):
            summary = measured[field]
            check_ms_summary(summary, summary["samples_ms"], ordinary["config"]["batch_runs"])
        for accept, expand, total in zip(measured["client_accept"]["samples_ms"],
                                         measured["client_expand"]["samples_ms"],
                                         measured["client_total"]["samples_ms"]):
            assert math.isclose(accept + expand, total, rel_tol=0, abs_tol=1e-7)
            validated_generation_samples += 1
        append_mean("b", scheme, n, "client_total",
                    [value / 1000 for value in measured["client_total"]["samples_ms"]],
                    "s", source_names[0],
                    f"batches[tokens={n}].schemes.{scheme}.client_total.samples_ms")

for scheme in ("da2one", "epoch_signature", "gvrf"):
    key = "gvrf_key_rotation_reissue" if scheme == "gvrf" else scheme
    for case in sorted(control["cases"], key=lambda case: case["registered"]):
        n = case["registered"]
        assert case["changed"] == 1
        observed = [sample["suspend"] for sample in case["schemes"][key]["samples"]]
        assert len(observed) == control["config"]["runs_per_scheme"] > 0
        values = [sample["first_eligible_redemption"]["since_transition_start_ms"] / 1000
                  for sample in observed]
        append_mean("c", scheme, n, "first_eligible_redemption_ms", values,
                    "s", source_names[1],
                    f"cases[registered={n}].schemes.{key}.samples[].suspend."
                    "first_eligible_redemption.since_transition_start_ms")
        payloads = []
        for sample in observed:
            if "registered" in sample["update"]["counts"]:
                assert sample["update"]["counts"]["registered"] == n
            assert sample["update"]["counts"]["eligible"] == n - 1
            byte_counts = sample["update"]["bytes"]
            count = (byte_counts["issuer_context"] + byte_counts["reissue_requests"]
                     + byte_counts["reissue_replies"]
                     if scheme == "gvrf" else byte_counts["pbbSnapshot"])
            assert isinstance(count, int) and count >= 0
            payloads.append(count)
        assert len(set(payloads)) == 1, "Update bytes differ between repeated runs"
        append_mean("d", scheme, n, "update_payload",
                    [value / 1024 for value in payloads], "KiB", source_names[1],
                    f"cases[registered={n}].schemes.{key}.samples[].suspend.update.bytes")

validated_client_samples = 0
for scheme in ("da2one", "epoch_signature", "gvrf"):
    summaries = cold["summary"][scheme]
    assert [summary["count"] for summary in summaries] == COUNTS
    first = [trial["schemes"][scheme]["observations"][0]["client_ms"] for trial in cold["trials"]]
    append_mean("e", scheme, 1, "first_client_total", first, "ms", source_names[2],
                f"trials[].schemes.{scheme}.observations[0].client_ms")
    for summary in summaries:
        n = summary["count"]
        values = []
        for trial in cold["trials"]:
            observations = trial["schemes"][scheme]["observations"]
            assert len(observations) == cold["config"]["requests_per_epoch"]
            assert all(observation["accepted"] for observation in observations)
            values.append(sum(observation["client_ms"] for observation in observations[:n]) / n)
        stored = summary["amortized_client_ms"]
        assert len(stored["samples"]) == len(values)
        assert np.allclose(values, stored["samples"], rtol=0, atol=1e-7)
        for field, calculated in (("mean", stats.mean(values)), ("median", stats.median(values)),
                                  ("min", min(values)), ("max", max(values))):
            assert math.isclose(calculated, stored[field], rel_tol=0, abs_tol=1e-7)
        validated_client_samples += len(values)
        append_mean("f", scheme, n, "amortized_client_ms", values,
                    "ms/redemption", source_names[2],
                    f"summary.{scheme}[count={n}].amortized_client_ms.samples")
assert len(rows) == 7 * len(COUNTS) + 6 * len(populations) + 3

schemes = ("da2one", "epoch_signature", "gvrf")
colors = {"da2one": "#0072B2", "epoch_signature": "#7A8288", "gvrf": "#C66A24"}
markers = {"da2one": "o", "epoch_signature": "s", "gvrf": "^"}
styles = {"da2one": "-", "epoch_signature": "--", "gvrf": "-."}
plt.rcParams.update({
    "font.family": "serif", "font.serif": ["STIXGeneral", "DejaVu Serif"],
    "mathtext.fontset": "stix", "font.size": 9,
    "axes.titlesize": 9, "axes.labelsize": 8.8,
    "xtick.labelsize": 8, "ytick.labelsize": 8,
    "legend.fontsize": 8.6, "axes.linewidth": 0.65,
    "pdf.fonttype": 42, "ps.fonttype": 42, "axes.unicode_minus": False,
})

fig = plt.figure(figsize=(6.8, 7.3))
axes = {}
for row_index, bottom in enumerate((0.755, 0.425, 0.095)):
    for col_index, left in enumerate((0.085, 0.595)):
        panel = "abcdef"[row_index*2+col_index]
        axes[panel] = fig.add_axes([left, bottom, 0.375, 0.185])

def handles(rotation=False):
    selected = schemes if rotation else ("da2one", "gvrf")
    labels = {"da2one": r"DA$^{2}$One", "epoch_signature": "Epoch signatures",
              "gvrf": "GVRF + key rotation" if rotation else "Original GVRF"}
    return [Line2D([0], [0], color=colors[s], marker=markers[s],
                   markerfacecolor=colors[s] if s == "da2one" else "white",
                   markeredgewidth=0.9, linestyle=styles[s], markersize=3.5,
                   linewidth=1.65 if s == "da2one" else 1.15, label=labels[s])
            for s in selected]

for y, rotation in ((0.989, False), (0.659, True), (0.329, True)):
    fig.legend(handles=handles(rotation), loc="upper center", bbox_to_anchor=(0.53, y),
               ncol=3 if rotation else 2, frameon=False, columnspacing=1.9,
               handlelength=2.2, borderaxespad=0)

titles = {"a": "(a) Issuer computation", "b": "(b) Client computation",
          "c": "(c) First accepted redemption", "d": "(d) Update data",
          "e": "(e) First use", "f": "(f) Repeated use"}
xlabels = {"a": r"Number of tokens, $N$", "b": r"Number of tokens, $N$",
           "c": r"Registered clients, $M$", "d": r"Registered clients, $M$",
           "e": "Scheme", "f": r"Redeemed tokens, $N$"}
ylabels = {"a": "Computation time (ms)", "b": "Computation time (s)",
           "c": "Time since suspension (s)", "d": "Payload size (KiB)",
           "e": "Client time (ms)", "f": "Client time per redemption (ms)"}
for panel, ax in axes.items():
    ax.set_title(titles[panel], loc="left", pad=6)
    ax.set_xlabel(xlabels[panel], labelpad=4)
    ax.set_ylabel(ylabels[panel], labelpad=4)
    ax.grid(axis="y", color="#DCE1E6", linewidth=0.45, alpha=0.8)
    ax.set_axisbelow(True)
    ax.spines[["top", "right"]].set_visible(False)
    ax.spines[["left", "bottom"]].set_color("#60676C")
    ax.tick_params(axis="both", length=2.5, width=0.65)
    selected = ("da2one", "gvrf") if panel in ("a", "b") else schemes
    for scheme in selected:
        points = sorted([r for r in rows if r["panel"] == panel and r["scheme"] == scheme],
                        key=lambda r: r["x"])
        xs = [r["x"] for r in points]
        ys = [r["value"] for r in points]
        if panel == "e":
            assert len(points) == 1
            x = schemes.index(scheme)
            ax.bar(x, ys[0], width=0.55, color=colors[scheme], alpha=0.85,
                   edgecolor="white", linewidth=0.45, zorder=3)
            continue
        options = dict(color=colors[scheme], marker=markers[scheme], markersize=3.5,
                       markerfacecolor=colors[scheme] if scheme == "da2one" else "white",
                       markeredgewidth=0.9, linestyle=styles[scheme],
                       linewidth=1.65 if scheme == "da2one" else 1.15,
                       zorder=5 if scheme == "da2one" else 4)
        ax.plot(xs, ys, **options)
    ax.set_ylim(bottom=0)

for panel in ("a", "b"):
    axes[panel].set_xticks(COUNTS)
    axes[panel].set_xlim(-0.02 * max(COUNTS), 1.04 * max(COUNTS))


def largest_value(panel):
    return max(r["value"] for r in rows if r["panel"] == panel)


axes["a"].set_ylim(0, math.ceil(largest_value("a") * 1.08 / 5) * 5)
axes["b"].set_ylim(0, math.ceil(largest_value("b") * 1.08))
for panel in ("c", "d"):
    axes[panel].set_xscale("log", base=2)
    axes[panel].xaxis.set_minor_locator(NullLocator())
    axes[panel].set_xticks(populations, [f"{value:,}" for value in populations])
    axes[panel].set_xlim(populations[0] * 0.86, populations[-1] * 1.15625)
axes["c"].set_ylim(0, math.ceil(largest_value("c") * 1.08 / 5) * 5)
axes["d"].set_ylim(0, math.ceil(largest_value("d") * 1.08 / 100) * 100)
axes["e"].set_xticks(np.arange(3), [r"DA$^{2}$One", "Epoch\nsignatures", "GVRF +\nkey rotation"])
axes["e"].tick_params(axis="x", length=0, labelsize=8.0, pad=5)
axes["e"].set_xlim(-0.55, 2.55)
first_use_top = math.ceil(largest_value("e") * 1.08 / 250) * 250
axes["e"].set_ylim(0, first_use_top)
axes["e"].set_yticks(np.arange(0, first_use_top + 1, 250 if first_use_top <= 1500 else 500))
axes["f"].set_xscale("linear")
axes["f"].xaxis.set_minor_locator(NullLocator())
axes["f"].set_xticks(COUNTS)
axes["f"].set_xlim(-0.02 * max(COUNTS), 1.04 * max(COUNTS))
axes["f"].set_yscale("log")
axes["f"].yaxis.set_minor_locator(NullLocator())
smallest_client_value = min(r["value"] for r in rows if r["panel"] == "f")
repeated_bottom = smallest_client_value * 0.9
repeated_top = math.ceil(largest_value("f") * 1.08 / 250) * 250
axes["f"].set_ylim(repeated_bottom, repeated_top)
repeated_ticks = [v for v in (20, 50, 100, 200, 500, 1000, 2000, 5000)
                  if repeated_bottom <= v <= repeated_top]
axes["f"].set_yticks(repeated_ticks, [str(v) for v in repeated_ticks])

for row in rows:
    low, high = axes[row["panel"]].get_ylim()
    assert low <= row["value"] <= high, (row, low, high)

pdf_path, png_path = (out / ("evaluation-combined" + ext) for ext in (".pdf", ".png"))
fig.savefig(pdf_path, facecolor="white", metadata={
    "Title": "Performance evaluation",
    "Subject": "Arithmetic means from raw benchmark measurements"})
fig.savefig(png_path, dpi=210, facecolor="white")
plt.close(fig)

with (out / "evaluation-combined-data.csv").open("w", encoding="utf-8", newline="") as stream:
    writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
    writer.writeheader()
    writer.writerows(rows)
with fitz.open(pdf_path) as doc:
    assert len(doc) == 1
    page = doc[0]
    safe = fitz.Rect(4, 4, page.rect.width-4, page.rect.height-4)
    spans = [span for block in page.get_text("dict")["blocks"] if "lines" in block
             for line in block["lines"] for span in line["spans"] if span["text"].strip()]
    clipped = [span["text"] for span in spans if not safe.contains(fitz.Rect(span["bbox"]))]
    assert not clipped, clipped
    text = page.get_text()
    assert all("("+panel+")" in text for panel in "abcdef")
    bounds_check = dict(pages=1, all_text_within_page=True, minimum_text_margin_pt=4,
                        checked_text_spans=len(spans), width_inches=page.rect.width/72,
                        height_inches=page.rect.height/72)

manifest = {
    "figure": "evaluation-combined",
    "panels": titles,
    "plotted_rows": len(rows),
    "token_counts": COUNTS,
    "registered_clients": populations,
    "source_sha256": {path.name: sha(path) for path in source_paths},
    "plotting_code_sha256": sha(Path(__file__)),
    "generated_file_sha256": {path.name: sha(path) for path in
                              (pdf_path, png_path, out / "evaluation-combined-data.csv")},
    "statistics": {
        "a": "Mean of measured issuer calls, excluding warmups",
        "b": "Mean of complete generation batches",
        "c": "Mean time from suspension to the first accepted redemption",
        "d": "Exact update payload, identical across repeated runs",
        "e": "Mean client cost for the first redemption in an epoch",
        "f": "Mean per-epoch cumulative client cost divided by the number of redemptions",
        "display": "Arithmetic means without error bars",
        "csv": "Observed extrema, population SD and variance, median, and sample count",
        "samples": "All measured samples retained without filtering",
    },
    "validation": {
        "issuer_measured_samples": validated_issuer_samples,
        "issuer_warmup_samples": issuer_warmup_samples,
        "generation_component_sums": validated_generation_samples,
        "client_prefix_samples": validated_client_samples,
        "displayed_means_within_axes": True,
        "pdf_bounds_check": bounds_check,
    },
}
(out / "evaluation-combined-manifest.json").write_text(
    json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
print(json.dumps({"plotted_rows": len(rows), "output": str(out)}, indent=2))
