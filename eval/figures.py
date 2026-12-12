"""Generate held-out recall and measured timing plots for the README."""

import json
from random import Random

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from credwatch import ROOT
from eval.attacks.families import published_gaps
from eval.run_eval import SIGNALS

NAMES = {
    "shared_new_source": "New source on several roles",
    "canary_tripwire": "Canary use",
    "novel_service_fanout": "Unfamiliar APIs",
    "error_pivot_cadence": "Error pivots",
    "machine_cadence_session": "Cadence",
    "pooled_key_egress_abuse": "Unfamiliar networks",
    "self_label_fingerprint": "Anchored label",
    "unfamiliar_model_use": "Unfamiliar model",
    "sensitive_first_use": "Sensitive first use",
    "combined": "Combined",
}


def render(out):
    rows = json.loads((out / "held-incidents.json").read_text())
    for row in rows:
        row["overlap_bin"] = min(1.0, int(row["observed_baseline_overlap"] * 4 + 0.5) / 4)
    for field, xlabel, filename in [
        ("pace", "Nominal gap between actions (seconds)", "recall-by-delay"),
        (
            "overlap_bin",
            "Observed call overlap with baseline (nearest 25 percentage points)",
            "recall-by-overlap",
        ),
        (
            "observed_networks",
            "Distinct source networks observed in the incident",
            "recall-by-networks",
        ),
    ]:
        xs = sorted(
            {
                r[field]
                for r in rows
                if isinstance(r[field], (int, float)) and (field != "pace" or r[field] <= 600)
            }
        )
        fig, ax = plt.subplots(figsize=(9, 4.6), layout="constrained")
        for detector in [*SIGNALS, "combined"]:
            points = []
            for x in xs:
                group = [r for r in rows if r[field] == x]
                points.append(sum(r["detected"][detector] is not None for r in group) / len(group))
            if detector != "combined" and field == "pace":
                pass
            ax.plot(
                xs,
                points,
                marker="o",
                markersize=3,
                linewidth=3 if detector == "combined" else 1.2,
                label=NAMES[detector],
            )
        if field == "pace":
            ax.set_xscale("log")
        ax.set(
            xlabel=xlabel,
            ylabel="Share of incidents found",
            ylim=(-0.04, 1.04),
            title="Injected incidents in held-out synthetic environments",
        )
        ax.grid(alpha=0.2)
        ax.legend(loc="center left", bbox_to_anchor=(1, 0.5), frameon=False)
        fig.savefig(out / f"{filename}.png", dpi=150)
        plt.close(fig)
    model = json.loads((out / "local-model.json").read_text())
    gaps = [g / 1000 for g in model["gaps_ms"]]
    synth = published_gaps(Random(19))
    fig, ax = plt.subplots(figsize=(8.2, 4), layout="constrained")
    bins = [0, 0.1, 0.5, 1, 2, 5, 10, 30, 60, 120]
    ax.hist(
        [gaps, synth],
        bins=bins,
        weights=[[1 / len(gaps)] * len(gaps), [1 / len(synth)] * len(synth)],
        label=["Measured local model", "Synthetic reference profile"],
    )
    ax.set_xscale("symlog", linthresh=0.1)
    ax.set(
        xlabel="Inter-request gap (s)",
        ylabel="Share of gaps",
        title="Local status-tool timing and a synthetic reference",
    )
    ax.legend()
    ax.text(
        0.98,
        0.65,
        "AWS reports about 25% below 0.5 s.\nIts raw distribution was unavailable.",
        ha="right",
        transform=ax.transAxes,
        fontsize=9,
    )
    fig.savefig(out / "local-model-gaps.png", dpi=150)
    plt.close(fig)


if __name__ == "__main__":
    render(ROOT / "eval/results")
