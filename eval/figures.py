"""Draw the result charts from the saved held-out results. Nothing here changes a number."""

import json
from random import Random

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.colors import LinearSegmentedColormap
from matplotlib.patches import Rectangle

from credwatch import ROOT
from credwatch.detect.engine import config
from eval.attacks.families import MACHINE_PACES, published_gaps
from eval.run_eval import ALL_SIGNALS

# Plain names, in the order the signal chart lists them. The README table uses the same names.
NAMES = {
    "pooled_key_egress_abuse": "Unfamiliar networks",
    "sensitive_first_use": "Unfamiliar sensitive call",
    "novel_service_fanout": "Unfamiliar API calls",
    "unfamiliar_model_use": "Unusual AI model use",
    "self_label_fingerprint": "Tool name in logs",
    "error_pivot_cadence": "New attempt after denial",
    "machine_cadence_session": "Machine-like timing",
    "canary_tripwire": "Decoy credential use",
    "shared_new_source": "New network across roles",
    "combined": "All rules combined",
}
PACES = [0.1, 0.5, 2, 5, 15, 60, 180, 600, 3600]
PACE_LABELS = ["0.1 s", "0.5 s", "2 s", "5 s", "15 s", "1 min", "3 min", "10 min", "1 hr"]
REAL = "published"  # the timing AWS published for a real case
INK, BODY, MUTED, RULE = "#14263f", "#33475b", "#5c6b7a", "#d9dee3"
# Checked for color-blind separation and contrast on white. Each also has its own marker shape.
TEAL, ORANGE, VIOLET = "#00927f", "#cc5a1e", "#5b63c0"
PROJECT = "AWS CREDENTIAL MISUSE DETECTION LAB"


def _found(row, rule):
    return row["detected"][rule] is not None


def _share(rows, test):
    return 100 * sum(1 for r in rows if test(r)) / len(rows) if rows else 0.0


def _header(fig, kicker, title, subtitle, left=0.05):
    fig.add_artist(Rectangle((left, 0.945), 0.004, 0.022, transform=fig.transFigure, color=TEAL))
    fig.text(
        left + 0.012, 0.956, PROJECT, fontsize=10.5, fontweight="bold", color=TEAL, va="center"
    )
    fig.text(0.97, 0.956, kicker, fontsize=10.5, color=MUTED, va="center", ha="right")
    fig.text(left, 0.885, title, fontsize=21, fontweight="bold", color=INK, va="center")
    fig.text(left, 0.825, subtitle, fontsize=11.5, color=BODY, va="center")


def _style():
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "text.color": BODY,
            "axes.edgecolor": RULE,
            "xtick.color": BODY,
            "ytick.color": MUTED,
        }
    )


def by_speed(rows, report, out):
    """Headline chart: all rules against the two rate rules, at each attack speed."""
    cfg = config()
    rules = [
        ("combined", "CredWatch", TEAL, "o"),
        ("naive", f"{cfg['rate_count']} calls per minute", ORANGE, "s"),
        ("naive_reference", f"{cfg['reference_rate_count']} calls per minute", VIOLET, "D"),
    ]
    fig = plt.figure(figsize=(12, 8.2))
    hits = sum(_found(r, "combined") for r in rows)
    _header(
        fig,
        "DETECTION BY ATTACK SPEED",
        f"CredWatch detected {hits} of {len(rows)} simulated attacks",
        "CredWatch looks for unusual behavior. The other two rules count API calls per credential "
        "in a minute.",
    )
    # One row per rule: overall share caught and the false alerts that come with it.
    fig.text(0.05, 0.765, "Overall", fontsize=11.5, color=MUTED, va="center")
    for n, (rule, name, color, marker) in enumerate(rules):
        x = 0.14 + 0.285 * n
        fig.add_artist(
            plt.Line2D(
                [x, x + 0.015, x + 0.03],
                [0.765] * 3,
                color=color,
                linewidth=2.5,
                marker=marker,
                markersize=7,
                markevery=[1],
                markeredgecolor="white",
            )
        )
        fig.text(x + 0.04, 0.787, name, fontsize=11.5, color=INK, va="center")
        caught = _share(rows, lambda r, k=rule: _found(r, k))
        rate = report["metrics"][rule]["false_alerts_per_day"]
        fig.text(x + 0.04, 0.763, f"{caught:.1f}% caught", fontsize=10.5, color=color, va="center",
                 fontweight="bold")  # fmt: skip
        fig.text(x + 0.04, 0.741, f"{rate:.2f} false alerts a day", fontsize=10.5, color=color,
                 va="center", fontweight="bold")  # fmt: skip
    fig.add_artist(plt.Line2D([0.05, 0.97], [0.715, 0.715], color=RULE, linewidth=1))
    ax = fig.add_axes([0.11, 0.2, 0.72, 0.44])
    side = fig.add_axes([0.85, 0.2, 0.12, 0.44], sharey=ax)
    sizes = [sum(r["pace"] == p for r in rows) for p in [*PACES, REAL]]
    fig.text(0.05, 0.675, "Share of attacks detected", fontsize=11.5, fontweight="bold", color=INK)
    fig.text(0.97, 0.675, f"{min(sizes)} to {max(sizes)} attacks per group", fontsize=10.5,
             color=MUTED, ha="right")  # fmt: skip
    xs = list(range(len(PACES)))
    slow = [i for i, p in enumerate(PACES) if p >= 60]
    ax.axvspan(slow[0] - 0.45, slow[-1] + 0.4, color=TEAL, alpha=0.07, linewidth=0)
    side.set_facecolor("#f3f5f8")
    for rule, name, color, marker in rules:
        ys = [
            _share([r for r in rows if r["pace"] == p], lambda r, k=rule: _found(r, k))
            for p in PACES
        ]
        ax.plot(xs, ys, color=color, linewidth=2.5, marker=marker, markersize=8,
                markeredgecolor="white", markeredgewidth=1.5, zorder=3)  # fmt: skip
        real = _share([r for r in rows if r["pace"] == REAL], lambda r, k=rule: _found(r, k))
        side.plot([0], [real], color=color, marker=marker, markersize=8, markeredgecolor="white",
                  markeredgewidth=1.5, zorder=3)  # fmt: skip
        if rule == "combined":
            for x, y in zip(xs, ys):
                # The first three labels sit below the line, clear of the rate rule above it.
                below = x in (0, 1, 2)
                ax.annotate(
                    f"{y:.1f}%",
                    (x, y),
                    xytext=(-26 if x == 2 else 0, 9 if x == 2 else -17 if below else 11),
                    textcoords="offset points",
                    ha="center",
                    fontsize=10,
                    fontweight="bold",
                    color=INK,
                )
            side.annotate(f"{real:.1f}%", (0, real), xytext=(0, 11), textcoords="offset points",
                          ha="center", fontsize=10, fontweight="bold", color=INK)  # fmt: skip
    slow_rows = [r for r in rows if r["pace"] in PACES and r["pace"] >= 60]
    mid = (slow[0] + slow[-1]) / 2
    ax.text(
        mid, 60, "Gaps of 1 minute or more", ha="center", fontsize=11, fontweight="bold", color=INK
    )
    ax.text(mid, 50, f"CredWatch detected {sum(_found(r, 'combined') for r in slow_rows)} of "
            f"{len(slow_rows)} attacks.", ha="center", fontsize=10.5, color=TEAL)  # fmt: skip
    ax.text(mid, 41, f"The {cfg['rate_count']}-call rule detected "
            f"{sum(_found(r, 'naive') for r in slow_rows)}.", ha="center", fontsize=10.5, color=ORANGE)  # fmt: skip
    for a in (ax, side):
        for s in ("top", "right", "left"):
            a.spines[s].set_visible(False)
        a.yaxis.grid(True, color=RULE, linewidth=1)
        a.set_axisbelow(True)
        a.tick_params(length=0, labelsize=11)
    ax.set_ylim(-4, 108)
    ax.set_yticks([0, 25, 50, 75, 100])
    ax.set_yticklabels(["0%", "25%", "50%", "75%", "100%"])
    ax.set_xlim(-0.5, len(PACES) - 0.55)
    ax.set_xticks(xs)
    ax.set_xticklabels(PACE_LABELS)
    ax.set_xlabel("Time between actions", fontsize=11, color=MUTED, labelpad=10)
    side.set_xlim(-0.5, 0.5)
    side.set_xticks([0])
    side.set_xticklabels(["Real-case\ntiming"])
    plt.setp(side.get_yticklabels(), visible=False)
    fig.add_artist(plt.Line2D([0.05, 0.97], [0.1, 0.1], color=RULE, linewidth=1))
    fig.text(0.05, 0.07, "\"Real-case timing\" copies the changing gaps AWS published for a real "
             "AI-run attack. The other groups use fixed gaps.", fontsize=10, color=BODY)  # fmt: skip
    fig.text(0.05, 0.04, "A rate rule can catch the fastest attacks, but it also fires on normal "
             "automation all day. That is what the false alert numbers show.", fontsize=10, color=BODY)  # fmt: skip
    fig.savefig(out / "recall-by-delay.png", dpi=150, facecolor="white")
    plt.close(fig)


def by_signal(rows, out):
    """Signal chart: how often each signal fired at each attack speed, as a grid of numbers."""
    order = [k for k in NAMES if k != "combined"]
    assert set(order) == set(ALL_SIGNALS), "NAMES must list every signal"
    groups = [*PACES, REAL]
    labels = [*PACE_LABELS, "Real-case\ntiming"]
    sizes = [sum(r["pace"] == p for r in rows) for p in groups]
    fig = plt.figure(figsize=(12, 9))
    _header(
        fig,
        "SIGNAL BREAKDOWN",
        "Which signals fired at each attack speed?",
        f"Darker cells mean a signal fired more often. Each column covers {min(sizes)} to "
        f"{max(sizes)} simulated attacks.",
    )
    ax = fig.add_axes([0.05, 0.13, 0.92, 0.63])
    shade = LinearSegmentedColormap.from_list("teal", ["#f1f5f6", "#9fdcd0", "#00927f", "#005c50"])
    x0, width, gap = 3.6, 1.0, 0.25
    for row, key in enumerate([*order, "combined"]):
        y = len(order) + 0.5 - row - (0.35 if key == "combined" else 0)
        ax.text(0, y, NAMES[key], va="center", fontsize=12, color=INK,
                fontweight="bold" if key == "combined" else "normal")  # fmt: skip
        for col, pace in enumerate(groups):
            value = _share([r for r in rows if r["pace"] == pace], lambda r, k=key: _found(r, k))
            x = x0 + col * width + (gap if pace == REAL else 0)
            ax.add_patch(
                Rectangle((x + 0.02, y - 0.46), width - 0.04, 0.92, color=shade(value / 100))
            )
            ax.text(x + width / 2, y, f"{value:.0f}%", ha="center", va="center", fontsize=11,
                    fontweight="bold" if key == "combined" else "normal",
                    color="white" if value >= 55 else INK)  # fmt: skip
    top = len(order) + 1.35
    for col, label in enumerate(labels):
        x = x0 + col * width + (gap if col == len(labels) - 1 else 0)
        ax.text(
            x + width / 2,
            top,
            label,
            ha="center",
            va="center",
            fontsize=10.5,
            fontweight="bold",
            color=INK,
        )
    ax.text(
        0, top + 0.35, "CredWatch signal", fontsize=11.5, fontweight="bold", color=INK, va="center"
    )
    ax.text(0, top - 0.2, "Share of attacks in each group", fontsize=10, color=MUTED, va="center")
    ax.text(
        x0 + len(PACES) * width / 2,
        top + 0.75,
        "Time between actions",
        ha="center",
        fontsize=10.5,
        color=MUTED,
    )
    ax.plot([0, x0 + len(groups) * width + gap], [0.72, 0.72], color=RULE, linewidth=1)
    ax.set_xlim(0, x0 + len(groups) * width + gap)
    ax.set_ylim(-0.4, top + 1.1)
    ax.axis("off")
    notes = [
        "Several signals can fire in one attack. The bottom row is the share of attacks that raised an alert.",
        "Each signal is counted inside one short session. Slow attacks are caught by adding signals up over the whole day,",
        "which is why the bottom row stays high where single signals fall to zero.",
    ]
    for n, line in enumerate(notes):
        fig.text(0.05, 0.095 - 0.028 * n, line, fontsize=10, color=BODY)
    fig.savefig(out / "signals-by-speed.png", dpi=150, facecolor="white")
    plt.close(fig)


def in_time(rows, out):
    """Timing chart: caught at all, caught before the last action, contained before it."""
    slow = [p for p in PACES if p >= 60]
    medium = [p for p in PACES if p not in MACHINE_PACES and p < 60]
    fast_gaps = [p for p in MACHINE_PACES if p != REAL]
    groups = [
        ("Fast", f"{min(fast_gaps):g} to {max(fast_gaps):g} seconds between actions, or real-case timing",
         [r for r in rows if r["pace"] in MACHINE_PACES]),
        ("Medium", " or ".join(f"{p:g}" for p in medium) + " seconds between actions",
         [r for r in rows if r["pace"] in medium]),
        ("Slow", "1 minute to 1 hour between actions", [r for r in rows if r["pace"] in slow]),
    ]  # fmt: skip
    measures = [
        ("Detected at any time", INK, lambda r: _found(r, "combined")),
        ("Detected before the last action", TEAL,
         lambda r: _found(r, "combined") and r["actions_before_detection"] < r["actions"]),
        ("Contained before the last action", VIOLET,
         lambda r: _found(r, "combined") and r["actions_before_containment"] < r["actions"]),
    ]  # fmt: skip
    fast = groups[0][2]
    early = sum(measures[1][2](r) for r in fast)
    fig = plt.figure(figsize=(12, 8.2))
    _header(
        fig,
        "SIMULATED RESPONSE TIMING",
        f"{early} of {len(fast)} fast attacks were detected before they finished",
        f"CredWatch detected {sum(measures[0][2](r) for r in fast)} fast attacks at some point. "
        f"The simulated response contained {sum(measures[2][2](r) for r in fast)} before the last action.",
    )
    ax = fig.add_axes([0.05, 0.14, 0.92, 0.62])
    ax.axis("off")
    ax.set_xlim(0, 100)
    ax.set_ylim(0, 14.6)
    bar0, bar1 = 30, 85
    ax.text(0, 14.1, "Share of attacks in each group", fontsize=10.5, color=MUTED, va="center")
    for tick in (0, 25, 50, 75, 100):
        ax.text(
            bar0 + (bar1 - bar0) * tick / 100,
            14.1,
            f"{tick}%",
            ha="center",
            va="center",
            fontsize=10.5,
            color=MUTED,
        )
    ax.text(100, 14.1, "Attacks", ha="right", va="center", fontsize=10.5, color=MUTED)
    y = 13.4
    for name, detail, members in groups:
        ax.plot([0, 100], [y, y], color=RULE, linewidth=1)
        y -= 0.75
        ax.text(0, y, name, fontsize=13, fontweight="bold", color=INK, va="center")
        ax.text(10, y, detail, fontsize=10.5, color=MUTED, va="center")
        for label, color, test in measures:
            y -= 0.95
            hits = sum(test(r) for r in members)
            share = 100 * hits / len(members)
            ax.text(0, y, label, fontsize=11.5, color=INK, va="center")
            ax.add_patch(Rectangle((bar0, y - 0.2), bar1 - bar0, 0.4, color="#eef1f4"))
            ax.add_patch(Rectangle((bar0, y - 0.2), (bar1 - bar0) * share / 100, 0.4, color=color))
            ax.text(
                92,
                y,
                f"{share:.1f}%",
                ha="right",
                va="center",
                fontsize=11.5,
                fontweight="bold",
                color=color,
            )
            ax.text(
                100, y, f"{hits}/{len(members)}", ha="right", va="center", fontsize=11, color=MUTED
            )
        y -= 0.85
    ax.plot([0, 100], [y, y], color=RULE, linewidth=1)
    fig.text(0.05, 0.095, "The simulation includes time for approval, policy changes and late evidence. "
             "No live account was changed.", fontsize=10, color=BODY)  # fmt: skip
    fig.text(0.05, 0.065, "\"Before the last action\" is not the same as \"before any damage\". "
             "The attacker may already have done harm by then.", fontsize=10, color=BODY)  # fmt: skip
    fig.savefig(out / "caught-in-time.png", dpi=150, facecolor="white")
    plt.close(fig)


def render(out):
    _style()
    rows = json.loads((out / "held-incidents.json").read_text())
    report = json.loads((out / "evaluation.json").read_text())
    by_speed(rows, report, out)
    by_signal(rows, out)
    in_time(rows, out)
    plt.rcdefaults()
    for row in rows:
        row["overlap_bin"] = min(1.0, int(row["observed_baseline_overlap"] * 4 + 0.5) / 4)
    for field, xlabel, filename in [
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
        xs = sorted({r[field] for r in rows if isinstance(r[field], (int, float))})
        fig, ax = plt.subplots(figsize=(9, 4.6), layout="constrained")
        for detector in [*ALL_SIGNALS, "combined"]:
            points = []
            for x in xs:
                group = [r for r in rows if r[field] == x]
                points.append(sum(r["detected"][detector] is not None for r in group) / len(group))
            ax.plot(
                xs,
                points,
                marker="o",
                markersize=3,
                linewidth=3 if detector == "combined" else 1.2,
                label=NAMES[detector],
            )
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
