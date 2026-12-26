#!/usr/bin/env python3
import sys

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd


def main():
    out_path = sys.argv[1]
    pairs = sys.argv[2:]
    if len(pairs) % 2 != 0:
        sys.exit("usage: plot_running_threads.py <out.png> <csv1> <title1> [<csv2> <title2> ...]")

    n = len(pairs) // 2
    fig, axes = plt.subplots(n, 1, figsize=(10, 3.5 * n), squeeze=False)
    axes = axes[:, 0]

    for i in range(n):
        csv_path, title = pairs[2 * i], pairs[2 * i + 1]
        df = pd.read_csv(csv_path)
        ax = axes[i]
        ax.step(df["elapsed_sec"], df["all_threads"], where="post",
                color="red", linewidth=1, label="all threads")
        ax.step(df["elapsed_sec"], df["running_threads"], where="post",
                color="green", linewidth=1, label="running threads")
        ax.set_xlabel("time (s)")
        ax.set_ylabel("threads")
        ax.set_title(title, fontsize=11)
        ax.legend(loc="upper center", ncol=2, frameon=False, fontsize=8)
        ax.set_xlim(left=0)
        ax.set_ylim(bottom=0)

    fig.tight_layout()
    fig.savefig(out_path, dpi=150)
    print(f"wrote {out_path}")


if __name__ == "__main__":
    main()
