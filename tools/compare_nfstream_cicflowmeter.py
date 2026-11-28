#!/usr/bin/env python3
"""
compare_nfstream_cicflowmeter.py

Compare les features produites par :
  - CICFlowMeter (référence, binaire externe)
  - NFStream (à valider, utilisé dans le backend DDoSMonitor)

sur le MÊME fichier PCAP.

Usage :
    python tools/compare_nfstream_cicflowmeter.py captures/test.pcap
    python tools/compare_nfstream_cicflowmeter.py captures/test.pcap \
        --cicflowmeter /home/ubuntu/Desktop/ml_env_py312/bin/cicflowmeter \
        --eps 1e-3

Sortie :
    - tableau console trié par statut
    - fichier CSV "comparaison_nfstream_vs_cic.csv" dans le dossier du PCAP
"""
import argparse
import re
import subprocess
import sys
from pathlib import Path

import numpy as np
import pandas as pd

try:
    from nfstream import NFStreamer
except ImportError:
    sys.exit("❌ nfstream n'est pas installé. Fais : pip install nfstream")


# ══════════════════════════════════════════════════════════════════════════════
# MAPPAGE NFStream → CICFlowMeter
# ══════════════════════════════════════════════════════════════════════════════

NFSTREAM_TO_CIC = {
    # Identifiants
    "src_ip": "src_ip", "dst_ip": "dst_ip",
    "src_port": "src_port", "dst_port": "dst_port", "protocol": "protocol",

    # Durée & Bytes globaux
    "bidirectional_duration_ms": "flow_duration",
    "bidirectional_bytes":       "flow_bytes",
    "bidirectional_packets":     "flow_packets",
    "bidirectional_min_ps":      "pkt_len_min",
    "bidirectional_max_ps":      "pkt_len_max",
    "bidirectional_mean_ps":     "pkt_len_mean",
    "bidirectional_stddev_ps":   "pkt_len_std",

    # Forward (Src -> Dst)
    "src2dst_packets":           "tot_fwd_pkts",
    "src2dst_bytes":             "totlen_fwd_pkts",
    "src2dst_min_ps":            "fwd_pkt_len_min",
    "src2dst_max_ps":            "fwd_pkt_len_max",
    "src2dst_mean_ps":           "fwd_pkt_len_mean",
    "src2dst_stddev_ps":         "fwd_pkt_len_std",

    # Backward (Dst -> Src)
    "dst2src_packets":           "tot_bwd_pkts",
    "dst2src_bytes":             "totlen_bwd_pkts",
    "dst2src_min_ps":            "bwd_pkt_len_min",
    "dst2src_max_ps":            "bwd_pkt_len_max",
    "dst2src_mean_ps":           "bwd_pkt_len_mean",
    "dst2src_stddev_ps":         "bwd_pkt_len_std",

    # Flags TCP
    "bidirectional_ack_packets": "ack_flag_cnt",
    "bidirectional_cwr_packets": "cwr_flag_count",
    "bidirectional_ece_packets": "ece_flag_cnt",
    "bidirectional_fin_packets": "fin_flag_cnt",
    "bidirectional_psh_packets": "psh_flag_cnt",
    "bidirectional_rst_packets": "rst_flag_cnt",
    "bidirectional_syn_packets": "syn_flag_cnt",
    "bidirectional_urg_packets": "urg_flag_cnt",

    # Inter-arrival times (IAT) globaux
    "bidirectional_min_piat_ms":    "flow_iat_min",
    "bidirectional_max_piat_ms":    "flow_iat_max",
    "bidirectional_mean_piat_ms":   "flow_iat_mean",
    "bidirectional_stddev_piat_ms": "flow_iat_std",

    # IAT Forward
    "src2dst_min_piat_ms":    "fwd_iat_min",
    "src2dst_max_piat_ms":    "fwd_iat_max",
    "src2dst_mean_piat_ms":   "fwd_iat_mean",
    "src2dst_stddev_piat_ms": "fwd_iat_std",

    # IAT Backward
    "dst2src_min_piat_ms":    "bwd_iat_min",
    "dst2src_max_piat_ms":    "bwd_iat_max",
    "dst2src_mean_piat_ms":   "bwd_iat_mean",
    "dst2src_stddev_piat_ms": "bwd_iat_std",
}

KEY = ["src_ip", "src_port", "dst_ip", "dst_port", "protocol"]


def norm(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(name).strip().lower()).strip("_")


# ══════════════════════════════════════════════════════════════════════════════
# Génération des deux CSV
# ══════════════════════════════════════════════════════════════════════════════

def run_cicflowmeter(pcap: Path, out_csv: Path, binary: str) -> pd.DataFrame:
    print(f"[1/3] CICFlowMeter → {out_csv.name}")
    if out_csv.exists():
        out_csv.unlink()
    proc = subprocess.run(
        [binary, "-f", str(pcap), "-c", str(out_csv)],
        capture_output=True, text=True, timeout=600,
    )
    if proc.returncode != 0 and not out_csv.exists():
        sys.exit(f"❌ CICFlowMeter a échoué :\n{proc.stderr[-800:]}")
    if not out_csv.exists() or out_csv.stat().st_size == 0:
        sys.exit(f"❌ CICFlowMeter n'a produit aucun flux pour {pcap}")
    df = pd.read_csv(out_csv)
    print(f"     → {len(df)} flux")
    return df


def run_nfstream(pcap: Path, out_csv: Path) -> pd.DataFrame:
    print(f"[2/3] NFStream → {out_csv.name}")
    streamer = NFStreamer(
        source=str(pcap),
        idle_timeout=120,
        active_timeout=120,
        statistical_analysis=True,
    )
    
    # Méthode officielle de NFStream
    if hasattr(streamer, "to_pandas"):
        df = streamer.to_pandas()
    else:
        # Extraction dynamique des attributs (Cython n'a pas de __dict__)
        rows = []
        for flow in streamer:
            row = {}
            for attr in dir(flow):
                if not attr.startswith('_'):  # On ignore les méthodes internes
                    val = getattr(flow, attr)
                    if not callable(val):
                        row[attr] = val
            rows.append(row)
        df = pd.DataFrame(rows)

    if df.empty:
        sys.exit(f"❌ NFStream n'a produit aucun flux pour {pcap}")
    
    df.to_csv(out_csv, index=False)
    print(f"     → {len(df)} flux")
    return df

# ══════════════════════════════════════════════════════════════════════════════
# Comparaison
# ══════════════════════════════════════════════════════════════════════════════

def canonicalize_cic(df: pd.DataFrame) -> pd.DataFrame:
    """Normalise les noms de colonnes CICFlowMeter (différentes versions)."""
    aliases = {
        "total_fwd_packets":              "tot_fwd_pkts",
        "total_backward_packets":         "tot_bwd_pkts",
        "total_length_of_fwd_packets":    "totlen_fwd_pkts",
        "total_length_of_bwd_packets":    "totlen_bwd_pkts",
        "flow_bytes_s":                   "flow_byts_s",
        "flow_packets_s":                 "flow_pkts_s",
        "fwd_packets_s":                  "fwd_pkts_s",
        "bwd_packets_s":                  "bwd_pkts_s",
        "min_packet_length":              "pkt_len_min",
        "max_packet_length":              "pkt_len_max",
        "packet_length_mean":             "pkt_len_mean",
        "packet_length_std":              "pkt_len_std",
        "packet_length_variance":         "pkt_len_var",
        "source_ip":                      "src_ip",
        "destination_ip":                 "dst_ip",
        "source_port":                    "src_port",
        "destination_port":               "dst_port",
    }
    for f in ("fin", "syn", "rst", "psh", "ack", "urg", "ece"):
        aliases[f"{f}_flag_count"] = f"{f}_flag_cnt"
    return df.rename(columns={c: aliases.get(norm(c), norm(c)) for c in df.columns})


def canonicalize_nfstream(df: pd.DataFrame) -> pd.DataFrame:
    """Mappe les noms NFStream → noms CICFlowMeter canoniques."""
    return df.rename(columns={c: NFSTREAM_TO_CIC.get(c, norm(c)) for c in df.columns})


def compare(ref: pd.DataFrame, mod: pd.DataFrame, eps: float) -> tuple[pd.DataFrame, int]:
    for k in KEY:
        if k not in ref.columns:
            sys.exit(f"❌ Colonne clé absente du CSV CICFlowMeter : {k}")
        if k not in mod.columns:
            sys.exit(f"❌ Colonne clé absente du CSV NFStream : {k}")

    ref_num = set(ref.select_dtypes("number").columns) - set(KEY)
    mod_num = set(mod.select_dtypes("number").columns) - set(KEY)
    common  = sorted(ref_num & mod_num)

    joined = ref.merge(mod, on=KEY, suffixes=("_ref", "_mod"), how="inner")
    n_common = len(joined)
    if n_common == 0:
        sys.exit("❌ Aucun flux apparié par 5-tuple. "
                 "Vérifie que les deux CSV viennent du MÊME PCAP.")

    print(f"[3/3] Comparaison sur {n_common} flux appariés\n")

    rows = []
    for feat in common:
        x = pd.to_numeric(joined[feat + "_ref"], errors="coerce")
        y = pd.to_numeric(joined[feat + "_mod"], errors="coerce")
        mask = x.notna() & y.notna() & np.isfinite(x) & np.isfinite(y)
        n = int(mask.sum())
        if n == 0:
            rows.append({"feature": feat, "status": "pas de données", "n": 0,
                         "identique_%": np.nan, "ecart_relatif_%": np.nan,
                         "moy_ref": np.nan, "moy_mod": np.nan})
            continue
        xv, yv = x[mask].to_numpy(), y[mask].to_numpy()
        # % flux identiques à eps près (relatif)
        ident = 100.0 * np.mean(np.abs(xv - yv) <= eps * np.maximum(1.0, np.abs(xv)))
        denom = np.abs(xv)
        rel = np.where(denom > eps, np.abs(xv - yv) / denom, np.abs(xv - yv))
        ecart = float(100.0 * rel.mean())
        status = "ok" if ident >= 95 else ("proche" if ecart < 20 else "divergent")
        rows.append({
            "feature": feat, "status": status, "n": n,
            "identique_%": round(ident, 2),
            "ecart_relatif_%": round(ecart, 3),
            "moy_ref": round(float(xv.mean()), 4),
            "moy_mod": round(float(yv.mean()), 4),
        })

    for feat in sorted(ref_num - mod_num):
        rows.append({"feature": feat, "status": "absente du module", "n": 0,
                     "identique_%": np.nan, "ecart_relatif_%": np.nan,
                     "moy_ref": np.nan, "moy_mod": np.nan})
    for feat in sorted(mod_num - ref_num):
        rows.append({"feature": feat, "status": "en trop dans le module", "n": 0,
                     "identique_%": np.nan, "ecart_relatif_%": np.nan,
                     "moy_ref": np.nan, "moy_mod": np.nan})

    return pd.DataFrame(rows).sort_values(["status", "feature"]), n_common


# ══════════════════════════════════════════════════════════════════════════════
# Main
# ══════════════════════════════════════════════════════════════════════════════

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap", type=Path, help="Fichier PCAP à analyser")
    ap.add_argument(
        "--cicflowmeter",
        default="/home/ubuntu/Desktop/ml_env_py312/bin/cicflowmeter",
        help="Chemin du binaire CICFlowMeter",
    )
    ap.add_argument("--eps", type=float, default=1e-3,
                    help="Tolérance relative pour considérer une valeur identique")
    args = ap.parse_args()

    if not args.pcap.exists():
        sys.exit(f"❌ PCAP introuvable : {args.pcap}")

    out_dir = args.pcap.parent
    ref_csv = out_dir / (args.pcap.stem + "_cic.csv")
    mod_csv = out_dir / (args.pcap.stem + "_nfstream.csv")

    ref_raw = run_cicflowmeter(args.pcap, ref_csv, args.cicflowmeter)
    mod_raw = run_nfstream(args.pcap, mod_csv)

    ref = canonicalize_cic(ref_raw)
    mod = canonicalize_nfstream(mod_raw)

    table, n = compare(ref, mod, args.eps)

    print(table.to_string(index=False))

    out = out_dir / "comparaison_nfstream_vs_cic.csv"
    table.to_csv(out, index=False)
    print(f"\n📄 Tableau écrit dans : {out}")

    counts = table["status"].value_counts().to_dict()
    print("\n=== Résumé ===")
    for k in ("ok", "proche", "divergent", "absente du module", "en trop dans le module", "pas de données"):
        if k in counts:
            print(f"  {k:25s} : {counts[k]}")
    if n:
        print(f"\n→ {counts.get('ok', 0)}/{len(table)} features identiques "
              f"(≥95% des flux à eps={args.eps})")


if __name__ == "__main__":
    main()
