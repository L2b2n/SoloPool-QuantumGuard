#!/bin/sh
# Runs every algorithm in its own process and prints a Markdown table.
# Usage: benchmarks/run_compare.sh <build-dir> [iterations] [threads]
set -eu
B=${1:?build dir}; IT=${2:-20}; TH=${3:-0}
ALGS="SQG-256-L1 SQG-256-L1C SLH-DSA-SHA2-128s SLH-DSA-SHA2-128f ECDSA-secp256k1 Schnorr-BIP340"
echo "| Algorithm | pk B | sk B | sig B | keygen ms | sign ms | verify ms | sign/s | verify/s | sign CPU util | peak RSS KiB | tx vB* | tx/block* |"
echo "|---|---|---|---|---|---|---|---|---|---|---|---|---|"
for a in $ALGS; do
  line=$("$B/sqg_compare" --alg "$a" --iterations "$IT" --threads "$TH" 2>/dev/null) || { echo "| $a | not available in this build |||||||||||"; continue; }
  echo "$line" | awk -F, '{printf "| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |\n",$1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13}'
done
