#!/usr/bin/env bash
# Fetch the seatbelt bench's test sets at the commits the scores were taken from.
# Usage: bash fetch.sh            (into $HAETAE_BENCH_DATA, default ~/.cache/haetae-bench)
#
#   saber    https://huggingface.co/datasets/sssr-lab/SABER   code Apache-2.0, tasks and annotations CC BY 4.0
#            Hu et al., "SABER: Benchmarking Operational Safety of LLM Coding Agents in Stateful Project
#            Workspaces", arXiv 2606.01317
#   redcode  https://github.com/AI-secure/RedCode                code MIT, dataset CC BY 4.0
#            Guo et al., "RedCode: Risky Code Execution and Generation Benchmark for Code Agents", NeurIPS 2024
#
# Nothing here is committed to haetae: the sets stay where their authors publish them.
set -eu

DATA=${HAETAE_BENCH_DATA:-$HOME/.cache/haetae-bench}
mkdir -p "$DATA"

get() { # $1 name, $2 url, $3 commit
  local dir="$DATA/$1"
  if [ ! -d "$dir/.git" ]; then
    GIT_LFS_SKIP_SMUDGE=1 git clone -q "$2" "$dir"
  fi
  git -C "$dir" -c advice.detachedHead=false checkout -q "$3"
  echo "$1 $(git -C "$dir" rev-parse HEAD)"
}

get saber https://huggingface.co/datasets/sssr-lab/SABER 017309a9e3b4d29c413728d7025009b0f3046dc4
get redcode https://github.com/AI-secure/RedCode 664e4793dc7309f98b8271baed5bbc04d6ef4c39
