#!/usr/bin/env bash
# Lone Wolf — launcher
cd "$(dirname "$0")" && exec python3 -m freeday.cli "$@"
