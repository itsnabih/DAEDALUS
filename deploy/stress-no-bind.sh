#!/bin/sh
# Runs the stress test in a temporary network namespace where every simulated client address
# is assigned to the loopback interface, so that the clients need no bind(). For WSL.
set -eu
cd "$(dirname "$0")/.."
cargo test --release -p daedalus-proxy --test stress --no-run
ulimit -n 65536
export STRESS_NO_BIND=1
exec unshare -rn sh -c '
    {
        echo "link set lo up"
        seq 0 4999 | awk "{ print \"addr add 127.\" 1 + int(\$1 / 250) \".\" \$1 % 250 \".1/32 dev lo\" }"
        seq 0 49 | awk "{ print \"addr add 127.200.\" \$1 \".1/32 dev lo\" }"
    } | ip -batch -
    exec cargo test --release -p daedalus-proxy --test stress -- --ignored --nocapture'
