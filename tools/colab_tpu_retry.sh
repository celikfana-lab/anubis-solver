#!/usr/bin/env bash
# Keep trying to provision/SSH into a Colab TPU session until it works.
#
# Usage:
#   tools/colab_tpu_retry.sh                 # interactive shell if on a TTY, else just verify SSH and exit
#   tools/colab_tpu_retry.sh -- CMD [ARGS...] # run CMD over SSH once the session is reachable
#
# Environment:
#   COLAB_SESSION        session name (default: vxc-bench)
#   COLAB_TPU            TPU variant (default: V5E1)
#   COLAB_SSH_CMD        override command used to probe SSH (default: true)
#   ASSIGN_TIMEOUT       seconds to wait for one `colab new` attempt (default: 135)
#   SSH_POLLS            SSH probes after allocation (default: 24)
#   SSH_POLL_SLEEP       seconds between SSH probes (default: 5)
#   RETRY_SLEEP          seconds between full provisioning attempts (default: 15)
set -u

SESSION="${COLAB_SESSION:-vxc-bench}"
TPU="${COLAB_TPU:-V5E1}"
ASSIGN_TIMEOUT="${ASSIGN_TIMEOUT:-135}"
SSH_POLLS="${SSH_POLLS:-24}"
SSH_POLL_SLEEP="${SSH_POLL_SLEEP:-5}"
RETRY_SLEEP="${RETRY_SLEEP:-15}"

log() {
    printf '[%s] %s\n' "$(date -u +%H:%M:%SZ)" "$*"
}

ssh_ok() {
    timeout 25 colab ssh -s "$SESSION" -- true >/dev/null 2>&1
}

finish_ready() {
    log "SSH is ready for session '$SESSION'"
    if [ "$#" -gt 0 ]; then
        exec colab ssh -s "$SESSION" -- "$@"
    fi
    if [ -t 0 ] && [ -t 1 ]; then
        exec colab ssh -s "$SESSION"
    fi
    log "SESSION_READY $SESSION"
    exit 0
}

attempt=0
while :; do
    attempt=$((attempt + 1))
    log "attempt $attempt: checking existing session '$SESSION'"
    if ssh_ok; then
        finish_ready "$@"
    fi

    # There may be a stale/unreachable session holding the name. Stop it so
    # the next `colab new` can allocate a fresh TPU runtime.
    timeout 25 colab stop -s "$SESSION" >/dev/null 2>&1 || true

    log "attempt $attempt: requesting TPU $TPU as session '$SESSION'"
    tmp="$(mktemp)"
    timeout -k 5 "$ASSIGN_TIMEOUT" env COLAB_CLI_ASSIGN_RETRIES=0 \
        colab new -s "$SESSION" --tpu "$TPU" >"$tmp" 2>&1
    rc=$?
    if [ "$rc" -eq 0 ]; then
        log "attempt $attempt: session allocated, waiting for SSH"
        for poll in $(seq 1 "$SSH_POLLS"); do
            if ssh_ok; then
                rm -f "$tmp"
                finish_ready "$@"
            fi
            log "attempt $attempt: SSH not ready ($poll/$SSH_POLLS)"
            sleep "$SSH_POLL_SLEEP"
        done
        log "attempt $attempt: SSH never became ready; retrying"
    else
        summary="$(tail -n 4 "$tmp" 2>/dev/null | tr '\n' ' ' | cut -c1-300)"
        if [ "$rc" -eq 124 ] || [ "$rc" -eq 137 ]; then
            log "attempt $attempt: provisioning timed out after ${ASSIGN_TIMEOUT}s"
        else
            log "attempt $attempt: provisioning failed rc=$rc ${summary:+($summary)}"
        fi
    fi
    rm -f "$tmp"

    log "retrying in ${RETRY_SLEEP}s"
    sleep "$RETRY_SLEEP"
done
