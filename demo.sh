#!/usr/bin/env bash
set -euo pipefail

if ! command -v docker >/dev/null 2>&1; then
    echo "Nie znaleziono Docker CLI. Zainstaluj/uruchom Docker Desktop lub Docker Engine." >&2
    exit 1
fi

if ! command -v tmux >/dev/null 2>&1; then
    echo "Brak tmux; uruchamiam wariant terminalowy: python3 demo.py"
    exec python3 demo.py
fi

running="$(docker compose ps --status running --services 2>/dev/null || true)"
missing=0
for service in victim server observer; do
    if ! grep -Fxq "$service" <<< "$running"; then
        missing=1
    fi
done
if [[ "$missing" -eq 1 ]]; then
    read -r -p "Kontenery nie działają. Uruchomić 'docker compose up -d --build'? [T/n] " answer
    if [[ "${answer:-T}" =~ ^[TtYy]$ ]]; then
        docker compose up -d --build
    else
        echo "Uruchom: docker compose up -d --build"
        exit 1
    fi
fi

SESSION="arp-demo-$$"
cleanup() {
    for service in server observer; do
        docker compose exec -T "$service" sh -c \
            'for f in /tmp/arpwatch.pid /tmp/tcpdump.pid; do
                if [ -f "$f" ]; then
                    kill "$(cat "$f")" 2>/dev/null || true
                    rm -f "$f"
                fi
            done' >/dev/null 2>&1 || true
    done
    tmux kill-session -t "$SESSION" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

tmux new-session -d -s "$SESSION" -n demo \
    "docker compose exec -it victim bash"
tmux split-window -v -l 8 -t "$SESSION:demo.0" \
    "bash"
tmux split-window -h -t "$SESSION:demo.0" "docker compose exec -it server bash"
tmux split-window -v -t "$SESSION:demo.2" "docker compose exec -it observer bash"
tmux set-option -w -t "$SESSION:demo" pane-border-status top
victim_pane="$(tmux display-message -p -t "$SESSION:demo.0" '#{pane_id}')"
control_pane="$(tmux display-message -p -t "$SESSION:demo.1" '#{pane_id}')"
server_pane="$(tmux display-message -p -t "$SESSION:demo.2" '#{pane_id}')"
observer_pane="$(tmux display-message -p -t "$SESSION:demo.3" '#{pane_id}')"
tmux set-option -p -t "$victim_pane" remain-on-exit on
tmux select-pane -t "$victim_pane" -T "VICTIM 172.28.0.20"
tmux select-pane -t "$server_pane" -T "SERVER 172.28.0.30"
tmux select-pane -t "$observer_pane" -T "OBSERVER 172.28.0.40"
tmux select-pane -t "$control_pane" -T "STEROWANIE"
tmux send-keys -t "$control_pane" \
    "ARP_DEMO_TMUX_SESSION='$SESSION' ARP_DEMO_PANE_VICTIM='$victim_pane' ARP_DEMO_PANE_SERVER='$server_pane' ARP_DEMO_PANE_OBSERVER='$observer_pane' python3 demo.py" \
    Enter
tmux attach-session -t "$SESSION"
