#!/usr/bin/env bash
# Starts the wix_billing query UI if it is not already running, then opens it in the browser.
# Called by the "Wix Billing Query.app" launcher.

# Apps start with a minimal PATH, so set the tools we need explicitly.
export PATH="/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"

DIR="$HOME/Library/Application Support/MySQL Billing"
URL="http://127.0.0.1:8765"
LOG="$DIR/wix-billing-ui.log"

if ! curl -s -o /dev/null --max-time 2 "$URL/"; then
  cd "$DIR" || exit 1
  nohup /usr/bin/env python3 "$DIR/wix-billing-ui.py" --no-open >> "$LOG" 2>&1 &
  for _ in $(seq 1 20); do
    curl -s -o /dev/null --max-time 1 "$URL/" && break
    sleep 0.5
  done
fi

open "$URL"
