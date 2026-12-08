#!/usr/bin/env bash
# MySQL Billing installer for macOS.
#
# Run from a downloaded copy of this repo:   ./install.sh
# Or straight from GitHub, no download:      see README.md
#
# It checks the prerequisites, copies the app into
# "~/Library/Application Support/MySQL Billing", and builds "MySQL Billing.app".

set -euo pipefail

# Set this to the repo's raw GitHub address once it is published (used when the
# script runs without the repo files next to it).
REPO_RAW="https://raw.githubusercontent.com/<your-github-user>/mysql-billing/main"

APP_DIR="$HOME/Library/Application Support/MySQL Billing"
APP_NAME="MySQL Billing.app"
APP_TARGET="/Applications/$APP_NAME"
AKEYLESS_GUIDE="https://dev.wix.com/docs/infrastructure-guild/ipe/dev-sec-ops-team/akeyless/akeyless-dbs-developer-access#installation-and-configuration"

say() { printf '%s\n' "$*"; }
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }

# ---- 1. Prerequisites -------------------------------------------------------
[ "$(uname -s)" = "Darwin" ] || die "This installer is for macOS."
command -v python3 >/dev/null 2>&1 || die "python3 not found. Install the Command Line Tools: xcode-select --install"
command -v osacompile >/dev/null 2>&1 || die "osacompile not found (it ships with macOS)."

if ! command -v akeyless >/dev/null 2>&1; then
  say "The Akeyless CLI is not installed yet."
  say "Follow the installation guide, then run this installer again:"
  say "  $AKEYLESS_GUIDE"
  exit 1
fi


MYSQL_BIN="/opt/homebrew/opt/mysql-client/bin/mysql"
if [ ! -x "$MYSQL_BIN" ] && ! command -v mysql >/dev/null 2>&1; then
  command -v brew >/dev/null 2>&1 || die "Homebrew not found. Install it from https://brew.sh, then run this again."
  say "Installing the MySQL client with Homebrew..."
  brew install mysql-client
fi

# Apps can only be written to /Applications by admins. Fall back to ~/Applications.
if [ ! -w /Applications ]; then
  APP_TARGET="$HOME/Applications/$APP_NAME"
  mkdir -p "$HOME/Applications"
fi

# ---- 2. Get the app files (local copy, or straight from GitHub) ------------
SCRIPT_DIR=""
if [ -n "${BASH_SOURCE[0]:-}" ] && [ -f "${BASH_SOURCE[0]}" ]; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
fi

fetch() {  # fetch <path inside the repo> <destination>
  if [ -n "$SCRIPT_DIR" ] && [ -f "$SCRIPT_DIR/$1" ]; then
    cp "$SCRIPT_DIR/$1" "$2"
  else
    curl -fsSL "$REPO_RAW/$1" -o "$2" || die "Could not download $1 from $REPO_RAW"
  fi
}

say "Installing the app files to: $APP_DIR"
mkdir -p "$APP_DIR"
fetch app/wix-billing-ui.py "$APP_DIR/wix-billing-ui.py"
fetch app/start-wix-billing-ui.sh "$APP_DIR/start-wix-billing-ui.sh"
chmod +x "$APP_DIR/start-wix-billing-ui.sh"

# Site settings (gateway, profile, database list) are not part of the public repo.
# Use your own file with MYSQL_BILLING_CONFIG=/path/to/config.json, keep an existing one,
# or start from the example and fill it in.
CONFIG_DEST="$APP_DIR/config.json"
NEEDS_CONFIG=0
if [ -n "${MYSQL_BILLING_CONFIG:-}" ]; then
  [ -f "$MYSQL_BILLING_CONFIG" ] || die "MYSQL_BILLING_CONFIG points to a missing file: $MYSQL_BILLING_CONFIG"
  cp "$MYSQL_BILLING_CONFIG" "$CONFIG_DEST"
elif [ ! -f "$CONFIG_DEST" ]; then
  fetch app/config.example.json "$CONFIG_DEST"
  NEEDS_CONFIG=1
fi
ICON="$(mktemp)"
fetch assets/MySQLBilling.icns "$ICON"

# ---- 3. Build the app -------------------------------------------------------
APPLESCRIPT="$(mktemp)"
printf '%s\n' "do shell script \"/bin/bash '$APP_DIR/start-wix-billing-ui.sh'\"" > "$APPLESCRIPT"
rm -rf "$APP_TARGET"
osacompile -o "$APP_TARGET" "$APPLESCRIPT"
cp "$ICON" "$APP_TARGET/Contents/Resources/applet.icns"
rm -f "$APPLESCRIPT" "$ICON"
touch "$APP_TARGET"

say ""
say "Installed: $APP_TARGET"
if [ "$NEEDS_CONFIG" = "1" ]; then
  say ""
  say "Before you open the app, fill in your settings in:"
  say "  $CONFIG_DEST"
fi
say ""
say "Next steps:"
say "  1. Log in to Akeyless (see the guide above) if you have not already."
say "  2. Open 'MySQL Billing' from Launchpad or Applications."
say "  3. On the first visit, set a local password for the page."
say "  4. Press a database button, then Run."
