<p align="center">
  <img src="assets/icon.png" width="128" alt="MySQL Billing">
</p>

<h1 align="center">🗄️ MySQL Billing</h1>

<p align="center">
  <b>A local query app for Premium billing databases, through Akeyless.</b><br>
  Pick a database, run read-only queries in your browser, and get your results as tables or CSV.
  Each connection is a temporary, secure tunnel. The app stores no database passwords.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/macOS-Apple%20Silicon-black?logo=apple&logoColor=white" alt="macOS, Apple Silicon">
  <img src="https://img.shields.io/badge/access-read--only-brightgreen" alt="read-only sessions">
  <img src="https://img.shields.io/badge/network-localhost%20only-blueviolet" alt="localhost only">
  <img src="https://img.shields.io/badge/passwords%20stored-none-informational" alt="no database passwords stored">
</p>

---

## ✨ Install: one line

```bash
curl -fsSL https://raw.githubusercontent.com/<your-github-user>/mysql-billing/main/install.sh | bash
```

This installs **MySQL Billing.app** into `/Applications`. If you prefer to download the installer first, see [Install options](#-install-options).

Before you install, you need the **Akeyless CLI** and your Akeyless profile. The installer checks for them and links to the guide:
[Akeyless DB developer access: installation and configuration](https://dev.wix.com/docs/infrastructure-guild/ipe/dev-sec-ops-team/akeyless/akeyless-dbs-developer-access#installation-and-configuration)

## 🖼️ What it looks like

<p align="center">
  <img src="docs/screenshots/main.png" width="900" alt="Main page: database buttons, tables, and the query box">
</p>

<details>
<summary>First visit</summary>

**Set a local password for the page**

<img src="docs/screenshots/login.png" width="420" alt="Login page">

</details>

> The screenshots show no query results, and they use placeholder database names.

## 🧭 What the app does

| Feature | How it works |
|---|---|
| 🔌 **Pick a database** | One button per database. The app opens a secure tunnel through Akeyless and keeps it open while you work. |
| 🔒 **Read-only** | Every session is set to read-only. Your Akeyless permissions decide which databases you can reach. |
| ▶️ **Run a query** | Press Run, or Cmd/Ctrl+Enter. Select part of a query to run only that part. |
| 🧾 **Several statements** | Each statement gets its own result tab. Up to 10 statements per run, and up to 10 tabs. |
| 🧱 **Row limit** | Plain `SELECT`s without a `LIMIT` are capped at 1,000 rows, like classic SQL clients. The limit goes up to 10,000. |
| 📚 **Browse tables** | Pick a database to list its tables. Click a table to query it. |
| ⌨️ **Autocomplete** | Tables and columns of the selected database. ↑ ↓ to move, Tab to accept, Esc to close. |
| 🔎 **Results** | Filter rows, expand a column to read full values, copy a column, and download CSV. Binary values show as hex. |
| ⏹️ **Stop** | Stop a running query with the button, or press Esc. The tunnel stays open. |
| 🔐 **Local password and lock** | The page asks for a local password. The session ends after 2 hours without activity, or when you press **Lock**. |

## 🧰 What you need

- **A Mac with Apple Silicon** (the Homebrew MySQL client lives in `/opt/homebrew`).
- **Akeyless CLI** and your **Akeyless CLI profile**. [Installation guide](https://dev.wix.com/docs/infrastructure-guild/ipe/dev-sec-ops-team/akeyless/akeyless-dbs-developer-access#installation-and-configuration).
- **Python 3**, included with the Command Line Tools (`xcode-select --install`).
- **Homebrew** with `mysql-client`. The installer installs it if it's missing.

## 📦 Install options

### Option A: one command in Terminal (nothing to download)

```bash
curl -fsSL https://raw.githubusercontent.com/<your-github-user>/mysql-billing/main/install.sh | bash
```

### Option B: download the installer

1. On GitHub, click **Code → Download ZIP** and unzip it.
2. Double-click **`install.command`**, or run `./install.sh` in Terminal.

The installer only copies the app files, builds the app, and installs the MySQL client if needed. Read `install.sh` first if you like. It's short.

## ⚙️ Configure once

The app needs your site settings: the Akeyless profile, the gateway, and the list of databases to show as buttons. They live in `config.json` in the app folder, not in this repo.

- Start from `app/config.example.json`, or
- run the installer with your own file: `MYSQL_BILLING_CONFIG=/path/to/config.json ./install.sh`.

Each entry in `targets` is one button. `name` is the full Akeyless producer item path for that database. The app reads the host and database name from that item, so you only give the item path.

## 🚀 First use

1. Open **MySQL Billing** from Launchpad or Applications. Your browser opens the page.
2. On the first visit, set a local password (at least 8 characters).
3. Press a database button, then **Run**. The first query opens the tunnel, which takes a few seconds.

Next time, enter the same password. The session ends after 2 hours without activity, or when you press **Lock**.

<details>
<summary>🔑 Forgot the local password?</summary>

The password only protects the local page. Your database access still comes from Akeyless. To reset it, run this in Terminal, then reopen the app to set a new password:

```bash
rm "$HOME/Library/Application Support/MySQL Billing/auth.json"
```

</details>

## 🗂️ Where things live

| What | Where |
|---|---|
| App | `/Applications/MySQL Billing.app` (or `~/Applications` if `/Applications` is not writable) |
| Server and page | `~/Library/Application Support/MySQL Billing/` |
| Local password hash | `~/Library/Application Support/MySQL Billing/auth.json` (readable by you only) |
| Server log | `~/Library/Application Support/MySQL Billing/wix-billing-ui.log` |

The app stores no database passwords. Each connection uses a temporary login that Akeyless creates for your session.

## 🧹 Uninstall

```bash
rm -rf "/Applications/MySQL Billing.app" "$HOME/Library/Application Support/MySQL Billing"
```

## 🛠️ Troubleshooting

| Symptom | Fix |
|---|---|
| The app opens a page that says "not reachable" | Start it again from Launchpad, or run `python3 "$HOME/Library/Application Support/MySQL Billing/wix-billing-ui.py"` to see the error. |
| "Connecting…" never finishes | Your Akeyless login may have expired. Log in to Akeyless again, then retry. |
| `command not found: akeyless` | Install the Akeyless CLI from the guide linked above. |
| `Missing .../config.json` in the log | Copy `app/config.example.json` to `~/Library/Application Support/MySQL Billing/config.json` and fill it in. |
| "This database is not in your Akeyless profile" | Check your database access in the Akeyless portal. |
| macOS blocks the app | Right-click the app and choose **Open**. If it's still blocked, check **System Settings → Privacy & Security**. |

<details>
<summary>🤓 Notes for the curious</summary>

- **How a connection works:** the app asks Akeyless for the database host and a temporary login, then runs `akeyless connect` to open a local port forwarded to that host. The `mysql` client connects to that local port. Each database has its own tunnel. Switching database closes the old one.
- **Why `script` is used:** `ssh` needs a terminal. The app runs the tunnel inside `script`, which provides one, the same way the terminal scripts do.
- **Security of the page:** it listens only on `127.0.0.1`. Requests need a valid login cookie (HttpOnly, SameSite=Strict), a JSON content type, and a local `Host` header. Other websites can't use it, and a login ends after 2 hours without activity.
- **Read-only:** every query runs after `SET SESSION TRANSACTION READ ONLY`. The database still decides what your account can read.
- **Apple Silicon only for now:** the MySQL client path is `/opt/homebrew`. Intel Macs would need that path changed.

</details>
