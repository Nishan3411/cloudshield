# Deployment

CloudShield is one process with one SQLite file. The server also serves the built frontend and calls the Terraform scanner binary, so there is nothing else to run.

What has been tried: the local run, SIGTERM during a scan, restart with the same data, and backup and restore, all on macOS, and the container on linux/arm64 (health check, demo scan, restart, clean stop). The container has not been tried on linux/amd64, and not been rebuilt since the interface was redesigned. The CI workflow has a job that builds and starts it, but has not run yet.

## Local run

Needs Python 3.12, Go 1.27, Node 26 and `make`. `uv` is used when present.

```sh
make setup   # virtual environment, Terraform scanner, frontend
make run     # http://127.0.0.1:7500
```

On the first start with an empty data directory, the server creates an administrator and prints a generated password once. Set `CLOUDSHIELD_ADMIN_PASSWORD` (12 characters or more) to choose it yourself. After that the variable is ignored; change the password under Settings.

## Settings

Everything is an environment variable, listed with its default in [`.env.example`](../.env.example). The ones that matter for a deployment:

| Variable | Default | Meaning |
|---|---|---|
| `CLOUDSHIELD_HOST` | `127.0.0.1` | Bind address. The container sets `0.0.0.0`. |
| `CLOUDSHIELD_PORT` | `7500` | Port |
| `CLOUDSHIELD_DATA_DIR` | `./data` | Directory of the database. The container uses `/data`. |
| `CLOUDSHIELD_DEMO` | `true` | Load the fictional company at start. Set to `false` **before** the first start of a real installation; turning it off later does not remove it. |
| `CLOUDSHIELD_ENABLE_LIVE` | `false` | Allow real accounts to be connected |
| `CLOUDSHIELD_SCAN_INTERVAL_MINUTES` | `0` | Scheduled scans, 0 for none |
| `CLOUDSHIELD_SECURE_COOKIE` | `false` | Set to `true` behind HTTPS |
| `FORWARDED_ALLOW_IPS` | `127.0.0.1` | Proxy addresses whose `X-Forwarded-For` is trusted |

## Container run

```sh
cp .env.example .env      # then edit
docker compose up --build --detach
docker compose logs cloudshield   # shows the generated password on first start
```

Three stages build the Go scanner, the frontend and the Python image. Base images are pinned by digest. The process runs as user 10001 with a read-only root filesystem, no capabilities and one writable volume, `cloudshield-data`, at `/data`. Compose publishes the port on the host's loopback address only.

`/healthz` answers 200 after a query to the database succeeds, and needs no login. The image's `HEALTHCHECK` uses it.

On SIGTERM the server stops taking connections and gives running requests up to 25 seconds, so allow at least 30 before a SIGKILL. A scan is written in one transaction: if the process dies in the middle, the previous result stays and the scan is marked interrupted at the next start.

## TLS through a reverse proxy

CloudShield does not speak TLS. Keep it on loopback and put a proxy in front. With Caddy, which obtains the certificate itself:

```
cloudshield.example.com {
    reverse_proxy 127.0.0.1:7500
}
```

Then set:

- `CLOUDSHIELD_SECURE_COOKIE=true`, so the session cookie is never sent over plain HTTP.
- `FORWARDED_ALLOW_IPS` to the address the proxy connects from. The login throttle counts failures per client address. If the proxy is not trusted here, all users share one address and one person's mistakes can lock out everybody. For the container, the proxy on the host appears as the Docker bridge gateway, not as `127.0.0.1`. Never use `*` while the port can be reached by anything but the proxy.

This proxy configuration is an example and has not been tested with CloudShield.

## Backup and restore

The database runs in WAL mode, so copying `cloudshield.db` alone while the server runs can miss recent writes. Use SQLite's backup function, which is safe on a running server:

```sh
.venv/bin/python -c "import sqlite3, sys; a, b = map(sqlite3.connect, sys.argv[1:]); a.backup(b)" data/cloudshield.db backup.db
```

To restore, stop the server, then:

```sh
rm -f data/cloudshield.db data/cloudshield.db-wal data/cloudshield.db-shm
cp backup.db data/cloudshield.db
```

Treat a backup like the live file. It holds the full configuration of your accounts, a list of their weaknesses, and password hashes.

## The public site

`site/` is separate from the app and optional. `npm run build` writes static files to `site/out`, which any web server or static host can serve. For a path below the domain, such as GitHub Pages, set `SITE_BASE=/cloudshield` for the build. It has not been deployed so far.

## Upgrade

1. Take a backup.
2. Stop the server, update the code, run `make setup` (or `docker compose build`).
3. Start it. Schema migrations are numbered and run at start.

There is no downgrade. To go back, restore the backup with the old version. Only one schema version has existed so far, so an upgrade between two releases has never happened in practice.

## Before real use

- **Try it on a test account first.** Nothing here has run against a real AWS, Azure or Google Cloud account.
- Build and test the container, or the CI job, before relying on it.
- Create the roles in [`docs/permissions`](permissions/README.md) and give the process short-lived credentials. Do not use an administrator or a long-lived key.
- Start with `CLOUDSHIELD_DEMO=false` and a fresh data directory.
- Put TLS in front and set the two variables above.
- Protect the data directory. The file is not encrypted by CloudShield; use an encrypted disk.
- Automate backups and practise a restore.
- Plan for sign-in. There are local accounts with three roles, but no single sign-on and no second factor. Add both at the proxy if you need them.
- Run one process only. The scan lock and the login throttle live in memory.
- Have somebody else review the code. It has had no external security review.
