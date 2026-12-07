# clp-git

Deploy Node.js, Next.js, Rust and Laravel-for-Rust apps from Git on a CloudPanel v2 server, keep them running with supervisor, and manage them from a small web panel.

CloudPanel has no plugin API, so this runs alongside it. It uses `clpctl` to create sites (`site:add:nodejs`) and the UI links to each site's CloudPanel pages (settings, vhost, databases, security and so on).

## Install

```bash
git clone https://github.com/danvaly/cloudpanel-git.git /root/clp-git && cd /root/clp-git
CLP_GIT_DOMAIN=git.example.com CLP_GIT_ALLOW="203.0.113.7,10.8.0.0/24" ./install.sh
```

| Variable | Meaning |
|---|---|
| `CLP_GIT_DOMAIN` | Publish the UI through a CloudPanel reverse-proxy site with Let's Encrypt. Omit it to use an SSH tunnel only. |
| `CLP_GIT_ALLOW` | IPs/CIDRs allowed to open the UI. Empty means local only (SSH tunnel). You can edit it later in the UI under **Access**. |
| `CLP_PANEL_URL` | CloudPanel admin URL for the site links, e.g. `https://fi-ms02:8443`. Defaults to `https://$(hostname -f):8443`. |

The UI password is printed once. To reset it: `rm /etc/clp-git/ui.passwd && ./install.sh`.

**Access:** the allowlist covers the whole panel, including the login page. Only `/hook.php` stays reachable, because GitHub/GitLab must call it, and every webhook request is signature-checked. Behind the CloudPanel proxy, the client IP comes from `X-Real-IP`, which the proxy must set. The UI site's vhost needs `proxy_set_header X-Real-IP $remote_addr;`, otherwise a client could forge the header. `install.sh` warns if it can't find that line. A forged `X-Real-IP` that doesn't match the proxy-appended `X-Forwarded-For` is denied either way. Anyone with a shell on the server can reach the UI on localhost, so for them only the password applies.

## Apps

```bash
# Next.js on a new CloudPanel site + site user, proxied app.example.com -> :3000
clp-git add web shop git@github.com:acme/web.git --type=next --port=3000 --domain=app.example.com

# Laravel for Rust app on an existing CloudPanel site user (no new site is created)
clp-git add hopadeals hopadeals git@github.com:danvaly/hopadeals.git --type=laravel-rust --port=8010 --domain=www.hopadeals.eu
```

| type | build (default) | processes (default) |
|---|---|---|
| `node` | `npm ci` (or `npm install`) | `npm start` |
| `next` | `npm ci && npm run build` | `npm start` |
| `rust` | `cargo build --release` | `cargo run --release` |
| `laravel-rust` | `cargo build --release`, `npm ci && npm run build:ssr` (or `build`), sets `APP_KEY` if empty, `migrate --force` | `<bin>`, `<bin> queue:work`, `<bin> schedule:work`, `node bootstrap/ssr/app.js` (if SSR) |
| `custom` | none | `--cmd` (required) |

- **Site users:** an existing site user is used as is. A new one with `--domain` gets a CloudPanel Node.js site, which also installs nvm/Node. On every `add` and `deploy`, the site user gets rustup (if the repo has a `Cargo.toml`) and nvm with LTS Node (if it has a `package.json`) when they're missing. The system's `/usr/bin/node` is never used, because distro packages are usually too old.
- **Everything lives in the site user's home:** code, `.env` and build output go in `~/htdocs/<domain>` if that folder is free, else `~/apps/<name>`. Only the registry (`/etc/clp-git`), the supervisor config and the logs (`/var/log/clp-git`) are root-owned. That keeps a site user from making root run or write anything.
- **laravel-rust first install:** a production `.env` is created from `.env.example`, with `APP_ENV`, `APP_DEBUG`, `APP_URL`, `SERVER_PORT` and `INERTIA_SSR` set. An existing `.env` is never touched.
- **Private repo:** `clp-git key <user>`, then add the key to the repo as a deploy key. For a new site user: `add` (creates the site; the clone fails), `key`, then `add` again.

```bash
clp-git deploy <name> [--bg]                  # pull --ff-only, build, restart every process
clp-git list | status <name> | start|stop|restart <name>
clp-git logs <name> [lines] [--proc=queue | --deploy] [--follow]
clp-git proc <name> [<process> "<cmd>" | <process> --remove]   # extra processes
clp-git run <name> "<cmd>"                    # one-off as the site user, e.g. migrate, make:admin
clp-git env <name> [--set < file]             # read / replace .env
clp-git remove <name>                         # keeps code, .env, logs and the CloudPanel site
```

## Services and supervisor

```bash
clp-git service bot shop "node bot.js" [--dir=/home/shop/bot] [--port=4000]   # no Git, runs as the site user
clp-git supervisor [--json]                                       # every supervisor program on the server
clp-git supervisor start|stop|restart|tail <program> | supervisor reload
```

Logs in the UI stream live (Server-Sent Events over `tail -F`). The viewer stays at the bottom unless you scroll up. Each open log viewer holds one of the UI's 16 PHP workers for up to 10 minutes, then reconnects.

The UI's **Supervisor** page shows every program, with start, stop, restart and log buttons. Services are managed like apps, with processes, `.env`, commands and logs, but they have no deploy or webhook.

## Auto-deploy on push

`clp-git hook <name>` (or **Webhook** on the app page) prints the URL and a secret.
- **GitHub, Gitea, Forgejo:** Settings → Webhooks, content type `application/json`, push events.
- **GitLab:** put the secret in *Secret token*.

Only pushes to the app's branch deploy. Concurrent pushes queue up. The output goes to `clp-git logs <name> --deploy`.

## Cloudflare

The **Cloudflare** page (or `clp-git cloudflare ...`) manages the Cloudflare zone behind any CloudPanel site: purge the site's hostname, the whole zone or a list of URLs, and set development mode, security level (including *I'm Under Attack*), SSL/TLS mode and Always Use HTTPS. Each app page links to it.

Create an API token in Cloudflare (My Profile › API Tokens) with **Zone: Read**, **Zone Settings: Edit**, **Cache Purge: Purge** and **DNS: Read** for your zones, then paste it into the page, or run `clp-git cloudflare token --set` and type it on stdin. It is stored in `/etc/clp-git/cloudflare.token` (root, 0600) and never passed on a command line. Only domains of CloudPanel sites can be managed.

```bash
clp-git cloudflare status www.example.com
clp-git cloudflare purge www.example.com                 # this hostname
clp-git cloudflare purge www.example.com https://www.example.com/build/app.css
clp-git cloudflare purge www.example.com --all           # whole zone
clp-git cloudflare security www.example.com under_attack
clp-git cloudflare ssl www.example.com strict            # Flexible loops with CloudPanel's HTTPS redirect
```

Settings other than purge apply to the whole zone. Turning the orange-cloud proxy on or off is left to the Cloudflare dashboard, because a proxied site needs nginx to trust Cloudflare's IPs for real client addresses (and the clp-git UI's IP allowlist would see Cloudflare IPs).

## Test

`php tests/selftest.php`. The laravel-rust shell checks need GNU sed, so on macOS run `docker run --rm -v "$PWD":/app -w /app php:8.3-cli php tests/selftest.php`.
