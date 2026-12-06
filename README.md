# clp-git

Deploy Node.js, Next.js and Rust apps from Git on a CloudPanel v2 server and keep them running with supervisor.

CloudPanel has no plugin API, so this runs alongside it and uses `clpctl` to create sites (`site:add:nodejs` or `site:add:reverse-proxy`) and SSL.

## Install

```bash
git clone https://github.com/danvaly/cloudpanel-git.git /root/clp-git && cd /root/clp-git
CLP_GIT_DOMAIN=git.example.com ./install.sh   # or omit the domain and use an SSH tunnel
```

## CLI (root)

```bash
# New CloudPanel site + site user + app, proxied on app.example.com -> :3000
clp-git add shop-web shop git@github.com:acme/web.git --type=next --port=3000 --domain=app.example.com

# Rust API on an existing site user (rustup is installed for that user if missing)
clp-git add api shop https://github.com/acme/api.git --type=rust --port=8080 --cmd="./target/release/api"

clp-git key shop          # deploy key for a private repo. For a new --domain user: run add, then key, then add again
clp-git deploy shop-web   # git pull --ff-only, build, restart
clp-git list | logs <name> | start|stop|restart|status <name> | remove <name>
```

| type   | build (default)                    | start (default)       |
|--------|------------------------------------|-----------------------|
| node   | `npm ci` (or `npm install`)        | `npm start`           |
| next   | `npm ci && npm run build`          | `npm start`           |
| rust   | `cargo build --release`            | `cargo run --release` |
| custom | none                               | `--cmd` required      |

The app must listen on `$PORT` (set from `--port`). Commands run as the site user, with nvm and cargo loaded.

## Auto-deploy on push

`clp-git hook <name>` (or **Webhook** in the UI) prints the URL and a secret. Add it to the repo:
- **GitHub, Gitea, Forgejo:** Settings → Webhooks. Payload URL as printed, content type `application/json`, secret as printed, push events.
- **GitLab:** Settings → Webhooks. URL as printed, put the secret in *Secret token*, push events.

Only pushes to the app's branch deploy. Concurrent pushes are queued, and the output goes to `clp-git logs <name> --deploy`.
The UI must be reachable from the internet, so install with `CLP_GIT_DOMAIN`. The only public endpoint is `/hook.php`.

## Layout

- `/opt/clp-git/` holds the code (root-owned). `/usr/local/bin/clp-git` is the CLI.
- `/etc/clp-git/projects.json` is the registry. `/etc/clp-git/run/<name>.sh` are the start scripts.
- `/etc/supervisor/conf.d/clpgit-<name>.conf` holds the programs. `/var/log/clp-git/<name>.log` holds the logs.
- The UI runs as the `clp-git` user on `127.0.0.1:8444`. Its only privilege is `sudo /opt/clp-git/clp-git`.

`remove` never deletes code, logs or the CloudPanel site.

## Test

`php tests/selftest.php`
