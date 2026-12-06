<?php
// clp-git web UI. Runs as the unprivileged "clp-git" user; its only privilege is `sudo clp-git`,
// so all validation lives in the CLI. Listens on 127.0.0.1; expose it via a CloudPanel reverse-proxy site.
declare(strict_types=1);

const CLI = '/opt/clp-git/clp-git';
const PASSWD_FILE = '/etc/clp-git/ui.passwd';

session_set_cookie_params(['httponly' => true, 'samesite' => 'Strict', 'secure' => ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https']);
session_start();
$_SESSION['csrf'] ??= bin2hex(random_bytes(16));

function h(?string $s): string { return htmlspecialchars((string)$s, ENT_QUOTES); }

/** @return array{int,string} exit code and combined output */
function cli(array $args): array {
    // timeout: php -S handles one request per worker, so a hung clone/build must not block forever
    $p = proc_open(array_merge(['timeout', '900', 'sudo', '-n', CLI], $args), [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes, '/');
    $out = stream_get_contents($pipes[1]);
    return [proc_close($p), $out];
}

$out = null;
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $_POST = array_map(fn($v) => is_string($v) ? $v : '', $_POST);
    if (!hash_equals($_SESSION['csrf'], $_POST['csrf'] ?? '')) { http_response_code(403); exit('bad csrf'); }
    $a = $_POST['action'] ?? '';
    if ($a === 'login') {
        $hash = trim((string)@file_get_contents(PASSWD_FILE));
        if ($hash !== '' && password_verify($_POST['password'] ?? '', $hash)) { session_regenerate_id(true); $_SESSION['auth'] = true; }
        else sleep(2);
        header('Location: ./'); exit;
    }
    if (empty($_SESSION['auth'])) { http_response_code(403); exit; }
    if ($a === 'logout') { session_destroy(); header('Location: ./'); exit; }
    session_write_close(); // don't hold the session lock while a deploy runs
    $n = $_POST['name'] ?? '';
    $args = match ($a) {
        'deploy', 'start', 'stop', 'restart', 'status', 'remove' => [$a, $n],
        'logs' => ['logs', $n, '300'],
        'deploylog' => ['logs', $n, '300', '--deploy'],
        'hook' => ['hook', $n],
        'key' => ['key', $_POST['user'] ?? ''],
        'add' => array_merge(['add', $n, $_POST['user'] ?? '', $_POST['repo'] ?? ''], array_map(
            fn($k) => "--$k=" . ($k === 'build' && isset($_POST['nobuild']) ? '' : $_POST[$k]),
            array_filter(['type', 'port', 'domain', 'node', 'branch', 'cmd', 'build'], fn($k) => ($_POST[$k] ?? '') !== '' || ($k === 'build' && isset($_POST['nobuild'])))
        )),
        default => null,
    };
    if ($args) { [$code, $text] = cli($args);
        $text = str_replace('<clp-git UI domain>', $_SERVER['HTTP_X_FORWARDED_HOST'] ?? $_SERVER['HTTP_HOST'] ?? '<clp-git UI domain>', $text); $out = ['title' => "$a $n" . ($code ? " (failed, exit $code)" : ''), 'text' => $text, 'ok' => !$code]; }
}
$csrf = h($_SESSION['csrf']);
?><!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Git Apps · CloudPanel</title>
<style>
:root{--b:#1f6feb;--bg:#f6f8fa;--bd:#d0d7de;--t:#1f2328;--m:#59636e}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 system-ui,sans-serif;background:var(--bg);color:var(--t)}
header{background:#fff;border-bottom:1px solid var(--bd);padding:12px 24px;display:flex;justify-content:space-between;align-items:center}
main{max-width:1100px;margin:24px auto;padding:0 16px}section{background:#fff;border:1px solid var(--bd);border-radius:8px;padding:16px;margin-bottom:20px}
h1{font-size:18px;margin:0}h2{font-size:15px;margin:0 0 12px}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:8px;border-top:1px solid var(--bd);vertical-align:middle}th{border:0;color:var(--m);font-weight:500}
button{font:inherit;padding:4px 10px;border:1px solid var(--bd);border-radius:6px;background:#fff;cursor:pointer}button.p{background:var(--b);border-color:var(--b);color:#fff}button:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid var(--b);outline-offset:1px}
form.i{display:inline}label{display:flex;flex-direction:column;gap:2px;color:var(--m);font-size:13px}input,select{font:inherit;padding:6px 8px;border:1px solid var(--bd);border-radius:6px;color:var(--t)}
.g{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:12px;margin-bottom:12px}.s{font-weight:600}.RUNNING{color:#1a7f37}.FATAL,.BACKOFF,.EXITED{color:#cf222e}
pre{background:#0d1117;color:#e6edf3;padding:12px;border-radius:6px;overflow:auto;max-height:420px;white-space:pre-wrap}.err h2{color:#cf222e}.muted{color:var(--m)}
</style></head><body>
<header><h1>Git Apps</h1><?php if (!empty($_SESSION['auth'])): ?><form method="post" class="i"><input type="hidden" name="csrf" value="<?= $csrf ?>"><button name="action" value="logout">Log out</button></form><?php endif ?></header>
<main>
<?php if (empty($_SESSION['auth'])): ?>
<section style="max-width:340px;margin:60px auto"><h2>Log in</h2><form method="post"><input type="hidden" name="csrf" value="<?= $csrf ?>">
<label>Password<input type="password" name="password" required autofocus autocomplete="current-password"></label><p><button class="p" name="action" value="login">Log in</button></p></form></section>
<?php else: [$lc, $lj] = cli(['list', '--json']); $projects = $lc === 0 ? (json_decode($lj, true) ?: []) : null; ?>
<?php if ($out): ?><section class="<?= $out['ok'] ? '' : 'err' ?>" role="status"><h2><?= h($out['title']) ?></h2><pre><?= h($out['text']) ?: '(no output)' ?></pre></section><?php endif ?>
<section><h2>Apps</h2>
<?php if ($projects === null): ?><pre><?= h($lj) ?></pre>
<?php elseif (!$projects): ?><p class="muted">No apps yet. Add one below.</p>
<?php else: ?><table><thead><tr><th>Name</th><th>Type</th><th>State</th><th>Domain / port</th><th>Branch</th><th>Actions</th></tr></thead><tbody>
<?php foreach ($projects as $p): ?><tr>
<td><strong><?= h($p['name']) ?></strong><br><small class="muted"><?= h($p['user']) ?> · <?= h($p['dir']) ?></small></td>
<td><?= h($p['type'] ?? 'custom') ?></td><td class="s <?= h($p['state']) ?>"><?= h($p['state']) ?></td>
<td><?= h($p['domain'] ?? '') ?><?= $p['port'] ? ' :' . (int)$p['port'] : '' ?></td><td><?= h($p['branch']) ?></td>
<td><form method="post" class="i"><input type="hidden" name="csrf" value="<?= $csrf ?>"><input type="hidden" name="name" value="<?= h($p['name']) ?>">
<button class="p" name="action" value="deploy">Deploy</button> <button name="action" value="restart">Restart</button> <button name="action" value="<?= $p['state'] === 'RUNNING' ? 'stop' : 'start' ?>"><?= $p['state'] === 'RUNNING' ? 'Stop' : 'Start' ?></button> <button name="action" value="logs">Logs</button> <button name="action" value="deploylog">Deploy log</button> <button name="action" value="hook">Webhook</button>
<button name="action" value="remove" onclick="return confirm('Remove <?= h($p['name']) ?>? Code and CloudPanel site are kept.')">Remove</button></form></td></tr>
<?php endforeach ?></tbody></table><?php endif ?></section>

<section><h2>Add app</h2><form method="post"><input type="hidden" name="csrf" value="<?= $csrf ?>">
<div class="g">
<label>Name<input name="name" required pattern="[a-z0-9][a-z0-9\-]{0,39}" placeholder="my-api"></label>
<label>Type<select name="type"><option value="node">Node.js</option><option value="next">Next.js</option><option value="rust">Rust</option><option value="custom">Custom</option></select></label>
<label>Repository<input name="repo" required placeholder="git@github.com:org/repo.git"></label>
<label>Branch<input name="branch" placeholder="main"></label>
<label>Site user<input name="user" required placeholder="john"></label>
<label>Port (app listens on $PORT)<input name="port" type="number" min="1024" max="65535" placeholder="3000"></label>
<label>Domain (creates CloudPanel site)<input name="domain" placeholder="app.example.com"></label>
<label>Node version (with domain)<select name="node"><option>22</option><option>20</option><option>18</option></select></label>
</div>
<div class="g"><label>Build command (blank = type default)<input name="build" placeholder="npm ci && npm run build"></label>
<label>Start command (blank = type default)<input name="cmd" placeholder="npm start"></label>
<label style="flex-direction:row;align-items:center;gap:6px"><input type="checkbox" name="nobuild"> Skip build step</label></div>
<p class="muted">Private repo? Show the site user's deploy key below and add it to the repo first. For a new domain the user doesn't exist yet, so add once (that creates the site and the clone fails), get the key, then add again.</p>
<button class="p" name="action" value="add">Add &amp; start</button></form></section>

<section><h2>Deploy key</h2><form method="post"><input type="hidden" name="csrf" value="<?= $csrf ?>"><div class="g"><label>Site user<input name="user" required></label></div>
<button name="action" value="key">Show / create key</button></form></section>
<?php endif ?>
</main></body></html>
