<?php
// clp-git web UI. Runs as the unprivileged "clp-git" user; its only privilege is `sudo clp-git`,
// so all validation lives in the CLI. Listens on 127.0.0.1; reach it by SSH tunnel or a CloudPanel reverse-proxy site.
declare(strict_types=1);
require __DIR__ . '/../lib/access.php';

const CLI = '/opt/clp-git/clp-git';
const PASSWD_FILE = '/etc/clp-git/ui.passwd';
// CloudPanel site pages: https://<panel>/site/<domain>/<page>. "settings" and "security" are confirmed paths;
// the rest follow the same pattern. shortcut: unverified paths, fix here if one 404s.
const PANEL_PAGES = [
    'settings' => 'Settings', 'vhost' => 'Vhost', 'databases' => 'Databases', 'security' => 'Security',
    'certificates' => 'SSL/TLS', 'users' => 'SSH/FTP', 'cron-jobs' => 'Cron Jobs', 'file-manager' => 'File Manager', 'logs' => 'Logs',
];

// IP allowlist first: nothing else (not even the login page) is served to other addresses.
$ip = clientIp($_SERVER);
try { $rules = parseAllow((string)@file_get_contents(ALLOW_FILE)); } catch (InvalidArgumentException) { $rules = []; }
if (!ipAllowed($ip, $rules)) { http_response_code(403); header('Content-Type: text/plain'); exit("Forbidden for $ip\n"); }

$panel = rtrim(getenv('CLP_PANEL_URL') ?: 'https://' . preg_replace('/:\d+$/', '', $_SERVER['HTTP_HOST'] ?? 'localhost') . ':8443', '/');

session_set_cookie_params(['httponly' => true, 'samesite' => 'Strict', 'secure' => ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https']);
session_start();
$_SESSION['csrf'] ??= bin2hex(random_bytes(16));

function h(?string $s): string { return htmlspecialchars((string)$s, ENT_QUOTES); }

/** @return array{int,string} exit code and combined output */
function cli(array $args, ?string $stdin = null): array {
    // timeout: a hung command must not hold a php -S worker forever. Deploys run in the background (--bg).
    $p = proc_open(array_merge(['timeout', '900', 'sudo', '-n', CLI], $args),
        [0 => $stdin === null ? ['file', '/dev/null', 'r'] : ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes, '/');
    if ($stdin !== null) { fwrite($pipes[0], $stdin); fclose($pipes[0]); }
    $out = stream_get_contents($pipes[1]);
    return [proc_close($p), $out];
}

/** For JSON commands: stderr kept apart (sudo/PHP warnings must not corrupt the JSON). @return array{?array,string} */
function cliJson(array $args): array {
    $p = proc_open(array_merge(['timeout', '60', 'sudo', '-n', CLI], $args), [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes, '/');
    $out = (string)stream_get_contents($pipes[1]);
    $err = (string)stream_get_contents($pipes[2]);
    $code = proc_close($p);
    $data = $code === 0 ? json_decode($out, true) : null;
    return [is_array($data) ? $data : null, trim("exit $code\n$err\n$out")];
}

/** Card title with an "Add …" button on the right that shows/hides the add panel $id (hidden unless $open). */
function cardHead(string $title, string $label, string $id, bool $open): string {
    return '<div class="row" style="justify-content:space-between;margin-bottom:12px"><h2 style="margin:0">' . $title . '</h2>'
        . '<button type="button" class="p" aria-controls="' . $id . '" aria-expanded="' . ($open ? 'true' : 'false') . '" onclick="const s=document.getElementById(\'' . $id
        . '\');s.hidden=!s.hidden;this.setAttribute(\'aria-expanded\',!s.hidden);if(!s.hidden)s.querySelector(\'input:not([type=hidden]),select\')?.focus()">' . h($label) . '</button></div>';
}

function stateBadge(string $s): string { return '<span class="b ' . h($s) . '">' . h($s) . '</span>'; }

/**
 * Live log as Server-Sent Events: `clp-git logs ... --follow` (tail -F) or `supervisor tail --follow`.
 * Each connection starts with a "reset" event and the last lines, so EventSource reconnects never duplicate.
 * Streams end after 10 minutes (frees the php -S worker); the browser reconnects by itself.
 */
function streamLog(array $args): never {
    session_write_close();
    ignore_user_abort(true); // otherwise PHP kills this script on disconnect, before it can stop the tail
    header('Content-Type: text/event-stream');
    header('Cache-Control: no-cache');
    header('X-Accel-Buffering: no'); // stop Nginx (CloudPanel proxy) from buffering the stream
    while (ob_get_level()) ob_end_flush();
    echo "retry: 3000\nevent: reset\ndata: \n\n";
    flush();
    $p = proc_open(array_merge(['timeout', '600', 'sudo', '-n', CLI], $args), [0 => ['file', '/dev/null', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes, '/');
    stream_set_blocking($pipes[1], false);
    $buf = '';
    while (!connection_aborted()) {
        $r = [$pipes[1]]; $w = $e = null;
        $n = @stream_select($r, $w, $e, 15);
        if ($n === false) break;
        if ($n === 0) { echo ": ping\n\n"; flush(); continue; } // keepalive; also detects a closed tab
        $chunk = fread($pipes[1], 65536);
        if ($chunk === '' || $chunk === false) { if (feof($pipes[1])) break; continue; }
        $lines = explode("\n", $buf . $chunk);
        $buf = array_pop($lines);
        foreach ($lines as $l) echo 'data: ' . rtrim($l, "\r") . "\n\n";
        flush();
    }
    proc_terminate($p);
    proc_close($p);
    exit;
}

/** Log viewer bound to a stream URL: follows the bottom unless the user scrolls up. */
function logViewer(string $title, string $src, string $close, string $clear = ''): string {
    return '<section id="logview"><div class="row" style="justify-content:space-between"><h2 style="margin:0">' . h($title)
        . ' <small id="logstate" class="muted">connecting…</small></h2><span class="row"><label style="flex-direction:row;align-items:center;gap:6px">'
        . '<input type="checkbox" id="logfollow" checked> Follow (stay at bottom)</label>' . $clear . '<a class="btn" href="' . h($close) . '">Close</a></span></div>'
        . '<pre id="log" tabindex="0" aria-label="' . h($title) . '" style="height:60vh;max-height:none;margin-top:10px"></pre></section>'
        . '<script>(()=>{const pre=document.getElementById("log"),f=document.getElementById("logfollow"),st=document.getElementById("logstate");'
        . 'let lines=0,auto=false;const bottom=()=>{auto=true;pre.scrollTop=pre.scrollHeight;};'
        . 'pre.addEventListener("scroll",()=>{if(auto){auto=false;return;}f.checked=pre.scrollHeight-pre.scrollTop-pre.clientHeight<30;});'
        . 'f.addEventListener("change",()=>{if(f.checked)bottom();});'
        . 'const es=new EventSource(' . json_encode($src, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) . ');'
        . 'es.onopen=()=>{st.textContent="live";};es.onerror=()=>{st.textContent="reconnecting…";};'
        . 'es.addEventListener("reset",()=>{pre.textContent="";lines=0;});'
        . 'es.onmessage=e=>{pre.append(e.data+"\n");if(++lines>5000){pre.removeChild(pre.firstChild);lines--;}if(f.checked)bottom();};'
        . 'addEventListener("pagehide",()=>es.close());})();</script>';
}

/** CLI flags selecting an app log: main, deploy, or a process. */
function logArgs(string $log): array { return match ($log) { 'main', '' => [], 'deploy' => ['--deploy'], default => ["--proc=$log"] }; }

/** "Clear" button for the log viewer; posts back to the same page. */
function clearButton(string $action, string $hiddenFields): string {
    return '<form method="post" action="' . h($action) . '#logview" class="i">' . $hiddenFields
        . '<button class="d" onclick="return confirm(\'Empty this log file?\')">Clear log</button></form>';
}

$app = is_string($_GET['app'] ?? null) ? $_GET['app'] : '';
$page = is_string($_GET['page'] ?? null) ? $_GET['page'] : '';
$log = is_string($_GET['log'] ?? null) ? $_GET['log'] : '';
$cfDomain = is_string($_GET['domain'] ?? null) ? $_GET['domain'] : '';
if (isset($_GET['stream']) && is_string($_GET['stream'])) {
    if (empty($_SESSION['auth'])) { http_response_code(403); exit; }
    streamLog($_GET['stream'] === 'program'
        ? ['supervisor', 'tail', $log, '--follow']
        : array_merge(['logs', $app, '200', '--follow'], logArgs($log)));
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
    session_write_close(); // don't hold the session lock while a command runs
    $n = $_POST['name'] ?? '';
    $stdin = null;
    $opt = fn(array $keys) => array_map(fn($k) => "--$k=" . $_POST[$k], array_filter($keys, fn($k) => ($_POST[$k] ?? '') !== ''));
    $args = match ($a) {
        'deploy' => ['deploy', $n, '--bg'],
        'start', 'stop', 'restart', 'status', 'remove', 'hook' => [$a, $n],
        'key' => ['key', $_POST['user'] ?? ''],
        'run' => ['run', $n, $_POST['command'] ?? ''],
        'proc_set' => ['proc', $n, $_POST['proc'] ?? '', $_POST['command'] ?? ''],
        'proc_remove' => ['proc', $n, $_POST['proc'] ?? '', '--remove'],
        'env_save' => ['env', $n, '--set'],
        'sv' => ['supervisor', $_POST['op'] ?? '', $_POST['program'] ?? ''],
        'log_clear' => array_merge(['logs', $n, '--clear'], logArgs($log)),
        'sv_reload' => ['supervisor', 'reload'],
        'service_add' => array_merge(['service', $n, $_POST['user'] ?? '', $_POST['command'] ?? ''], $opt(['dir', 'port'])),
        'allow_save' => ['allow', '--set'],
        'cf_token' => ['cloudflare', 'token', '--set'],
        'cf_purge' => array_merge(['cloudflare', 'purge', $cfDomain], match ($_POST['scope'] ?? '') {
            'zone' => ['--all'], 'urls' => preg_split('/\s+/', trim($_POST['urls'] ?? ''), -1, PREG_SPLIT_NO_EMPTY) ?: ['(no URLs given)'], default => [] }),
        'cf_set' => in_array($_POST['setting'] ?? '', ['devmode', 'security', 'ssl', 'https'], true) ? ['cloudflare', $_POST['setting'], $cfDomain, $_POST['value'] ?? ''] : null,
        'add' => array_merge(['add', $n, $_POST['user'] ?? '', $_POST['repo'] ?? '', '--bg'], $opt(['type', 'port', 'domain', 'node', 'branch', 'cmd', 'build']),
            isset($_POST['nobuild']) ? ['--build='] : []),
        default => null,
    };
    if ($a === 'cf_token') $stdin = $_POST['token'] ?? '';
    if ($a === 'env_save') $stdin = str_replace("\r\n", "\n", $_POST['env'] ?? ''); // browsers submit CRLF
    if ($a === 'allow_save') {
        $stdin = str_replace("\r\n", "\n", $_POST['allow'] ?? '');
        try {
            if (!ipAllowed($ip, parseAllow($stdin))) { $args = null; $out = ['title' => 'Not saved', 'text' => "This list does not include your current IP ($ip), so saving it would lock you out.", 'ok' => false]; }
        } catch (InvalidArgumentException $e) { $args = null; $out = ['title' => 'Not saved', 'text' => $e->getMessage(), 'ok' => false]; }
    }
    if ($args) {
        [$code, $text] = cli($args, $stdin);
        if ($a === 'env_save' && !$code && isset($_POST['restart'])) { [$code, $more] = cli(['restart', $n]); $text .= $more; }
        $text = str_replace('<clp-git UI domain>', $_SERVER['HTTP_X_FORWARDED_HOST'] ?? $_SERVER['HTTP_HOST'] ?? '<clp-git UI domain>', $text);
        $out = ['title' => trim("$a $n $cfDomain " . ($_POST['op'] ?? '') . ' ' . ($_POST['program'] ?? '')) . ($code ? " (failed, exit $code)" : ''), 'text' => $text, 'ok' => !$code];
        if (in_array($a, ['add', 'service_add'], true) && !$code) $app = $n;
        if ($a === 'remove' && !$code) $app = '';
        if ($a === 'deploy' && !$code) $log = 'deploy'; // watch the background deploy live
    }
}
$addOpen = $out && !$out['ok'] && in_array($a ?? '', ['add', 'key', 'service_add'], true);
$csrf = h($_SESSION['csrf']);
$hidden = '<input type="hidden" name="csrf" value="' . $csrf . '">';
$authed = !empty($_SESSION['auth']);
?><!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title><?= $app ? h($app) . ' · ' : ($page ? h(ucfirst($page)) . ' · ' : '') ?>Git Apps · CloudPanel</title>
<style>
:root{--ink:#17202b;--bg:#eef1f5;--card:#fff;--bd:#dce2e9;--t:#1c2632;--m:#5d6b7b;--b:#2453d4;--bh:#1c44b3;--ok:#13803e;--bad:#c0292e;--warn:#a05a00;--r:10px}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--t)}
header{position:sticky;top:0;z-index:5;background:var(--ink);color:#fff;padding:0 24px;min-height:56px;display:flex;gap:14px;align-items:center;flex-wrap:wrap}
header h1{font-size:16px;font-weight:650;margin:0;letter-spacing:-.01em}header h1 a{color:#fff;text-decoration:none}header .muted{color:#9fb0c3}
header nav{margin-left:auto;display:flex;gap:4px;align-items:center;flex-wrap:wrap}
header nav a{color:#c9d4e0;text-decoration:none;padding:6px 12px;border-radius:8px;font-weight:500}header nav a:hover{color:#fff;background:#ffffff14}
header nav a[aria-current]{background:#fff;color:var(--ink)}header nav form{margin-left:8px}
header nav button{background:transparent;color:#c9d4e0;border-color:#ffffff33}header nav button:hover{background:#ffffff14;color:#fff}
main{max-width:1200px;margin:28px auto;padding:0 20px}
section{background:var(--card);border:1px solid var(--bd);border-radius:var(--r);padding:20px;margin-bottom:20px}
h2{font-size:15px;font-weight:650;margin:0 0 14px;letter-spacing:-.005em}h2 small,h2 .muted{font-weight:400}
a{color:var(--b);text-decoration:none}a:hover{text-decoration:underline}.btn:hover{text-decoration:none}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:10px 8px;border-top:1px solid var(--bd);vertical-align:middle}
th{border:0;color:var(--m);font-weight:500;font-size:13px;padding-top:0}tbody tr:hover{background:#f6f8fb}
td:last-child{text-align:right;white-space:nowrap}
button,.btn{display:inline-flex;align-items:center;gap:6px;height:32px;font:inherit;font-weight:500;padding:0 12px;border:1px solid var(--bd);border-radius:8px;background:#fff;color:var(--t);cursor:pointer;text-decoration:none;vertical-align:middle;white-space:nowrap}
button:hover,.btn:hover{background:#f3f6f9;border-color:#c5cdd7}
button.p{background:var(--b);border-color:var(--b);color:#fff}button.p:hover{background:var(--bh);border-color:var(--bh)}
button.d{color:var(--bad)}button.d:hover{background:#fdf1f1;border-color:#efc5c6}
.btn[aria-current]{background:var(--ink);border-color:var(--ink);color:#fff}
:focus-visible{outline:2px solid var(--b);outline-offset:2px}
form.i{display:inline-flex;gap:6px;align-items:center;flex-wrap:wrap}
label{display:flex;flex-direction:column;gap:4px;color:var(--m);font-size:13px;font-weight:500}
input,select,textarea{font:inherit;padding:0 10px;height:36px;border:1px solid var(--bd);border-radius:8px;color:var(--t);background:#fff}
input[type=checkbox]{height:auto;accent-color:var(--b)}
input:focus,select:focus,textarea:focus{border-color:var(--b);box-shadow:0 0 0 3px #2453d426;outline:none}
textarea{width:100%;height:auto;padding:10px 12px;font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;min-height:320px;resize:vertical}
code{font:12.5px ui-monospace,SFMono-Regular,Menlo,monospace;background:#f0f3f7;padding:1px 5px;border-radius:5px;word-break:break-all}
.g{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:14px;margin-bottom:14px}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.row input[name=command]{flex:1;min-width:260px}
.b{display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:600;padding:2px 9px 2px 8px;border-radius:999px;background:#eef1f5;color:var(--m)}
.b::before{content:"";width:7px;height:7px;border-radius:50%;background:currentColor}
.b.RUNNING{color:var(--ok);background:#e8f5ed}.b.FATAL,.b.BACKOFF,.b.EXITED{color:var(--bad);background:#fcecec}.b.STARTING,.b.STOPPING{color:var(--warn);background:#fdf3e4}
pre{background:#121a24;color:#e3e9f0;padding:14px;border-radius:8px;overflow:auto;max-height:460px;white-space:pre-wrap;margin:0;font:12.5px/1.55 ui-monospace,SFMono-Regular,Menlo,monospace}
.err{border-color:#efc5c6}.err h2{color:var(--bad)}.muted{color:var(--m)}
.links{display:flex;flex-wrap:wrap;gap:6px 16px;margin-top:4px}
@media (max-width:640px){header{padding:8px 14px}main{padding:0 12px}section{padding:16px}td:last-child{white-space:normal}}
</style></head><body>
<header><h1><a href="./">Git Apps</a></h1><?php if ($app): ?><span class="muted">/ <?= h($app) ?></span><?php endif ?>
<nav><?php if ($authed): ?><a href="./"<?= !$app && !$page ? ' aria-current="page"' : '' ?>>Apps</a><a href="?page=supervisor"<?= $page === 'supervisor' ? ' aria-current="page"' : '' ?>>Supervisor</a><a href="?page=cloudflare"<?= $page === 'cloudflare' ? ' aria-current="page"' : '' ?>>Cloudflare</a><a href="?page=access"<?= $page === 'access' ? ' aria-current="page"' : '' ?>>Access</a><?php endif ?>
<a href="<?= h($panel) ?>" target="_blank" rel="noopener">CloudPanel ↗</a>
<?php if ($authed): ?><form method="post" class="i"><?= $hidden ?><button name="action" value="logout">Log out</button></form><?php endif ?></nav></header>
<main>
<?php if (!$authed): ?>
<section style="max-width:340px;margin:60px auto"><h2>Log in</h2><form method="post"><?= $hidden ?>
<label>Password<input type="password" name="password" required autofocus autocomplete="current-password"></label><p><button class="p" name="action" value="login">Log in</button></p></form></section>
<?php else:
    [$list, $listErr] = cliJson(['list', '--json']);
    $projects = [];
    foreach ($list ?? [] as $p) $projects[$p['name']] = $p;
    $users = cliJson(['users'])[0] ?? [];
    $p = $projects[$app] ?? null;
?>
<?php if ($out): ?><section class="<?= $out['ok'] ? '' : 'err' ?>" role="status"><h2><?= h($out['title']) ?></h2><pre><?= h($out['text']) ?: '(no output)' ?></pre></section><?php endif ?>
<?php if ($list === null): ?><section class="err"><h2>Could not load apps (clp-git list --json)</h2><pre><?= h($listErr) ?></pre></section><?php endif ?>
<datalist id="users"><?php foreach ($users as $u => $ds): ?><option value="<?= h($u) ?>"><?= h(implode(', ', $ds)) ?></option><?php endforeach ?></datalist>

<?php if ($p):
    $isGit = !empty($p['repo']);
    $domain = $p['domain'] ?? ($users[$p['user']][0] ?? null);
    $act = '?app=' . rawurlencode($p['name']);
    $nameField = '<input type="hidden" name="name" value="' . h($p['name']) . '">';
    $running = $p['state'] === 'RUNNING';
    [, $env] = cli(['env', $p['name']]);
    $bin = ($p['type'] ?? '') === 'laravel-rust' ? $p['cmd'] : null;
    $quick = $bin ? ['Migrate' => "$bin migrate --force", 'Seed' => "$bin db:seed --force", 'Clear cache' => "$bin cache:clear", 'Routes' => "$bin route:list", 'Schedule' => "$bin schedule:list"] : [];
?>
<section><h2><?= h($p['name']) ?> <?= stateBadge($p['state']) ?></h2>
<p class="muted"><?= h($p['type'] ?? 'custom') ?><?php if ($isGit): ?> · <code><?= h($p['repo']) ?></code> @ <?= h($p['branch']) ?><?php endif ?> · user <?= h($p['user']) ?> · <code><?= h($p['dir']) ?></code><?= $p['port'] ? ' · port ' . (int)$p['port'] : '' ?></p>
<?php if ($domain): ?><div class="links"><a href="https://<?= h($domain) ?>" target="_blank" rel="noopener"><strong><?= h($domain) ?> ↗</strong></a>
<?php foreach (PANEL_PAGES as $path => $label): ?><a href="<?= h("$panel/site/" . rawurlencode($domain) . "/$path") ?>" target="_blank" rel="noopener"><?= h($label) ?></a><?php endforeach ?>
<a href="?page=cloudflare&amp;domain=<?= h(rawurlencode($domain)) ?>">Cloudflare</a></div><?php endif ?>
<form method="post" action="<?= h($act) ?>" class="row" style="margin-top:12px"><?= $hidden . $nameField ?>
<?php if ($isGit): ?><button class="p" name="action" value="deploy">Deploy</button><?php endif ?><button name="action" value="restart">Restart all</button>
<button name="action" value="<?= $running ? 'stop' : 'start' ?>"><?= $running ? 'Stop all' : 'Start all' ?></button><button name="action" value="status">Status</button>
<?php if ($isGit): ?><a href="<?= h("$act&log=deploy#logview") ?>" class="btn">Deploy log</a> <button name="action" value="hook">Webhook</button><?php endif ?>
<button class="d" name="action" value="remove" onclick="return confirm('Remove <?= h($p['name']) ?>? Code, .env and the CloudPanel site are kept.')">Remove</button></form></section>
<?php if ($log !== ''): ?><?= logViewer(($log === 'deploy' ? 'Deploy log' : "Log: $log") . " · {$p['name']}", "$act&stream=app&log=" . rawurlencode($log), $act,
    clearButton("$act&log=" . rawurlencode($log), $hidden . $nameField . '<input type="hidden" name="action" value="log_clear">')) ?><?php endif ?>

<section><h2>Processes</h2><table><thead><tr><th>Process</th><th>Command</th><th>State</th><th></th></tr></thead><tbody>
<?php foreach (['' => $p['cmd']] + ($p['procs'] ?? []) as $k => $c): $st = $k === '' ? $p['state'] : ($p['proc_states'][$k] ?? 'UNKNOWN'); ?>
<tr><td><strong><?= $k === '' ? 'main' : h($k) ?></strong></td><td><code><?= h($c) ?></code></td><td><?= stateBadge($st) ?></td>
<td><form method="post" action="<?= h($act) ?>" class="i"><?= $hidden . $nameField ?><input type="hidden" name="proc" value="<?= h($k) ?>">
<a href="<?= h("$act&log=" . rawurlencode($k === '' ? 'main' : $k) . '#logview') ?>" class="btn">Logs</a><?php if ($k !== ''): ?> <button class="d" name="action" value="proc_remove" onclick="return confirm('Remove process <?= h($k) ?>?')">Remove</button><?php endif ?></form></td></tr>
<?php endforeach ?></tbody></table>
<form method="post" action="<?= h($act) ?>" class="row" style="margin-top:12px"><?= $hidden . $nameField ?>
<input name="proc" required pattern="[a-z0-9][a-z0-9\-]{0,19}" placeholder="process name, e.g. worker" aria-label="Process name" style="width:200px">
<input name="command" required placeholder="command, e.g. <?= h($bin ? "$bin queue:work" : 'node worker.js') ?>" aria-label="Command">
<button name="action" value="proc_set">Add / update process</button></form></section>

<section><h2>Run command</h2><p class="muted">Runs once as <?= h($p['user']) ?> in <code><?= h($p['dir']) ?></code>, with Node and Rust loaded.</p>
<?php if ($quick): ?><div class="row" style="margin-bottom:10px"><?php foreach ($quick as $label => $c): ?>
<form method="post" action="<?= h($act) ?>" class="i"><?= $hidden . $nameField ?><input type="hidden" name="command" value="<?= h($c) ?>"><button name="action" value="run" title="<?= h($c) ?>"><?= h($label) ?></button></form>
<?php endforeach ?></div><?php endif ?>
<form method="post" action="<?= h($act) ?>" class="row"><?= $hidden . $nameField ?>
<input name="command" required placeholder="<?= h($bin ? "$bin make:admin you@example.com" : 'npm run migrate') ?>" aria-label="Command">
<button class="p" name="action" value="run">Run</button></form></section>

<section><h2>Environment (.env)</h2><form method="post" action="<?= h($act) ?>"><?= $hidden . $nameField ?>
<textarea name="env" spellcheck="false" aria-label=".env contents"><?= h($env) ?></textarea>
<div class="row" style="margin-top:8px"><button class="p" name="action" value="env_save">Save</button>
<label style="flex-direction:row;align-items:center;gap:6px"><input type="checkbox" name="restart" checked> Restart all processes after saving</label></div></form></section>

<?php elseif ($app): ?><section><p>No app named <?= h($app) ?>. <a href="./">Back</a></p></section>

<?php elseif ($page === 'supervisor'): [$progs, $sj] = cliJson(['supervisor', '--json']); ?>
<?php if ($log !== ''): ?><?= logViewer("Log: $log", '?page=supervisor&stream=program&log=' . rawurlencode($log), '?page=supervisor',
    clearButton('?page=supervisor&log=' . rawurlencode($log), $hidden . '<input type="hidden" name="action" value="sv"><input type="hidden" name="op" value="clear"><input type="hidden" name="program" value="' . h($log) . '">')) ?><?php endif ?>
<section><?= cardHead('Supervisor programs', 'Add service', 'add-service', $addOpen) ?>
<form method="post" action="?page=supervisor" class="row" style="margin-bottom:12px"><?= $hidden ?><button name="action" value="sv_reload">Reload config (reread + update)</button>
<span class="muted">Every program on this server. Programs named <code>clpgit-*</code> belong to the apps and services here.</span></form>
<?php if ($progs === null): ?><pre><?= h($sj) ?></pre><?php elseif (!$progs): ?><p class="muted">Supervisor has no programs.</p><?php else: ?>
<table><thead><tr><th>Program</th><th>State</th><th>Info</th><th></th></tr></thead><tbody>
<?php foreach ($progs as $r): $own = preg_match('/^clpgit-([a-z0-9-]+)/', $r['program'], $m) ? $m[1] : null; ?>
<tr><td><strong><?= h($r['program']) ?></strong><?php if ($own && isset($projects[$own])): ?><br><small><a href="?app=<?= h(rawurlencode($own)) ?>">manage <?= h($own) ?></a></small><?php endif ?></td>
<td><?= stateBadge($r['state']) ?></td><td class="muted"><?= h($r['info']) ?></td>
<td><form method="post" action="?page=supervisor" class="i"><?= $hidden ?><input type="hidden" name="action" value="sv"><input type="hidden" name="program" value="<?= h($r['program']) ?>">
<?php foreach (['start' => 'Start', 'stop' => 'Stop', 'restart' => 'Restart'] as $op => $label): ?><button name="op" value="<?= $op ?>"><?= $label ?></button> <?php endforeach ?></form>
<a href="?page=supervisor&amp;log=<?= h(rawurlencode($r['program'])) ?>#logview" class="btn">Log</a></td></tr>
<?php endforeach ?></tbody></table><?php endif ?></section>

<section id="add-service"<?= $addOpen ? '' : ' hidden' ?>><h2>Add service</h2><p class="muted">A long-running command that isn't a Git app, such as a worker, a bot or a tunnel. It runs as a site user and is restarted if it stops. After adding, manage it like an app: processes, .env, logs and commands.</p>
<form method="post" action="?page=supervisor"><?= $hidden ?><div class="g">
<label>Name<input name="name" required pattern="[a-z0-9][a-z0-9\-]{0,39}" placeholder="my-worker"></label>
<label>Site user<input name="user" required list="users" placeholder="john"></label>
<label>Directory (default ~/services/&lt;name&gt;)<input name="dir" placeholder="/home/john/services/my-worker"></label>
<label>Port (optional, exported as $PORT)<input name="port" type="number" min="1024" max="65535"></label></div>
<div class="row"><input name="command" required placeholder="node worker.js" aria-label="Command"><button class="p" name="action" value="service_add">Add &amp; start</button></div></form></section>

<?php elseif ($page === 'cloudflare'):
    [, $tok] = cli(['cloudflare', 'token']);
    $hasToken = str_starts_with($tok, 'configured');
    $cfAct = '?page=cloudflare' . ($cfDomain !== '' ? '&domain=' . rawurlencode($cfDomain) : '');
    $cf = $cfErr = null;
    if ($hasToken && $cfDomain !== '') [$cf, $cfErr] = cliJson(['cloudflare', 'status', $cfDomain, '--json']);
    $choices = ['devmode' => ['Development mode', ['off' => 'Off', 'on' => 'On (bypass cache, 3h)']],
        'security' => ['Security level', ['essentially_off' => 'Essentially off', 'low' => 'Low', 'medium' => 'Medium', 'high' => 'High', 'under_attack' => "I'm Under Attack"]],
        'ssl' => ['SSL/TLS mode', ['strict' => 'Full (strict), recommended', 'full' => 'Full', 'flexible' => 'Flexible', 'off' => 'Off']],
        'https' => ['Always Use HTTPS', ['on' => 'On', 'off' => 'Off']]];
?>
<section><h2>Cloudflare sites</h2>
<?php if (!$hasToken): ?><p class="muted">Set an API token below first.</p><?php else: ?><div class="links">
<?php foreach ($users as $ds) foreach ($ds as $d): ?><a class="btn" href="?page=cloudflare&amp;domain=<?= h(rawurlencode($d)) ?>"<?= $d === $cfDomain ? ' aria-current="page"' : '' ?>><?= h($d) ?></a><?php endforeach ?></div><?php endif ?></section>
<?php if ($cfErr !== null && $cf === null): ?><section class="err"><h2>Could not load <?= h($cfDomain) ?> from Cloudflare</h2><pre><?= h($cfErr) ?></pre></section><?php endif ?>
<?php if ($cf): ?>
<section><h2><?= h($cf['domain']) ?> <span class="muted">· zone <?= h($cf['zone']) ?> · <?= h($cf['zone_status']) ?> · <?= h($cf['plan']) ?></span></h2>
<p class="muted">DNS: <?php foreach ($cf['dns'] as $r): ?><code><?= h("{$r['type']} {$r['content']}") ?></code> <?= $r['proxied'] ? '<strong>proxied</strong>' : 'DNS only' ?> &nbsp;<?php endforeach ?><?= $cf['dns'] ? '' : 'no record for this name' ?></p>
<h2>Purge cache</h2>
<form method="post" action="<?= h($cfAct) ?>" class="row"><?= $hidden ?><input type="hidden" name="action" value="cf_purge">
<button class="p" name="scope" value="host">Purge <?= h($cf['domain']) ?></button>
<button class="d" name="scope" value="zone" onclick="return confirm('Purge everything cached for every site in zone <?= h($cf['zone']) ?>?')">Purge entire zone</button></form>
<form method="post" action="<?= h($cfAct) ?>" style="margin-top:10px"><?= $hidden ?><input type="hidden" name="action" value="cf_purge"><input type="hidden" name="scope" value="urls">
<textarea name="urls" spellcheck="false" style="min-height:80px" aria-label="URLs to purge" placeholder="https://<?= h($cf['domain']) ?>/build/app.css&#10;https://<?= h($cf['domain']) ?>/"></textarea>
<p><button>Purge these URLs</button> <span class="muted">One per line, on <?= h($cf['domain']) ?> only.</span></p></form></section>
<section><h2>Settings <span class="muted">· apply to the whole zone <?= h($cf['zone']) ?></span></h2><table><tbody>
<?php foreach ($choices as $k => [$label, $opts]): ?><tr><td><strong><?= h($label) ?></strong><?php if ($k === 'devmode' && $cf['devmode'] === 'on'): ?><br><small class="muted"><?= (int)ceil($cf['devmode_remaining'] / 60) ?> min left</small><?php endif ?>
<?php if ($k === 'ssl'): ?><br><small class="muted">Flexible talks HTTP to this server, and CloudPanel redirects that to HTTPS: a redirect loop. Use Full (strict).</small><?php endif ?></td>
<td><form method="post" action="<?= h($cfAct) ?>" class="row"><?= $hidden ?><input type="hidden" name="setting" value="<?= $k ?>">
<select name="value" aria-label="<?= h($label) ?>"><?php foreach ($opts as $v => $t): ?><option value="<?= $v ?>"<?= $cf[$k] === $v ? ' selected' : '' ?>><?= h($t) ?></option><?php endforeach ?></select>
<button name="action" value="cf_set">Save</button></form></td></tr>
<?php endforeach ?></tbody></table></section>
<?php endif ?>
<section><h2>API token</h2><p>Status: <strong><?= $hasToken ? 'configured' : 'not set' ?></strong></p>
<p class="muted">Create one at Cloudflare › My Profile › API Tokens with <em>Zone › Zone: Read</em>, <em>Zone › Zone Settings: Edit</em>, <em>Zone › Cache Purge: Purge</em> and <em>Zone › DNS: Read</em>, for the zones of the sites here.
It is stored root-only on this server and never shown again. Only CloudPanel site domains can be managed. Saving an empty token removes it.</p>
<form method="post" action="<?= h($cfAct) ?>" class="row"><?= $hidden ?><input type="password" name="token" autocomplete="off" placeholder="API token" aria-label="API token" style="min-width:320px">
<button class="p" name="action" value="cf_token">Save token</button></form></section>

<?php elseif ($page === 'access'): [, $allow] = cli(['allow']); ?>
<section><h2>Access (IP allowlist)</h2>
<p>Your IP: <code><?= h($ip) ?></code></p>
<p class="muted">Only these addresses can open this panel. Put one IP or CIDR per line; <code>#</code> starts a comment. An empty list means local only, through an SSH tunnel. Localhost is always allowed.
The webhook endpoint <code>/hook.php</code> isn't covered, because GitHub/GitLab must reach it; every webhook request is signature-checked. You can't save a list that leaves out your own IP.</p>
<form method="post" action="?page=access"><?= $hidden ?>
<textarea name="allow" spellcheck="false" style="min-height:180px" aria-label="Allowed IPs" placeholder="203.0.113.7&#10;10.8.0.0/24  # VPN"><?= h($allow) ?></textarea>
<p><button class="p" name="action" value="allow_save">Save</button></p></form></section>

<?php else: ?>
<section><?= cardHead('Apps &amp; services', 'Add app', 'add-app', $addOpen || !$projects) ?>
<?php if (!$projects): ?><p class="muted">No apps yet. Use <em>Add app</em> to create one.</p>
<?php else: ?><table><thead><tr><th>Name</th><th>Type</th><th>Processes</th><th>Domain</th><th>Branch</th><th></th></tr></thead><tbody>
<?php foreach ($projects as $p): $d = $p['domain'] ?? ($users[$p['user']][0] ?? null); ?><tr>
<td><a href="?app=<?= h(rawurlencode($p['name'])) ?>"><strong><?= h($p['name']) ?></strong></a><br><small class="muted"><?= h($p['user']) ?> · <?= h($p['dir']) ?></small></td>
<td><?= h($p['type'] ?? 'custom') ?></td>
<td><?= stateBadge($p['state']) ?><?php foreach ($p['proc_states'] ?? [] as $k => $st): ?> <small><?= h($k) ?></small> <?= stateBadge($st) ?><?php endforeach ?></td>
<td><?php if ($d): ?><a href="https://<?= h($d) ?>" target="_blank" rel="noopener"><?= h($d) ?></a> · <a href="<?= h("$panel/site/" . rawurlencode($d) . '/settings') ?>" target="_blank" rel="noopener">CloudPanel</a><?php endif ?><?= $p['port'] ? ' :' . (int)$p['port'] : '' ?></td>
<td><?= h($p['branch'] ?? '') ?></td>
<td><form method="post" class="i"><?= $hidden ?><input type="hidden" name="name" value="<?= h($p['name']) ?>"><?php if (!empty($p['repo'])): ?><button class="p" name="action" value="deploy">Deploy</button> <?php endif ?><button name="action" value="restart">Restart</button> <a class="btn" href="?app=<?= h(rawurlencode($p['name'])) ?>">Manage</a></form></td></tr>
<?php endforeach ?></tbody></table><?php endif ?></section>

<div id="add-app"<?= $addOpen || !$projects ? '' : ' hidden' ?>><section><h2>Add app</h2><form method="post"><?= $hidden ?>
<datalist id="domains"><?php foreach ($users as $ds) foreach ($ds as $d): ?><option value="<?= h($d) ?>"><?php endforeach ?></datalist>
<div class="g">
<label>Name<input name="name" required pattern="[a-z0-9][a-z0-9\-]{0,39}" placeholder="my-api"></label>
<label>Type<select name="type"><option value="node">Node.js</option><option value="next">Next.js</option><option value="rust">Rust</option><option value="laravel-rust">Laravel for Rust</option><option value="custom">Custom</option></select></label>
<label>Repository<input name="repo" required placeholder="git@github.com:org/repo.git"></label>
<label>Branch<input name="branch" placeholder="main"></label>
<label>Site user (existing or new)<input name="user" required list="users" placeholder="john"></label>
<label>Domain<input name="domain" list="domains" placeholder="app.example.com"></label>
<label>Port (app listens on it)<input name="port" type="number" min="1024" max="65535" placeholder="3000"></label>
<label>Node version (new site only)<select name="node"><option>22</option><option>20</option><option>18</option></select></label>
</div>
<div class="g"><label>Build command (blank = type default)<input name="build" placeholder="npm ci && npm run build"></label>
<label>Start command (blank = type default)<input name="cmd" placeholder="npm start"></label>
<label style="flex-direction:row;align-items:center;gap:6px"><input type="checkbox" name="nobuild"> Skip build step</label></div>
<p class="muted">An existing site user is used as is, and the code goes into their home. A new user with a domain gets a CloudPanel Node.js site proxied to the port.
Private repo: for an existing user, show their deploy key below and add it to the repo first. For a new user, add once (that creates the site and the clone fails), get the key, then add again.
The first build runs in the background: follow it with <em>Deploy log</em> on the app page.</p>
<button class="p" name="action" value="add">Add &amp; deploy</button></form></section>

<section><h2>Deploy key</h2><form method="post" class="row"><?= $hidden ?><input name="user" required list="users" placeholder="site user" aria-label="Site user">
<button name="action" value="key">Show / create key</button></form></section></div>
<?php endif ?>
<?php endif ?>
</main></body></html>
