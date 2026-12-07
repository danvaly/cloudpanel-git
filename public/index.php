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

/** Inline stroke icons (24x24 paths), so the UI needs no external assets. */
function icon(string $n): string {
    $d = [
        'apps' => 'M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z',
        'sv' => 'M4 5h16v5H4zM4 14h16v5H4zM8 7.5h.01M8 16.5h.01',
        'cloud' => 'M7 18a5 5 0 1 1 1-9.9A6 6 0 0 1 19.5 10 4 4 0 0 1 18 18z',
        'lock' => 'M6 11h12v9H6zM9 11V8a3 3 0 0 1 6 0v3',
        'out' => 'M14 4h5v16h-5M10 8l-4 4 4 4M6 12h10',
        'ext' => 'M14 4h6v6M20 4l-9 9M18 14v6H4V6h6',
        'git' => 'M6 3v12M18 9a3 3 0 1 0 0-.01M6 21a3 3 0 1 0 0-.01M18 12c0 4-6 3-10 7',
        'proc' => 'M4 12h4l2-6 4 12 2-6h4',
        'warn' => 'M12 4l9 16H3zM12 10v4M12 17h.01',
        'globe' => 'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18',
    ][$n];
    return '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="' . $d . '"/></svg>';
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
:root{--bg:#eceef5;--side:#f7f8fb;--card:#fff;--inner:#f8f9fc;--bd:#e3e6ee;--t:#191c2b;--m:#666d80;--ink:#1b1f30;--inkh:#2d3350;--acc:#6366f1;--acc2:#8b8ff8;--ok:#16803c;--bad:#c72f35;--warn:#a35b00}
*{box-sizing:border-box}html{-webkit-text-size-adjust:100%}
body{margin:0;font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:linear-gradient(160deg,#e4ecf6,#eeeaf6);color:var(--t);min-height:100vh}
.shell{display:grid;grid-template-columns:240px 1fr;max-width:1440px;min-height:calc(100vh - 32px);margin:16px auto;background:var(--card);border:1px solid var(--bd);border-radius:18px;overflow:hidden;box-shadow:0 20px 50px -30px #2b2f5a40}
aside{background:var(--side);border-right:1px solid var(--bd);display:flex;flex-direction:column;padding:18px 14px}
.brand{display:flex;align-items:center;gap:10px;font-size:17px;font-weight:700;letter-spacing:-.02em;color:var(--t);text-decoration:none;padding:4px 8px 22px}
.brand .ic{width:30px;height:30px;color:#fff}
.side{display:flex;flex-direction:column;gap:4px}.side.bottom{margin-top:auto;padding-top:14px;border-top:1px solid var(--bd)}
.side a,.side button{display:flex;align-items:center;gap:12px;height:42px;padding:0 12px;border-radius:10px;color:var(--t);text-decoration:none;font-weight:500;border:0;background:none;width:100%;justify-content:flex-start}
.side a:hover,.side button:hover{background:#eceef4;text-decoration:none}
.side a[aria-current]{background:var(--ink);color:#fff}.side svg{width:19px;height:19px;flex:none}
.content{display:flex;flex-direction:column;min-width:0;background:#fbfbfd}
.top{display:flex;align-items:center;gap:12px;min-height:68px;padding:0 28px;border-bottom:1px solid var(--bd);background:var(--card)}
.top h1{font-size:19px;font-weight:650;margin:0;letter-spacing:-.015em}.top .muted{margin-left:auto}
main{padding:24px 28px 40px;max-width:1180px;width:100%}
section{background:var(--card);border:1px solid var(--bd);border-radius:14px;padding:20px 22px;margin-bottom:20px}
h2{font-size:16px;font-weight:650;margin:0 0 14px;letter-spacing:-.01em}h2 small,h2 .muted{font-weight:400;font-size:14px}
a{color:#4b4fd8;text-decoration:none}a:hover{text-decoration:underline}.btn:hover{text-decoration:none}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:12px}
.stat{display:flex;align-items:center;gap:14px;background:var(--inner);border:1px solid var(--bd);border-radius:12px;padding:16px}
.stat small{display:block;color:var(--m);font-size:13px}.stat strong{font-size:22px;font-weight:650;line-height:1.2}
.ic{display:inline-grid;place-items:center;width:44px;height:44px;border-radius:11px;background:linear-gradient(145deg,var(--acc2),var(--acc));color:#fff;flex:none}.ic svg{width:55%;height:55%}
.ic.bad{background:linear-gradient(145deg,#f39a9e,#d9434a)}
table{width:100%;border-collapse:separate;border-spacing:0;border:1px solid var(--bd);border-radius:12px;overflow:hidden}
td,th{text-align:left;padding:12px 14px;border-top:1px solid var(--bd);vertical-align:middle}
th{border:0;background:var(--inner);color:var(--m);font-weight:500;font-size:13px}tbody tr:hover{background:#fafaff}
td:last-child{text-align:right;white-space:nowrap}td:last-child form{flex-wrap:nowrap;justify-content:flex-end}
button,.btn{display:inline-flex;align-items:center;gap:6px;height:36px;font:inherit;font-weight:500;padding:0 14px;border:1px solid var(--bd);border-radius:10px;background:#fff;color:var(--t);cursor:pointer;text-decoration:none;vertical-align:middle;white-space:nowrap}
button:hover,.btn:hover{background:#f4f5f9;border-color:#d3d7e2}
button.p{background:var(--ink);border-color:var(--ink);color:#fff}button.p:hover{background:var(--inkh);border-color:var(--inkh)}
button.d{color:var(--bad)}button.d:hover{background:#fdf1f2;border-color:#f0c9cb}
.btn[aria-current]{background:var(--ink);border-color:var(--ink);color:#fff}
:focus-visible{outline:2px solid var(--acc);outline-offset:2px}
form.i{display:inline-flex;gap:6px;align-items:center;flex-wrap:wrap}
label{display:flex;flex-direction:column;gap:5px;color:var(--m);font-size:13px;font-weight:500}
input,select,textarea{font:inherit;padding:0 12px;height:40px;border:1px solid var(--bd);border-radius:10px;color:var(--t);background:#fff}
input[type=checkbox]{height:auto;accent-color:var(--ink)}
input:focus,select:focus,textarea:focus{border-color:var(--acc);box-shadow:0 0 0 3px #6366f126;outline:none}
textarea{width:100%;height:auto;padding:12px 14px;font:13px/1.55 ui-monospace,SFMono-Regular,Menlo,monospace;min-height:320px;resize:vertical}
code{font:12.5px ui-monospace,SFMono-Regular,Menlo,monospace;background:#f1f2f7;padding:1px 6px;border-radius:6px;word-break:break-all}
.g{display:grid;grid-template-columns:repeat(auto-fill,minmax(230px,1fr));gap:14px;margin-bottom:14px}
.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}.row input[name=command]{flex:1;min-width:260px}
.b{display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:600;padding:2px 10px 2px 8px;border-radius:8px;border:1px solid #dfe2ea;background:#f3f4f8;color:var(--m)}
.b::before{content:"";width:7px;height:7px;border-radius:50%;background:currentColor}
.b.RUNNING{color:var(--ok);background:#ebf7ef;border-color:#c4e6cf}.b.FATAL,.b.BACKOFF,.b.EXITED{color:var(--bad);background:#fdeeee;border-color:#f3c8ca}.b.STARTING,.b.STOPPING{color:var(--warn);background:#fff4e2;border-color:#f3d9ae}
pre{background:#161a29;color:#e4e7f2;padding:14px 16px;border-radius:12px;overflow:auto;max-height:460px;white-space:pre-wrap;margin:0;font:12.5px/1.6 ui-monospace,SFMono-Regular,Menlo,monospace}
.err{border-color:#f0c9cb;background:#fffafa}.err h2{color:var(--bad)}.muted{color:var(--m)}
.links{display:flex;flex-wrap:wrap;gap:6px 18px;margin-top:4px}
.login{max-width:380px;margin:12vh auto}
@media (max-width:860px){.shell{grid-template-columns:minmax(0,1fr);margin:0;border-radius:0;border:0}aside{flex-direction:row;align-items:center;overflow-x:auto;padding:10px;border-right:0;border-bottom:1px solid var(--bd)}
.brand{padding:0 10px 0 4px}.side,.side.bottom{flex-direction:row;margin:0;padding:0;border:0}.side a,.side button{width:auto;height:38px}.side a span,.side button span{display:none}.side a[aria-current] span{display:inline}
.top{padding:0 16px}main{padding:16px}section{padding:16px;overflow-x:auto}.stats{grid-template-columns:1fr 1fr}}
@media (prefers-reduced-motion:reduce){*{transition:none!important}}
</style></head><body>
<?php if ($authed):
    [$list, $listErr] = cliJson(['list', '--json']);
    $projects = [];
    foreach ($list ?? [] as $p) $projects[$p['name']] = $p;
    $users = cliJson(['users'])[0] ?? [];
    $nav = ['' => ['Apps', 'apps'], 'supervisor' => ['Supervisor', 'sv'], 'cloudflare' => ['Cloudflare', 'cloud'], 'access' => ['Access', 'lock']];
    $title = $app !== '' ? $app : ($nav[$page][0] ?? 'Apps'); ?>
<div class="shell"><aside><a class="brand" href="./"><span class="ic"><?= icon('git') ?></span>Git Apps</a>
<nav class="side" aria-label="Main"><?php foreach ($nav as $k => [$label, $ic]): ?><a href="<?= $k === '' ? './' : "?page=$k" ?>"<?= $page === $k && ($k !== '' || $app === '') ? ' aria-current="page"' : '' ?>><?= icon($ic) ?><span><?= $label ?></span></a><?php endforeach ?></nav>
<div class="side bottom"><a href="<?= h($panel) ?>" target="_blank" rel="noopener"><?= icon('ext') ?><span>CloudPanel</span></a>
<form method="post"><?= $hidden ?><button name="action" value="logout"><?= icon('out') ?><span>Log out</span></button></form></div></aside>
<div class="content"><div class="top"><h1><?= h($title) ?></h1><?php if (isset($projects[$app])) echo stateBadge($projects[$app]['state']); ?><?php if ($app !== ''): ?><a class="muted" href="./">← All apps</a><?php endif ?></div>
<?php endif ?>
<main>
<?php if (!$authed): ?>
<section class="login"><h2 class="row"><span class="ic"><?= icon('git') ?></span>Git Apps</h2><form method="post"><?= $hidden ?>
<label>Password<input type="password" name="password" required autofocus autocomplete="current-password"></label><p><button class="p" name="action" value="login">Log in</button></p></form></section>
<?php else:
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
<section><p class="muted" style="margin-top:0"><?= h($p['type'] ?? 'custom') ?><?php if ($isGit): ?> · <code><?= h($p['repo']) ?></code> @ <?= h($p['branch']) ?><?php endif ?> · user <?= h($p['user']) ?> · <code><?= h($p['dir']) ?></code><?= $p['port'] ? ' · port ' . (int)$p['port'] : '' ?></p>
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
<?php $procs = array_merge(...array_map(fn($p) => [$p['state'], ...array_values($p['proc_states'] ?? [])], array_values($projects ?: [['state' => null]])));
    $bad = count(array_filter($procs, fn($s) => in_array($s, ['FATAL', 'BACKOFF', 'EXITED'], true)));
    $stats = [['apps', 'Apps & services', count($projects)], ['proc', 'Processes running', count(array_keys($procs, 'RUNNING', true))],
        ['warn', 'Need attention', $bad], ['globe', 'CloudPanel sites', count(array_merge(...array_values($users ?: [[]])))]]; ?>
<section><h2>Overview</h2><div class="stats"><?php foreach ($stats as [$ic, $label, $n]): ?>
<div class="stat"><span class="ic<?= $ic === 'warn' && $n ? ' bad' : '' ?>"><?= icon($ic) ?></span><div><small><?= h($label) ?></small><strong><?= (int)$n ?></strong></div></div><?php endforeach ?></div></section>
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
</main><?php if ($authed): ?></div></div><?php endif ?></body></html>
