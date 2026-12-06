<?php
// Public webhook endpoint: POST /hook.php?app=<name>. No session; the root CLI verifies the signature
// against the app's secret (which this unprivileged process cannot read) and queues the deploy.
declare(strict_types=1);

if ($_SERVER['REQUEST_METHOD'] !== 'POST') { http_response_code(405); exit; }
$app = is_string($_GET['app'] ?? null) ? $_GET['app'] : '';
$body = (string)file_get_contents('php://input', false, null, 0, 5 << 20);
$sig = $_SERVER['HTTP_X_HUB_SIGNATURE_256'] ?? $_SERVER['HTTP_X_GITEA_SIGNATURE'] ?? '';
$token = $_SERVER['HTTP_X_GITLAB_TOKEN'] ?? '';

$p = proc_open(['timeout', '30', 'sudo', '-n', '/opt/clp-git/clp-git', 'webhook', $app, "--sig=$sig", "--token=$token"],
    [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['redirect', 1]], $pipes, '/');
fwrite($pipes[0], $body);
fclose($pipes[0]);
$out = stream_get_contents($pipes[1]);
$code = proc_close($p);

http_response_code($code === 0 ? 202 : 403);
header('Content-Type: text/plain');
echo $out;
