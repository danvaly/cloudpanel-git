<?php
// Run: php tests/selftest.php  — checks validators (trust boundary) and generated files. No root needed.
declare(strict_types=1);
ob_start();
require __DIR__ . '/../clp-git';
ob_end_clean(); // swallow the shebang line

$fails = 0;
function ok(bool $c, string $msg): void { global $fails; if (!$c) { $fails++; echo "FAIL: $msg\n"; } }
function rejects(callable $f, string $msg): void {
    try { $f(); ok(false, "should reject: $msg"); } catch (Fail) { ok(true, $msg); }
}

$passwd = tempnam(sys_get_temp_dir(), 'pw');
file_put_contents($passwd, "root:x:0:0:root:/root:/bin/bash\nclp:x:1000:1000::/home/clp:/bin/bash\nshop:x:1001:1001::/home/shop:/bin/bash\nsvc:x:998:998::/home/svc:/bin/false\nodd:x:1002:1002::/var/odd:/bin/bash\n");

// accepted
ok(vUser('shop', $passwd) === '/home/shop', 'site user ok');
ok(vName('my-app1') === 'my-app1', 'name ok');
ok(vDir('/home/shop/apps/api/', 'shop') === '/home/shop/apps/api', 'dir ok');
ok(vRepo('git@github.com:acme/api.git') !== '', 'ssh repo ok');
ok(vRepo('https://github.com/acme/api.git') !== '', 'https repo ok');
ok(vBranch('release/1.2') === 'release/1.2', 'branch ok');
ok(vPort('3000') === 3000, 'port ok');
ok(vDomain('app.example.co.uk') === 'app.example.co.uk', 'domain ok');

// rejected
foreach (['root', 'clp', 'svc', 'odd', 'nobody', '-x'] as $u) rejects(fn() => vUser($u, $passwd), "user $u");
foreach (['Bad', '-a', 'a_b', 'a/b', str_repeat('a', 41)] as $n) rejects(fn() => vName($n), "name $n");
foreach (['/home/shop', '/home/shop/../clp/x', '/home/shop/a/./b', '/home/other/x', '/etc/x', '/home/shop/a b', '/home/shop/%(x)s', "/home/shop/a\nb", '/home/shop//x'] as $d) rejects(fn() => vDir($d, 'shop'), "dir $d");
foreach (['--upload-pack=x', 'file:///etc', 'ext::sh -c x', 'https://x/a b', "https://x/\n", 'https://x/%41'] as $r) rejects(fn() => vRepo($r), "repo $r");
foreach (['-f', 'a..b', 'a b', ''] as $b) rejects(fn() => vBranch($b), "branch $b");
foreach (['App.com', 'localhost', '-a.com', 'a..com', "a.com\n", 'a.com/x', 'a.com;id'] as $d) rejects(fn() => vDomain($d), "domain $d");
foreach (['80', '70000', 'x', ''] as $p) rejects(fn() => vPort($p), "port $p");
foreach (["a\nb", "a\rb", '  '] as $c) rejects(fn() => vCmd($c, 'cmd'), 'multi-line cmd');

// generated files
$p = ['name' => 'web', 'user' => 'shop', 'dir' => '/home/shop/apps/web', 'cmd' => 'npm start', 'port' => 3000];
$conf = supervisorConf($p);
ok(str_contains($conf, "[program:clpgit-web]\n") && str_contains($conf, "user=shop\n") && str_contains($conf, "stopasgroup=true\n"), 'conf content');
ok(!str_contains($conf, '%') && !str_contains($conf, 'npm start'), 'conf has no user command text or %');
$run = runScript($p, 'npm start');
ok(str_starts_with($run, "#!/bin/bash\n") && str_contains($run, "export PORT=3000\n") && str_ends_with($run, "cd /home/shop/apps/web || exit 1\nnpm start\n"), 'run script content');
ok(!str_contains(runScript(['port' => null] + $p, 'x'), 'PORT'), 'no PORT when unset');
ok(TYPES['next'][1] === 'npm start' && str_contains(TYPES['next'][0], 'npm run build') && TYPES['rust'][0] === 'cargo build --release', 'type presets');

$home = sys_get_temp_dir() . '/clpgit-home-' . getmypid();
mkdir("$home/htdocs/a.com", 0777, true);
ob_start(); createSite('a.com', 'shop', $home, 3000, '22'); ok(str_contains(ob_get_clean(), 'reusing'), 'existing site is reused, clpctl not called');
rejects(fn() => createSite('a.com', 'shop', $home, null, '22'), '--domain without --port');
// webhook auth
$body = '{"ref":"refs/heads/main"}';
$sig = hash_hmac('sha256', $body, 'sec');
ok(webhookAuth('sec', $body, "sha256=$sig", ''), 'github signature ok');
ok(webhookAuth('sec', $body, $sig, ''), 'gitea signature ok');
ok(webhookAuth('sec', $body, '', 'sec'), 'gitlab token ok');
ok(!webhookAuth('sec', $body . ' ', "sha256=$sig", ''), 'tampered body rejected');
ok(!webhookAuth('sec', $body, 'sha256=00', 'sec'), 'bad signature not rescued by token');
ok(!webhookAuth('sec', $body, '', ''), 'unsigned rejected');
ok(!webhookAuth('sec', $body, '', 'wrong'), 'wrong token rejected');

// multi-process apps
$m = $p + ['procs' => ['queue' => './bin queue:work', 'ssr' => 'node ssr.js']];
ok(array_keys(programs($m)) === ['web', 'web_queue', 'web_ssr'], 'program ids');
$mc = supervisorConf($m);
ok(substr_count($mc, '[program:clpgit-') === 3 && str_contains($mc, "command=/etc/clp-git/run/web_queue.sh\n") && str_contains($mc, "stdout_logfile=/var/log/clp-git/web_ssr.log\n") && str_contains($mc, "stopwaitsecs=30\n"), 'multi-program conf');
rejects(fn() => vProc('Bad_name'), 'proc name');

// default dir stays in the user's home
mkdir("$home/htdocs/used.com", 0777, true); touch("$home/htdocs/used.com/index.html");
mkdir("$home/htdocs/empty.com", 0777, true);
ok(defaultDir($home, 'x', 'empty.com') === "$home/htdocs/empty.com", 'empty site dir used');
ok(defaultDir($home, 'x', 'new.com') === "$home/htdocs/new.com", 'missing site dir used');
ok(defaultDir($home, 'x', 'used.com') === "$home/apps/x", 'non-empty site dir avoided');
ok(defaultDir($home, 'x', null) === "$home/apps/x", 'no domain -> apps');

// laravel-rust shell snippets, run for real in bash (needs GNU sed; skipped on BSD sed)
exec('sed --version 2>/dev/null', $_, $gnu);
if ($gnu === 0) {
    $w = "$home/lr"; mkdir($w);
    file_put_contents("$w/.env.example", "APP_ENV=local\nAPP_KEY=\nAPP_DEBUG=true\nAPP_URL=http://localhost\nINERTIA_SSR=false\n");
    file_put_contents("$w/bin", "#!/bin/sh\n[ \"$1 $2\" = 'key:generate --show' ] && echo 'base64:AB+/c='\n"); chmod("$w/bin", 0755);
    $lp = ['dir' => $w, 'domain' => 'shop.ro', 'port' => 8010];
    exec('cd ' . escapeshellarg($w) . ' && bash -c ' . escapeshellarg(envBootstrapScript($lp, true) . ' && ' . keygenScript('./bin')) . ' 2>&1', $o1, $c1);
    $env = (string)@file_get_contents("$w/.env");
    ok($c1 === 0 && str_contains($env, "APP_ENV=production\n") && str_contains($env, "APP_DEBUG=false\n") && str_contains($env, "APP_URL=https://shop.ro\n") && str_contains($env, "INERTIA_SSR=true\n") && str_contains($env, "SERVER_PORT=8010\n") && str_contains($env, "APP_KEY=base64:AB+/c=\n"), 'env bootstrap + keygen: ' . implode(' ', $o1));
    file_put_contents("$w/.env", "APP_KEY=keep\n");
    exec('cd ' . escapeshellarg($w) . ' && bash -c ' . escapeshellarg(envBootstrapScript($lp, true) . ' && ' . keygenScript('./bin')), $_, $c2);
    ok($c2 === 0 && file_get_contents("$w/.env") === "APP_KEY=keep\n", 'existing .env untouched');
    exec('rm -rf ' . escapeshellarg($w));
} else echo "skip: laravel-rust shell test needs GNU sed\n";

// UI IP allowlist
$rules = parseAllow("# office\n203.0.113.7\n10.0.0.0/8\n\n2001:db8::/32 # vpn\n");
ok(count($rules) === 3, 'allowlist parsed');
ok(ipAllowed('203.0.113.7', $rules) && ipAllowed('10.20.30.40', $rules) && ipAllowed('2001:db8::1', $rules), 'allowed IPs');
ok(!ipAllowed('203.0.113.8', $rules) && !ipAllowed('11.0.0.1', $rules) && !ipAllowed('2001:db9::1', $rules) && !ipAllowed('', $rules), 'denied IPs');
ok(ipAllowed('127.0.0.1', []) && !ipAllowed('198.51.100.1', []), 'no rules = local only');
ok(ipAllowed('10.1.2.3', parseAllow('10.1.2.0/23')) && !ipAllowed('10.1.4.1', parseAllow('10.1.2.0/23')), 'non-octet prefix');
foreach (['300.1.1.1', '10.0.0.0/33', 'example.com', '1.2.3.4/x'] as $bad) {
    try { parseAllow($bad); ok(false, "should reject rule $bad"); } catch (InvalidArgumentException) { ok(true, ''); }
}
ok(clientIp(['REMOTE_ADDR' => '127.0.0.1']) === '127.0.0.1', 'ssh tunnel is local');
ok(clientIp(['REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_REAL_IP' => '198.51.100.9', 'HTTP_X_FORWARDED_FOR' => '127.0.0.1, 198.51.100.9']) === '198.51.100.9', 'proxied: X-Real-IP');
ok(clientIp(['REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_FORWARDED_PROTO' => 'https']) === '', 'proxied without X-Real-IP is denied, not local');
ok(clientIp(['REMOTE_ADDR' => '198.51.100.2', 'HTTP_X_REAL_IP' => '127.0.0.1']) === '198.51.100.2', 'X-Real-IP ignored from non-proxy peer');
ok(clientIp(['REMOTE_ADDR' => '127.0.0.1', 'HTTP_X_REAL_IP' => '10.0.0.1', 'HTTP_X_FORWARDED_FOR' => '10.0.0.1, 198.51.100.66']) === '', 'forged X-Real-IP disagrees with proxy-appended XFF -> denied');

// Cloudflare: domain gate and purge-URL checks (no network)
ok(zoneCandidates('www.shop.co.uk') === ['www.shop.co.uk', 'shop.co.uk', 'co.uk'] && zoneCandidates('a.com') === ['a.com'], 'zone candidates');
$sites = ['shop' => ['shop.ro', 'www.shop.ro'], 'x' => []];
ok(cfSite('www.shop.ro', $sites) === 'www.shop.ro', 'cloudpanel site accepted');
foreach (['other.ro', 'Shop.ro', 'shop.ro;id'] as $d) rejects(fn() => cfSite($d, $sites), "cf domain $d");
rejects(fn() => cfSite('a.com', []), 'no sites at all');
ok(cfUrls(['https://shop.ro/', 'http://shop.ro/a.css?v=1', 'https://shop.ro:443/x'], 'shop.ro') !== [], 'purge urls ok');
foreach (['https://evil.ro/', 'https://shop.ro.evil.ro/', 'https://evil.ro/?shop.ro', 'ftp://shop.ro/', 'https://user@shop.ro/', "https://shop.ro/\nx", 'shop.ro/x'] as $u) rejects(fn() => cfUrls([$u], 'shop.ro'), "purge url $u");
rejects(fn() => cf('GET', '/zones', null, ''), 'no token');

exec('rm -rf ' . escapeshellarg($home));
unlink($passwd);
echo $fails ? "$fails failure(s)\n" : "all passed\n";
exit($fails ? 1 : 0);
