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
$run = runScript($p);
ok(str_starts_with($run, "#!/bin/bash\n") && str_contains($run, "export PORT=3000\n") && str_ends_with($run, "cd /home/shop/apps/web || exit 1\nnpm start\n"), 'run script content');
ok(!str_contains(runScript(['port' => null] + $p), 'PORT'), 'no PORT when unset');
ok(TYPES['next'][1] === 'npm start' && str_contains(TYPES['next'][0], 'npm run build') && TYPES['rust'][0] === 'cargo build --release', 'type presets');

$home = sys_get_temp_dir() . '/clpgit-home-' . getmypid();
mkdir("$home/htdocs/a.com", 0777, true);
ob_start(); createSite('next', 'a.com', 'shop', $home, 3000, '22'); ok(str_contains(ob_get_clean(), 'reusing'), 'existing site is reused, clpctl not called');
rejects(fn() => createSite('next', 'a.com', 'shop', $home, null, '22'), '--domain without --port');
rmdir("$home/htdocs/a.com"); rmdir("$home/htdocs"); rmdir($home);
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

unlink($passwd);
echo $fails ? "$fails failure(s)\n" : "all passed\n";
exit($fails ? 1 : 0);
