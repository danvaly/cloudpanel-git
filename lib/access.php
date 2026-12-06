<?php
// IP allowlist for the web UI. Shared by the UI (enforcement) and the CLI (validation when saving).
declare(strict_types=1);

const ALLOW_FILE = '/etc/clp-git/ui.allow';

/** "1.2.3.4", "10.0.0.0/8", "2001:db8::/32"; returns [packed network, prefix bits] or null. */
function allowRule(string $rule): ?array {
    [$ip, $bits] = array_pad(explode('/', trim($rule), 2), 2, null);
    $bin = @inet_pton((string)$ip);
    if ($bin === false || $bin === null) return null;
    $max = strlen($bin) * 8;
    if ($bits === null) return [$bin, $max];
    if (!preg_match('/^[0-9]{1,3}$/D', $bits) || (int)$bits > $max) return null;
    return [$bin, (int)$bits];
}

/** One rule per line; blank lines and "# comments" ignored. Throws on an invalid line. */
function parseAllow(string $text): array {
    $rules = [];
    foreach (explode("\n", $text) as $i => $line) {
        $line = trim(preg_replace('/#.*/', '', $line));
        if ($line === '') continue;
        $rules[] = allowRule($line) ?? throw new InvalidArgumentException('line ' . ($i + 1) . ": '$line' is not an IP or CIDR");
    }
    return $rules;
}

function ipMatches(string $ip, array $rule): bool {
    [$net, $bits] = $rule;
    $bin = @inet_pton($ip);
    if ($bin === false || strlen($bin) !== strlen($net)) return false;
    $bytes = intdiv($bits, 8);
    $rest = $bits % 8;
    if (strncmp($bin, $net, $bytes) !== 0) return false;
    if ($rest === 0) return true;
    $mask = (0xFF << (8 - $rest)) & 0xFF;
    return (ord($bin[$bytes]) & $mask) === (ord($net[$bytes]) & $mask);
}

/**
 * The client's IP. The UI listens on 127.0.0.1, so a request is either an SSH tunnel (no proxy headers)
 * or came through the CloudPanel Nginx proxy, which sets X-Real-IP to the real peer address.
 * Proxied requests without X-Real-IP return '' (denied) rather than looking local.
 */
function clientIp(array $server): string {
    $remote = $server['REMOTE_ADDR'] ?? '';
    if (!in_array($remote, ['127.0.0.1', '::1'], true)) return $remote;
    if (!empty($server['HTTP_X_REAL_IP'])) {
        $real = trim($server['HTTP_X_REAL_IP']);
        // Nginx's $proxy_add_x_forwarded_for appends the real peer last; a client-forged X-Real-IP won't match it.
        $xff = array_map('trim', explode(',', (string)($server['HTTP_X_FORWARDED_FOR'] ?? '')));
        return empty($server['HTTP_X_FORWARDED_FOR']) || end($xff) === $real ? $real : '';
    }
    if (!empty($server['HTTP_X_FORWARDED_FOR']) || !empty($server['HTTP_X_FORWARDED_HOST']) || !empty($server['HTTP_X_FORWARDED_PROTO'])) return '';
    return $remote;
}

/** Loopback (SSH tunnel) is always allowed; everyone else must match a rule. No rules = local only. */
function ipAllowed(string $ip, array $rules): bool {
    if (in_array($ip, ['127.0.0.1', '::1'], true)) return true;
    foreach ($rules as $r) if (ipMatches($ip, $r)) return true;
    return false;
}
