<?php
// Real end-user IP / user agent for logging.
//
// Guardian calls this API server-to-server (curl), so REMOTE_ADDR is the
// Guardian server, not the person's device. Guardian forwards the device's
// IP and browser user agent in X-Client-IP / X-Client-User-Agent.
//
// Those headers are trusted ONLY when the request carried the correct
// X-Api-Key (i.e. it came from Guardian), and the IP must be a valid IP.
// Otherwise: Cloudflare's CF-Connecting-IP, then X-Forwarded-For, then
// REMOTE_ADDR — same as before.
if (defined('V7_CLIENT_IP_LOADED')) return;
define('V7_CLIENT_IP_LOADED', 1);

function v7_request_has_valid_api_key(): bool
{
    static $ok = null;
    if ($ok !== null) return $ok;
    $ok = false;
    $file = __DIR__ . '/../config.php';
    $sent = (string) ($_SERVER['HTTP_X_API_KEY'] ?? '');
    if ($sent === '' || !is_file($file)) return $ok;
    $C = require $file;
    $key = (string) ($C['api_key'] ?? '');
    $ok = $key !== '' && hash_equals($key, $sent);
    return $ok;
}

function v7_client_ip(): string
{
    if (v7_request_has_valid_api_key()) {
        $fwd = trim((string) ($_SERVER['HTTP_X_CLIENT_IP'] ?? ''));
        if ($fwd !== '' && filter_var($fwd, FILTER_VALIDATE_IP)) return $fwd;
    }
    foreach (['HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'REMOTE_ADDR'] as $k) {
        if (empty($_SERVER[$k])) continue;
        $ip = trim(explode(',', (string) $_SERVER[$k])[0]);
        if (filter_var($ip, FILTER_VALIDATE_IP)) return $ip;
    }
    return '';
}

function v7_client_ua(): string
{
    $ua = '';
    if (v7_request_has_valid_api_key()) {
        $ua = (string) ($_SERVER['HTTP_X_CLIENT_USER_AGENT'] ?? '');
    }
    if ($ua === '') $ua = (string) ($_SERVER['HTTP_USER_AGENT'] ?? '');
    return substr($ua, 0, 255);
}
