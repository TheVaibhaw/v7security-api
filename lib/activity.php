<?php
// Records one row per login attempt (any outcome) — DB + file, always both.
if (defined('V7_ACTIVITY_LOADED')) return;
define('V7_ACTIVITY_LOADED', 1);
require_once __DIR__ . '/client_ip.php';

function v7_log_activity(PDO $db, array $C, ?int $userId, string $email, string $status): void
{
    $ip = v7_client_ip();
    $ua = v7_client_ua();

    $db->prepare('INSERT INTO login_activity (user_id, email, ip, user_agent, status) VALUES (?, ?, ?, ?, ?)')
        ->execute([$userId, $email, $ip, $ua, $status]);

    v7_file_log($C, 'login_activity', [
        'user_id' => $userId,
        'email'   => $email,
        'ip'      => $ip,
        'user_agent' => $ua,
        'status'  => $status,
    ]);
}
