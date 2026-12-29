<?php
if (PHP_SAPI !== 'cli') {
    http_response_code(404);
    exit;
}
$base = dirname(__DIR__);
$configFile = $base . '/config.php';
$cmd = $argv[1] ?? 'help';
$opt = [];
foreach (array_slice($argv, 2) as $a) if (preg_match('/^--([a-z-]+)=(.*)$/s', $a, $m)) $opt[$m[1]] = $m[2];
$out = function (string $s) { echo $s, "\n"; };

/** Passwords are asked for or read from the environment, so they stay out of the shell history. */
$secret = function (string $label, string $env): string {
    $v = getenv($env);
    if ($v !== false && $v !== '') return $v;
    fwrite(STDERR, $label . ': ');
    $tty = function_exists('posix_isatty') && @posix_isatty(STDIN);
    if ($tty) shell_exec('stty -echo');
    $v = rtrim((string) fgets(STDIN), "\r\n");
    if ($tty) { shell_exec('stty echo'); fwrite(STDERR, "\n"); }
    return $v;
};

if ($cmd === 'init') {
    if (is_file($configFile)) { $out('config.php already exists and was not changed.'); exit(1); }
    if (empty($opt['db-name']) || empty($opt['db-user'])) { $out('Usage: php bin/setup.php init --db-name=NAME --db-user=USER [--db-host=127.0.0.1] [--db-port=3306] [--log-dir=/path]'); exit(1); }
    $C = require $base . '/config.example.php';
    $C['api_key'] = bin2hex(random_bytes(32));
    $C['db'] = ['host' => $opt['db-host'] ?? '127.0.0.1', 'port' => (int) ($opt['db-port'] ?? 3306), 'user' => $opt['db-user'], 'pass' => $secret('Database password', 'V7_DB_PASS'), 'database' => $opt['db-name']];
    if (!empty($opt['log-dir'])) $C['log_dir'] = rtrim($opt['log-dir'], '/');
    $old = umask(0027);
    $ok = file_put_contents($configFile, "<?php\n\nreturn " . var_export($C, true) . ";\n", LOCK_EX);
    umask($old);
    if (!$ok) { $out('Could not write config.php'); exit(1); }
    $out("config.php written. Its api_key belongs into Guardian's config.php as v7.api_key.\nNext: php bin/setup.php install");
    exit(0);
}
if (!in_array($cmd, ['install', 'admin', 'check'], true)) {
    $out("Setup of v7security-api\n
  init      write config.php with a new key (never overwrites one)
  install   create the tables that are missing; existing ones and their data stay
  admin     --email=you@example.com   make this account an admin, creating it if needed
  check     test the database, the tables and the log folder; with --url=https://auth.example.com
            also that private files cannot be downloaded");
    exit($cmd === 'help' ? 0 : 1);
}
if (!is_file($configFile)) { $out('There is no config.php yet. Start with: php bin/setup.php init'); exit(1); }
$C = require $configFile;
require $base . '/lib/db.php';
try {
    $db = v7_db($C);
} catch (\Throwable $e) {
    $out('No connection to the database: ' . $e->getMessage());
    exit(1);
}
$tables = ['roles', 'users', 'tokens', 'pending_2fa', 'logs', 'login_activity', 'url_allowlist'];
$missing = fn(): array => array_values(array_diff($tables, $db->query('SHOW TABLES')->fetchAll(PDO::FETCH_COLUMN)));

if ($cmd === 'install') {
    $sql = preg_replace('/^\s*--.*$/m', '', (string) file_get_contents($base . '/db/schema.sql'));
    foreach (array_filter(array_map('trim', explode(';', $sql))) as $q) $db->exec($q);
    $left = $missing();
    $out($left ? 'Still missing: ' . implode(', ', $left) : 'All tables are there. Next: php bin/setup.php admin --email=you@example.com');
    exit($left ? 1 : 0);
}
if ($cmd === 'admin') {
    $email = strtolower(trim((string) ($opt['email'] ?? '')));
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) { $out('Usage: php bin/setup.php admin --email=you@example.com'); exit(1); }
    $role = (int) $db->query("SELECT id FROM roles WHERE name = 'admin'")->fetchColumn();
    if (!$role) { $out('The admin role is missing. Run install first.'); exit(1); }
    $q = $db->prepare('SELECT id FROM users WHERE email = ?');
    $q->execute([$email]);
    if ($id = $q->fetchColumn()) {
        $db->prepare('UPDATE users SET role_id = ? WHERE id = ?')->execute([$role, $id]);
        $out("$email is an admin now. The password was not changed.");
        exit(0);
    }
    $pass = $secret('New password (at least 12 characters)', 'V7_ADMIN_PASS');
    if (strlen($pass) < 12) { $out('That password is too short. Nothing was created.'); exit(1); }
    $db->prepare('INSERT INTO users (email, password_hash, role_id) VALUES (?, ?, ?)')->execute([$email, password_hash($pass, PASSWORD_DEFAULT), $role]);
    $out("$email was created as an admin. Turn on two-step sign-in after the first login.");
    exit(0);
}
$left = $missing();
$admins = $left ? 0 : (int) $db->query("SELECT COUNT(*) FROM users u JOIN roles r ON r.id = u.role_id WHERE r.name = 'admin'")->fetchColumn();
$dir = (string) ($C['log_dir'] ?? '');
$ok = true;
foreach ([['database answers', true], ['all tables exist' . ($left ? ' (missing: ' . implode(', ', $left) . ')' : ''), !$left], ["at least one admin ($admins)", $admins > 0],
    ["log folder $dir is writable", is_dir($dir) && is_writable($dir)], ['api_key is set', strlen((string) ($C['api_key'] ?? '')) >= 32 && strpos((string) $C['api_key'], 'REPLACE') === false]] as [$what, $good]) {
    $out(($good ? '  ok    ' : '  CHECK ') . $what);
    $ok = $ok && $good;
}
if (!empty($opt['url'])) {
    $probe = 'probe-' . bin2hex(random_bytes(6)) . '.jsonl';
    $targets = ['db/schema.sql' => 'CREATE TABLE', '.htaccess' => 'Require', 'README.md' => 'v7security-api'];
    if (strpos($dir, $base . '/') === 0 && @file_put_contents("$dir/$probe", 'v7-probe')) $targets[substr($dir, strlen($base) + 1) . '/' . $probe] = 'v7-probe';
    $http = stream_context_create(['http' => ['timeout' => 8, 'ignore_errors' => true]]);
    $get = fn(string $path) => @file_get_contents(rtrim($opt['url'], '/') . '/' . $path, false, $http);
    $answer = json_decode((string) $get('api/status.php'), true);
    $lines = [['the address answers as this API', is_array($answer) && isset($answer['error'])]];
    foreach ($targets as $path => $text) $lines[] = [dirname($path) . '/' . (strpos($path, 'probe-') ? '*' : basename($path)) . ' cannot be downloaded', strpos((string) $get($path), $text) === false];
    @unlink("$dir/$probe");
    foreach ($lines as [$what, $good]) {
        $out(($good ? '  ok    ' : '  CHECK ') . $what);
        $ok = $ok && $good;
    }
    if (!$ok) $out('  nginx does not read .htaccess: see "Deploy" in README.md for the lines it needs.');
}
exit($ok ? 0 : 1);
