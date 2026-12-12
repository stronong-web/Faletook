<?php
// vault_client.php - Client PHP connecté à excel_db_vault.py (sans MySQL)

if (php_sapi_name() !== 'cli' && !defined('NO_SESSION')) {
    if (session_status() === PHP_SESSION_NONE) {
        $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
                || (($_SERVER['SERVER_PORT'] ?? 80) == 443)
                || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');

        session_set_cookie_params([
            'lifetime' => 0,
            'path'     => '/',
            'domain'   => '',
            'secure'   => $isHttps,
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
        ini_set('session.use_only_cookies', 1);
        session_start();
    }

    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
}

define('VAULT_DB_NAME', 'awlelo_coffre');
$defaultPython = (PHP_OS_FAMILY === 'Windows') ? 'py' : 'python3';
define('VAULT_PYTHON_BIN', getenv('VAULT_PYTHON_BIN') ?: $defaultPython);
define('VAULT_BRIDGE_PATH', __DIR__ . '/vault_bridge.py');

function vault_call(array $payload): array
{
    if (!isset($payload['db'])) {
        $payload['db'] = VAULT_DB_NAME;
    }
    if (!isset($payload['actor'])) {
        $payload['actor'] = $_SESSION['user_nom'] ?? 'php_web';
    }

    $cmd = escapeshellarg(VAULT_PYTHON_BIN) . ' ' . escapeshellarg(VAULT_BRIDGE_PATH);
    $descriptorspec = [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ];

    $process = proc_open($cmd, $descriptorspec, $pipes, __DIR__);
    if (!is_resource($process)) {
        return ['ok' => false, 'error' => 'Impossible de lancer le processus Python.'];
    }

    fwrite($pipes[0], json_encode($payload, JSON_UNESCAPED_UNICODE));
    fclose($pipes[0]);

    $stdout = stream_get_contents($pipes[1]);
    fclose($pipes[1]);

    $stderr = stream_get_contents($pipes[2]);
    fclose($pipes[2]);

    proc_close($process);

    $decoded = json_decode((string)$stdout, true);
    if (!is_array($decoded)) {
        error_log("VAULT BRIDGE STDERR: " . $stderr . " | STDOUT: " . $stdout);
        return ['ok' => false, 'error' => 'Réponse invalide du coffre Excel.'];
    }
    return $decoded;
}

function vault_read_table(string $table): array
{
    $res = vault_call(['action' => 'read_table', 'table' => $table]);
    return ($res['ok'] ?? false) ? ($res['rows'] ?? []) : [];
}

function vault_insert(string $table, array $data): array
{
    return vault_call([
        'action' => 'insert_row',
        'table'  => $table,
        'data'   => $data,
    ]);
}

function vault_hash_password_pbkdf2(string $password): string
{
    $salt = bin2hex(random_bytes(8));
    $hash = bin2hex(hash_pbkdf2('sha256', $password, hex2bin($salt), 120000, 32, true));
    return 'pbkdf2_sha256$120000$' . $salt . '$' . $hash;
}

function vault_verify_password(string $password, string $stored): bool
{
    if ($stored === '') {
        return false;
    }
    // Format PBKDF2 généré par PHP : pbkdf2_sha256$120000$salt$hash
    if (str_starts_with($stored, 'pbkdf2_sha256$')) {
        $parts = explode('$', $stored);
        if (count($parts) === 4) {
            [, $iter, $salt, $expectedHex] = $parts;
            $calcHex = bin2hex(hash_pbkdf2('sha256', $password, hex2bin($salt), (int)$iter, 32, true));
            return hash_equals($expectedHex, $calcHex);
        }
    }
    // Format standard PHP password_hash()
    if (str_starts_with($stored, '$2y$') || str_starts_with($stored, '$argon2')) {
        return password_verify($password, $stored);
    }
    // Comparaison directe si mot de passe de démonstration défini côté Excel
    return hash_equals($stored, $password);
}

function vault_find_user_by_email(string $email): ?array
{
    $target = mb_strtolower(trim($email));
    foreach (vault_read_table('utilisateurs') as $u) {
        if (mb_strtolower(trim((string)($u['email'] ?? ''))) === $target) {
            return $u;
        }
    }
    return null;
}

function vault_find_user_by_id(int $id): ?array
{
    foreach (vault_read_table('utilisateurs') as $u) {
        if ((int)($u['id'] ?? 0) === $id) {
            return $u;
        }
    }
    return null;
}