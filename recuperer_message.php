<?php
require_once 'vault_client.php';

header('Content-Type: application/json; charset=utf-8');

if (!isset($_SESSION['user_id'])) {
    http_response_code(401);
    echo json_encode(['ok' => false, 'unread' => 0, 'error' => 'Non connecté'], JSON_UNESCAPED_UNICODE);
    exit;
}

$user_id = (int)$_SESSION['user_id'];
$action = $_GET['action'] ?? 'count_unread';

if ($action === 'count_unread') {
    $res = vault_call([
        'action'  => 'count_unread_messages',
        'user_id' => $user_id,
    ]);
    echo json_encode([
        'ok'     => (bool)($res['ok'] ?? false),
        'unread' => (int)($res['unread'] ?? 0),
    ], JSON_UNESCAPED_UNICODE);
    exit;
}

echo json_encode(['ok' => false, 'error' => 'Action non supportée'], JSON_UNESCAPED_UNICODE);