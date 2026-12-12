<?php
require_once 'vault_client.php';

if (!isset($_SESSION['user_id'])) {
    header('Location: inscription.php');
    exit;
}

$user_id = (int)$_SESSION['user_id'];
$role = (string)($_SESSION['role'] ?? 'membre');
$groupe_id = (int)($_GET['id'] ?? 0);

if ($groupe_id <= 0) {
    header('Location: groupe.php');
    exit;
}

$erreur = '';

// À placer dans le traitement POST de chat_groupe.php avant l'envoi de message
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'contribuer') {
    if (!hash_equals($_SESSION['csrf_token'] ?? '', $_POST['csrf_token'] ?? '')) {
        die("Jeton CSRF invalide.");
    }
    $montant_contrib = (float)($_POST['montant_fcfa'] ?? 0);
    $resContrib = vault_call([
        'action'        => 'contribute_group',
        'group_id'      => $groupe_id,
        'user_id'       => $user_id,
        'montant_fcfa'  => $montant_contrib,
        'deduire_solde' => true,
    ]);
    if ($resContrib['ok'] ?? false) {
        header('Location: chat_groupe.php?id=' . $groupe_id);
        exit;
    } else {
        $erreur = (string)($resContrib['error'] ?? 'Erreur lors de la contribution.');
    }
}

// Envoi d'un message de groupe
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!hash_equals($_SESSION['csrf_token'] ?? '', $_POST['csrf_token'] ?? '')) {
        die("Jeton CSRF invalide.");
    }
    $msg = trim($_POST['message'] ?? '');
    if ($msg !== '') {
        $res = vault_call([
            'action'   => 'send_group_message',
            'group_id' => $groupe_id,
            'user_id'  => $user_id,
            'message'  => $msg,
        ]);
        if (!($res['ok'] ?? false)) {
            $erreur = (string)($res['error'] ?? "Impossible d'envoyer le message.");
        } else {
            header('Location: chat_groupe.php?id=' . $groupe_id);
            exit;
        }
    }
}

$data = vault_call([
    'action'   => 'get_group_data',
    'group_id' => $groupe_id,
    'user_id'  => $user_id,
    'role'     => $role,
]);

if (!($data['ok'] ?? false)) {
    header('Location: groupe.php');
    exit;
}

$groupe = $data['groupe'] ?? [];
$total_cagnotte = (float)($data['cagnotte_fcfa'] ?? 0);
$messages = $data['messages'] ?? [];
?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= htmlspecialchars((string)($groupe['nom'] ?? 'Groupe')) ?> - Chat</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.0/css/all.min.css">
    <style>
        body { font-family: 'Segoe UI', sans-serif; background: #0f172a; color: #f8fafc; margin: 0; display: flex; flex-direction: column; height: 100vh; }
        .top-bar { background: #1e293b; padding: 14px 18px; display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #334155; }
        .cagnotte-pill { background: #16a34a; color: #fff; padding: 5px 12px; border-radius: 999px; font-weight: bold; font-size: 0.85rem; }
        .chat-area { flex: 1; overflow-y: auto; padding: 16px; display: flex; flex-direction: column; gap: 10px; }
        .msg { max-width: 75%; padding: 10px 14px; border-radius: 12px; background: #1e293b; }
        .msg.mine { align-self: flex-end; background: #0284c7; }
        .msg-meta { font-size: 0.75rem; opacity: 0.8; margin-bottom: 4px; }
        .input-bar { background: #1e293b; padding: 12px; display: flex; gap: 10px; border-top: 1px solid #334155; }
        input { flex: 1; padding: 12px; border-radius: 8px; border: 1px solid #334155; background: #0f172a; color: #fff; }
        button { background: #0284c7; color: #fff; border: none; padding: 0 20px; border-radius: 8px; font-weight: bold; cursor: pointer; }
        .err { background: rgba(239,68,68,0.2); color: #fca5a5; padding: 8px 16px; font-size: 0.85rem; }
    </style>
</head>
<body>

<div class="top-bar">
    <div style="display:flex; align-items:center; gap:12px;">
        <a href="groupe.php" style="color:#94a3b8; text-decoration:none;"><i class="fas fa-arrow-left"></i></a>
        <strong><?= htmlspecialchars((string)($groupe['nom'] ?? '')) ?></strong>
    </div>
    <div class="cagnotte-pill">
        <i class="fas fa-coins"></i> Cagnotte : <?= number_format($total_cagnotte, 0, ',', ' ') ?> F
    </div>
</div>

<?php if ($erreur !== ''): ?>
    <div class="err"><?= htmlspecialchars($erreur) ?></div>
<?php endif; ?>

<div class="chat-area" id="chatBox">
    <?php if (empty($messages)): ?>
        <p style="color:#94a3b8; text-align:center;">Aucun message dans ce groupe pour l'instant.</p>
    <?php else: ?>
        <?php foreach ($messages as $m): ?>
            <?php $isMine = ((int)($m['user_id'] ?? 0) === $user_id); ?>
            <div class="msg <?= $isMine ? 'mine' : '' ?>">
                <div class="msg-meta"><?= htmlspecialchars((string)($m['auteur_nom'] ?? 'Membre')) ?> • <?= htmlspecialchars((string)($m['date_envoi'] ?? '')) ?></div>
                <div><?= nl2br(htmlspecialchars((string)($m['message'] ?? ''))) ?></div>
            </div>
        <?php endforeach; ?>
    <?php endif; ?>
</div>

<!-- Formulaire de contribution à la cagnotte -->
<form method="POST" style="background:#1e293b; padding:10px 14px; display:flex; gap:8px; border-top:1px solid #334155;">
    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token']) ?>">
    <input type="hidden" name="action" value="contribuer">
    <input type="number" name="montant_fcfa" min="100" step="any" required placeholder="Montant à verser à la cagnotte (FCFA)" style="flex:1; padding:8px; border-radius:8px; border:1px solid #334155; background:#0f172a; color:#fff;">
    <button type="submit" style="background:#16a34a; color:#fff; border:none; padding:8px 14px; border-radius:8px; font-weight:bold; cursor:pointer;">
        <i class="fas fa-coins"></i> Contribuer
    </button>
</form>

<form method="POST" class="input-bar">
    <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token']) ?>">
    <input type="text" name="message" required placeholder="Écrire un message dans le groupe..." autocomplete="off">
    <button type="submit"><i class="fas fa-paper-plane"></i></button>
</form>

<script>
    const chatBox = document.getElementById('chatBox');
    chatBox.scrollTop = chatBox.scrollHeight;
</script>
</body>
</html>