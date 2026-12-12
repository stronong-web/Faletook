<?php
require_once 'vault_client.php';

if (!isset($_SESSION['user_id'])) {
    header('Location: inscription.php');
    exit;
}

$user_id = (int)$_SESSION['user_id'];
$all_users = vault_read_table('utilisateurs');

$contacts = [];
foreach ($all_users as $u) {
    $uid = (int)($u['id'] ?? 0);
    if ($uid > 0 && $uid !== $user_id) {
        $contacts[] = $u;
    }
}

$contact_id = (int)($_GET['contact_id'] ?? 0);
if ($contact_id <= 0 && !empty($contacts)) {
    $contact_id = (int)($contacts[0]['id'] ?? 0);
}

$contact_selected = null;
foreach ($contacts as $c) {
    if ((int)($c['id'] ?? 0) === $contact_id) {
        $contact_selected = $c;
        break;
    }
}

$erreur = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!hash_equals($_SESSION['csrf_token'] ?? '', $_POST['csrf_token'] ?? '')) {
        die("Jeton CSRF invalide.");
    }
    $dest_id = (int)($_POST['destinataire_id'] ?? $contact_id);
    $contenu = trim($_POST['contenu'] ?? '');

    if ($dest_id > 0 && $contenu !== '') {
        $res = vault_call([
            'action'          => 'send_private_message',
            'expediteur_id'   => $user_id,
            'destinataire_id' => $dest_id,
            'contenu'         => $contenu,
        ]);
        if ($res['ok'] ?? false) {
            header('Location: messagerie.php?contact_id=' . $dest_id);
            exit;
        } else {
            $erreur = (string)($res['error'] ?? "Erreur lors de l'envoi.");
        }
    }
}

$conv = vault_call([
    'action'     => 'get_private_messages',
    'user_id'    => $user_id,
    'contact_id' => $contact_id,
    'mark_read'  => true,
]);
$messages = ($conv['ok'] ?? false) ? ($conv['messages'] ?? []) : [];
$contact_nom_raw = (string)($contact_selected['nom'] ?? 'Contact');
?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Messagerie Privée - Awlelo</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.0/css/all.min.css">
    <style>
        body { font-family: 'Segoe UI', sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 16px; }
        .container { max-width: 900px; margin: 0 auto; }
        .topbar, .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 16px; margin-bottom: 16px; }
        .topbar { display: flex; justify-content: space-between; align-items: center; }
        .chat-box { max-height: 420px; overflow-y: auto; display: flex; flex-direction: column; gap: 10px; padding: 10px 0; }
        .msg { max-width: 75%; padding: 10px 14px; border-radius: 12px; background: #0f172a; border: 1px solid #334155; }
        .msg.mine { align-self: flex-end; background: #0284c7; border-color: #0284c7; }
        .meta { font-size: 0.75rem; opacity: 0.8; margin-bottom: 4px; }
        select, input, button { padding: 10px 12px; border-radius: 8px; border: 1px solid #334155; background: #0f172a; color: #fff; }
        button { background: #0284c7; border: none; font-weight: bold; cursor: pointer; }
    </style>
</head>
<body>
<div class="container">
    <div class="topbar">
        <h2 style="margin:0;"><i class="fas fa-envelope"></i> Messagerie Privée</h2>
        <a href="dashboard.php" style="color:#fff; text-decoration:none; background:#334155; padding:8px 14px; border-radius:8px;">Dashboard</a>
    </div>

    <?php if ($erreur !== ''): ?>
        <div style="background:rgba(239,68,68,0.2); border:1px solid #ef4444; color:#fca5a5; padding:10px; border-radius:8px; margin-bottom:12px;">
            <?= htmlspecialchars($erreur) ?>
        </div>
    <?php endif; ?>

    <div class="card">
        <form method="GET" style="display:flex; gap:10px; align-items:center;">
            <label for="contact_id">Conversation avec :</label>
            <select name="contact_id" id="contact_id" onchange="this.form.submit()" style="flex:1;">
                <?php foreach ($contacts as $c): ?>
                    <?php $cid = (int)($c['id'] ?? 0); ?>
                    <option value="<?= $cid ?>" <?= $cid === $contact_id ? 'selected' : '' ?>>
                        <?= htmlspecialchars((string)($c['nom'] ?? 'Membre')) ?> (#<?= $cid ?>)
                    </option>
                <?php endforeach; ?>
            </select>
        </form>
    </div>

    <div class="card">
        <div class="chat-box" id="privateChatBox">
            <?php if (empty($messages)): ?>
                <p style="color:#94a3b8; text-align:center;">Aucun message échangé avec ce contact.</p>
            <?php else: ?>
                <?php foreach ($messages as $m): ?>
                    <?php $isMine = ((int)($m['expediteur_id'] ?? 0) === $user_id); ?>
                    <div class="msg <?= $isMine ? 'mine' : '' ?>">
                        <div class="meta"><?= htmlspecialchars((string)($m['expediteur_nom'] ?? '')) ?> • <?= htmlspecialchars((string)($m['date_envoi'] ?? '')) ?></div>
                        <div><?= nl2br(htmlspecialchars((string)($m['contenu'] ?? ''))) ?></div>
                    </div>
                <?php endforeach; ?>
            <?php endif; ?>
        </div>

        <form method="POST" style="display:flex; gap:10px; margin-top:12px;">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token']) ?>">
            <input type="hidden" name="destinataire_id" value="<?= $contact_id ?>">
            <input type="text" name="contenu" required placeholder="Écrire un message privé..." autocomplete="off" style="flex:1;">
            <button type="submit"><i class="fas fa-paper-plane"></i> Envoyer</button>
        </form>
    </div>
</div>

<script>
    const CONTACT_NOM = <?= json_encode($contact_nom_raw, JSON_UNESCAPED_UNICODE) ?>;
    const box = document.getElementById('privateChatBox');
    if (box) {
        box.scrollTop = box.scrollHeight;
    }
</script>
</body>
</html>