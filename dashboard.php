<?php
require_once 'vault_client.php';

if (!isset($_SESSION['user_id'])) {
    header('Location: inscription.php');
    exit;
}

$user_id = (int)$_SESSION['user_id'];
$user = vault_find_user_by_id($user_id);
if (!$user) {
    session_destroy();
    header('Location: inscription.php');
    exit;
}

$_SESSION['role'] = (string)($user['role'] ?? 'membre');
$is_admin = ($_SESSION['role'] === 'admin');

$all_users = vault_read_table('utilisateurs');
$nb_filleuls = 0;
foreach ($all_users as $u) {
    if ((string)($u['parrain_id'] ?? '') === (string)$user_id) {
        $nb_filleuls++;
    }
}

$solde = (float)($user['solde_fcfa'] ?? 0);
$scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
$host = $_SERVER['HTTP_HOST'] ?? 'localhost';
$lien_parrainage = $scheme . '://' . $host . '/inscription.php?ref=' . urlencode((string)($user['code_parrain'] ?: $user_id));
?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Tableau de bord - Awlelo</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.0/css/all.min.css">
    <style>
        body { font-family: 'Segoe UI', sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding-bottom: 60px; }
        .header { background: #1e293b; padding: 16px 20px; display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #334155; }
        .container { max-width: 900px; margin: 20px auto; padding: 0 16px; }
        .card { background: #1e293b; border-radius: 14px; padding: 20px; margin-bottom: 20px; border: 1px solid #334155; }
        .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; }
        .stat-box { background: #0f172a; padding: 16px; border-radius: 12px; border: 1px solid #334155; }
        .stat-val { font-size: 1.6rem; font-weight: bold; color: #38bdf8; margin-top: 5px; }
        .btn { display: inline-flex; align-items: center; gap: 8px; padding: 12px 18px; border-radius: 10px; text-decoration: none; font-weight: bold; color: #fff; background: #0284c7; }
        .btn-admin { background: #dc2626; }
        .btn-momo { background: #eab308; color: #0f172a; }
        .btn-group { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 15px; }
        .ref-input { width: 100%; padding: 10px; border-radius: 8px; border: 1px solid #334155; background: #0f172a; color: #38bdf8; margin-top: 8px; box-sizing: border-box; }
    </style>
</head>
<body>
<div class="header">
    <div>
        <strong>Bonjour, <?= htmlspecialchars((string)$user['nom']) ?></strong>
        <div style="font-size:0.8rem; color:#94a3b8;">Rôle : <?= htmlspecialchars(strtoupper($_SESSION['role'])) ?></div>
    </div>
    <div style="display:flex; gap:12px; align-items:center;">
        <a href="index.php" class="btn" style="padding:8px 12px;"><i class="fas fa-play"></i> Vidéos</a>
        <a href="deconnexion.php" style="color:#f87171; text-decoration:none;"><i class="fas fa-sign-out-alt"></i></a>
    </div>
</div>

<div class="container">
    <div class="card">
        <h3 style="margin-top:0;"><i class="fas fa-compass"></i> Navigation & Services</h3>
        <div class="btn-group">
            <?php if ($is_admin): ?>
                <a href="admin_falepay.php" class="btn btn-admin"><i class="fas fa-shield-alt"></i> Espace Admin FalePay</a>
            <?php endif; ?>
            <a href="momo.php" class="btn btn-momo"><i class="fas fa-wallet"></i> Portefeuille / MoMo</a>
            <a href="groupe.php" class="btn"><i class="fas fa-users"></i> Groupes & Cagnotte</a>
            <a href="messagerie.php" class="btn"><i class="fas fa-envelope"></i> Messagerie</a>
        </div>
    </div>

    <div class="grid">
        <div class="stat-box">
            <div style="color:#94a3b8; font-size:0.9rem;">Solde disponible</div>
            <div class="stat-val"><?= number_format($solde, 0, ',', ' ') ?> FCFA</div>
        </div>
        <div class="stat-box">
            <div style="color:#94a3b8; font-size:0.9rem;">Filleuls directs</div>
            <div class="stat-val"><?= $nb_filleuls ?></div>
        </div>
    </div>

    <div class="card" style="margin-top:20px;">
        <h3 style="margin-top:0;"><i class="fas fa-share-alt"></i> Votre lien d'affiliation</h3>
        <input type="text" class="ref-input" value="<?= htmlspecialchars($lien_parrainage) ?>" readonly onclick="this.select(); document.execCommand('copy');">
    </div>
</div>
<a href="messagerie.php" class="btn">
    <i class="fas fa-envelope"></i> Messagerie
    <span id="unread-badge" class="badge" style="display:none;">0</span>
</a>

<script>
function verifierMessagesNonLus() {
    fetch('recuperer_message.php?action=count_unread', { credentials: 'same-origin' })
        .then(function(r) { return r.json(); })
        .then(function(data) {
            var badge = document.getElementById('unread-badge');
            if (!badge) return;
            var count = parseInt(data.unread || 0, 10);
            if (data.ok && count > 0) {
                badge.textContent = count;
                badge.style.display = 'inline-block';
            } else {
                badge.style.display = 'none';
            }
        })
        .catch(function() {});
}

verifierMessagesNonLus();
setInterval(verifierMessagesNonLus, 10000);
</script>
</body>
</html>