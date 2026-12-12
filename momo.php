<?php
require_once 'vault_client.php';

if (!isset($_SESSION['user_id'])) {
    header('Location: inscription.php');
    exit;
}

$user_id = (int)$_SESSION['user_id'];
$role = (string)($_SESSION['role'] ?? 'membre');
$can_moderate = in_array($role, ['admin', 'agent_momo'], true);

$notif = '';
$erreur = '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!hash_equals($_SESSION['csrf_token'] ?? '', $_POST['csrf_token'] ?? '')) {
        die("Jeton CSRF invalide.");
    }

    $action = $_POST['action'] ?? '';

    if ($action === 'momo_request') {
        $res = vault_call([
            'action'         => 'request_momo_tx',
            'user_id'        => $user_id,
            'type_operation' => trim($_POST['type_operation'] ?? 'retrait'),
            'montant_fcfa'   => (float)($_POST['montant_fcfa'] ?? 0),
            'telephone_momo' => trim($_POST['telephone_momo'] ?? ''),
        ]);
        if ($res['ok'] ?? false) {
            $notif = "Opération MoMo enregistrée (ID #" . (int)$res['id'] . "). Nouveau solde : " . number_format((float)$res['nouveau_solde'], 0, ',', ' ') . " FCFA.";
        } else {
            $erreur = (string)($res['error'] ?? "Erreur lors de l'opération MoMo.");
        }
    } elseif ($action === 'momo_moderate' && $can_moderate) {
        $res = vault_call([
            'action' => 'update_momo_tx',
            'tx_id'  => (int)($_POST['tx_id'] ?? 0),
            'statut' => trim($_POST['statut'] ?? ''),
        ]);
        if ($res['ok'] ?? false) {
            $notif = "Statut de la transaction mis à jour.";
        } else {
            $erreur = (string)($res['error'] ?? "Erreur de mise à jour.");
        }
    }
}

$user = vault_find_user_by_id($user_id);
$solde = (float)($user['solde_fcfa'] ?? 0);
$all_tx = vault_read_table('transactions');

$mes_tx = [];
foreach ($all_tx as $t) {
    if ($can_moderate || (int)($t['user_id'] ?? 0) === $user_id) {
        $mes_tx[] = $t;
    }
}
$mes_tx = array_reverse($mes_tx);
?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Portefeuille MoMo - Awlelo</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.0/css/all.min.css">
    <style>
        body { font-family: 'Segoe UI', sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 20px; }
        .container { max-width: 900px; margin: 0 auto; }
        .card { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 20px; margin-bottom: 20px; }
        input, select, button { padding: 10px 12px; border-radius: 8px; border: 1px solid #334155; background: #0f172a; color: #fff; }
        button { background: #eab308; color: #0f172a; font-weight: bold; border: none; cursor: pointer; }
        table { width: 100%; border-collapse: collapse; margin-top: 10px; }
        th, td { padding: 10px; text-align: left; border-bottom: 1px solid #334155; font-size: 0.9rem; }
        .notif { background: rgba(22,163,74,0.2); border: 1px solid #16a34a; color: #86efac; padding: 12px; border-radius: 8px; margin-bottom: 15px; }
        .err { background: rgba(239,68,68,0.2); border: 1px solid #ef4444; color: #fca5a5; padding: 12px; border-radius: 8px; margin-bottom: 15px; }
    </style>
</head>
<body>
<div class="container">
    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:20px;">
        <h2 style="margin:0; color:#facc15;"><i class="fas fa-wallet"></i> Mobile Money (MoMo)</h2>
        <a href="dashboard.php" style="color:#fff; text-decoration:none; background:#334155; padding:8px 14px; border-radius:8px;">Dashboard</a>
    </div>

    <?php if ($notif !== ''): ?><div class="notif"><?= htmlspecialchars($notif) ?></div><?php endif; ?>
    <?php if ($erreur !== ''): ?><div class="err"><?= htmlspecialchars($erreur) ?></div><?php endif; ?>

    <div class="card">
        <div>Solde actuel : <strong style="color:#38bdf8; font-size:1.3rem;"><?= number_format($solde, 0, ',', ' ') ?> FCFA</strong></div>
        <form method="POST" style="display:flex; flex-wrap:wrap; gap:10px; margin-top:15px;">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token']) ?>">
            <input type="hidden" name="action" value="momo_request">
            <select name="type_operation">
                <option value="retrait">Retrait MoMo</option>
                <option value="depot">Dépôt MoMo</option>
            </select>
            <input type="number" name="montant_fcfa" min="100" step="any" required placeholder="Montant (FCFA)">
            <input type="text" name="telephone_momo" value="<?= htmlspecialchars((string)($user['telephone'] ?? '')) ?>" required placeholder="Numéro MoMo (+229...)">
            <button type="submit">Valider la demande</button>
        </form>
    </div>

    <div class="card">
        <h3 style="margin-top:0;">Historique des opérations MoMo</h3>
        <table>
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Type</th>
                    <th>Montant</th>
                    <th>Téléphone</th>
                    <th>Statut</th>
                    <?php if ($can_moderate): ?><th>Action</th><?php endif; ?>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($mes_tx as $t): ?>
                <tr>
                    <td>#<?= htmlspecialchars((string)($t['id'] ?? '')) ?></td>
                    <td><?= htmlspecialchars((string)($t['type_operation'] ?? '')) ?></td>
                    <td><strong><?= number_format((float)($t['montant_fcfa'] ?? 0), 0, ',', ' ') ?> F</strong></td>
                    <td><?= htmlspecialchars((string)($t['telephone_momo'] ?? '')) ?></td>
                    <td><?= htmlspecialchars((string)($t['statut'] ?? '')) ?></td>
                    <?php if ($can_moderate): ?>
                    <td>
                        <form method="POST" style="display:flex; gap:6px;">
                            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token']) ?>">
                            <input type="hidden" name="action" value="momo_moderate">
                            <input type="hidden" name="tx_id" value="<?= (int)($t['id'] ?? 0) ?>">
                            <button type="submit" name="statut" value="valide" style="background:#16a34a; color:#fff;">Valider</button>
                            <button type="submit" name="statut" value="rejete" style="background:#dc2626; color:#fff;">Rejeter</button>
                        </form>
                    </td>
                    <?php endif; ?>
                </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>
</body>
</html>