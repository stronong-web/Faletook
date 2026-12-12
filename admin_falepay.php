<?php
require_once 'vault_client.php';

if (!isset($_SESSION['user_id']) || ($_SESSION['role'] ?? '') !== 'admin') {
    header('Location: inscription.php');
    exit;
}

$notif = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!hash_equals($_SESSION['csrf_token'] ?? '', $_POST['csrf_token'] ?? '')) {
        die("Erreur CSRF.");
    }
    if (($_POST['action'] ?? '') === 'add_transaction') {
        $res = vault_insert('transactions', [
            'user_id'        => (int)($_POST['user_id'] ?? 1),
            'type_operation' => trim($_POST['type_operation'] ?? 'depot'),
            'montant_fcfa'   => (float)($_POST['montant_fcfa'] ?? 0),
            'telephone_momo' => trim($_POST['telephone_momo'] ?? ''),
            'statut'         => 'valide',
            'date_creation'  => gmdate('c'),
        ]);
        $notif = ($res['ok'] ?? false)
            ? "Transaction enregistrée dans le coffre Excel (ID #" . (int)$res['id'] . ")."
            : ("Erreur : " . ($res['error'] ?? ''));
    }
}

$users = vault_read_table('utilisateurs');
$transactions = vault_read_table('transactions');
$audit_logs = array_slice(vault_read_table('_audit_log'), -15);

$total_soldes = 0;
foreach ($users as $u) {
    $total_soldes += (float)($u['solde_fcfa'] ?? 0);
}
?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Admin FalePay - Coffre Excel</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.0/css/all.min.css">
    <style>
        body { font-family: 'Segoe UI', sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 20px; }
        .container { max-width: 1100px; margin: 0 auto; }
        .topbar, .card, .stat { background: #1e293b; border: 1px solid #334155; border-radius: 12px; padding: 18px; margin-bottom: 20px; }
        .topbar { display: flex; justify-content: space-between; align-items: center; }
        .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 15px; }
        table { width: 100%; border-collapse: collapse; margin-top: 10px; }
        th, td { padding: 10px; text-align: left; border-bottom: 1px solid #334155; font-size: 0.9rem; }
        input, select, button { padding: 8px 12px; border-radius: 8px; border: 1px solid #334155; background: #0f172a; color: #fff; }
        button { background: #0284c7; border: none; font-weight: bold; cursor: pointer; }
        .ok { color: #4ade80; font-weight: bold; }
        .alt { color: #f87171; font-weight: bold; }
        .notif { background: rgba(22, 163, 74, 0.2); border: 1px solid #16a34a; color: #86efac; padding: 12px; border-radius: 8px; margin-bottom: 15px; }
    </style>
</head>
<body>
<div class="container">
    <div class="topbar">
        <div>
            <h2 style="margin:0; color:#f87171;"><i class="fas fa-shield-alt"></i> Administration FalePay (Coffre Excel)</h2>
            <small style="color:#94a3b8;">Fichier : bases_excel/awlelo_coffre.xlsx</small>
        </div>
        <div style="display:flex; gap:10px;">
            <a href="dashboard.php" style="color:#fff; text-decoration:none; background:#334155; padding:8px 14px; border-radius:8px;">Dashboard</a>
            <a href="deconnexion.php" style="color:#fff; text-decoration:none; background:#dc2626; padding:8px 14px; border-radius:8px;">Déconnexion</a>
        </div>
    </div>

    <?php if ($notif !== ''): ?>
        <div class="notif"><?= htmlspecialchars($notif) ?></div>
    <?php endif; ?>

    <div class="grid">
        <div class="stat">
            <div style="color:#94a3b8; font-size:0.85rem;">Utilisateurs</div>
            <div style="font-size:1.5rem; font-weight:bold; color:#38bdf8;"><?= count($users) ?></div>
        </div>
        <div class="stat">
            <div style="color:#94a3b8; font-size:0.85rem;">Total soldes</div>
            <div style="font-size:1.5rem; font-weight:bold; color:#38bdf8;"><?= number_format($total_soldes, 0, ',', ' ') ?> FCFA</div>
        </div>
        <div class="stat">
            <div style="color:#94a3b8; font-size:0.85rem;">Transactions</div>
            <div style="font-size:1.5rem; font-weight:bold; color:#38bdf8;"><?= count($transactions) ?></div>
        </div>
    </div>

    <div class="card">
        <h3 style="margin-top:0;">Ajouter une opération FalePay / MoMo</h3>
        <form method="POST" style="display:flex; flex-wrap:wrap; gap:10px; align-items:center;">
            <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token']) ?>">
            <input type="hidden" name="action" value="add_transaction">
            <input type="number" name="user_id" value="1" min="1" required placeholder="ID utilisateur">
            <select name="type_operation">
                <option value="depot">Dépôt</option>
                <option value="retrait">Retrait</option>
                <option value="commission">Commission</option>
            </select>
            <input type="number" name="montant_fcfa" step="any" required placeholder="Montant FCFA">
            <input type="text" name="telephone_momo" placeholder="Téléphone MoMo">
            <button type="submit">Enregistrer dans Excel</button>
        </form>
    </div>

    <div class="card">
        <h3 style="margin-top:0;">Utilisateurs & Contrôle d'intégrité HMAC</h3>
        <table>
            <thead>
                <tr>
                    <th>ID</th>
                    <th>Nom</th>
                    <th>Email</th>
                    <th>Rôle</th>
                    <th>Solde</th>
                    <th>Intégrité</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($users as $u): ?>
                <?php $integ = (string)($u['_integrite'] ?? 'OK'); ?>
                <tr>
                    <td><?= htmlspecialchars((string)($u['id'] ?? '')) ?></td>
                    <td><?= htmlspecialchars((string)($u['nom'] ?? '')) ?></td>
                    <td><?= htmlspecialchars((string)($u['email'] ?? '')) ?></td>
                    <td><?= htmlspecialchars((string)($u['role'] ?? '')) ?></td>
                    <td><?= number_format((float)($u['solde_fcfa'] ?? 0), 0, ',', ' ') ?> F</td>
                    <td class="<?= $integ === 'OK' ? 'ok' : 'alt' ?>"><?= htmlspecialchars($integ) ?></td>
                </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    </div>

    <div class="card">
        <h3 style="margin-top:0;">Derniers événements d'audit (_audit_log)</h3>
        <table>
            <thead>
                <tr>
                    <th>Date UTC</th>
                    <th>Acteur</th>
                    <th>Action</th>
                    <th>Détail</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ($audit_logs as $log): ?>
                <tr>
                    <td><?= htmlspecialchars((string)($log['timestamp_utc'] ?? '')) ?></td>
                    <td><?= htmlspecialchars((string)($log['utilisateur'] ?? '')) ?></td>
                    <td><?= htmlspecialchars((string)($log['action'] ?? '')) ?></td>
                    <td><?= htmlspecialchars((string)($log['detail'] ?? '')) ?></td>
                </tr>
                <?php endforeach; ?>
            </tbody>
        </table>
    </div>
</div>
</body>
</html>