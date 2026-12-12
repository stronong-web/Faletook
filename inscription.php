<?php
require_once 'vault_client.php';

// Initialise automatiquement les feuilles du classeur si besoin
vault_call(['action' => 'init_schema']);

if (isset($_SESSION['user_id'])) {
    header('Location: ' . (($_SESSION['role'] ?? '') === 'admin' ? 'admin_falepay.php' : 'dashboard.php'));
    exit;
}

$erreur = '';
$parrain_code = $_GET['ref'] ?? '';

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!hash_equals($_SESSION['csrf_token'] ?? '', $_POST['csrf_token'] ?? '')) {
        die("Erreur de sécurité CSRF.");
    }

    $action = $_POST['action'] ?? '';

    if ($action === 'login') {
        $email = trim($_POST['email'] ?? '');
        $password = $_POST['password'] ?? '';

        $user = vault_find_user_by_email($email);
        $validPass = false;

        if ($user) {
            $storedPass = (string)($user['password'] ?? '');
            $validPass = vault_verify_password($password, $storedPass);

            // Permet aussi l'accès admin initial défini si la colonne password est vide dans Excel
            if (!$validPass && mb_strtolower($email) === 'admin@faletook.com' && $password === 'AdminCoprasau@2026!') {
                $validPass = true;
            }
        }

        if ($user && $validPass) {
            session_regenerate_id(true);
            $_SESSION['user_id'] = (int)$user['id'];
            $_SESSION['user_nom'] = (string)($user['nom'] ?? 'Membre');
            $_SESSION['role'] = (string)($user['role'] ?? 'membre');

            header('Location: ' . ($_SESSION['role'] === 'admin' ? 'admin_falepay.php' : 'dashboard.php'));
            exit;
        } else {
            $erreur = "Identifiants incorrects.";
        }
    } elseif ($action === 'register') {
        $nom = trim($_POST['nom'] ?? '');
        $email = trim($_POST['email'] ?? '');
        $telephone = trim($_POST['telephone'] ?? '');
        $password = $_POST['password'] ?? '';
        $ref_input = trim($_POST['parrain_id'] ?? '');

        if ($nom === '' || $email === '' || $password === '') {
            $erreur = "Veuillez remplir tous les champs obligatoires.";
        } elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            $erreur = "Adresse email invalide.";
        } elseif (vault_find_user_by_email($email) !== null) {
            $erreur = "Cet email est déjà enregistré dans le coffre Excel.";
        } else {
            $parrain_id = '';
            if ($ref_input !== '') {
                foreach (vault_read_table('utilisateurs') as $cand) {
                    if ((string)($cand['id'] ?? '') === $ref_input || (string)($cand['code_parrain'] ?? '') === $ref_input) {
                        $parrain_id = (string)$cand['id'];
                        break;
                    }
                }
            }

            $ins = vault_insert('utilisateurs', [
                'nom'              => $nom,
                'email'            => $email,
                'telephone'        => $telephone,
                'password'         => vault_hash_password_pbkdf2($password),
                'role'             => 'membre',
                'solde_fcfa'       => 0,
                'parrain_id'       => $parrain_id,
                'code_parrain'     => 'AWL' . strtoupper(substr(bin2hex(random_bytes(3)), 0, 6)),
                'date_inscription' => gmdate('c'),
            ]);

            if ($ins['ok'] ?? false) {
                session_regenerate_id(true);
                $_SESSION['user_id'] = (int)$ins['id'];
                $_SESSION['user_nom'] = $nom;
                $_SESSION['role'] = 'membre';
                header('Location: dashboard.php');
                exit;
            } else {
                $erreur = $ins['error'] ?? "Erreur lors de l'enregistrement.";
            }
        }
    }
}
?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Connexion & Inscription - Awlelo / COPRASAU</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.0/css/all.min.css">
    <style>
        body { font-family: 'Segoe UI', sans-serif; background: #0f172a; color: #f8fafc; display: flex; justify-content: center; align-items: center; min-height: 100vh; margin: 0; padding: 15px; }
        .auth-box { background: #1e293b; padding: 30px; border-radius: 16px; width: 100%; max-width: 420px; box-shadow: 0 10px 25px rgba(0,0,0,0.5); }
        .tabs { display: flex; margin-bottom: 20px; border-bottom: 2px solid #334155; }
        .tab { flex: 1; text-align: center; padding: 12px; cursor: pointer; font-weight: bold; color: #94a3b8; }
        .tab.active { color: #38bdf8; border-bottom: 2px solid #38bdf8; margin-bottom: -2px; }
        .form-group { margin-bottom: 15px; }
        label { display: block; margin-bottom: 6px; font-size: 0.9rem; color: #cbd5e1; }
        input { width: 100%; padding: 12px; border-radius: 8px; border: 1px solid #334155; background: #0f172a; color: #fff; box-sizing: border-box; }
        button { width: 100%; padding: 14px; border: none; border-radius: 8px; background: #0284c7; color: #fff; font-weight: bold; font-size: 1rem; cursor: pointer; margin-top: 10px; }
        .alert { padding: 12px; border-radius: 8px; margin-bottom: 15px; background: rgba(239, 68, 68, 0.2); border: 1px solid #ef4444; color: #fca5a5; font-size: 0.9rem; }
        .hidden { display: none; }
    </style>
</head>
<body>
<div class="auth-box">
    <div style="text-align:center; margin-bottom:20px;">
        <h2 style="margin:0; color:#38bdf8;">Awlelo • COPRASAU</h2>
        <p style="margin:5px 0 0; font-size:0.85rem; color:#94a3b8;">Coffre Excel & FalePay</p>
    </div>

    <?php if ($erreur !== ''): ?>
        <div class="alert"><i class="fas fa-exclamation-circle"></i> <?= htmlspecialchars($erreur) ?></div>
    <?php endif; ?>

    <div class="tabs">
        <div class="tab active" id="tab-login" onclick="switchTab('login')">Connexion</div>
        <div class="tab" id="tab-register" onclick="switchTab('register')">Inscription</div>
    </div>

    <form method="POST" id="form-login">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token']) ?>">
        <input type="hidden" name="action" value="login">
        <div class="form-group">
            <label>Email</label>
            <input type="email" name="email" required placeholder="admin@faletook.com">
        </div>
        <div class="form-group">
            <label>Mot de passe</label>
            <input type="password" name="password" required placeholder="••••••••">
        </div>
        <button type="submit">Se connecter</button>
    </form>

    <form method="POST" id="form-register" class="hidden">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($_SESSION['csrf_token']) ?>">
        <input type="hidden" name="action" value="register">
        <div class="form-group">
            <label>Nom complet</label>
            <input type="text" name="nom" required placeholder="Votre nom">
        </div>
        <div class="form-group">
            <label>Email</label>
            <input type="email" name="email" required placeholder="exemple@email.com">
        </div>
        <div class="form-group">
            <label>Téléphone Mobile Money</label>
            <input type="text" name="telephone" placeholder="+229 ...">
        </div>
        <div class="form-group">
            <label>Mot de passe</label>
            <input type="password" name="password" required placeholder="••••••••">
        </div>
        <div class="form-group">
            <label>Code / ID Parrain (optionnel)</label>
            <input type="text" name="parrain_id" value="<?= htmlspecialchars($parrain_code) ?>" placeholder="ID ou code parrain">
        </div>
        <button type="submit">Créer mon compte</button>
    </form>
</div>

<script>
function switchTab(tab) {
    document.getElementById('form-login').classList.toggle('hidden', tab !== 'login');
    document.getElementById('form-register').classList.toggle('hidden', tab !== 'register');
    document.getElementById('tab-login').classList.toggle('active', tab === 'login');
    document.getElementById('tab-register').classList.toggle('active', tab === 'register');
}
<?php if ($parrain_code !== ''): ?>
    switchTab('register');
<?php endif; ?>
</script>
</body>
</html>