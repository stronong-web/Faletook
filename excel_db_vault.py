import hashlib
import hmac
import json
import os
import secrets
from datetime import datetime, timezone
from pathlib import Path
from openpyxl import Workbook, load_workbook

VAULT_DIR = Path(__file__).resolve().parent / "bases_excel"
VAULT_DIR.mkdir(exist_ok=True)

# Clé secrète HMAC (à définir via variable d'environnement VAULT_SECRET_KEY avant publication)
SECRET_KEY = os.environ.get(
    "VAULT_SECRET_KEY",
    "awlelo-coprasau-vault-secret-key-2026-change-me",
).encode("utf-8")

# Utilisateurs autorisés en CLI : identifiant -> {salt_hex, hash_hex, role, email}
USERS = {
    "admin": {
        "salt": "8f4c2a91e0b74d12",
        "hash": hashlib.pbkdf2_hmac(
            "sha256", b"Admin@2026!", bytes.fromhex("8f4c2a91e0b74d12"), 120_000
        ).hex(),
        "role": "admin",
        "email": "admin@faletook.com",
    },
    "admin@faletook.com": {
        "salt": "3a91c4e70b28f516",
        "hash": hashlib.pbkdf2_hmac(
            "sha256", b"AdminCoprasau@2026!", bytes.fromhex("3a91c4e70b28f516"), 120_000
        ).hex(),
        "role": "admin",
        "email": "admin@faletook.com",
    },
}


def creer_utilisateur(username: str, password: str, role: str = "operateur", email: str = "") -> dict:
    """Génère un nouvel utilisateur haché avec sel aléatoire (PBKDF2-HMAC-SHA256)."""
    salt = secrets.token_hex(8)
    pwd_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), 120_000
    ).hex()
    return {
        "username": username.strip(),
        "email": email.strip(),
        "salt": salt,
        "hash": pwd_hash,
        "role": role,
    }


def verifier_connexion(username: str, password: str) -> dict | None:
    identifiant = username.strip()
    u = USERS.get(identifiant)
    if not u:
        return None
    calcule = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        bytes.fromhex(u["salt"]),
        120_000,
    ).hex()
    if hmac.compare_digest(calcule, u["hash"]):
        return {
            "username": identifiant,
            "email": u.get("email", ""),
            "role": u["role"],
        }
    return None


def _normaliser_donnees(data: dict) -> dict:
    """Normalise les valeurs pour que la signature HMAC reste stable à la relecture Excel."""
    normalise = {}
    for k in sorted(data.keys()):
        v = data[k]
        if v is None:
            normalise[k] = ""
        elif isinstance(v, float) and v.is_integer():
            normalise[k] = int(v)
        else:
            normalise[k] = v
    return normalise


def _signer_ligne(table_name: str, data: dict) -> str:
    payload = json.dumps(
        {"table": table_name, "data": _normaliser_donnees(data)},
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8")
    return hmac.new(SECRET_KEY, payload, hashlib.sha256).hexdigest()[:24]


def _journaliser(db_name: str, actor: str, action: str, detail: str) -> None:
    chemin = VAULT_DIR / f"{db_name}.xlsx"
    if not chemin.exists():
        return
    wb = load_workbook(chemin)
    if "_audit_log" not in wb.sheetnames:
        ws_log = wb.create_sheet("_audit_log")
        ws_log.append(["timestamp_utc", "utilisateur", "action", "detail"])
    else:
        ws_log = wb["_audit_log"]
    ws_log.append([datetime.now(timezone.utc).isoformat(), actor, action, detail])
    wb.save(chemin)


def creer_base(db_name: str, actor: str) -> Path:
    nom_propre = "".join(c for c in db_name if c.isalnum() or c in ("_", "-"))
    if not nom_propre:
        raise ValueError("Nom de base invalide.")
    chemin = VAULT_DIR / f"{nom_propre}.xlsx"
    if not chemin.exists():
        wb = Workbook()
        ws_meta = wb.active
        ws_meta.title = "_meta"
        ws_meta.append(["cle", "valeur"])
        ws_meta.append(["cree_par", actor])
        ws_meta.append(["date_creation", datetime.now(timezone.utc).isoformat()])
        ws_log = wb.create_sheet("_audit_log")
        ws_log.append(["timestamp_utc", "utilisateur", "action", "detail"])
        wb.save(chemin)
    _journaliser(nom_propre, actor, "CREER_BASE", f"Base {nom_propre}.xlsx prête")
    return chemin


def creer_table(db_name: str, table_name: str, colonnes: list[str], actor: str) -> None:
    chemin = VAULT_DIR / f"{db_name}.xlsx"
    if not chemin.exists():
        creer_base(db_name, actor)
    wb = load_workbook(chemin)
    if table_name not in wb.sheetnames:
        ws = wb.create_sheet(table_name)
        headers = ["id"] + [c for c in colonnes if c not in ("id", "_signature")] + ["_signature"]
        ws.append(headers)
        wb.save(chemin)
    _journaliser(db_name, actor, "CREER_TABLE", f"Table {table_name} ({', '.join(colonnes)})")


def inserer_enregistrement(db_name: str, table_name: str, valeurs: dict, actor: str) -> int:
    chemin = VAULT_DIR / f"{db_name}.xlsx"
    wb = load_workbook(chemin)
    if table_name not in wb.sheetnames:
        raise KeyError(f"La table '{table_name}' n'existe pas dans '{db_name}'.")
    ws = wb[table_name]
    headers = [cell.value for cell in ws[1]]

    max_id = 0
    for row in ws.iter_rows(min_row=2, values_only=True):
        if row and row[0] is not None:
            try:
                max_id = max(max_id, int(row[0]))
            except (ValueError, TypeError):
                pass
    nouvel_id = max_id + 1

    ligne_data = {"id": nouvel_id}
    for col in headers:
        if col not in ("id", "_signature"):
            val = valeurs.get(col, "")
            ligne_data[col] = "" if val is None else val

    sig = _signer_ligne(table_name, ligne_data)
    row_to_insert = [sig if h == "_signature" else ligne_data.get(h, "") for h in headers]
    ws.append(row_to_insert)
    wb.save(chemin)
    _journaliser(db_name, actor, "INSERT", f"{table_name} id={nouvel_id}")
    return nouvel_id


def lire_et_verifier_table(db_name: str, table_name: str) -> list[dict]:
    chemin = VAULT_DIR / f"{db_name}.xlsx"
    wb = load_workbook(chemin)
    if table_name not in wb.sheetnames:
        raise KeyError(f"La table '{table_name}' n'existe pas dans '{db_name}'.")
    ws = wb[table_name]
    headers = [cell.value for cell in ws[1]]
    if "_signature" not in headers:
        raise ValueError(f"Colonne '_signature' absente de la table '{table_name}'.")
    sig_idx = headers.index("_signature")

    resultats = []
    for row in ws.iter_rows(min_row=2, values_only=True):
        if not row or all(v is None for v in row):
            continue
        record = {}
        for i, h in enumerate(headers):
            if h != "_signature":
                val = row[i]
                if i == 0 and val is not None:
                    try:
                        val = int(val)
                    except (ValueError, TypeError):
                        pass
                record[h] = "" if val is None else val

        sig_stockee = "" if row[sig_idx] is None else str(row[sig_idx])
        sig_attendue = _signer_ligne(table_name, record)
        record["_integrite"] = "OK" if hmac.compare_digest(sig_stockee, sig_attendue) else "ALTEREE"
        resultats.append(record)
    return resultats


def initialiser_schema_awlelo(db_name: str, actor: str) -> None:
    """Crée toutes les tables nécessaires à Awlelo / COPRASAU / FalePay et l'admin initial."""
    creer_base(db_name, actor)
    creer_table(
        db_name,
        "utilisateurs",
        ["nom", "email", "telephone", "password", "role", "solde_fcfa", "parrain_id", "code_parrain", "date_inscription"],
        actor,
    )
    creer_table(
        db_name,
        "groupes",
        ["nom", "description", "createur_id", "cagnotte_fcfa", "date_creation"],
        actor,
    )
    creer_table(
        db_name,
        "groupe_membres",
        ["groupe_id", "user_id", "role", "date_ajout"],
        actor,
    )
    creer_table(
        db_name,
        "groupe_messages",
        ["groupe_id", "user_id", "message", "date_envoi"],
        actor,
    )
    creer_table(
        db_name,
        "groupe_contributions",
        ["groupe_id", "user_id", "montant_fcfa", "statut", "date_contribution"],
        actor,
    )
    creer_table(
        db_name,
        "transactions",
        ["user_id", "type_operation", "montant_fcfa", "telephone_momo", "statut", "date_creation"],
        actor,
    )
    creer_table(
        db_name,
        "messages_prives",
        ["expediteur_id", "destinataire_id", "contenu", "est_lu", "date_envoi"],
        actor,
    )

    # Crée automatiquement l'administrateur initial s'il n'existe pas encore
    existant_users = lire_et_verifier_table(db_name, "utilisateurs")
    emails_existants = {str(u.get("email", "")).lower() for u in existant_users}
    if "admin@faletook.com" not in emails_existants:
        salt = secrets.token_hex(8)
        pwd_hash = hashlib.pbkdf2_hmac(
            "sha256", b"AdminCoprasau@2026!", bytes.fromhex(salt), 120_000
        ).hex()
        inserer_enregistrement(
            db_name,
            "utilisateurs",
            {
                "nom": "Administrateur COPRASAU",
                "email": "admin@faletook.com",
                "telephone": "",
                "password": f"pbkdf2_sha256$120000${salt}${pwd_hash}",
                "role": "admin",
                "solde_fcfa": 0,
                "parrain_id": "",
                "code_parrain": "ADMIN01",
                "date_inscription": datetime.now(timezone.utc).isoformat(),
            },
            actor,
        )


if __name__ == "__main__":
    print("=== Connexion au gestionnaire Excel ===")
    user_input = input("Nom d'utilisateur ou email admin : ")
    pwd_input = input("Mot de passe : ")

    session_user = verifier_connexion(user_input, pwd_input)
    if not session_user:
        print("❌ Accès refusé : identifiants invalides.")
        raise SystemExit(1)

    acteur = session_user["username"]
    print(f"✅ Connecté en tant que {acteur} ({session_user['role']})")
    initialiser_schema_awlelo("awlelo_coffre", acteur)
    print("Lecture & contrôle d'intégrité :", lire_et_verifier_table("awlelo_coffre", "utilisateurs"))