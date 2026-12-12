from datetime import datetime, timezone
import hashlib
import os
import secrets
from typing import Any

import excel_db_vault as _vault
from excel_db_vault import (
    creer_table,
    creer_utilisateur,
    initialiser_schema_awlelo,
    inserer_enregistrement,
    lire_et_verifier_table,
    verifier_connexion,
)

DEFAULT_DB_NAME = os.environ.get("AWLELO_DB_NAME", "awlelo_coffre")
_mettre_a_jour_ligne_par_id = getattr(_vault, "_mettre_a_jour_ligne_par_id", None)


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _hash_password_pbkdf2(password: str, salt_hex: str | None = None) -> str:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
    return f"{salt.hex()}${dk.hex()}"


def _verify_password_pbkdf2(password: str, stored: str) -> bool:
    if not stored or "$" not in stored:
        return False
    salt_hex, expected_hex = stored.split("$", 1)
    try:
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), 120_000)
        return secrets.compare_digest(dk.hex(), expected_hex)
    except ValueError:
        return False


def _ensure_schema(db_name: str, actor: str) -> None:
    initialiser_schema_awlelo(db_name, actor)
    creer_table(
        db_name,
        "comptes_membres",
        ["nom", "email", "password_hash", "role", "solde_fcfa", "date_creation"],
        actor,
    )
    creer_table(
        db_name,
        "messages_prives",
        ["expediteur_id", "receveur_id", "contenu", "est_lu", "date_envoi"],
        actor,
    )
    creer_table(
        db_name,
        "groupes_coprasau",
        ["nom", "description", "createur_id", "date_creation"],
        actor,
    )
    creer_table(
        db_name,
        "transactions_momo",
        ["user_id", "type_op", "montant_fcfa", "operateur", "reference", "date_op"],
        actor,
    )
    creer_table(
        db_name,
        "videos",
        ["createur_id", "titre", "description", "video_url", "is_boosted", "partages", "date_creation"],
        actor,
    )
    creer_table(
        db_name,
        "video_likes",
        ["video_id", "user_id", "date_like"],
        actor,
    )
    creer_table(
        db_name,
        "video_follows",
        ["createur_id", "follower_id", "date_follow"],
        actor,
    )
    creer_table(
        db_name,
        "video_commentaires",
        ["video_id", "user_id", "texte", "date_creation"],
        actor,
    )


def _users_map(db_name: str) -> dict[int, str]:
    mapping: dict[int, str] = {}
    for row in lire_et_verifier_table(db_name, "comptes_membres"):
        uid = int(row.get("id") or 0)
        if uid > 0:
            mapping[uid] = str(row.get("nom") or f"Membre_{uid}")
    for row in lire_et_verifier_table(db_name, "utilisateurs"):
        uid = int(row.get("id") or 0)
        if uid > 0 and uid not in mapping:
            mapping[uid] = str(row.get("username") or row.get("nom") or f"Membre_{uid}")
    return mapping


def _get_user_balance(db_name: str, user_id: int) -> int:
    solde = 0
    for row in lire_et_verifier_table(db_name, "transactions_momo"):
        if int(row.get("user_id") or 0) != user_id:
            continue
        montant = int(float(row.get("montant_fcfa") or 0))
        op = str(row.get("type_op") or "").lower()
        if op in ("depot", "credit", "bonus", "reception"):
            solde += montant
        elif op in ("retrait", "debit", "envoi", "boost"):
            solde -= montant
    return solde


def executer_commande(payload: dict[str, Any]) -> dict[str, Any]:
    action = str(payload.get("action") or "").strip()
    db_name = str(payload.get("db_name") or DEFAULT_DB_NAME).strip()
    actor = str(payload.get("actor") or "system").strip()

    try:
        _ensure_schema(db_name, actor)

        if action == "register_user":
            nom = str(payload.get("nom") or "").strip()
            email = str(payload.get("email") or "").strip().lower()
            password = str(payload.get("password") or "")
            if not nom or not email or len(password) < 6:
                return {"ok": False, "error": "Nom, email et mot de passe (6 car. min.) requis."}

            membres = lire_et_verifier_table(db_name, "comptes_membres")
            if any(str(m.get("email") or "").strip().lower() == email for m in membres):
                return {"ok": False, "error": "Cet email est déjà enregistré."}

            pw_hash = _hash_password_pbkdf2(password)
            user_id = inserer_enregistrement(
                db_name,
                "comptes_membres",
                {
                    "nom": nom,
                    "email": email,
                    "password_hash": pw_hash,
                    "role": "membre",
                    "solde_fcfa": 0,
                    "date_creation": _now_iso(),
                },
                actor,
            )
            try:
                creer_utilisateur(email, password, role="operateur", email=email)
            except Exception:
                pass
            return {"ok": True, "user_id": user_id, "nom": nom, "role": "membre"}

        if action == "login_user":
            email = str(payload.get("email") or "").strip().lower()
            password = str(payload.get("password") or "")
            if not email or not password:
                return {"ok": False, "error": "Email et mot de passe requis."}

            membres = lire_et_verifier_table(db_name, "comptes_membres")
            for m in membres:
                if str(m.get("email") or "").strip().lower() == email:
                    if _verify_password_pbkdf2(password, str(m.get("password_hash") or "")):
                        return {
                            "ok": True,
                            "user": {
                                "id": int(m.get("id") or 0),
                                "nom": str(m.get("nom") or email),
                                "email": email,
                                "role": str(m.get("role") or "membre"),
                            },
                        }
                    return {"ok": False, "error": "Mot de passe incorrect."}

            # Repli sur l'utilisateur initial du coffre (ex. admin@faletook.com)
            vault_user = verifier_connexion(email, password)
            if vault_user:
                return {
                    "ok": True,
                    "user": {
                        "id": int(vault_user.get("id") or 1),
                        "nom": str(vault_user.get("username") or "Admin"),
                        "email": str(vault_user.get("email") or email),
                        "role": str(vault_user.get("role") or "admin"),
                    },
                }

            return {"ok": False, "error": "Compte introuvable ou identifiants invalides."}

        if action == "get_dashboard":
            user_id = int(payload.get("user_id") or 0)
            users = _users_map(db_name)
            txs = [
                t for t in lire_et_verifier_table(db_name, "transactions_momo")
                if int(t.get("user_id") or 0) == user_id
            ]
            groupes = lire_et_verifier_table(db_name, "groupes_coprasau")
            videos = lire_et_verifier_table(db_name, "videos")
            return {
                "ok": True,
                "solde_fcfa": _get_user_balance(db_name, user_id),
                "membres_count": len(users),
                "groupes_count": len(groupes),
                "videos_count": len(videos),
                "transactions": list(reversed(txs))[:25],
                "groupes": list(reversed(groupes))[:25],
            }

        if action == "create_group":
            user_id = int(payload.get("user_id") or 0)
            nom = str(payload.get("nom") or "").strip()
            description = str(payload.get("description") or "").strip()
            if user_id <= 0 or not nom:
                return {"ok": False, "error": "Nom du groupe requis."}
            gid = inserer_enregistrement(
                db_name,
                "groupes_coprasau",
                {
                    "nom": nom,
                    "description": description,
                    "createur_id": user_id,
                    "date_creation": _now_iso(),
                },
                actor,
            )
            return {"ok": True, "group_id": gid}

        if action == "momo_operation":
            user_id = int(payload.get("user_id") or 0)
            type_op = str(payload.get("type_op") or "depot").strip().lower()
            montant = int(float(payload.get("montant_fcfa") or 0))
            operateur = str(payload.get("operateur") or "MTN MoMo").strip()
            if user_id <= 0 or montant <= 0:
                return {"ok": False, "error": "Montant invalide."}
            if type_op not in ("depot", "retrait"):
                return {"ok": False, "error": "Opération non supportée."}
            solde_actuel = _get_user_balance(db_name, user_id)
            if type_op == "retrait" and montant > solde_actuel:
                return {"ok": False, "error": "Solde FCFA insuffisant."}

            ref = f"MOMO-{secrets.token_hex(4).upper()}"
            tx_id = inserer_enregistrement(
                db_name,
                "transactions_momo",
                {
                    "user_id": user_id,
                    "type_op": type_op,
                    "montant_fcfa": montant,
                    "operateur": operateur,
                    "reference": ref,
                    "date_op": _now_iso(),
                },
                actor,
            )
            return {"ok": True, "tx_id": tx_id, "reference": ref, "solde_fcfa": _get_user_balance(db_name, user_id)}

        if action == "send_message":
            expediteur_id = int(payload.get("expediteur_id") or 0)
            receveur_id = int(payload.get("receveur_id") or 0)
            contenu = str(payload.get("contenu") or "").strip()
            if expediteur_id <= 0 or receveur_id <= 0 or not contenu:
                return {"ok": False, "error": "Destinataire et message requis."}
            msg_id = inserer_enregistrement(
                db_name,
                "messages_prives",
                {
                    "expediteur_id": expediteur_id,
                    "receveur_id": receveur_id,
                    "contenu": contenu,
                    "est_lu": 0,
                    "date_envoi": _now_iso(),
                },
                actor,
            )
            return {"ok": True, "message_id": msg_id}

        if action == "list_messages":
            user_id = int(payload.get("user_id") or 0)
            users = _users_map(db_name)
            msgs = []
            for m in lire_et_verifier_table(db_name, "messages_prives"):
                exp_id = int(m.get("expediteur_id") or 0)
                rec_id = int(m.get("receveur_id") or 0)
                if user_id in (exp_id, rec_id):
                    msgs.append({
                        "id": int(m.get("id") or 0),
                        "expediteur_id": exp_id,
                        "expediteur_nom": users.get(exp_id, f"Membre_{exp_id}"),
                        "receveur_id": rec_id,
                        "receveur_nom": users.get(rec_id, f"Membre_{rec_id}"),
                        "contenu": str(m.get("contenu") or ""),
                        "est_lu": int(m.get("est_lu") or 0),
                        "date_envoi": str(m.get("date_envoi") or ""),
                    })
            membres = [{"id": uid, "nom": nom} for uid, nom in users.items() if uid != user_id]
            return {"ok": True, "messages": list(reversed(msgs))[:100], "membres": membres}

        if action == "count_unread_messages":
            user_id = int(payload.get("user_id") or 0)
            if user_id <= 0:
                return {"ok": True, "unread": 0}
            unread = sum(
                1
                for m in lire_et_verifier_table(db_name, "messages_prives")
                if int(m.get("receveur_id") or 0) == user_id and int(m.get("est_lu") or 0) == 0
            )
            return {"ok": True, "unread": unread}

        if action == "publish_video":
            createur_id = int(payload.get("createur_id") or 0)
            titre = str(payload.get("titre") or "").strip()
            description = str(payload.get("description") or "").strip()
            video_url = str(payload.get("video_url") or "").strip()
            is_boosted = 1 if payload.get("is_boosted") else 0
            if createur_id <= 0 or not titre or not video_url:
                return {"ok": False, "error": "Titre et URL vidéo requis."}
            vid = inserer_enregistrement(
                db_name,
                "videos",
                {
                    "createur_id": createur_id,
                    "titre": titre,
                    "description": description,
                    "video_url": video_url,
                    "is_boosted": is_boosted,
                    "partages": 0,
                    "date_creation": _now_iso(),
                },
                actor,
            )
            return {"ok": True, "video_id": vid}

        if action == "get_videos_feed":
            page = max(1, int(payload.get("page") or 1))
            limit = int(payload.get("limit") or 10)
            user_id = int(payload.get("user_id") or 0)

            users_map = _users_map(db_name)
            videos = list(reversed(lire_et_verifier_table(db_name, "videos")))
            likes = lire_et_verifier_table(db_name, "video_likes")
            follows = lire_et_verifier_table(db_name, "video_follows")
            comms = lire_et_verifier_table(db_name, "video_commentaires")

            videos.sort(key=lambda v: int(v.get("is_boosted") or 0), reverse=True)
            start = (page - 1) * limit
            slice_v = videos[start : start + limit]

            resultat_videos = []
            for v in slice_v:
                vid = int(v.get("id") or 0)
                cid = int(v.get("createur_id") or 0)
                total_likes = sum(1 for l in likes if int(l.get("video_id") or 0) == vid)
                total_comms = sum(1 for c in comms if int(c.get("video_id") or 0) == vid)
                deja_abonne = (
                    any(
                        int(f.get("createur_id") or 0) == cid and int(f.get("follower_id") or 0) == user_id
                        for f in follows
                    )
                    if user_id > 0
                    else False
                )
                resultat_videos.append({
                    "id": vid,
                    "createur_id": cid,
                    "createur": users_map.get(cid, f"Membre_{cid}"),
                    "titre": str(v.get("titre") or ""),
                    "description": str(v.get("description") or ""),
                    "video_url": str(v.get("video_url") or ""),
                    "is_boosted": bool(int(v.get("is_boosted") or 0)),
                    "deja_abonne": deja_abonne,
                    "total_likes": total_likes,
                    "total_commentaires": total_comms,
                })
            return {"ok": True, "statut": "succes", "videos": resultat_videos}

        if action == "toggle_video_like":
            video_id = int(payload.get("video_id") or 0)
            user_id = int(payload.get("user_id") or 0)
            if video_id <= 0 or user_id <= 0:
                return {"ok": False, "error": "Paramètres invalides."}
            likes = lire_et_verifier_table(db_name, "video_likes")
            existant = next(
                (
                    l
                    for l in likes
                    if int(l.get("video_id") or 0) == video_id and int(l.get("user_id") or 0) == user_id
                ),
                None,
            )
            if not existant:
                inserer_enregistrement(
                    db_name,
                    "video_likes",
                    {"video_id": video_id, "user_id": user_id, "date_like": _now_iso()},
                    actor,
                )
            return {"ok": True, "liked": True}

        if action == "toggle_video_follow":
            createur_id = int(payload.get("createur_id") or 0)
            follower_id = int(payload.get("follower_id") or 0)
            if createur_id <= 0 or follower_id <= 0:
                return {"ok": False, "error": "Paramètres invalides."}
            follows = lire_et_verifier_table(db_name, "video_follows")
            existant = next(
                (
                    f
                    for f in follows
                    if int(f.get("createur_id") or 0) == createur_id
                    and int(f.get("follower_id") or 0) == follower_id
                ),
                None,
            )
            if not existant:
                inserer_enregistrement(
                    db_name,
                    "video_follows",
                    {"createur_id": createur_id, "follower_id": follower_id, "date_follow": _now_iso()},
                    actor,
                )
            return {"ok": True, "followed": True}

        if action == "get_video_comments":
            video_id = int(payload.get("video_id") or 0)
            users_map = _users_map(db_name)
            comms = [
                {
                    "id": c.get("id"),
                    "pseudo": users_map.get(int(c.get("user_id") or 0), "Utilisateur"),
                    "texte": str(c.get("texte") or ""),
                    "date_creation": str(c.get("date_creation") or ""),
                    "avatar": "logo.png",
                }
                for c in lire_et_verifier_table(db_name, "video_commentaires")
                if int(c.get("video_id") or 0) == video_id
            ]
            return {"ok": True, "commentaires": comms}

        if action == "add_video_comment":
            video_id = int(payload.get("video_id") or 0)
            user_id = int(payload.get("user_id") or 0)
            texte = str(payload.get("texte") or "").strip()
            if video_id <= 0 or user_id <= 0 or not texte:
                return {"ok": False, "success": False, "message": "Données invalides."}
            inserer_enregistrement(
                db_name,
                "video_commentaires",
                {
                    "video_id": video_id,
                    "user_id": user_id,
                    "texte": texte,
                    "date_creation": _now_iso(),
                },
                actor,
            )
            return {"ok": True, "success": True}

        if action == "vault_status":
            tables = [
                "utilisateurs",
                "comptes_membres",
                "messages_prives",
                "groupes_coprasau",
                "transactions_momo",
                "videos",
                "video_likes",
                "video_follows",
                "video_commentaires",
            ]
            stats = {}
            for t in tables:
                try:
                    stats[t] = len(lire_et_verifier_table(db_name, t))
                except Exception as exc:
                    stats[t] = f"ERR: {exc}"
            return {"ok": True, "db_name": db_name, "tables": stats}

        return {"ok": False, "error": f"Action inconnue : {action}"}

    except Exception as exc:
        return {"ok": False, "error": str(exc)}