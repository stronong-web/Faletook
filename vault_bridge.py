import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from excel_db_vault import (creer_table, lire_et_verifier_table, inserer_enregistrement, _mettre_a_jour_ligne_par_id)

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from excel_db_vault import (
    VAULT_DIR,
    _journaliser,
    _signer_ligne,
    initialiser_schema_awlelo,
    inserer_enregistrement,
    lire_et_verifier_table,
)
from openpyxl import load_workbook


def _charger_feuille_brute(db_name: str, table_name: str) -> list[dict]:
    chemin = VAULT_DIR / f"{db_name}.xlsx"
    if not chemin.exists():
        return []
    wb = load_workbook(chemin)
    if table_name not in wb.sheetnames:
        return []
    ws = wb[table_name]
    headers = [cell.value for cell in ws[1]]
    lignes = []
    for row in ws.iter_rows(min_row=2, values_only=True):
        if not row or all(v is None for v in row):
            continue
        lignes.append({headers[i]: ("" if row[i] is None else row[i]) for i in range(len(headers))})
    return lignes


def _mettre_a_jour_ligne_par_id(db_name: str, table_name: str, row_id: int, modifs: dict, actor: str) -> bool:
    """Met à jour une ligne existante et recalcule sa signature HMAC."""
    chemin = VAULT_DIR / f"{db_name}.xlsx"
    wb = load_workbook(chemin)
    if table_name not in wb.sheetnames:
        return False
    ws = wb[table_name]
    headers = [cell.value for cell in ws[1]]
    if "_signature" not in headers:
        return False

    sig_col_idx = headers.index("_signature") + 1
    for r_idx in range(2, ws.max_row + 1):
        val_id = ws.cell(row=r_idx, column=1).value
        try:
            current_id = int(val_id)
        except (ValueError, TypeError):
            current_id = -1

        if current_id == row_id:
            record = {}
            for c_idx, h in enumerate(headers, start=1):
                if h == "_signature":
                    continue
                if h in modifs:
                    ws.cell(row=r_idx, column=c_idx).value = modifs[h]
                    record[h] = "" if modifs[h] is None else modifs[h]
                else:
                    cell_val = ws.cell(row=r_idx, column=c_idx).value
                    record[h] = "" if cell_val is None else cell_val
            record["id"] = row_id
            nouvelle_sig = _signer_ligne(table_name, record)
            ws.cell(row=r_idx, column=sig_col_idx).value = nouvelle_sig
            wb.save(chemin)
            _journaliser(db_name, actor, "UPDATE", f"{table_name} id={row_id}")
            return True
    return False


def executer_commande(payload: dict) -> dict:
    action = payload.get("action", "")
    db_name = payload.get("db", "awlelo_coffre")
    actor = payload.get("actor", "php_web")

    if action == "init_schema":
        initialiser_schema_awlelo(db_name, actor)
        return {"ok": True, "message": "Schéma initialisé."}

    if action == "read_table":
        table = payload.get("table", "")
        if not table:
            return {"ok": False, "error": "Table manquante."}
        if table.startswith("_"):
            rows = _charger_feuille_brute(db_name, table)
        else:
            rows = lire_et_verifier_table(db_name, table)
        return {"ok": True, "rows": rows}

    if action == "insert_row":
        table = payload.get("table", "")
        data = payload.get("data", {})
        if not table or not isinstance(data, dict):
            return {"ok": False, "error": "Paramètres d'insertion invalides."}
        new_id = inserer_enregistrement(db_name, table, data, actor)
        return {"ok": True, "id": new_id}

    if action == "create_group":
        nom = str(payload.get("nom", "")).strip()
        description = str(payload.get("description", "")).strip()
        user_id = int(payload.get("user_id", 0))
        if not nom or user_id <= 0:
            return {"ok": False, "error": "Nom du groupe ou user_id invalide."}
        now_iso = datetime.now(timezone.utc).isoformat()
        group_id = inserer_enregistrement(
            db_name,
            "groupes",
            {
                "nom": nom,
                "description": description,
                "createur_id": user_id,
                "cagnotte_fcfa": 0,
                "date_creation": now_iso,
            },
            actor,
        )
        inserer_enregistrement(
            db_name,
            "groupe_membres",
            {
                "groupe_id": group_id,
                "user_id": user_id,
                "role": "admin",
                "date_ajout": now_iso,
            },
            actor,
        )
        return {"ok": True, "group_id": group_id}

    if action == "join_group":
        group_id = int(payload.get("group_id", 0))
        user_id = int(payload.get("user_id", 0))
        if group_id <= 0 or user_id <= 0:
            return {"ok": False, "error": "Paramètres invalides."}
        membres = lire_et_verifier_table(db_name, "groupe_membres")
        for m in membres:
            if int(m.get("groupe_id") or 0) == group_id and int(m.get("user_id") or 0) == user_id:
                return {"ok": True, "already_member": True}
        now_iso = datetime.now(timezone.utc).isoformat()
        membre_id = inserer_enregistrement(
            db_name,
            "groupe_membres",
            {
                "groupe_id": group_id,
                "user_id": user_id,
                "role": "membre",
                "date_ajout": now_iso,
            },
            actor,
        )
        return {"ok": True, "id": membre_id}

    if action == "send_group_message":
        group_id = int(payload.get("group_id", 0))
        user_id = int(payload.get("user_id", 0))
        message = str(payload.get("message", "")).strip()
        if group_id <= 0 or user_id <= 0 or not message:
            return {"ok": False, "error": "Message ou identifiants invalides."}
        msg_id = inserer_enregistrement(
            db_name,
            "groupe_messages",
            {
                "groupe_id": group_id,
                "user_id": user_id,
                "message": message,
                "date_envoi": datetime.now(timezone.utc).isoformat(),
            },
            actor,
        )
        return {"ok": True, "id": msg_id}

    if action == "get_group_data":
        group_id = int(payload.get("group_id", 0))
        user_id = int(payload.get("user_id", 0))
        role = str(payload.get("role", "membre"))

        groupes = lire_et_verifier_table(db_name, "groupes")
        groupe = next((g for g in groupes if int(g.get("id") or 0) == group_id), None)
        if not groupe:
            return {"ok": False, "error": "Groupe introuvable."}

        membres = lire_et_verifier_table(db_name, "groupe_membres")
        is_member = any(
            int(m.get("groupe_id") or 0) == group_id and int(m.get("user_id") or 0) == user_id
            for m in membres
        )
        if not is_member and role != "admin":
            return {"ok": False, "error": "Accès refusé : vous n'êtes pas membre de ce groupe."}

        users_map = {
            int(u.get("id") or 0): str(u.get("nom") or "Membre")
            for u in lire_et_verifier_table(db_name, "utilisateurs")
        }

        cagnotte = float(groupe.get("cagnotte_fcfa") or 0)
        for c in lire_et_verifier_table(db_name, "groupe_contributions"):
            if int(c.get("groupe_id") or 0) == group_id and str(c.get("statut", "")).lower() in ("valide", "validé"):
                cagnotte += float(c.get("montant_fcfa") or 0)

        msgs = []
        for m in lire_et_verifier_table(db_name, "groupe_messages"):
            if int(m.get("groupe_id") or 0) == group_id:
                uid = int(m.get("user_id") or 0)
                msgs.append({
                    "id": m.get("id"),
                    "groupe_id": group_id,
                    "user_id": uid,
                    "auteur_nom": users_map.get(uid, f"Membre #{uid}"),
                    "message": m.get("message", ""),
                    "date_envoi": m.get("date_envoi", ""),
                })

        return {
            "ok": True,
            "groupe": groupe,
            "cagnotte_fcfa": cagnotte,
            "messages": msgs,
        }

    if action == "contribute_group":
        group_id = int(payload.get("group_id", 0))
        user_id = int(payload.get("user_id", 0))
        montant = float(payload.get("montant_fcfa", 0))
        deduire_solde = bool(payload.get("deduire_solde", True))

        if group_id <= 0 or user_id <= 0 or montant <= 0:
            return {"ok": False, "error": "Paramètres de contribution invalides."}

        groupes = lire_et_verifier_table(db_name, "groupes")
        groupe = next((g for g in groupes if int(g.get("id") or 0) == group_id), None)
        if not groupe:
            return {"ok": False, "error": "Groupe introuvable."}

        if deduire_solde:
            users = lire_et_verifier_table(db_name, "utilisateurs")
            user = next((u for u in users if int(u.get("id") or 0) == user_id), None)
            if not user:
                return {"ok": False, "error": "Utilisateur introuvable."}
            solde_actuel = float(user.get("solde_fcfa") or 0)
            if solde_actuel < montant:
                return {"ok": False, "error": "Solde insuffisant pour contribuer à cette cagnotte."}
            _mettre_a_jour_ligne_par_id(
                db_name,
                "utilisateurs",
                user_id,
                {"solde_fcfa": solde_actuel - montant},
                actor,
            )

        contrib_id = inserer_enregistrement(
            db_name,
            "groupe_contributions",
            {
                "groupe_id": group_id,
                "user_id": user_id,
                "montant_fcfa": montant,
                "statut": "valide",
                "date_contribution": datetime.now(timezone.utc).isoformat(),
            },
            actor,
        )

        nouvelle_cagnotte = float(groupe.get("cagnotte_fcfa") or 0) + montant
        _mettre_a_jour_ligne_par_id(
            db_name,
            "groupes",
            group_id,
            {"cagnotte_fcfa": nouvelle_cagnotte},
            actor,
        )

        return {"ok": True, "id": contrib_id, "cagnotte_fcfa": nouvelle_cagnotte}

    if action == "request_momo_tx":
        user_id = int(payload.get("user_id", 0))
        type_op = str(payload.get("type_operation", "retrait")).strip().lower()
        montant = float(payload.get("montant_fcfa", 0))
        telephone = str(payload.get("telephone_momo", "")).strip()

        if user_id <= 0 or montant <= 0 or type_op not in ("depot", "retrait"):
            return {"ok": False, "error": "Paramètres MoMo invalides."}

        users = lire_et_verifier_table(db_name, "utilisateurs")
        user = next((u for u in users if int(u.get("id") or 0) == user_id), None)
        if not user:
            return {"ok": False, "error": "Utilisateur introuvable."}

        solde_actuel = float(user.get("solde_fcfa") or 0)
        if type_op == "retrait" and solde_actuel < montant:
            return {"ok": False, "error": "Solde insuffisant pour ce retrait MoMo."}

        nouveau_solde = solde_actuel - montant if type_op == "retrait" else solde_actuel + montant
        _mettre_a_jour_ligne_par_id(db_name, "utilisateurs", user_id, {"solde_fcfa": nouveau_solde}, actor)

        tx_id = inserer_enregistrement(
            db_name,
            "transactions",
            {
                "user_id": user_id,
                "type_operation": type_op,
                "montant_fcfa": montant,
                "telephone_momo": telephone or str(user.get("telephone") or ""),
                "statut": "en_attente",
                "date_creation": datetime.now(timezone.utc).isoformat(),
            },
            actor,
        )
        return {"ok": True, "id": tx_id, "nouveau_solde": nouveau_solde}

    if action == "update_momo_tx":
        tx_id = int(payload.get("tx_id", 0))
        nouveau_statut = str(payload.get("statut", "")).strip().lower()
        if tx_id <= 0 or nouveau_statut not in ("valide", "rejete"):
            return {"ok": False, "error": "Transaction ou statut invalide."}

        txs = lire_et_verifier_table(db_name, "transactions")
        tx = next((t for t in txs if int(t.get("id") or 0) == tx_id), None)
        if not tx:
            return {"ok": False, "error": "Transaction introuvable."}

        ancien_statut = str(tx.get("statut") or "").lower()
        type_op = str(tx.get("type_operation") or "").lower()
        montant = float(tx.get("montant_fcfa") or 0)
        uid = int(tx.get("user_id") or 0)

        if nouveau_statut == "rejete" and ancien_statut != "rejete" and uid > 0:
            users = lire_et_verifier_table(db_name, "utilisateurs")
            user = next((u for u in users if int(u.get("id") or 0) == uid), None)
            if user:
                solde_actuel = float(user.get("solde_fcfa") or 0)
                solde_corrige = solde_actuel + montant if type_op == "retrait" else max(0.0, solde_actuel - montant)
                _mettre_a_jour_ligne_par_id(db_name, "utilisateurs", uid, {"solde_fcfa": solde_corrige}, actor)

        ok = _mettre_a_jour_ligne_par_id(db_name, "transactions", tx_id, {"statut": nouveau_statut}, actor)
        return {"ok": ok}

    if action == "send_private_message":
        expediteur_id = int(payload.get("expediteur_id", 0))
        destinataire_id = int(payload.get("destinataire_id", 0))
        contenu = str(payload.get("contenu", "")).strip()

        if expediteur_id <= 0 or destinataire_id <= 0 or not contenu:
            return {"ok": False, "error": "Expéditeur, destinataire ou contenu invalide."}

        msg_id = inserer_enregistrement(
            db_name,
            "messages_prives",
            {
                "expediteur_id": expediteur_id,
                "destinataire_id": destinataire_id,
                "contenu": contenu,
                "est_lu": 0,
                "date_envoi": datetime.now(timezone.utc).isoformat(),
            },
            actor,
        )
        return {"ok": True, "id": msg_id}

    if action == "get_private_messages":
        user_id = int(payload.get("user_id", 0))
        contact_id = int(payload.get("contact_id", 0))
        mark_read = bool(payload.get("mark_read", True))

        users_map = {
            int(u.get("id") or 0): str(u.get("nom") or "Membre")
            for u in lire_et_verifier_table(db_name, "utilisateurs")
        }

        all_msgs = lire_et_verifier_table(db_name, "messages_prives")
        filtre = []
        for m in all_msgs:
            exp = int(m.get("expediteur_id") or 0)
            dest = int(m.get("destinataire_id") or 0)
            if contact_id > 0:
                match = (exp == user_id and dest == contact_id) or (exp == contact_id and dest == user_id)
            else:
                match = (exp == user_id or dest == user_id)

            if match:
                if mark_read and dest == user_id and int(m.get("est_lu") or 0) == 0 and m.get("id"):
                    _mettre_a_jour_ligne_par_id(db_name, "messages_prives", int(m["id"]), {"est_lu": 1}, actor)
                    m["est_lu"] = 1
                m["expediteur_nom"] = users_map.get(exp, f"Membre #{exp}")
                m["destinataire_nom"] = users_map.get(dest, f"Membre #{dest}")
                filtre.append(m)

        return {"ok": True, "messages": filtre}

    if action == "mark_messages_read":
        user_id = int(payload.get("user_id", 0))
        contact_id = int(payload.get("contact_id", 0))
        count = 0
        for m in lire_et_verifier_table(db_name, "messages_prives"):
            dest = int(m.get("destinataire_id") or 0)
            exp = int(m.get("expediteur_id") or 0)
            if dest == user_id and int(m.get("est_lu") or 0) == 0:
                if contact_id <= 0 or exp == contact_id:
                    if m.get("id") and _mettre_a_jour_ligne_par_id(db_name, "messages_prives", int(m["id"]), {"est_lu": 1}, actor):
                        count += 1
        return {"ok": True, "updated": count}

    if action == "count_unread_messages":
        user_id = int(payload.get("user_id", 0))
        if user_id <= 0:
            return {"ok": True, "unread": 0}
        unread = 0
        for m in lire_et_verifier_table(db_name, "messages_prives"):
            if int(m.get("destinataire_id") or 0) == user_id and int(m.get("est_lu") or 0) == 0:
                unread += 1
        return {"ok": True, "unread": unread}

    return {"ok": False, "error": f"Action inconnue : {action}"}

    # À ajouter dans executer_commande(payload) de vault_bridge.py :

    if action == "get_videos_feed":
        page = max(1, int(payload.get("page", 1)))
        limit = int(payload.get("limit", 10))
        user_id = int(payload.get("user_id", 0))

        # S'assure que les tables vidéo existent
        creer_table(db_name, "videos", ["createur_id", "titre", "description", "video_url", "is_boosted", "partages", "date_creation"], actor)
        creer_table(db_name, "video_likes", ["video_id", "user_id", "date_like"], actor)
        creer_table(db_name, "video_follows", ["createur_id", "follower_id", "date_follow"], actor)
        creer_table(db_name, "video_commentaires", ["video_id", "user_id", "texte", "date_creation"], actor)

        users_map = {
            int(u.get("id") or 0): str(u.get("nom") or "Createur")
            for u in lire_et_verifier_table(db_name, "utilisateurs")
        }
        videos = list(reversed(lire_et_verifier_table(db_name, "videos")))
        likes = lire_et_verifier_table(db_name, "video_likes")
        follows = lire_et_verifier_table(db_name, "video_follows")
        comms = lire_et_verifier_table(db_name, "video_commentaires")

        # Tri : vidéos boostées en priorité
        videos.sort(key=lambda v: int(v.get("is_boosted") or 0), reverse=True)

        start = (page - 1) * limit
        slice_v = videos[start : start + limit]

        resultat_videos = []
        for v in slice_v:
            vid = int(v.get("id") or 0)
            cid = int(v.get("createur_id") or 0)
            total_likes = sum(1 for l in likes if int(l.get("video_id") or 0) == vid)
            total_comms = sum(1 for c in comms if int(c.get("video_id") or 0) == vid)
            deja_abonne = any(
                int(f.get("createur_id") or 0) == cid and int(f.get("follower_id") or 0) == user_id
                for f in follows
            ) if user_id > 0 else False

            resultat_videos.append({
                "id": vid,
                "createur_id": cid,
                "createur": users_map.get(cid, f"Membre_{cid}"),
                "titre": v.get("titre", ""),
                "description": v.get("description", ""),
                "video_url": v.get("video_url", ""),
                "is_boosted": bool(int(v.get("is_boosted") or 0)),
                "deja_abonne": deja_abonne,
                "total_likes": total_likes,
                "total_commentaires": total_comms,
            })

        return {"ok": True, "statut": "succes", "videos": resultat_videos}

    if action == "toggle_video_like":
        video_id = int(payload.get("video_id", 0))
        user_id = int(payload.get("user_id", 0))
        if video_id <= 0 or user_id <= 0:
            return {"ok": False, "error": "Paramètres invalides."}
        creer_table(db_name, "video_likes", ["video_id", "user_id", "date_like"], actor)
        likes = lire_et_verifier_table(db_name, "video_likes")
        existant = next(
            (l for l in likes if int(l.get("video_id") or 0) == video_id and int(l.get("user_id") or 0) == user_id),
            None,
        )
        if not existant:
            inserer_enregistrement(
                db_name,
                "video_likes",
                {"video_id": video_id, "user_id": user_id, "date_like": datetime.now(timezone.utc).isoformat()},
                actor,
            )
            return {"ok": True, "liked": True}
        return {"ok": True, "liked": True}

    if action == "toggle_video_follow":
        createur_id = int(payload.get("createur_id", 0))
        follower_id = int(payload.get("follower_id", 0))
        if createur_id <= 0 or follower_id <= 0:
            return {"ok": False, "error": "Paramètres invalides."}
        creer_table(db_name, "video_follows", ["createur_id", "follower_id", "date_follow"], actor)
        follows = lire_et_verifier_table(db_name, "video_follows")
        existant = next(
            (f for f in follows if int(f.get("createur_id") or 0) == createur_id and int(f.get("follower_id") or 0) == follower_id),
            None,
        )
        if not existant:
            inserer_enregistrement(
                db_name,
                "video_follows",
                {"createur_id": createur_id, "follower_id": follower_id, "date_follow": datetime.now(timezone.utc).isoformat()},
                actor,
            )
        return {"ok": True}

    if action == "get_video_comments":
        video_id = int(payload.get("video_id", 0))
        creer_table(db_name, "video_commentaires", ["video_id", "user_id", "texte", "date_creation"], actor)
        users_map = {
            int(u.get("id") or 0): str(u.get("nom") or "Utilisateur")
            for u in lire_et_verifier_table(db_name, "utilisateurs")
        }
        comms = [
            {
                "id": c.get("id"),
                "pseudo": users_map.get(int(c.get("user_id") or 0), "Utilisateur"),
                "texte": c.get("texte", ""),
                "date_creation": c.get("date_creation", ""),
                "avatar": "logo.png",
            }
            for c in lire_et_verifier_table(db_name, "video_commentaires")
            if int(c.get("video_id") or 0) == video_id
        ]
        return {"ok": True, "commentaires": comms}

    if action == "add_video_comment":
        video_id = int(payload.get("video_id", 0))
        user_id = int(payload.get("user_id", 0))
        texte = str(payload.get("texte", "")).strip()
        if video_id <= 0 or user_id <= 0 or not texte:
            return {"ok": False, "success": False, "message": "Données invalides."}
        creer_table(db_name, "video_commentaires", ["video_id", "user_id", "texte", "date_creation"], actor)
        inserer_enregistrement(
            db_name,
            "video_commentaires",
            {
                "video_id": video_id,
                "user_id": user_id,
                "texte": texte,
                "date_creation": datetime.now(timezone.utc).isoformat(),
            },
            actor,
        )
        return {"ok": True, "success": True}


def main() -> None:
    try:
        raw_input = sys.stdin.read()
        if not raw_input.strip() and len(sys.argv) > 1:
            raw_input = sys.argv[1]
        payload = json.loads(raw_input) if raw_input.strip() else {}
        resultat = executer_commande(payload)
    except Exception as exc:
        resultat = {"ok": False, "error": str(exc)}

    sys.stdout.write(json.dumps(resultat, ensure_ascii=False))


if __name__ == "__main__":
    main()