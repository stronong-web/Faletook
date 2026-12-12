import json
import subprocess
import sys

def run_bridge(payload: dict) -> dict:
    proc = subprocess.run(
        [sys.executable, "vault_bridge.py"],
        input=json.dumps(payload, ensure_ascii=False),
        text=True,
        capture_output=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Erreur bridge ({proc.returncode}): {proc.stderr}")
    return json.loads(proc.stdout)

print("1. Initialisation du schéma Excel...")
res_init = run_bridge({"action": "init_schema", "actor": "test_runner"})
assert res_init.get("ok"), f"Échec init: {res_init}"
print("   -> OK :", res_init["message"])

print("2. Création d'un membre de test...")
res_user = run_bridge({
    "action": "insert_row",
    "table": "utilisateurs",
    "actor": "test_runner",
    "data": {
        "nom": "Test Membre",
        "email": "test.membre@awlelo.com",
        "telephone": "+22901000000",
        "role": "membre",
        "solde_fcfa": 25000,
        "parrain_id": "1",
        "code_parrain": "TEST99",
        "date_inscription": "2026-12-12T03:00:00Z",
    },
})
assert res_user.get("ok"), f"Échec insertion user: {res_user}"
test_uid = res_user["id"]
print(f"   -> OK : Membre créé avec ID = {test_uid}")

print("3. Création d'un groupe et envoi d'un message...")
res_grp = run_bridge({
    "action": "create_group",
    "nom": "Groupe Test COPRASAU",
    "description": "Test de validation",
    "user_id": test_uid,
    "actor": "test_runner",
})
assert res_grp.get("ok"), f"Échec groupe: {res_grp}"
gid = res_grp["group_id"]

res_gmsg = run_bridge({
    "action": "send_group_message",
    "group_id": gid,
    "user_id": test_uid,
    "message": "Bonjour à toute la coopérative !",
    "actor": "test_runner",
})
assert res_gmsg.get("ok"), f"Échec message groupe: {res_gmsg}"
print(f"   -> OK : Groupe #{gid} créé et message envoyé")

print("4. Test d'une demande de retrait MoMo (5 000 FCFA)...")
res_momo = run_bridge({
    "action": "request_momo_tx",
    "user_id": test_uid,
    "type_operation": "retrait",
    "montant_fcfa": 5000,
    "telephone_momo": "+22901000000",
    "actor": "test_runner",
})
assert res_momo.get("ok"), f"Échec MoMo: {res_momo}"
print(f"   -> OK : Transaction MoMo #{res_momo['id']} | Nouveau solde = {res_momo['nouveau_solde']} FCFA")

print("5. Test messagerie privée & compteur non lus...")
res_pm = run_bridge({
    "action": "send_private_message",
    "expediteur_id": 1,
    "destinataire_id": test_uid,
    "contenu": "Bienvenue sur Awlelo !",
    "actor": "test_runner",
})
assert res_pm.get("ok"), f"Échec message privé: {res_pm}"

res_unread = run_bridge({"action": "count_unread_messages", "user_id": test_uid})
assert res_unread.get("unread", 0) >= 1, f"Échec compteur non lus: {res_unread}"
print(f"   -> OK : Messages non lus détectés = {res_unread['unread']}")

print("6. Contrôle d'intégrité HMAC sur toutes les tables...")
for table in ["utilisateurs", "groupes", "groupe_messages", "transactions", "messages_prives"]:
    rows = run_bridge({"action": "read_table", "table": table}).get("rows", [])
    alterees = [r for r in rows if r.get("_integrite") != "OK"]
    assert not alterees, f"ALERTE intégrité sur {table}: {alterees}"
print("   -> OK : Toutes les signatures HMAC sont valides (OK) !")
print("\n✅ TOUS LES TESTS SONT PASSÉS AVEC SUCCÈS.")