import hashlib
import hmac
import html
import json
import os
import secrets
from datetime import datetime, timezone
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlencode, urlparse

from vault_bridge import executer_commande

APP_SECRET = os.environ.get(
    "VAULT_SECRET_KEY",
    "awlelo-coprasau-vault-secret-key-2026-change-me",
).encode("utf-8")

# Sessions en mémoire : session_id -> dict(user_id, user_nom, role, csrf_token)
SESSIONS: dict[str, dict] = {}


def h(val) -> str:
    return html.escape("" if val is None else str(val), quote=True)


def hash_password_pbkdf2(password: str) -> str:
    salt = secrets.token_hex(8)
    pwd_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), 120_000
    ).hex()
    return f"pbkdf2_sha256$120000${salt}${pwd_hash}"


def verify_password(password: str, stored: str) -> bool:
    if not stored:
        return False
    if stored.startswith("pbkdf2_sha256$"):
        parts = stored.split("$")
        if len(parts) == 4:
            _, iter_str, salt, expected_hex = parts
            calc_hex = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), bytes.fromhex(salt), int(iter_str),
            ).hex()
            return hmac.compare_digest(expected_hex, calc_hex)
    return hmac.compare_digest(stored, password)


def signer_sid(sid: str) -> str:
    sig = hmac.new(APP_SECRET, sid.encode("utf-8"), hashlib.sha256).hexdigest()[:24]
    return f"{sid}.{sig}"


def verifier_sid(cookie_val: str) -> str | None:
    if not cookie_val or "." not in cookie_val:
        return None
    sid, sig = cookie_val.rsplit(".", 1)
    attendu = hmac.new(APP_SECRET, sid.encode("utf-8"), hashlib.sha256).hexdigest()[:24]
    if hmac.compare_digest(sig, attendu) and sid in SESSIONS:
        return sid
    return None


def page_shell(title: str, body_html: str) -> str:
    return f"""<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{h(title)} - Awlelo / COPRASAU</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.0/css/all.min.css">
    <style>
        body {{ font-family: 'Segoe UI', sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 16px; }}
        .container {{ max-width: 960px; margin: 0 auto; }}
        .topbar, .card, .stat {{ background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 18px; margin-bottom: 18px; }}
        .topbar {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 10px; }}
        .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; }}
        .btn {{ display: inline-flex; align-items: center; gap: 8px; padding: 10px 16px; border-radius: 10px; text-decoration: none; font-weight: bold; color: #fff; background: #0284c7; border: none; cursor: pointer; font-size: 0.92rem; }}
        .btn-admin {{ background: #dc2626; }}
        .btn-momo {{ background: #eab308; color: #0f172a; }}
        .btn-green {{ background: #16a34a; }}
        .btn-gray {{ background: #334155; }}
        input, select, textarea {{ width: 100%; padding: 11px; border-radius: 8px; border: 1px solid #334155; background: #0f172a; color: #fff; box-sizing: border-box; margin-top: 4px; }}
        .form-row {{ display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }}
        .form-row > * {{ flex: 1; min-width: 160px; }}
        .alert {{ padding: 12px; border-radius: 8px; margin-bottom: 15px; background: rgba(239,68,68,0.2); border: 1px solid #ef4444; color: #fca5a5; }}
        .notif {{ padding: 12px; border-radius: 8px; margin-bottom: 15px; background: rgba(22,163,74,0.2); border: 1px solid #16a34a; color: #86efac; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 10px; }}
        th, td {{ padding: 10px; text-align: left; border-bottom: 1px solid #334155; font-size: 0.9rem; }}
        .badge {{ background: #ef4444; color: #fff; border-radius: 999px; padding: 2px 8px; font-size: 0.78rem; margin-left: 4px; }}
        .chat-box {{ max-height: 380px; overflow-y: auto; display: flex; flex-direction: column; gap: 10px; padding: 10px; background: #0f172a; border-radius: 10px; border: 1px solid #334155; }}
        .msg {{ max-width: 75%; padding: 10px 14px; border-radius: 12px; background: #1e293b; }}
        .msg.mine {{ align-self: flex-end; background: #0284c7; }}
        .meta {{ font-size: 0.75rem; opacity: 0.8; margin-bottom: 4px; }}
        .ok {{ color: #4ade80; font-weight: bold; }}
        .alt {{ color: #f87171; font-weight: bold; }}
    </style>
</head>
<body>
<div class="container">
{body_html}
</div>
</body>
</html>"""


class AwleloHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        print(f"[{datetime.now().strftime('%H:%M:%S')}] {self.address_string()} - {format % args}")

    def _get_session(self) -> tuple[str, dict, bool]:
        raw_cookie = self.headers.get("Cookie", "")
        c = cookies.SimpleCookie()
        c.load(raw_cookie)
        sid = None
        if "awlelo_sid" in c:
            sid = verifier_sid(c["awlelo_sid"].value)
        if sid:
            return sid, SESSIONS[sid], False
        new_sid = secrets.token_hex(16)
        SESSIONS[new_sid] = {"csrf_token": secrets.token_hex(24)}
        return new_sid, SESSIONS[new_sid], True

    def _send_html(self, html_content: str, sid: str, set_cookie: bool, status: int = 200):
        data = html_content.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("X-Content-Type-Options", "nosniff")
        if set_cookie:
            self.send_header(
                "Set-Cookie",
                f"awlelo_sid={signer_sid(sid)}; Path=/; HttpOnly; SameSite=Lax",
            )
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, obj: dict, status: int = 200):
        data = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _redirect(self, location: str, sid: str, set_cookie: bool = False):
        self.send_response(302)
        self.send_header("Location", location)
        if set_cookie:
            self.send_header(
                "Set-Cookie",
                f"awlelo_sid={signer_sid(sid)}; Path=/; HttpOnly; SameSite=Lax",
            )
        self.end_headers()

    def _read_post(self) -> dict[str, str]:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        parsed = parse_qs(raw, keep_blank_values=True)
        return {k: v[0] if v else "" for k, v in parsed.items()}

    def _check_csrf(self, sess: dict, form: dict) -> bool:
        expected = sess.get("csrf_token", "")
        provided = form.get("csrf_token", "")
        return bool(expected) and hmac.compare_digest(expected, provided)

    def do_GET(self):
        sid, sess, is_new = self._get_session()
        parsed = urlparse(self.path)
        path = parsed.path
        qs = {k: v[0] for k, v in parse_qs(parsed.query).items()}

        # Initialise automatiquement le classeur Excel au premier accès
        executer_commande({"action": "init_schema", "actor": "web_app"})

        if path == "/deconnexion":
            SESSIONS.pop(sid, None)
            self._redirect("/inscription", sid, set_cookie=False)
            return

        if path in ("/", "/inscription"):
            if sess.get("user_id"):
                dest = "/admin_falepay" if sess.get("role") == "admin" else "/dashboard"
                self._redirect(dest, sid, is_new)
                return
            self._render_inscription(sid, sess, is_new, ref=qs.get("ref", ""))
            return

        if not sess.get("user_id"):
            if path == "/api/unread":
                self._send_json({"ok": False, "unread": 0}, 401)
            else:
                self._redirect("/inscription", sid, is_new)
            return

        uid = int(sess["user_id"])
        role = str(sess.get("role", "membre"))

        if path == "/api/unread":
            res = executer_commande({"action": "count_unread_messages", "user_id": uid})
            self._send_json({"ok": bool(res.get("ok")), "unread": int(res.get("unread", 0))})
            return

        if path == "/dashboard":
            self._render_dashboard(sid, sess, is_new)
            return

        if path == "/momo":
            self._render_momo(sid, sess, is_new, msg_ok=qs.get("ok", ""), msg_err=qs.get("err", ""))
            return

        if path == "/groupes":
            self._render_groupes(sid, sess, is_new, msg_ok=qs.get("ok", ""), msg_err=qs.get("err", ""))
            return

        if path == "/chat_groupe":
            gid = int(qs.get("id", "0") or 0)
            self._render_chat_groupe(sid, sess, is_new, gid, msg_err=qs.get("err", ""))
            return

        if path == "/messagerie":
            cid = int(qs.get("contact_id", "0") or 0)
            self._render_messagerie(sid, sess, is_new, cid, msg_err=qs.get("err", ""))
            return

        if path == "/admin_falepay":
            if role != "admin":
                self._redirect("/dashboard", sid, is_new)
                return
            self._render_admin(sid, sess, is_new, msg_ok=qs.get("ok", ""), msg_err=qs.get("err", ""))
            return

        self._send_html(page_shell("404", "<div class='card'>Page introuvable. <a href='/dashboard'>Retour</a></div>"), sid, is_new, 404)

    def do_POST(self):
        sid, sess, is_new = self._get_session()
        parsed = urlparse(self.path)
        path = parsed.path
        form = self._read_post()

        if not self._check_csrf(sess, form):
            self._send_html(page_shell("Erreur CSRF", "<div class='alert'>Jeton de sécurité CSRF invalide.</div>"), sid, is_new, 403)
            return

        if path in ("/", "/inscription"):
            action = form.get("action", "")
            if action == "login":
                email = form.get("email", "").strip()
                password = form.get("password", "")
                users = executer_commande({"action": "read_table", "table": "utilisateurs"}).get("rows", [])
                user = next((u for u in users if str(u.get("email", "")).strip().lower() == email.lower()), None)
                valide = False
                if user:
                    valide = verify_password(password, str(user.get("password", "")))
                    if not valide and email.lower() == "admin@faletook.com" and password == "AdminCoprasau@2026!":
                        valide = True
                if user and valide:
                    sess["user_id"] = int(user["id"])
                    sess["user_nom"] = str(user.get("nom", "Membre"))
                    sess["role"] = str(user.get("role", "membre"))
                    dest = "/admin_falepay" if sess["role"] == "admin" else "/dashboard"
                    self._redirect(dest, sid, is_new)
                    return
                self._render_inscription(sid, sess, is_new, erreur="Identifiants incorrects.")
                return

            if action == "register":
                nom = form.get("nom", "").strip()
                email = form.get("email", "").strip()
                telephone = form.get("telephone", "").strip()
                password = form.get("password", "")
                ref_in = form.get("parrain_id", "").strip()

                if not nom or not email or not password:
                    self._render_inscription(sid, sess, is_new, erreur="Veuillez remplir tous les champs obligatoires.")
                    return

                users = executer_commande({"action": "read_table", "table": "utilisateurs"}).get("rows", [])
                if any(str(u.get("email", "")).strip().lower() == email.lower() for u in users):
                    self._render_inscription(sid, sess, is_new, erreur="Cet email est déjà enregistré.")
                    return

                parrain_id = ""
                if ref_in:
                    for cand in users:
                        if str(cand.get("id", "")) == ref_in or str(cand.get("code_parrain", "")).upper() == ref_in.upper():
                            parrain_id = str(cand["id"])
                            break

                ins = executer_commande({
                    "action": "insert_row",
                    "table": "utilisateurs",
                    "actor": nom,
                    "data": {
                        "nom": nom,
                        "email": email,
                        "telephone": telephone,
                        "password": hash_password_pbkdf2(password),
                        "role": "membre",
                        "solde_fcfa": 0,
                        "parrain_id": parrain_id,
                        "code_parrain": "AWL" + secrets.token_hex(3).upper(),
                        "date_inscription": datetime.now(timezone.utc).isoformat(),
                    },
                })
                if ins.get("ok"):
                    sess["user_id"] = int(ins["id"])
                    sess["user_nom"] = nom
                    sess["role"] = "membre"
                    self._redirect("/dashboard", sid, is_new)
                else:
                    self._render_inscription(sid, sess, is_new, erreur=str(ins.get("error", "Erreur d'inscription.")))
                return

        if not sess.get("user_id"):
            self._redirect("/inscription", sid, is_new)
            return

        uid = int(sess["user_id"])
        actor = str(sess.get("user_nom", "membre"))
        role = str(sess.get("role", "membre"))

        if path == "/momo":
            action = form.get("action", "")
            if action == "momo_request":
                res = executer_commande({
                    "action": "request_momo_tx",
                    "user_id": uid,
                    "type_operation": form.get("type_operation", "retrait"),
                    "montant_fcfa": float(form.get("montant_fcfa", "0") or 0),
                    "telephone_momo": form.get("telephone_momo", ""),
                    "actor": actor,
                })
                if res.get("ok"):
                    self._redirect("/momo?" + urlencode({"ok": f"Opération #{res['id']} enregistrée."}), sid, is_new)
                else:
                    self._redirect("/momo?" + urlencode({"err": str(res.get("error", "Erreur MoMo"))}), sid, is_new)
                return
            if action == "momo_moderate" and role in ("admin", "agent_momo"):
                res = executer_commande({
                    "action": "update_momo_tx",
                    "tx_id": int(form.get("tx_id", "0") or 0),
                    "statut": form.get("statut", ""),
                    "actor": actor,
                })
                if res.get("ok"):
                    self._redirect("/momo?" + urlencode({"ok": "Statut mis à jour."}), sid, is_new)
                else:
                    self._redirect("/momo?" + urlencode({"err": str(res.get("error", "Erreur"))}), sid, is_new)
                return

        if path == "/groupes":
            action = form.get("action", "")
            if action == "create_group":
                res = executer_commande({
                    "action": "create_group",
                    "nom": form.get("nom", ""),
                    "description": form.get("description", ""),
                    "user_id": uid,
                    "actor": actor,
                })
                if res.get("ok"):
                    self._redirect(f"/chat_groupe?id={res['group_id']}", sid, is_new)
                else:
                    self._redirect("/groupes?" + urlencode({"err": str(res.get("error", "Erreur"))}), sid, is_new)
                return
            if action == "join_group":
                gid = int(form.get("group_id", "0") or 0)
                executer_commande({"action": "join_group", "group_id": gid, "user_id": uid, "actor": actor})
                self._redirect(f"/chat_groupe?id={gid}", sid, is_new)
                return

        if path == "/chat_groupe":
            gid = int(form.get("group_id", "0") or 0)
            action = form.get("action", "send_msg")
            if action == "contribuer":
                res = executer_commande({
                    "action": "contribute_group",
                    "group_id": gid,
                    "user_id": uid,
                    "montant_fcfa": float(form.get("montant_fcfa", "0") or 0),
                    "deduire_solde": True,
                    "actor": actor,
                })
                if res.get("ok"):
                    self._redirect(f"/chat_groupe?id={gid}", sid, is_new)
                else:
                    self._redirect(f"/chat_groupe?id={gid}&" + urlencode({"err": str(res.get("error", "Erreur"))}), sid, is_new)
                return
            res = executer_commande({
                "action": "send_group_message",
                "group_id": gid,
                "user_id": uid,
                "message": form.get("message", ""),
                "actor": actor,
            })
            if res.get("ok"):
                self._redirect(f"/chat_groupe?id={gid}", sid, is_new)
            else:
                self._redirect(f"/chat_groupe?id={gid}&" + urlencode({"err": str(res.get("error", "Erreur"))}), sid, is_new)
            return

        if path == "/messagerie":
            dest_id = int(form.get("destinataire_id", "0") or 0)
            res = executer_commande({
                "action": "send_private_message",
                "expediteur_id": uid,
                "destinataire_id": dest_id,
                "contenu": form.get("contenu", ""),
                "actor": actor,
            })
            if res.get("ok"):
                self._redirect(f"/messagerie?contact_id={dest_id}", sid, is_new)
            else:
                self._redirect(f"/messagerie?contact_id={dest_id}&" + urlencode({"err": str(res.get("error", "Erreur"))}), sid, is_new)
            return

        if path == "/admin_falepay" and role == "admin":
            res = executer_commande({
                "action": "insert_row",
                "table": "transactions",
                "actor": actor,
                "data": {
                    "user_id": int(form.get("user_id", "1") or 1),
                    "type_operation": form.get("type_operation", "depot"),
                    "montant_fcfa": float(form.get("montant_fcfa", "0") or 0),
                    "telephone_momo": form.get("telephone_momo", ""),
                    "statut": "valide",
                    "date_creation": datetime.now(timezone.utc).isoformat(),
                },
            })
            if res.get("ok"):
                self._redirect("/admin_falepay?" + urlencode({"ok": f"Transaction #{res['id']} enregistrée."}), sid, is_new)
            else:
                self._redirect("/admin_falepay?" + urlencode({"err": str(res.get("error", "Erreur"))}), sid, is_new)
            return

        self._redirect("/dashboard", sid, is_new)

    def _render_inscription(self, sid: str, sess: dict, is_new: bool, erreur: str = "", ref: str = ""):
        csrf = h(sess["csrf_token"])
        err_box = f"<div class='alert'>{h(erreur)}</div>" if erreur else ""
        body = f"""
        <div style="max-width:440px; margin:30px auto;">
            <div class="card">
                <h2 style="margin-top:0; color:#38bdf8; text-align:center;">Awlelo • COPRASAU</h2>
                <p style="text-align:center; color:#94a3b8; font-size:0.88rem;">Serveur Python & Coffre Excel Sécurisé</p>
                {err_box}
                <h3>Connexion</h3>
                <form method="POST" action="/inscription">
                    <input type="hidden" name="csrf_token" value="{csrf}">
                    <input type="hidden" name="action" value="login">
                    <label>Email</label>
                    <input type="email" name="email" required placeholder="admin@faletook.com">
                    <label style="display:block; margin-top:10px;">Mot de passe</label>
                    <input type="password" name="password" required placeholder="••••••••">
                    <button type="submit" class="btn" style="width:100%; justify-content:center; margin-top:14px;">Se connecter</button>
                </form>
                <hr style="border-color:#334155; margin:22px 0;">
                <h3>Créer un compte membre</h3>
                <form method="POST" action="/inscription">
                    <input type="hidden" name="csrf_token" value="{csrf}">
                    <input type="hidden" name="action" value="register">
                    <label>Nom complet</label>
                    <input type="text" name="nom" required placeholder="Votre nom">
                    <label style="display:block; margin-top:8px;">Email</label>
                    <input type="email" name="email" required placeholder="membre@email.com">
                    <label style="display:block; margin-top:8px;">Téléphone MoMo</label>
                    <input type="text" name="telephone" placeholder="+229...">
                    <label style="display:block; margin-top:8px;">Mot de passe</label>
                    <input type="password" name="password" required placeholder="••••••••">
                    <label style="display:block; margin-top:8px;">Code / ID Parrain (optionnel)</label>
                    <input type="text" name="parrain_id" value="{h(ref)}" placeholder="ADMIN01">
                    <button type="submit" class="btn btn-green" style="width:100%; justify-content:center; margin-top:14px;">S'inscrire</button>
                </form>
            </div>
        </div>"""
        self._send_html(page_shell("Connexion & Inscription", body), sid, is_new)

    def _render_dashboard(self, sid: str, sess: dict, is_new: bool):
        uid = int(sess["user_id"])
        users = executer_commande({"action": "read_table", "table": "utilisateurs"}).get("rows", [])
        user = next((u for u in users if int(u.get("id") or 0) == uid), None)
        if not user:
            SESSIONS.pop(sid, None)
            self._redirect("/inscription", sid, False)
            return

        role = str(user.get("role", "membre"))
        sess["role"] = role
        solde = float(user.get("solde_fcfa") or 0)
        filleuls = sum(1 for u in users if str(u.get("parrain_id", "")) == str(uid))
        code_ref = str(user.get("code_parrain") or uid)
        host = self.headers.get("Host", "localhost:8000")
        lien_ref = f"http://{host}/inscription?ref={code_ref}"
        admin_btn = '<a href="/admin_falepay" class="btn btn-admin"><i class="fas fa-shield-alt"></i> Admin FalePay</a>' if role == "admin" else ""

        body = f"""
        <div class="topbar">
            <div>
                <strong>Bonjour, {h(user.get('nom'))}</strong>
                <div style="font-size:0.82rem; color:#94a3b8;">Rôle : {h(role.upper())}</div>
            </div>
            <a href="/deconnexion" class="btn btn-admin"><i class="fas fa-sign-out-alt"></i> Déconnexion</a>
        </div>

        <div class="card">
            <h3 style="margin-top:0;"><i class="fas fa-compass"></i> Services</h3>
            <div style="display:flex; flex-wrap:wrap; gap:10px;">
                {admin_btn}
                <a href="/momo" class="btn btn-momo"><i class="fas fa-wallet"></i> Portefeuille MoMo</a>
                <a href="/groupes" class="btn"><i class="fas fa-users"></i> Groupes & Cagnotte</a>
                <a href="/messagerie" class="btn"><i class="fas fa-envelope"></i> Messagerie <span id="unread-badge" class="badge" style="display:none;">0</span></a>
            </div>
        </div>

        <div class="grid">
            <div class="stat">
                <div style="color:#94a3b8;">Solde disponible</div>
                <div style="font-size:1.6rem; font-weight:bold; color:#38bdf8; margin-top:6px;">{solde:,.0f} FCFA</div>
            </div>
            <div class="stat">
                <div style="color:#94a3b8;">Filleuls directs</div>
                <div style="font-size:1.6rem; font-weight:bold; color:#38bdf8; margin-top:6px;">{filleuls}</div>
            </div>
        </div>

        <div class="card">
            <h3 style="margin-top:0;"><i class="fas fa-share-alt"></i> Lien de parrainage</h3>
            <input type="text" value="{h(lien_ref)}" readonly onclick="this.select();">
        </div>

        <script>
        function checkUnread() {{
            fetch('/api/unread')
                .then(r => r.json())
                .then(d => {{
                    const b = document.getElementById('unread-badge');
                    if (!b) return;
                    if (d.ok && d.unread > 0) {{
                        b.textContent = d.unread;
                        b.style.display = 'inline-block';
                    }} else {{
                        b.style.display = 'none';
                    }}
                }}).catch(() => {{}});
        }}
        checkUnread();
        setInterval(checkUnread, 8000);
        </script>"""
        self._send_html(page_shell("Tableau de bord", body), sid, is_new)

    def _render_momo(self, sid: str, sess: dict, is_new: bool, msg_ok: str = "", msg_err: str = ""):
        uid = int(sess["user_id"])
        role = str(sess.get("role", "membre"))
        can_mod = role in ("admin", "agent_momo")
        users = executer_commande({"action": "read_table", "table": "utilisateurs"}).get("rows", [])
        user = next((u for u in users if int(u.get("id") or 0) == uid), {})
        solde = float(user.get("solde_fcfa") or 0)
        txs = executer_commande({"action": "read_table", "table": "transactions"}).get("rows", [])
        visible_txs = [t for t in reversed(txs) if can_mod or int(t.get("user_id") or 0) == uid]
        csrf = h(sess["csrf_token"])

        rows_html = ""
        for t in visible_txs:
            mod_cell = ""
            if can_mod:
                mod_cell = f"""<td>
                    <form method="POST" action="/momo" style="display:flex; gap:6px;">
                        <input type="hidden" name="csrf_token" value="{csrf}">
                        <input type="hidden" name="action" value="momo_moderate">
                        <input type="hidden" name="tx_id" value="{int(t.get('id') or 0)}">
                        <button type="submit" name="statut" value="valide" class="btn btn-green" style="padding:5px 10px;">Valider</button>
                        <button type="submit" name="statut" value="rejete" class="btn btn-admin" style="padding:5px 10px;">Rejeter</button>
                    </form>
                </td>"""
            rows_html += f"""<tr>
                <td>#{h(t.get('id'))}</td>
                <td>{h(t.get('type_operation'))}</td>
                <td><strong>{float(t.get('montant_fcfa') or 0):,.0f} F</strong></td>
                <td>{h(t.get('telephone_momo'))}</td>
                <td>{h(t.get('statut'))}</td>
                {mod_cell}
            </tr>"""

        notif_html = f"<div class='notif'>{h(msg_ok)}</div>" if msg_ok else ""
        err_html = f"<div class='alert'>{h(msg_err)}</div>" if msg_err else ""
        th_mod = "<th>Action</th>" if can_mod else ""

        body = f"""
        <div class="topbar">
            <h2 style="margin:0; color:#facc15;"><i class="fas fa-wallet"></i> Mobile Money (MoMo)</h2>
            <a href="/dashboard" class="btn btn-gray">Dashboard</a>
        </div>
        {notif_html}{err_html}
        <div class="card">
            <div>Solde actuel : <strong style="color:#38bdf8; font-size:1.3rem;">{solde:,.0f} FCFA</strong></div>
            <form method="POST" action="/momo" class="form-row" style="margin-top:14px;">
                <input type="hidden" name="csrf_token" value="{csrf}">
                <input type="hidden" name="action" value="momo_request">
                <select name="type_operation">
                    <option value="retrait">Retrait MoMo</option>
                    <option value="depot">Dépôt MoMo</option>
                </select>
                <input type="number" name="montant_fcfa" min="100" step="any" required placeholder="Montant FCFA">
                <input type="text" name="telephone_momo" value="{h(user.get('telephone', ''))}" required placeholder="Numéro MoMo">
                <button type="submit" class="btn btn-momo">Envoyer la demande</button>
            </form>
        </div>
        <div class="card">
            <h3 style="margin-top:0;">Historique des opérations</h3>
            <table>
                <thead><tr><th>ID</th><th>Type</th><th>Montant</th><th>Téléphone</th><th>Statut</th>{th_mod}</tr></thead>
                <tbody>{rows_html or '<tr><td colspan="6">Aucune opération.</td></tr>'}</tbody>
            </table>
        </div>"""
        self._send_html(page_shell("Mobile Money", body), sid, is_new)

    def _render_groupes(self, sid: str, sess: dict, is_new: bool, msg_ok: str = "", msg_err: str = ""):
        uid = int(sess["user_id"])
        csrf = h(sess["csrf_token"])
        groupes = executer_commande({"action": "read_table", "table": "groupes"}).get("rows", [])
        membres = executer_commande({"action": "read_table", "table": "groupe_membres"}).get("rows", [])
        mes_gids = {int(m.get("groupe_id") or 0) for m in membres if int(m.get("user_id") or 0) == uid}

        list_html = ""
        for g in groupes:
            gid = int(g.get("id") or 0)
            if gid in mes_gids or sess.get("role") == "admin":
                action_btn = f'<a href="/chat_groupe?id={gid}" class="btn">Ouvrir le chat</a>'
            else:
                action_btn = f"""<form method="POST" action="/groupes" style="margin:0;">
                    <input type="hidden" name="csrf_token" value="{csrf}">
                    <input type="hidden" name="action" value="join_group">
                    <input type="hidden" name="group_id" value="{gid}">
                    <button type="submit" class="btn btn-green">Rejoindre</button>
                </form>"""
            list_html += f"""<div class="card" style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px;">
                <div>
                    <strong>{h(g.get('nom'))}</strong>
                    <div style="color:#94a3b8; font-size:0.88rem;">{h(g.get('description'))}</div>
                    <div style="color:#4ade80; font-size:0.85rem; margin-top:4px;">Cagnotte : {float(g.get('cagnotte_fcfa') or 0):,.0f} FCFA</div>
                </div>
                {action_btn}
            </div>"""

        body = f"""
        <div class="topbar">
            <h2 style="margin:0;"><i class="fas fa-users"></i> Groupes & Cagnottes</h2>
            <a href="/dashboard" class="btn btn-gray">Dashboard</a>
        </div>
        <div class="card">
            <h3 style="margin-top:0;">Créer un nouveau groupe</h3>
            <form method="POST" action="/groupes" class="form-row">
                <input type="hidden" name="csrf_token" value="{csrf}">
                <input type="hidden" name="action" value="create_group">
                <input type="text" name="nom" required placeholder="Nom du groupe">
                <input type="text" name="description" placeholder="Description">
                <button type="submit" class="btn">Créer</button>
            </form>
        </div>
        {list_html}"""
        self._send_html(page_shell("Groupes", body), sid, is_new)

    def _render_chat_groupe(self, sid: str, sess: dict, is_new: bool, gid: int, msg_err: str = ""):
        uid = int(sess["user_id"])
        role = str(sess.get("role", "membre"))
        data = executer_commande({"action": "get_group_data", "group_id": gid, "user_id": uid, "role": role})
        if not data.get("ok"):
            self._redirect("/groupes", sid, is_new)
            return

        groupe = data["groupe"]
        cagnotte = float(data.get("cagnotte_fcfa") or 0)
        messages = data.get("messages", [])
        csrf = h(sess["csrf_token"])
        err_html = f"<div class='alert'>{h(msg_err)}</div>" if msg_err else ""

        msgs_html = ""
        for m in messages:
            mine = "mine" if int(m.get("user_id") or 0) == uid else ""
            msgs_html += f"""<div class="msg {mine}">
                <div class="meta">{h(m.get('auteur_nom'))} • {h(m.get('date_envoi'))}</div>
                <div>{h(m.get('message'))}</div>
            </div>"""

        body = f"""
        <div class="topbar">
            <div>
                <a href="/groupes" style="color:#94a3b8; text-decoration:none; margin-right:10px;"><i class="fas fa-arrow-left"></i></a>
                <strong>{h(groupe.get('nom'))}</strong>
            </div>
            <span style="background:#16a34a; padding:6px 12px; border-radius:999px; font-weight:bold;">
                <i class="fas fa-coins"></i> Cagnotte : {cagnotte:,.0f} F
            </span>
        </div>
        {err_html}
        <div class="card">
            <div class="chat-box" id="chatBox">{msgs_html or '<p style="color:#94a3b8; text-align:center;">Aucun message.</p>'}</div>
            <form method="POST" action="/chat_groupe" style="display:flex; gap:10px; margin-top:12px;">
                <input type="hidden" name="csrf_token" value="{csrf}">
                <input type="hidden" name="action" value="send_msg">
                <input type="hidden" name="group_id" value="{gid}">
                <input type="text" name="message" required placeholder="Écrire un message dans le groupe..." autocomplete="off">
                <button type="submit" class="btn"><i class="fas fa-paper-plane"></i></button>
            </form>
        </div>
        <div class="card">
            <h4 style="margin-top:0;">Contribuer à la cagnotte depuis votre solde</h4>
            <form method="POST" action="/chat_groupe" style="display:flex; gap:10px;">
                <input type="hidden" name="csrf_token" value="{csrf}">
                <input type="hidden" name="action" value="contribuer">
                <input type="hidden" name="group_id" value="{gid}">
                <input type="number" name="montant_fcfa" min="100" step="any" required placeholder="Montant en FCFA">
                <button type="submit" class="btn btn-green">Contribuer</button>
            </form>
        </div>
        <script>const b=document.getElementById('chatBox'); if(b) b.scrollTop=b.scrollHeight;</script>"""
        self._send_html(page_shell(str(groupe.get("nom", "Chat")), body), sid, is_new)

    def _render_messagerie(self, sid: str, sess: dict, is_new: bool, contact_id: int, msg_err: str = ""):
        uid = int(sess["user_id"])
        users = executer_commande({"action": "read_table", "table": "utilisateurs"}).get("rows", [])
        contacts = [u for u in users if int(u.get("id") or 0) not in (0, uid)]
        if contact_id <= 0 and contacts:
            contact_id = int(contacts[0]["id"])

        conv = executer_commande({
            "action": "get_private_messages",
            "user_id": uid,
            "contact_id": contact_id,
            "mark_read": True,
        })
        messages = conv.get("messages", []) if conv.get("ok") else []
        csrf = h(sess["csrf_token"])
        err_html = f"<div class='alert'>{h(msg_err)}</div>" if msg_err else ""

        opts_html = ""
        for c in contacts:
            cid = int(c.get("id") or 0)
            sel = "selected" if cid == contact_id else ""
            opts_html += f'<option value="{cid}" {sel}>{h(c.get("nom"))} (#{cid})</option>'

        msgs_html = ""
        for m in messages:
            mine = "mine" if int(m.get("expediteur_id") or 0) == uid else ""
            msgs_html += f"""<div class="msg {mine}">
                <div class="meta">{h(m.get('expediteur_nom'))} • {h(m.get('date_envoi'))}</div>
                <div>{h(m.get('contenu'))}</div>
            </div>"""

        body = f"""
        <div class="topbar">
            <h2 style="margin:0;"><i class="fas fa-envelope"></i> Messagerie Privée</h2>
            <a href="/dashboard" class="btn btn-gray">Dashboard</a>
        </div>
        {err_html}
        <div class="card">
            <form method="GET" action="/messagerie" style="display:flex; gap:10px; align-items:center;">
                <label style="white-space:nowrap;">Contact :</label>
                <select name="contact_id" onchange="this.form.submit()">{opts_html}</select>
            </form>
        </div>
        <div class="card">
            <div class="chat-box" id="pmBox">{msgs_html or '<p style="color:#94a3b8; text-align:center;">Aucun message privé.</p>'}</div>
            <form method="POST" action="/messagerie" style="display:flex; gap:10px; margin-top:12px;">
                <input type="hidden" name="csrf_token" value="{csrf}">
                <input type="hidden" name="destinataire_id" value="{contact_id}">
                <input type="text" name="contenu" required placeholder="Écrire un message privé..." autocomplete="off">
                <button type="submit" class="btn"><i class="fas fa-paper-plane"></i> Envoyer</button>
            </form>
        </div>
        <script>const p=document.getElementById('pmBox'); if(p) p.scrollTop=p.scrollHeight;</script>"""
        self._send_html(page_shell("Messagerie Privée", body), sid, is_new)

    def _render_admin(self, sid: str, sess: dict, is_new: bool, msg_ok: str = "", msg_err: str = ""):
        users = executer_commande({"action": "read_table", "table": "utilisateurs"}).get("rows", [])
        txs = executer_commande({"action": "read_table", "table": "transactions"}).get("rows", [])
        logs = executer_commande({"action": "read_table", "table": "_audit_log"}).get("rows", [])[-15:]
        csrf = h(sess["csrf_token"])

        total_soldes = sum(float(u.get("solde_fcfa") or 0) for u in users)
        users_rows = ""
        for u in users:
            integ = str(u.get("_integrite", "OK"))
            cls = "ok" if integ == "OK" else "alt"
            users_rows += f"""<tr>
                <td>{h(u.get('id'))}</td>
                <td>{h(u.get('nom'))}</td>
                <td>{h(u.get('email'))}</td>
                <td>{h(u.get('role'))}</td>
                <td>{float(u.get('solde_fcfa') or 0):,.0f} F</td>
                <td class="{cls}">{h(integ)}</td>
            </tr>"""

        logs_rows = "".join(
            f"<tr><td>{h(l.get('timestamp_utc'))}</td><td>{h(l.get('utilisateur'))}</td><td>{h(l.get('action'))}</td><td>{h(l.get('detail'))}</td></tr>"
            for l in reversed(logs)
        )

        notif_html = f"<div class='notif'>{h(msg_ok)}</div>" if msg_ok else ""
        err_html = f"<div class='alert'>{h(msg_err)}</div>" if msg_err else ""

        body = f"""
        <div class="topbar">
            <div>
                <h2 style="margin:0; color:#f87171;"><i class="fas fa-shield-alt"></i> Administration FalePay</h2>
                <small style="color:#94a3b8;">Coffre : bases_excel/awlelo_coffre.xlsx</small>
            </div>
            <div style="display:flex; gap:10px;">
                <a href="/dashboard" class="btn btn-gray">Dashboard</a>
                <a href="/deconnexion" class="btn btn-admin">Déconnexion</a>
            </div>
        </div>
        {notif_html}{err_html}
        <div class="grid">
            <div class="stat"><div style="color:#94a3b8;">Utilisateurs</div><div style="font-size:1.5rem; font-weight:bold; color:#38bdf8;">{len(users)}</div></div>
            <div class="stat"><div style="color:#94a3b8;">Total soldes</div><div style="font-size:1.5rem; font-weight:bold; color:#38bdf8;">{total_soldes:,.0f} FCFA</div></div>
            <div class="stat"><div style="color:#94a3b8;">Transactions</div><div style="font-size:1.5rem; font-weight:bold; color:#38bdf8;">{len(txs)}</div></div>
        </div>
        <div class="card">
            <h3 style="margin-top:0;">Ajouter une transaction / créditer un membre</h3>
            <form method="POST" action="/admin_falepay" class="form-row">
                <input type="hidden" name="csrf_token" value="{csrf}">
                <input type="number" name="user_id" value="1" min="1" required placeholder="ID utilisateur">
                <select name="type_operation">
                    <option value="depot">Dépôt</option>
                    <option value="retrait">Retrait</option>
                    <option value="commission">Commission</option>
                </select>
                <input type="number" name="montant_fcfa" step="any" required placeholder="Montant FCFA">
                <input type="text" name="telephone_momo" placeholder="Téléphone MoMo">
                <button type="submit" class="btn">Enregistrer</button>
            </form>
        </div>
        <div class="card">
            <h3 style="margin-top:0;">Utilisateurs & Intégrité HMAC</h3>
            <table>
                <thead><tr><th>ID</th><th>Nom</th><th>Email</th><th>Rôle</th><th>Solde</th><th>Intégrité</th></tr></thead>
                <tbody>{users_rows}</tbody>
            </table>
        </div>
        <div class="card">
            <h3 style="margin-top:0;">Journal d'audit (_audit_log)</h3>
            <table>
                <thead><tr><th>Date UTC</th><th>Acteur</th><th>Action</th><th>Détail</th></tr></thead>
                <tbody>{logs_rows}</tbody>
            </table>
        </div>"""
        self._send_html(page_shell("Admin FalePay", body), sid, is_new)


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8000"))
    server = ThreadingHTTPServer(("0.0.0.0", port), AwleloHandler)
    print(f"🚀 Serveur Awlelo / COPRASAU démarré sur http://localhost:{port}")
    print("   Compte admin : admin@faletook.com | Mot de passe : AdminCoprasau@2026!")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nArrêt du serveur.")