from __future__ import annotations

from datetime import datetime, timezone
from http import cookies
from http.server import BaseHTTPRequestHandler
import html
import json
import os
import secrets
from urllib.parse import parse_qs, urlparse

from vault_bridge import executer_commande

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SESSION_COOKIE_NAME = "AWLELO_SID"
VAPID_PUBLIC_JS = "BHq_hHZVCZYXbs7fDtVuxPbmRJfKHH0uCm9QA75TqJDDAPrZM7vRNS6ty10ShCF92X3euxjtfQcbuK2FCsWEg_A"

# Stockage mémoire léger par processus (complété par le coffre Excel côté vault_bridge)
SESSIONS: dict[str, dict] = {}


def h(value: object) -> str:
    return html.escape(str(value or ""), quote=True)


class AwleloHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args) -> None:
        return

    # ------------------------------------------------------------------
    # Sessions & cookies
    # ------------------------------------------------------------------
    def _get_or_create_session(self) -> tuple[str, dict, bool]:
        raw_cookie = self.headers.get("Cookie", "")
        jar = cookies.SimpleCookie()
        try:
            jar.load(raw_cookie)
        except Exception:
            pass

        sid = ""
        if SESSION_COOKIE_NAME in jar:
            sid = jar[SESSION_COOKIE_NAME].value.strip()

        is_new = False
        if not sid or sid not in SESSIONS:
            sid = secrets.token_urlsafe(24)
            SESSIONS[sid] = {
                "csrf_token": secrets.token_hex(32),
                "user_id": None,
                "user_nom": "",
                "user_email": "",
                "user_role": "",
            }
            is_new = True

        sess = SESSIONS[sid]
        if not sess.get("csrf_token"):
            sess["csrf_token"] = secrets.token_hex(32)
        return sid, sess, is_new

    def _build_set_cookie(self, sid: str) -> str:
        secure_flag = "; Secure" if os.environ.get("AWLELO_FORCE_SECURE") == "1" else ""
        return (
            f"{SESSION_COOKIE_NAME}={sid}; Path=/; HttpOnly; SameSite=Lax{secure_flag}"
        )

    def _send_html(self, body_html: str, sid: str, is_new: bool, status: int = 200) -> None:
        data = body_html.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        if is_new:
            self.send_header("Set-Cookie", self._build_set_cookie(sid))
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, payload: dict, status: int = 200, sid: str = "", is_new: bool = False) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        if is_new and sid:
            self.send_header("Set-Cookie", self._build_set_cookie(sid))
        self.end_headers()
        self.wfile.write(data)

    def _redirect(self, location: str, sid: str = "", is_new: bool = False) -> None:
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        if is_new and sid:
            self.send_header("Set-Cookie", self._build_set_cookie(sid))
        self.end_headers()

    def _read_body(self) -> bytes:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return b""
        return self.rfile.read(length)

    def _parse_post_form(self, raw_body: bytes) -> dict[str, str]:
        ctype = (self.headers.get("Content-Type") or "").lower()
        text = raw_body.decode("utf-8", errors="replace")
        if "application/json" in ctype:
            try:
                obj = json.loads(text)
                if isinstance(obj, dict):
                    return {str(k): "" if v is None else str(v) for k, v in obj.items()}
            except Exception:
                return {}
        parsed = parse_qs(text, keep_blank_values=True)
        return {k: v[0] if v else "" for k, v in parsed.items()}

    # ------------------------------------------------------------------
    # Fichiers statiques sécurisés
    # ------------------------------------------------------------------
    def _serve_static_if_exists(self, path: str) -> bool:
        allowed_ext = (
            ".png", ".jpg", ".jpeg", ".webp", ".svg", ".ico",
            ".js", ".css", ".webmanifest", ".json", ".mp4", ".webm",
        )
        if not path.endswith(allowed_ext):
            return False

        rel = path.lstrip("/")
        candidate = os.path.realpath(os.path.join(BASE_DIR, rel))
        base_real = os.path.realpath(BASE_DIR)
        if not candidate.startswith(base_real + os.sep) or not os.path.isfile(candidate):
            return False

        mime_map = {
            ".png": "image/png",
            ".jpg": "image/jpeg",
            ".jpeg": "image/jpeg",
            ".webp": "image/webp",
            ".svg": "image/svg+xml",
            ".ico": "image/x-icon",
            ".js": "application/javascript; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".webmanifest": "application/manifest+json; charset=utf-8",
            ".json": "application/json; charset=utf-8",
            ".mp4": "video/mp4",
            ".webm": "video/webm",
        }
        ext = os.path.splitext(candidate)[1].lower()
        mime = mime_map.get(ext, "application/octet-stream")

        with open(candidate, "rb") as f:
            content = f.read()

        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Length", str(len(content)))
        self.send_header("Cache-Control", "public, max-age=3600")
        self.end_headers()
        self.wfile.write(content)
        return True

    # ------------------------------------------------------------------
    # Routage GET
    # ------------------------------------------------------------------
    def do_GET(self) -> None:
        sid, sess, is_new = self._get_or_create_session()
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        qs = {k: v[0] for k, v in parse_qs(parsed.query).items()}

        if path == "/favicon.ico":
            if not self._serve_static_if_exists("/logo.png"):
                self._redirect("/logo.png", sid, is_new)
            return

        if self._serve_static_if_exists(path):
            return

        # Accueil public : Flux Vidéo Immersif Awlelo
        if path in ("/", "/index.php"):
            self._render_index(sid, sess, is_new)
            return

        if path == "/charger_videos_ajax.php":
            try:
                page = max(1, int(qs.get("page", "1") or 1))
            except ValueError:
                page = 1
            uid = int(sess.get("user_id") or 0)
            res = executer_commande({"action": "get_videos_feed", "page": page, "user_id": uid})
            self._send_json(res, 200, sid, is_new)
            return

        if path == "/api_commentaires.php":
            try:
                vid = int(qs.get("video_id", "0") or 0)
            except ValueError:
                vid = 0
            res = executer_commande({"action": "get_video_comments", "video_id": vid})
            self._send_json(res, 200, sid, is_new)
            return

        if path == "/inscription":
            self._render_auth(sid, sess, is_new)
            return

        if path == "/logout":
            sess["user_id"] = None
            sess["user_nom"] = ""
            sess["user_email"] = ""
            sess["user_role"] = ""
            self._redirect("/inscription", sid, is_new)
            return

        if path == "/dashboard":
            if not sess.get("user_id"):
                self._redirect("/inscription", sid, is_new)
                return
            self._render_dashboard(sid, sess, is_new)
            return

        if path == "/groupes":
            if not sess.get("user_id"):
                self._redirect("/inscription", sid, is_new)
                return
            self._render_groupes(sid, sess, is_new)
            return

        if path == "/messagerie":
            if not sess.get("user_id"):
                self._redirect("/inscription", sid, is_new)
                return
            self._render_messagerie(sid, sess, is_new)
            return

        if path == "/momo":
            if not sess.get("user_id"):
                self._redirect("/inscription", sid, is_new)
                return
            self._render_momo(sid, sess, is_new)
            return

        if path == "/admin_falepay":
            if not sess.get("user_id"):
                self._redirect("/inscription", sid, is_new)
                return
            self._render_admin_vault(sid, sess, is_new)
            return

        self._send_html("<h1>404 - Page introuvable</h1><p><a href='/'>Retour au flux</a></p>", sid, is_new, 404)

    # ------------------------------------------------------------------
    # Routage POST
    # ------------------------------------------------------------------
    def do_POST(self) -> None:
        sid, sess, is_new = self._get_or_create_session()
        parsed = urlparse(self.path)
        path = parsed.path or "/"
        raw = self._read_body()
        form = self._parse_post_form(raw)

        # Endpoints AJAX vidéo (compatibles avec les appels fetch existants)
        if path == "/api_like.php":
            if not sess.get("user_id"):
                self._send_json({"ok": False, "error": "Non connecté"}, 401, sid, is_new)
                return
            res = executer_commande({
                "action": "toggle_video_like",
                "video_id": int(form.get("video_id") or 0),
                "user_id": int(sess["user_id"]),
                "actor": str(sess.get("user_nom") or "membre"),
            })
            self._send_json(res, 200, sid, is_new)
            return

        if path == "/api_follow.php":
            if not sess.get("user_id"):
                self._send_json({"ok": False, "error": "Non connecté"}, 401, sid, is_new)
                return
            res = executer_commande({
                "action": "toggle_video_follow",
                "createur_id": int(form.get("createur_id") or 0),
                "follower_id": int(sess["user_id"]),
                "actor": str(sess.get("user_nom") or "membre"),
            })
            self._send_json(res, 200, sid, is_new)
            return

        if path == "/api_commentaires.php":
            if not sess.get("user_id"):
                self._send_json({"success": False, "message": "Connecte-toi pour commenter."}, 401, sid, is_new)
                return
            res = executer_commande({
                "action": "add_video_comment",
                "video_id": int(form.get("video_id") or 0),
                "user_id": int(sess["user_id"]),
                "texte": form.get("texte", ""),
                "actor": str(sess.get("user_nom") or "membre"),
            })
            self._send_json(res, 200, sid, is_new)
            return

        if path in ("/api_partage.php", "/push_subscribe.php"):
            self._send_json({"ok": True}, 200, sid, is_new)
            return

        # Vérification CSRF pour les formulaires HTML
        csrf_sent = form.get("csrf_token", "")
        if not csrf_sent or not secrets.compare_digest(csrf_sent, sess.get("csrf_token", "")):
            self._send_html("<h1>403 - Jeton CSRF invalide</h1>", sid, is_new, 403)
            return

        if path == "/login":
            res = executer_commande({
                "action": "login_user",
                "email": form.get("email", ""),
                "password": form.get("password", ""),
                "actor": "auth_login",
            })
            if res.get("ok") and isinstance(res.get("user"), dict):
                u = res["user"]
                sess["user_id"] = u.get("id")
                sess["user_nom"] = u.get("nom", "")
                sess["user_email"] = u.get("email", "")
                sess["user_role"] = u.get("role", "membre")
                self._redirect("/", sid, is_new)
                return
            self._render_auth(sid, sess, is_new, error=res.get("error", "Connexion refusée."))
            return

        if path == "/register":
            res = executer_commande({
                "action": "register_user",
                "nom": form.get("nom", ""),
                "email": form.get("email", ""),
                "password": form.get("password", ""),
                "actor": "auth_register",
            })
            if res.get("ok"):
                sess["user_id"] = res.get("user_id")
                sess["user_nom"] = res.get("nom", "")
                sess["user_email"] = form.get("email", "")
                sess["user_role"] = "membre"
                self._redirect("/", sid, is_new)
                return
            self._render_auth(sid, sess, is_new, error=res.get("error", "Inscription refusée."))
            return

        if not sess.get("user_id"):
            self._redirect("/inscription", sid, is_new)
            return

        uid = int(sess["user_id"])
        actor = str(sess.get("user_nom") or "membre")

        if path == "/groupes/create":
            executer_commande({
                "action": "create_group",
                "user_id": uid,
                "nom": form.get("nom", ""),
                "description": form.get("description", ""),
                "actor": actor,
            })
            self._redirect("/groupes", sid, is_new)
            return

        if path == "/messagerie/send":
            executer_commande({
                "action": "send_message",
                "expediteur_id": uid,
                "receveur_id": int(form.get("receveur_id") or 0),
                "contenu": form.get("contenu", ""),
                "actor": actor,
            })
            self._redirect("/messagerie", sid, is_new)
            return

        if path == "/momo/op":
            executer_commande({
                "action": "momo_operation",
                "user_id": uid,
                "type_op": form.get("type_op", "depot"),
                "montant_fcfa": form.get("montant_fcfa", "0"),
                "operateur": form.get("operateur", "MTN MoMo"),
                "actor": actor,
            })
            self._redirect("/momo", sid, is_new)
            return

        if path == "/videos/publish":
            executer_commande({
                "action": "publish_video",
                "createur_id": uid,
                "titre": form.get("titre", ""),
                "description": form.get("description", ""),
                "video_url": form.get("video_url", ""),
                "is_boosted": bool(form.get("is_boosted")),
                "actor": actor,
            })
            self._redirect("/", sid, is_new)
            return

        self._send_html("<h1>404 - Action inconnue</h1>", sid, is_new, 404)

    # ------------------------------------------------------------------
    # Rendu HTML : Flux Vidéo Immersif (index)
    # ------------------------------------------------------------------
    def _render_index(self, sid: str, sess: dict, is_new: bool) -> None:
        connecte = bool(sess.get("user_id"))
        uid = int(sess.get("user_id") or 0)
        user_nom = h(sess.get("user_nom", "Adherent")) if connecte else ""
        csrf = sess["csrf_token"]

        messages_non_lus = 0
        if connecte:
            res_u = executer_commande({"action": "count_unread_messages", "user_id": uid})
            messages_non_lus = int(res_u.get("unread") or 0)

        badge_msg_html = f'<span class="badge-msg">{messages_non_lus}</span>' if messages_non_lus > 0 else ""
        badge_msg_mobile = f'<span class="badge-msg">{messages_non_lus} non lus</span>' if messages_non_lus > 0 else ""
        connecte_banner = (
            f'<div style="padding:10px 15px;font-size:0.8rem;color:#475569;font-weight:bold;border-top:1px solid #e2e8f0;text-align:center;">👤 Connecté : {user_nom} {badge_msg_mobile}</div>'
            if connecte
            else ""
        )

        html_page = f"""<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, maximum-scale=1.0, user-scalable=no">
    <title>Awlelo - Flux Video Immersif</title>
    <link rel="manifest" href="/manifest.webmanifest">
    <meta name="theme-color" content="#122072">
    <meta name="mobile-web-app-capable" content="yes">
    <meta name="apple-mobile-web-app-capable" content="yes">
    <meta name="apple-mobile-web-app-title" content="Awlelo">
    <link rel="apple-touch-icon" href="/logo.png">
    <link rel="icon" type="image/png" href="/logo.png">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.2/css/all.min.css">
    <style>
        :root {{ --primary:#2b46da; --dark:#122072; --black:#000000; --border-color:#e5e7eb; }}
        * {{ box-sizing:border-box; margin:0; padding:0; font-family:'Segoe UI',Arial,sans-serif; }}
        html, body {{ background:var(--black); color:#fff; height:100%; overflow:hidden; }}
        header {{ background:#fff; padding:0 5%; display:flex; justify-content:space-between; align-items:center; position:fixed; top:0; left:0; right:0; z-index:1000; height:54px; box-shadow:0 2px 10px rgba(0,0,0,0.3); }}
        header .logo-box {{ display:flex; align-items:center; gap:10px; text-decoration:none; color:var(--dark); font-size:1.35rem; font-weight:bold; }}
        header .logo-box img {{ height:36px; border-radius:6px; }}
        nav {{ display:flex; align-items:center; gap:8px; }}
        nav a {{ text-decoration:none; color:var(--dark); font-weight:600; font-size:0.9rem; padding:8px 12px; border-radius:6px; display:flex; align-items:center; gap:6px; white-space:nowrap; }}
        nav a:hover {{ background:#f1f5f9; }}
        .btn-falepay {{ background:var(--dark); color:#fff !important; font-weight:bold; border-radius:20px; }}
        .btn-installer {{ background:#ffd700 !important; color:#111 !important; font-weight:800 !important; border-radius:20px; border:none; cursor:pointer; padding:8px 12px; font-size:0.9rem; }}
        .badge-msg {{ background:#ef4444; color:#fff; font-size:10px; font-weight:800; border-radius:99px; min-width:18px; height:18px; display:inline-flex; align-items:center; justify-content:center; padding:0 5px; margin-left:4px; }}
        .burger-menu-btn {{ display:none; background:none; border:none; color:var(--dark); font-size:1.4rem; cursor:pointer; width:40px; height:40px; align-items:center; justify-content:center; }}
        .dropdown-mobile-nav {{ position:fixed; top:54px; left:0; right:0; background:#fff; border-bottom:1px solid var(--border-color); z-index:999; display:flex; flex-direction:column; padding:10px 5%; gap:4px; transform:translateY(-150%); transition:transform 0.3s ease; max-height:calc(100vh - 54px); overflow-y:auto; }}
        .dropdown-mobile-nav.active {{ transform:translateY(0); }}
        .dropdown-mobile-nav a {{ text-decoration:none; color:var(--dark); font-weight:700; font-size:0.95rem; padding:12px 15px; border-radius:8px; display:flex; align-items:center; gap:12px; border-bottom:1px solid #f8fafc; }}
        .dropdown-mobile-nav .titre-section {{ font-size:.72rem; font-weight:800; text-transform:uppercase; color:#64748b; padding:10px 15px 2px; }}
        .video-container {{ width:100%; height:100vh; overflow-y:scroll; scroll-snap-type:y mandatory; scroll-behavior:smooth; }}
        .video-card {{ width:100%; max-width:450px; height:100vh; margin:0 auto; background:#000; position:relative; overflow:hidden; display:flex; justify-content:center; align-items:center; scroll-snap-align:start; scroll-snap-stop:always; }}
        .video-player-native {{ width:100%; height:100%; object-fit:cover; cursor:pointer; display:block; }}
        .logo-permanent-watermark {{ position:absolute; top:75px; right:20px; width:65px; display:flex; flex-direction:column; align-items:center; gap:2px; z-index:50; opacity:0.65; pointer-events:none; }}
        .logo-permanent-watermark img {{ width:35px; height:35px; object-fit:contain; }}
        .logo-permanent-watermark span {{ font-size:0.6rem; font-weight:800; color:#fff; text-transform:uppercase; }}
        .badge-boost-tag {{ position:absolute; top:75px; left:20px; background:linear-gradient(135deg,#ffcc00 0%,#d88c02 100%); color:#000; padding:4px 10px; border-radius:4px; font-weight:bold; font-size:0.72rem; text-transform:uppercase; z-index:10; }}
        .audio-control-badge {{ position:absolute; top:75px; right:20px; background:rgba(0,0,0,0.6); border:1px solid rgba(255,255,255,0.3); width:42px; height:42px; border-radius:50%; display:flex; justify-content:center; align-items:center; font-size:1.1rem; cursor:pointer; z-index:90; }}
        .video-action-sidebar {{ position:absolute; bottom:120px; right:15px; display:flex; flex-direction:column; align-items:center; gap:16px; z-index:70; }}
        .action-item-container {{ display:flex; flex-direction:column; align-items:center; cursor:pointer; }}
        .action-circle-btn {{ width:44px; height:44px; background:rgba(0,0,0,0.55); border:1px solid rgba(255,255,255,0.2); border-radius:50%; display:flex; justify-content:center; align-items:center; font-size:1.25rem; color:#fff; }}
        .action-circle-btn.liked {{ color:#ef4444; }}
        .action-circle-btn.followed {{ color:#22c55e; border-color:#22c55e; }}
        .action-item-container span {{ font-size:0.72rem; font-weight:bold; color:#fff; margin-top:4px; }}
        .video-info {{ position:absolute; bottom:80px; left:0; right:0; background:linear-gradient(transparent,rgba(0,0,0,0.85) 40%); padding:40px 20px 20px; text-align:left; z-index:5; }}
        .video-info h3 {{ color:#38bdf8; font-size:1.1rem; margin-bottom:6px; font-weight:700; }}
        .video-info p {{ font-size:0.9rem; color:#e2e8f0; }}
        .mobile-nav {{ position:fixed; bottom:0; left:0; right:0; background:var(--dark); display:none; justify-content:flex-start; gap:2px; padding:8px 4px; border-top:1px solid rgba(255,255,255,0.15); z-index:1000; overflow-x:auto; }}
        .mobile-nav a {{ color:#fff; text-decoration:none; font-size:0.68rem; font-weight:600; display:flex; flex-direction:column; align-items:center; gap:3px; min-width:58px; flex-shrink:0; position:relative; }}
        .mobile-nav a.btn-install-mobile {{ background:#ffd700; color:#111; border-radius:10px; }}
        #loading_indicator {{ text-align:center; padding:25px; color:#94a3b8; font-weight:bold; background:#000; scroll-snap-align:start; height:80px; }}
        @media (max-width:768px) {{
            header nav {{ display:none; }}
            .burger-menu-btn {{ display:flex; }}
            .mobile-nav {{ display:flex; }}
            .video-card {{ max-width:100%; width:100vw; }}
            .logo-permanent-watermark, .badge-boost-tag, .audio-control-badge {{ top:68px; }}
            .video-info {{ bottom:85px; }}
        }}
        .comment-drawer-overlay {{ position:fixed; inset:0; background:rgba(0,0,0,0.5); z-index:2000; display:none; }}
        .comment-drawer-overlay.active {{ display:block; }}
        .comment-drawer-container {{ position:fixed; bottom:0; left:50%; transform:translateX(-50%); width:100%; max-width:450px; height:60vh; background:#fff; color:#111; border-radius:16px 16px 0 0; display:flex; flex-direction:column; }}
        .comment-drawer-header {{ padding:14px 20px; border-bottom:1px solid #e2e8f0; display:flex; justify-content:space-between; align-items:center; }}
        .comment-drawer-body {{ flex:1; padding:15px 20px; overflow-y:auto; }}
        .comment-drawer-footer {{ padding:12px 15px; border-top:1px solid #e2e8f0; display:flex; gap:10px; }}
        .comment-input-field {{ flex:1; padding:10px 16px; border:none; background:#f1f5f9; border-radius:20px; outline:none; }}
        #pwaInstallBar {{ display:none; position:fixed; bottom:68px; left:12px; right:12px; background:#111; color:#fff; border-radius:14px; padding:12px 14px; z-index:1500; align-items:center; gap:10px; }}
        #pwaInstallBar img {{ width:40px; height:40px; border-radius:10px; }}
        #pwaInstallBar .pwa-txt {{ flex:1; }}
        #pwaInstallBar .pwa-btn {{ background:#ffd700; color:#111; border:none; border-radius:99px; padding:10px 16px; font-weight:800; cursor:pointer; }}
    </style>
</head>
<body>
    <header>
        <a href="/" class="logo-box"><img src="/logo.png" alt="Logo Awlelo"> Awlelo</a>
        <nav>
            <a href="/dashboard"><i class="fa-solid fa-house"></i> Mon Espace</a>
            <a href="/inscription"><i class="fa-solid fa-user"></i> {"Compte" if connecte else "Se connecter / S'inscrire"}</a>
            <a href="/messagerie"><i class="fa-solid fa-comments"></i> Messages {badge_msg_html}</a>
            <a href="/groupes"><i class="fa-solid fa-users"></i> Groupes</a>
            <a href="/momo" class="btn-falepay"><i class="fa-solid fa-wallet"></i> MoMo</a>
            <button type="button" class="btn-installer" onclick="declencherInstallation()"><i class="fa-solid fa-download"></i> Installer</button>
        </nav>
        <button class="burger-menu-btn" onclick="basculerMenuDeroulantMobile()"><i class="fa-solid fa-bars" id="burger_icon"></i></button>
    </header>

    <div class="dropdown-mobile-nav" id="dropdown_menu">
        <div class="titre-section">Compte</div>
        <a href="/inscription"><i class="fa-solid fa-user"></i> Se connecter / S'inscrire</a>
        {connecte_banner}
        <div class="titre-section">Navigation</div>
        <a href="/dashboard"><i class="fa-solid fa-house"></i> Mon espace / Publier</a>
        <a href="/groupes"><i class="fa-solid fa-users"></i> Groupes COPRASAU</a>
        <a href="/messagerie"><i class="fa-solid fa-comments"></i> Messages {badge_msg_html}</a>
        <a href="/momo"><i class="fa-solid fa-wallet"></i> Portefeuille MoMo</a>
        <a href="/admin_falepay"><i class="fa-solid fa-shield"></i> Coffre Excel HMAC</a>
    </div>

    <main class="video-container" id="video_feed_wrapper"></main>
    <div id="loading_indicator">⏳ Chargement des vidéos...</div>

    <div class="mobile-nav">
        <a href="/" style="color:#ffd700"><i class="fa-solid fa-house"></i> Flux</a>
        <a href="/messagerie"><i class="fa-solid fa-comments"></i> Messages {badge_msg_html}</a>
        <a href="/groupes"><i class="fa-solid fa-users"></i> Groupes</a>
        <a href="/momo"><i class="fa-solid fa-wallet"></i> MoMo</a>
        <a href="/dashboard"><i class="fa-solid fa-user"></i> Espace</a>
        <a href="#" class="btn-install-mobile" onclick="declencherInstallation(); return false;"><i class="fa-solid fa-download"></i> Installer</a>
    </div>

    <div class="comment-drawer-overlay" id="global_comment_overlay" onclick="fermerBoiteCommentaires()">
        <div class="comment-drawer-container" onclick="event.stopPropagation()">
            <div class="comment-drawer-header">
                <h4>💬 Réponses (<span id="drawer_comm_count">0</span>)</h4>
                <button onclick="fermerBoiteCommentaires()" style="border:none;background:none;font-size:1.3rem;cursor:pointer;">✕</button>
            </div>
            <div class="comment-drawer-body" id="drawer_comments_pane"></div>
            <div class="comment-drawer-footer">
                <input type="hidden" id="drawer_target_video_id" value="0">
                <input type="text" id="drawer_input_text" class="comment-input-field" placeholder="Ajouter un commentaire...">
                <button onclick="soumettreCommentaireTiroir()" style="color:var(--primary);border:none;background:none;cursor:pointer;font-size:1.1rem;"><i class="fa-solid fa-paper-plane"></i></button>
            </div>
        </div>
    </div>

    <div id="pwaInstallBar">
        <img src="/logo.png" alt="Awlelo">
        <div class="pwa-txt"><b>Installer Awlelo</b><br><span>Plein écran, accès rapide</span></div>
        <button class="pwa-btn" onclick="declencherInstallation()">Installer</button>
        <button onclick="document.getElementById('pwaInstallBar').style.display='none'" style="background:none;border:none;color:#fff;font-size:18px;cursor:pointer;">✕</button>
    </div>

    <script>
        let pageActuelle = 1, chargementEnCours = false, stopChargement = false;
        const conteneurFlux = document.getElementById('video_feed_wrapper');
        const indicateurCharge = document.getElementById('loading_indicator');
        const estConnecte = {"true" if connecte else "false"};
        const CSRF_TOKEN = {json.dumps(csrf)};
        const VAPID_PUBLIC = {json.dumps(VAPID_PUBLIC_JS)};

        function basculerMenuDeroulantMobile() {{
            const menu = document.getElementById('dropdown_menu');
            const icone = document.getElementById('burger_icon');
            menu.classList.toggle('active');
            icone.className = menu.classList.contains('active') ? 'fa-solid fa-xmark' : 'fa-solid fa-bars';
        }}

        function extrairePaquetVideosFaletook() {{
            if (chargementEnCours || stopChargement) return;
            chargementEnCours = true;
            indicateurCharge.style.display = 'block';
            fetch(`/charger_videos_ajax.php?page=${{pageActuelle}}`)
            .then(res => res.json())
            .then(data => {{
                if (data && data.statut === 'succes' && Array.isArray(data.videos) && data.videos.length > 0) {{
                    data.videos.forEach(v => {{
                        const carte = document.createElement('div');
                        carte.className = 'video-card';
                        const badgeBoost = v.is_boosted ? `<span class="badge-boost-tag"><i class="fa-solid fa-bolt"></i> Sponsorisé</span>` : '';
                        const styleFollow = v.deja_abonne ? 'followed' : '';
                        const texteFollow = v.deja_abonne ? 'Abonné' : 'Suivre';
                        carte.innerHTML = `
                            ${{badgeBoost}}
                            <div class="logo-permanent-watermark"><img src="/logo.png" alt="Logo"><span>Awlelo</span></div>
                            <div class="audio-control-badge" id="vol_btn_${{v.id}}" onclick="event.stopPropagation(); basculerMuteVideo(${{v.id}})"><i class="fa-solid fa-volume-xmark"></i></div>
                            <video src="${{v.video_url}}" id="video_player_${{v.id}}" class="video-player-native" loop muted playsinline onclick="this.paused ? this.play() : this.pause()"></video>
                            <div class="video-action-sidebar">
                                <div class="action-item-container" onclick="gererActionAbonnementDirect(${{v.createur_id}}, ${{v.id}})">
                                    <div class="action-circle-btn ${{styleFollow}}" id="follow_btn_${{v.id}}"><i class="fa-solid fa-user-plus"></i></div>
                                    <span id="follow_txt_${{v.id}}">${{texteFollow}}</span>
                                </div>
                                <div class="action-item-container" onclick="gererActionLikeDirect(${{v.id}})">
                                    <div class="action-circle-btn" id="like_btn_${{v.id}}"><i class="fa-solid fa-heart"></i></div>
                                    <span id="like_count_${{v.id}}">${{v.total_likes ?? 0}}</span>
                                </div>
                                <div class="action-item-container" onclick="ouvrirBoiteCommentaires(${{v.id}})">
                                    <div class="action-circle-btn"><i class="fa-solid fa-comment-dots"></i></div>
                                    <span id="comment_count_${{v.id}}">${{v.total_commentaires ?? 0}}</span>
                                </div>
                            </div>
                            <div class="video-info">
                                <h3>@${{v.createur}}</h3>
                                <p><strong>${{v.titre}}</strong> - ${{v.description || ''}}</p>
                            </div>
                        `;
                        conteneurFlux.appendChild(carte);
                    }});
                    pageActuelle++;
                    chargementEnCours = false;
                    indicateurCharge.style.display = 'none';
                }} else {{
                    stopChargement = true;
                    chargementEnCours = false;
                    indicateurCharge.innerHTML = '🎬 Aucune vidéo pour le moment. <a href="/dashboard" style="color:#38bdf8;">Publier un clip</a> ou <a href="/inscription" style="color:#38bdf8;">se connecter</a>.';
                }}
            }})
            .catch(() => {{
                chargementEnCours = false;
                indicateurCharge.textContent = '❌ Erreur de chargement du flux vidéo.';
            }});
        }}

        function basculerMuteVideo(id) {{
            const v = document.getElementById(`video_player_${{id}}`);
            const btn = document.getElementById(`vol_btn_${{id}}`);
            if (!v) return;
            v.muted = !v.muted;
            if (btn) btn.innerHTML = v.muted ? '<i class="fa-solid fa-volume-xmark"></i>' : '<i class="fa-solid fa-volume-high"></i>';
        }}

        function gererActionLikeDirect(videoId) {{
            if (!estConnecte) {{ window.location.href = '/inscription'; return; }}
            fetch('/api_like.php', {{
                method: 'POST',
                headers: {{ 'Content-Type': 'application/x-www-form-urlencoded' }},
                body: 'video_id=' + encodeURIComponent(videoId)
            }}).then(() => {{
                const el = document.getElementById(`like_count_${{videoId}}`);
                if (el) el.textContent = (parseInt(el.textContent || '0', 10) || 0) + 1;
            }});
        }}

        function gererActionAbonnementDirect(createurId, videoId) {{
            if (!estConnecte) {{ window.location.href = '/inscription'; return; }}
            fetch('/api_follow.php', {{
                method: 'POST',
                headers: {{ 'Content-Type': 'application/x-www-form-urlencoded' }},
                body: 'createur_id=' + encodeURIComponent(createurId)
            }}).then(() => {{
                const txt = document.getElementById(`follow_txt_${{videoId}}`);
                if (txt) txt.textContent = 'Abonné';
            }});
        }}

        function ouvrirBoiteCommentaires(videoId) {{
            document.getElementById('drawer_target_video_id').value = videoId;
            document.getElementById('global_comment_overlay').classList.add('active');
            fetch('/api_commentaires.php?video_id=' + encodeURIComponent(videoId))
            .then(r => r.json())
            .then(d => {{
                const list = d.commentaires || [];
                document.getElementById('drawer_comm_count').textContent = list.length;
                document.getElementById('drawer_comments_pane').innerHTML =
                    list.map(c => `<p style="margin-bottom:8px;"><b>${{c.pseudo}}</b>: ${{c.texte}}</p>`).join('') || '<p>Aucun commentaire.</p>';
            }});
        }}

        function fermerBoiteCommentaires() {{
            document.getElementById('global_comment_overlay').classList.remove('active');
        }}

        function soumettreCommentaireTiroir() {{
            if (!estConnecte) {{ window.location.href = '/inscription'; return; }}
            const vid = document.getElementById('drawer_target_video_id').value;
            const input = document.getElementById('drawer_input_text');
            const texte = input.value.trim();
            if (!texte) return;
            fetch('/api_commentaires.php', {{
                method: 'POST',
                headers: {{ 'Content-Type': 'application/x-www-form-urlencoded' }},
                body: 'video_id=' + encodeURIComponent(vid) + '&texte=' + encodeURIComponent(texte)
            }}).then(() => {{
                input.value = '';
                ouvrirBoiteCommentaires(vid);
            }});
        }}

        let deferredPrompt = null;
        window.addEventListener('beforeinstallprompt', (e) => {{
            e.preventDefault();
            deferredPrompt = e;
            document.getElementById('pwaInstallBar').style.display = 'flex';
        }});
        function declencherInstallation() {{
            if (deferredPrompt) {{
                deferredPrompt.prompt();
                deferredPrompt = null;
            }} else {{
                alert('Menu navigateur > Ajouter à l’écran d’accueil > Installer');
            }}
        }}
        if ('serviceWorker' in navigator) {{
            window.addEventListener('load', () => navigator.serviceWorker.register('/sw.js').catch(() => {{}}));
        }}

        extrairePaquetVideosFaletook();
    </script>
    <script src="/push_init.js"></script>
</body>
</html>"""
        self._send_html(html_page, sid, is_new)

    # ------------------------------------------------------------------
    # Autres pages applicatives
    # ------------------------------------------------------------------
    def _layout(self, title: str, body: str, sid: str, is_new: bool) -> None:
        html_doc = f"""<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{h(title)} - Awlelo</title>
    <style>
        body {{ margin:0; font-family:'Segoe UI',Arial,sans-serif; background:#0b1220; color:#e2e8f0; }}
        header {{ background:#122072; padding:12px 20px; display:flex; gap:14px; flex-wrap:wrap; align-items:center; }}
        header a {{ color:#fff; text-decoration:none; font-weight:600; font-size:0.92rem; }}
        .wrap {{ max-width:860px; margin:28px auto; padding:0 16px; }}
        .card {{ background:#111827; border:1px solid #1f2937; border-radius:12px; padding:20px; margin-bottom:18px; }}
        input, textarea, select, button {{ width:100%; padding:10px 12px; margin:6px 0 12px; border-radius:8px; border:1px solid #374151; background:#0f172a; color:#fff; box-sizing:border-box; }}
        button {{ background:#2563eb; border:none; font-weight:700; cursor:pointer; }}
        .err {{ color:#fca5a5; background:#450a0a; padding:10px; border-radius:8px; margin-bottom:12px; }}
    </style>
</head>
<body>
    <header>
        <a href="/">Flux Vidéo</a>
        <a href="/dashboard">Mon Espace</a>
        <a href="/groupes">Groupes</a>
        <a href="/messagerie">Messages</a>
        <a href="/momo">MoMo</a>
        <a href="/admin_falepay">Coffre Excel</a>
        <a href="/inscription">Connexion</a>
        <a href="/logout">Déconnexion</a>
    </header>
    <div class="wrap">{body}</div>
</body>
</html>"""
        self._send_html(html_doc, sid, is_new)

    def _render_auth(self, sid: str, sess: dict, is_new: bool, error: str = "") -> None:
        csrf = h(sess["csrf_token"])
        err_html = f'<div class="err">{h(error)}</div>' if error else ""
        body = f"""
        <div class="card">
            <h2 style="color:#38bdf8;margin-top:0;">Awlelo • COPRASAU</h2>
            <p style="color:#94a3b8;">Serveur Python & Coffre Excel Sécurisé</p>
            {err_html}
            <h3>Connexion</h3>
            <form method="post" action="/login">
                <input type="hidden" name="csrf_token" value="{csrf}">
                <label>Email</label>
                <input type="email" name="email" placeholder="admin@faletook.com" required>
                <label>Mot de passe</label>
                <input type="password" name="password" required>
                <button type="submit">Se connecter</button>
            </form>
            <hr style="border-color:#1f2937;margin:20px 0;">
            <h3>Créer un compte membre</h3>
            <form method="post" action="/register">
                <input type="hidden" name="csrf_token" value="{csrf}">
                <label>Nom complet</label>
                <input type="text" name="nom" required>
                <label>Email</label>
                <input type="email" name="email" required>
                <label>Mot de passe</label>
                <input type="password" name="password" minlength="6" required>
                <button type="submit">S'inscrire</button>
            </form>
        </div>
        """
        self._layout("Connexion & Inscription", body, sid, is_new)

    def _render_dashboard(self, sid: str, sess: dict, is_new: bool) -> None:
        csrf = h(sess["csrf_token"])
        uid = int(sess["user_id"])
        data = executer_commande({"action": "get_dashboard", "user_id": uid})
        body = f"""
        <div class="card">
            <h2>Bienvenue, {h(sess.get("user_nom"))}</h2>
            <p>Solde MoMo : <strong>{h(data.get("solde_fcfa", 0))} FCFA</strong> • Vidéos : {h(data.get("videos_count", 0))} • Groupes : {h(data.get("groupes_count", 0))}</p>
        </div>
        <div class="card">
            <h3>Publier une vidéo dans le flux</h3>
            <form method="post" action="/videos/publish">
                <input type="hidden" name="csrf_token" value="{csrf}">
                <label>Titre</label>
                <input type="text" name="titre" required>
                <label>Description</label>
                <textarea name="description" rows="2"></textarea>
                <label>URL vidéo (ex: /clip.mp4 ou lien HTTPS)</label>
                <input type="text" name="video_url" required>
                <label><input type="checkbox" name="is_boosted" value="1" style="width:auto;"> Booster la vidéo</label>
                <button type="submit">Publier</button>
            </form>
        </div>
        """
        self._layout("Mon Espace", body, sid, is_new)

    def _render_groupes(self, sid: str, sess: dict, is_new: bool) -> None:
        csrf = h(sess["csrf_token"])
        uid = int(sess["user_id"])
        data = executer_commande({"action": "get_dashboard", "user_id": uid})
        items = "".join(
            f"<li><strong>{h(g.get('nom'))}</strong> — {h(g.get('description'))}</li>"
            for g in data.get("groupes", [])
        ) or "<li>Aucun groupe.</li>"
        body = f"""
        <div class="card">
            <h3>Créer un groupe COPRASAU</h3>
            <form method="post" action="/groupes/create">
                <input type="hidden" name="csrf_token" value="{csrf}">
                <input type="text" name="nom" placeholder="Nom du groupe" required>
                <textarea name="description" rows="2" placeholder="Description"></textarea>
                <button type="submit">Créer</button>
            </form>
        </div>
        <div class="card"><h3>Groupes existants</h3><ul>{items}</ul></div>
        """
        self._layout("Groupes", body, sid, is_new)

    def _render_messagerie(self, sid: str, sess: dict, is_new: bool) -> None:
        csrf = h(sess["csrf_token"])
        uid = int(sess["user_id"])
        data = executer_commande({"action": "list_messages", "user_id": uid})
        membres_opts = "".join(
            f"<option value=\"{h(m['id'])}\">{h(m['nom'])}</option>"
            for m in data.get("membres", [])
        )
        msgs_html = "".join(
            f"<p><strong>{h(m['expediteur_nom'])} → {h(m['receveur_nom'])}</strong> : {h(m['contenu'])}</p>"
            for m in data.get("messages", [])
        ) or "<p>Aucun message.</p>"
        body = f"""
        <div class="card">
            <h3>Envoyer un message</h3>
            <form method="post" action="/messagerie/send">
                <input type="hidden" name="csrf_token" value="{csrf}">
                <select name="receveur_id">{membres_opts}</select>
                <textarea name="contenu" rows="2" placeholder="Votre message..." required></textarea>
                <button type="submit">Envoyer</button>
            </form>
        </div>
        <div class="card"><h3>Historique</h3>{msgs_html}</div>
        """
        self._layout("Messagerie", body, sid, is_new)

    def _render_momo(self, sid: str, sess: dict, is_new: bool) -> None:
        csrf = h(sess["csrf_token"])
        uid = int(sess["user_id"])
        data = executer_commande({"action": "get_dashboard", "user_id": uid})
        txs_html = "".join(
            f"<li>{h(t.get('type_op'))} : {h(t.get('montant_fcfa'))} FCFA ({h(t.get('operateur'))}) — {h(t.get('reference'))}</li>"
            for t in data.get("transactions", [])
        ) or "<li>Aucune transaction.</li>"
        body = f"""
        <div class="card">
            <h3>Portefeuille MoMo — Solde : {h(data.get("solde_fcfa", 0))} FCFA</h3>
            <form method="post" action="/momo/op">
                <input type="hidden" name="csrf_token" value="{csrf}">
                <select name="type_op">
                    <option value="depot">Dépôt</option>
                    <option value="retrait">Retrait</option>
                </select>
                <input type="number" name="montant_fcfa" min="100" step="50" required>
                <input type="text" name="operateur" value="MTN MoMo">
                <button type="submit">Valider</button>
            </form>
        </div>
        <div class="card"><h3>Transactions</h3><ul>{txs_html}</ul></div>
        """
        self._layout("Portefeuille MoMo", body, sid, is_new)

    def _render_admin_vault(self, sid: str, sess: dict, is_new: bool) -> None:
        status = executer_commande({"action": "vault_status"})
        rows = "".join(
            f"<tr><td>{h(k)}</td><td>{h(v)}</td></tr>"
            for k, v in (status.get("tables") or {}).items()
        )
        body = f"""
        <div class="card">
            <h3>État du Coffre Excel HMAC ({h(status.get("db_name", ""))})</h3>
            <table style="width:100%;border-collapse:collapse;">
                <tr><th style="text-align:left;">Table</th><th style="text-align:left;">Lignes</th></tr>
                {rows}
            </table>
        </div>
        """
        self._layout("Coffre Excel", body, sid, is_new)