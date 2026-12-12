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
    def _render_index(self, sid: str, sess: dict, is_new: bool):
        connecte = bool(sess.get("user_id"))
        uid = int(sess.get("user_id") or 0)
        user_nom = h(sess.get("user_nom", "Adherent")) if connecte else ""
        csrf = sess["csrf_token"]
        vapid_public = "BHq_hHZVCZYXbs7fDtVuxPbmRJfKHH0uCm9QA75TqJDDAPrZM7vRNS6ty10ShCF92X3euxjtfQcbuK2FCsWEg_A"

        messages_non_lus = 0
        if connecte:
            res_u = executer_commande({"action": "count_unread_messages", "user_id": uid})
            messages_non_lus = int(res_u.get("unread", 0))

        badge_msg_html = f'<span class="badge-msg">{messages_non_lus}</span>' if messages_non_lus > 0 else ""
        badge_msg_mobile = f'<span class="badge-msg">{messages_non_lus} non lus</span>' if messages_non_lus > 0 else ""
        connecte_banner = (
            f'<div style="padding: 10px 15px; font-size: 0.8rem; color: #475569; font-weight: bold; border-top: 1px solid #e2e8f0; text-align: center;">👤 Connecte : {user_nom} {badge_msg_mobile}</div>'
            if connecte
            else ""
        )

        # Note : ton HTML complet d'index est rendu ici avec injection sécurisée des variables Python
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
    <meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
    <meta name="apple-mobile-web-app-title" content="Awlelo">
    <link rel="apple-touch-icon" href="/logo.png">
    <link rel="icon" type="image/png" href="./logo.png">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.2/css/all.min.css">
    <style>
        :root {{ --primary: #2b46da; --dark: #122072; --light: #ffffff; --black: #000000; --border-color: #e5e7eb; }}
        * {{ box-sizing: border-box; margin: 0; padding: 0; font-family: 'Segoe UI', Arial, sans-serif; }}
        html, body {{ background: var(--black); color: #ffffff; height: 100%; overflow: hidden; }}
        header {{ background: white; padding: 0 5%; display: flex; justify-content: space-between; align-items: center; position: fixed; top: 0; left: 0; right: 0; z-index: 1000; box-shadow: 0 2px 10px rgba(0,0,0,0.3); height: 54px; }}
        header .logo-box {{ display: flex; align-items: center; gap: 10px; text-decoration: none; color: var(--dark); font-size: 1.4rem; font-weight: bold; }}
        header .logo-box img {{ height: 38px; border-radius: 6px; }}
        nav {{ display: flex; align-items: center; gap: 8px; }}
        nav a {{ text-decoration: none; color: var(--dark); font-weight: 600; font-size: 0.9rem; padding: 8px 12px; border-radius: 6px; display: flex; align-items: center; gap: 6px; white-space: nowrap; }}
        nav a:hover {{ background: #f1f5f9; }}
        .btn-publier {{ background: #e0f2fe; color: var(--primary) !important; border: 1px solid var(--primary); font-weight: bold; }}
        .btn-falepay {{ background: var(--dark); color: #fff !important; font-weight: bold; border-radius: 20px; }}
        .btn-installer {{ background: #ffd700 !important; color: #111 !important; font-weight: 800 !important; border-radius: 20px; }}
        .badge-msg {{ background: #ef4444; color: #fff; font-size: 10px; font-weight: 800; border-radius: 99px; min-width: 18px; height: 18px; display: inline-flex; align-items: center; justify-content: center; padding: 0 5px; margin-left: 4px; }}
        .burger-menu-btn {{ display: none; background: none; border: none; color: var(--dark); font-size: 1.4rem; cursor: pointer; z-index: 1100; width: 40px; height: 40px; align-items: center; justify-content: center; }}
        .dropdown-mobile-nav {{ position: fixed; top: 54px; left: 0; right: 0; background: #ffffff; border-bottom: 1px solid var(--border-color); box-shadow: 0 10px 15px rgba(0,0,0,0.1); z-index: 999; display: flex; flex-direction: column; padding: 10px 5%; gap: 4px; transform: translateY(-150%); transition: transform 0.3s ease; max-height: calc(100vh - 54px); overflow-y: auto; }}
        .dropdown-mobile-nav.active {{ transform: translateY(0); }}
        .dropdown-mobile-nav a {{ text-decoration: none; color: var(--dark); font-weight: 700; font-size: 0.95rem; padding: 12px 15px; border-radius: 8px; display: flex; align-items: center; gap: 12px; border-bottom: 1px solid #f8fafc; }}
        .dropdown-mobile-nav .titre-section {{ font-size: .72rem; font-weight: 800; text-transform: uppercase; color: #64748b; padding: 10px 15px 2px; letter-spacing: .5px; }}
        .video-container {{ width: 100%; height: 100vh; overflow-y: scroll; scroll-snap-type: y mandatory; scroll-behavior: smooth; }}
        .video-card {{ width: 100%; max-width: 450px; height: 100vh; margin: 0 auto; background: #000000; position: relative; overflow: hidden; display: flex; justify-content: center; align-items: center; scroll-snap-align: start; scroll-snap-stop: always; }}
        .video-player-native {{ width: 100%; height: 100%; object-fit: cover; cursor: pointer; display: block; }}
        .video-loading-overlay {{ position: absolute; top: 0; left: 0; width: 100%; height: 100%; background: rgba(0, 0, 0, 0.75); display: flex; flex-direction: column; justify-content: center; align-items: center; z-index: 40; pointer-events: none; opacity: 1; transition: opacity 0.2s ease; }}
        .video-loading-overlay img {{ width: 75px; height: 75px; animation: pulseLogo 1.2s infinite ease-in-out; }}
        @keyframes pulseLogo {{ 0%, 100% {{ transform: scale(1); opacity: 0.6; }} 50% {{ transform: scale(1.15); opacity: 1; }} }}
        .logo-permanent-watermark {{ position: absolute; top: 75px; right: 20px; width: 65px; display: flex; flex-direction: column; align-items: center; gap: 2px; z-index: 50; opacity: 0.6; pointer-events: none; }}
        .logo-permanent-watermark img {{ width: 35px; height: 35px; object-fit: contain; }}
        .logo-permanent-watermark span {{ font-size: 0.6rem; font-weight: 800; color: #ffffff; text-transform: uppercase; text-shadow: 1px 1px 3px rgba(0,0,0,0.8); }}
        .logo-outro-overlay {{ position: absolute; top: 0; left: 0; width: 100%; height: 100%; background: rgba(18, 32, 114, 0.98); display: flex; flex-direction: column; justify-content: center; align-items: center; z-index: 100; opacity: 0; pointer-events: none; transition: opacity 0.4s ease-in-out; }}
        .logo-outro-overlay.active {{ opacity: 1; pointer-events: auto; }}
        .logo-outro-overlay img {{ width: 120px; height: 120px; }}
        .logo-outro-overlay h2 {{ margin-top: 15px; font-size: 1.5rem; font-weight: 800; color: #ffffff; text-transform: uppercase; letter-spacing: 1px; }}
        .btn-replay-outro {{ margin-top: 20px; background: #ffffff; color: var(--dark); border: none; padding: 8px 16px; border-radius: 20px; font-weight: bold; cursor: pointer; font-size: 0.85rem; }}
        .badge-boost-tag {{ position: absolute; top: 75px; left: 20px; background: linear-gradient(135deg, #ffcc00 0%, #d88c02 100%); color: #000; padding: 4px 10px; border-radius: 4px; font-weight: bold; font-size: 0.72rem; text-transform: uppercase; z-index: 10; }}
        .video-info {{ position: absolute; bottom: 80px; left: 0; right: 0; background: linear-gradient(transparent, rgba(0,0,0,0.85) 40%); padding: 40px 20px 20px 20px; text-align: left; z-index: 5; pointer-events: none; }}
        .video-info h3 {{ color: #38bdf8; font-size: 1.1rem; margin-bottom: 6px; font-weight: 700; text-shadow: 1px 1px 2px rgba(0,0,0,0.8); cursor: pointer; display: inline-block; pointer-events: auto; }}
        .video-info p {{ font-size: 0.9rem; color: #e2e8f0; text-shadow: 1px 1px 2px rgba(0,0,0,0.8); }}
        .audio-control-badge {{ position: absolute; top: 75px; right: 20px; background: rgba(0, 0, 0, 0.6); border: 1px solid rgba(255,255,255,0.3); width: 42px; height: 42px; border-radius: 50%; display: flex; justify-content: center; align-items: center; font-size: 1.1rem; cursor: pointer; z-index: 90; }}
        .mobile-nav {{ position: fixed; bottom: 0; left: 0; right: 0; background: var(--dark); display: none; justify-content: flex-start; gap: 2px; padding: 8px 4px; border-top: 1px solid rgba(255,255,255,0.15); z-index: 1000; overflow-x: auto; scrollbar-width: none; }}
        .mobile-nav::-webkit-scrollbar {{ display: none; }}
        .mobile-nav a {{ color: #ffffff; text-decoration: none; font-size: 0.68rem; font-weight: 600; display: flex; flex-direction: column; align-items: center; gap: 3px; min-width: 58px; flex-shrink: 0; position: relative; padding: 2px 4px; }}
        .mobile-nav a i {{ font-size: 1.15rem; }}
        .mobile-nav a.btn-install-mobile {{ background: #ffd700; color: #111; border-radius: 10px; }}
        .mobile-nav .badge-msg {{ position: absolute; top: -2px; right: 6px; }}
        #loading_indicator {{ text-align: center; padding: 25px; color: #94a3b8; font-weight: bold; font-style: italic; background: #000; scroll-snap-align: start; height: 80px; }}
        @media (max-width: 768px) {{
            header nav {{ display: none; }}
            .burger-menu-btn {{ display: flex; }}
            .mobile-nav {{ display: flex; }}
            .video-card {{ max-width: 100%; width: 100vw; height: 100vh; }}
            .logo-permanent-watermark, .badge-boost-tag, .audio-control-badge {{ top: 65px; }}
            .video-info {{ bottom: 85px; }}
        }}
        .video-action-sidebar {{ position: absolute; bottom: 120px; right: 15px; display: flex; flex-direction: column; align-items: center; gap: 16px; z-index: 70; }}
        .action-item-container {{ display: flex; flex-direction: column; align-items: center; cursor: pointer; }}
        .action-circle-btn {{ width: 44px; height: 44px; background: rgba(0, 0, 0, 0.55); border: 1px solid rgba(255, 255, 255, 0.2); border-radius: 50%; display: flex; justify-content: center; align-items: center; font-size: 1.25rem; color: #ffffff; }}
        .action-circle-btn.liked {{ color: #ef4444; }}
        .action-circle-btn.followed {{ color: #22c55e; background: rgba(34, 197, 94, 0.2); border-color: #22c55e; }}
        .action-item-container span {{ font-size: 0.72rem; font-weight: bold; color: #ffffff; margin-top: 4px; text-shadow: 1px 1px 3px rgba(0,0,0,0.8); }}
        .giant-heart-popup {{ position: absolute; font-size: 5rem; color: #ef4444; opacity: 0; pointer-events: none; z-index: 80; }}
        .comment-drawer-overlay {{ position: fixed; top: 0; left: 0; right: 0; bottom: 0; background: rgba(0, 0, 0, 0.5); z-index: 2000; display: none; opacity: 0; transition: opacity 0.3s ease; }}
        .comment-drawer-overlay.active {{ display: block; opacity: 1; }}
        .comment-drawer-container {{ position: fixed; bottom: 0; left: 50%; transform: translate(-50%, 100%); width: 100%; max-width: 450px; height: 65vh; background: #ffffff; color: #111111; border-radius: 16px 16px 0 0; display: flex; flex-direction: column; z-index: 2001; transition: transform 0.3s ease; }}
        .comment-drawer-overlay.active .comment-drawer-container {{ transform: translate(-50%, 0); }}
        .comment-drawer-header {{ padding: 14px 20px; border-bottom: 1px solid #e2e8f0; display: flex; justify-content: space-between; align-items: center; }}
        .comment-drawer-body {{ flex: 1; padding: 15px 20px; overflow-y: auto; display: flex; flex-direction: column; gap: 12px; }}
        .comment-drawer-footer {{ padding: 12px 15px; border-top: 1px solid #e2e8f0; display: flex; gap: 10px; align-items: center; background: #ffffff; }}
        .comment-input-field {{ flex: 1; padding: 10px 16px; border: none; background: #f1f5f9; border-radius: 20px; outline: none; font-size: 0.9rem; }}
        #pwaInstallBar {{ display: none; position: fixed; bottom: 68px; left: 12px; right: 12px; background: #111; color: #fff; border-radius: 14px; padding: 12px 14px; z-index: 1500; align-items: center; gap: 10px; box-shadow: 0 8px 24px rgba(0,0,0,.45); border: 1px solid rgba(255,255,255,.15); }}
        #pwaInstallBar img {{ width: 40px; height: 40px; border-radius: 10px; object-fit: cover; flex-shrink: 0; }}
        #pwaInstallBar .pwa-txt {{ flex: 1; min-width: 0; }}
        #pwaInstallBar .pwa-btn {{ background: #ffd700; color: #111; border: none; border-radius: 99px; padding: 10px 16px; font-weight: 800; cursor: pointer; }}
        #pwaInstallBar .pwa-close {{ background: none; border: none; color: #fff; font-size: 18px; cursor: pointer; }}
    </style>
</head>
<body>
    <header>
        <a href="/" class="logo-box"><img src="/logo.png" alt="Logo Awlelo"> Awlelo</a>
        <nav>
            <a href="/dashboard"><i class="fa-solid fa-shop"></i> Mon Espace</a>
            <a href="/inscription"><i class="fa-solid fa-user"></i> Se connecter / S'inscrire</a>
            <a href="/messagerie"><i class="fa-solid fa-comments"></i> Messages {badge_msg_html}</a>
            <a href="/groupes"><i class="fa-solid fa-users"></i> Groupes</a>
            <a href="/momo" class="btn-falepay"><i class="fa-solid fa-wallet"></i> Portefeuille MoMo</a>
            <button type="button" class="btn-installer" id="btnInstallerHeader" onclick="declencherInstallation()" style="border:none;cursor:pointer;padding:8px 12px;font-size:.9rem"><i class="fa-solid fa-download"></i> Installer</button>
        </nav>
        <button class="burger-menu-btn" onclick="basculerMenuDeroulantMobile()"><i class="fa-solid fa-bars" id="burger_icon"></i></button>
    </header>

    <div class="dropdown-mobile-nav" id="dropdown_menu">
        <div class="titre-section">Compte</div>
        <a href="/inscription"><i class="fa-solid fa-user"></i> Se connecter / S'inscrire</a>
        {connecte_banner}
        <div class="titre-section">Gagner + Economiser</div>
        <a href="/groupes"><i class="fa-solid fa-users"></i> Groupes & Cagnottes</a>
        <a href="/dashboard"><i class="fa-solid fa-house"></i> Mon espace / Parrainage</a>
        <div class="titre-section">Services</div>
        <a href="/messagerie"><i class="fa-solid fa-comments"></i> Messages {badge_msg_html}</a>
        <a href="/momo" class="btn-falepay"><i class="fa-solid fa-wallet"></i> Portefeuille MoMo</a>
        <div class="titre-section">Application</div>
        <a href="#" id="btnInstallerDropdown" onclick="declencherInstallation(); return false;" style="background:#ffd700;color:#111"><i class="fa-solid fa-download"></i> Installer Awlelo (plein ecran)</a>
    </div>

    <main class="video-container" id="video_feed_wrapper"></main>
    <div id="loading_indicator">⏳ Chargement des videos...</div>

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
                <h4>💬 Reponses (<span id="drawer_comm_count">0</span>)</h4>
                <button class="btn-close-drawer" onclick="fermerBoiteCommentaires()"><i class="fa-solid fa-xmark"></i></button>
            </div>
            <div class="comment-drawer-body" id="drawer_comments_pane"></div>
            <div class="comment-drawer-footer">
                <input type="hidden" id="drawer_target_video_id" value="0">
                <input type="text" id="drawer_input_text" class="comment-input-field" placeholder="Ajouter un commentaire...">
                <button onclick="soumettreCommentaireTiroir()" style="color: var(--primary); border:none; background:none; cursor:pointer; font-size:1.1rem;"><i class="fa-solid fa-paper-plane"></i></button>
            </div>
        </div>
    </div>

    <div id="pwaInstallBar">
      <img src="/logo.png" alt="Awlelo">
      <div class="pwa-txt"><b>Installer Awlelo</b><br><span id="pwaInstallTexte">Plus rapide, plein ecran, sans navigateur</span></div>
      <button id="pwaInstallBtn" class="pwa-btn" onclick="declencherInstallation()">Installer</button>
      <button class="pwa-close" onclick="fermerBarrePWA()">✕</button>
    </div>

    <script>
        let pageActuelle = 1;
        let chargementEnCours = false;
        let stopChargement = false;
        const conteneurFlux = document.getElementById('video_feed_wrapper');
        const indicateurCharge = document.getElementById('loading_indicator');
        const estConnecte = {"true" if connecte else "false"};
        const CSRF_TOKEN = {json.dumps(csrf)};
        const VAPID_PUBLIC = {json.dumps(vapid_public)};

        function basculerMenuDeroulantMobile() {{
            const menu = document.getElementById('dropdown_menu');
            const icone = document.getElementById('burger_icon');
            if (menu.classList.contains('active')) {{ menu.classList.remove('active'); icone.className = "fa-solid fa-bars"; }}
            else {{ menu.classList.add('active'); icone.className = "fa-solid fa-xmark"; }}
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
                        const badgeBoost = v.is_boosted ? `<span class="badge-boost-tag"><i class="fa-solid fa-bolt"></i> Sponsorise AwlePay</span>` : '';
                        const styleFollow = v.deja_abonne ? 'followed' : '';
                        const texteFollow = v.deja_abonne ? 'Abonne' : 'Suivre';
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
                                <h3>@${{v.createur}} 💬</h3>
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
                    indicateurCharge.innerHTML = "🎬 Fin du flux ! <a href='/inscription' style='color:#38bdf8;'>Connecte-toi</a> pour accéder à ton espace.";
                }}
            }})
            .catch(() => {{ chargementEnCours = false; indicateurCharge.textContent = "❌ Erreur de chargement vidéo."; }});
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
            fetch('/api_like.php', {{ method: 'POST', headers: {{ 'Content-Type': 'application/x-www-form-urlencoded' }}, body: 'video_id=' + videoId }});
        }}
        function gererActionAbonnementDirect(createurId, videoId) {{
            if (!estConnecte) {{ window.location.href = '/inscription'; return; }}
            fetch('/api_follow.php', {{ method: 'POST', headers: {{ 'Content-Type': 'application/x-www-form-urlencoded' }}, body: 'createur_id=' + createurId }});
        }}
        function ouvrirBoiteCommentaires(videoId) {{
            document.getElementById('drawer_target_video_id').value = videoId;
            document.getElementById('global_comment_overlay').classList.add('active');
            fetch('/api_commentaires.php?video_id=' + videoId).then(r => r.json()).then(d => {{
                const pane = document.getElementById('drawer_comments_pane');
                pane.innerHTML = (d.commentaires || []).map(c => `<p><b>${{c.pseudo}}</b>: ${{c.texte}}</p>`).join('') || '<p>Aucun commentaire.</p>';
            }});
        }}
        function fermerBoiteCommentaires() {{ document.getElementById('global_comment_overlay').classList.remove('active'); }}
        function soumettreCommentaireTiroir() {{
            if (!estConnecte) {{ window.location.href = '/inscription'; return; }}
            const vid = document.getElementById('drawer_target_video_id').value;
            const txt = document.getElementById('drawer_input_text').value.trim();
            if (!txt) return;
            fetch('/api_commentaires.php', {{ method: 'POST', headers: {{ 'Content-Type': 'application/x-www-form-urlencoded' }}, body: 'video_id=' + vid + '&texte=' + encodeURIComponent(txt) }})
            .then(() => {{ document.getElementById('drawer_input_text').value = ''; ouvrirBoiteCommentaires(vid); }});
        }}
        function declencherInstallation() {{ alert('Menu navigateur > Ajouter à l’écran d’accueil > Installer'); }}
        function fermerBarrePWA() {{ document.getElementById('pwaInstallBar').style.display = 'none'; }}

        extrairePaquetVideosFaletook();
    </script>
</body>
</html>"""
        self._send_html(html_page, sid, is_new)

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

        # --- À ajouter dans do_GET(self) de app.py ---

        # 1. Fichiers statiques (logo.png, manifest.webmanifest, sw.js, push_init.js, vidéos locales)
        if path.endswith((".png", ".jpg", ".jpeg", ".webp", ".svg", ".ico", ".js", ".webmanifest", ".mp4", ".webm")):
            rel_path = path.lstrip("/")
            file_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), rel_path)
            if os.path.isfile(file_path):
                mime = "application/octet-stream"
                if path.endswith(".png"): mime = "image/png"
                elif path.endswith((".jpg", ".jpeg")): mime = "image/jpeg"
                elif path.endswith(".js"): mime = "application/javascript; charset=utf-8"
                elif path.endswith(".webmanifest"): mime = "application/manifest+json; charset=utf-8"
                elif path.endswith(".mp4"): mime = "video/mp4"
                with open(file_path, "rb") as f:
                    content = f.read()
                self.send_response(200)
                self.send_header("Content-Type", mime)
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)
                return

        # 2. Page d'accueil : Flux Vidéo Immersif Awlelo
        if path in ("/", "/index.php"):
            self._render_index(sid, sess, is_new)
            return

        # 3. Flux AJAX des vidéos
        if path == "/charger_videos_ajax.php":
            page = int(qs.get("page", "1") or 1)
            uid = int(sess.get("user_id") or 0)
            res = executer_commande({"action": "get_videos_feed", "page": page, "user_id": uid})
            self._send_json(res)
            return

        # 4. Lecture des commentaires d'une vidéo
        if path == "/api_commentaires.php":
            vid = int(qs.get("video_id", "0") or 0)
            res = executer_commande({"action": "get_video_comments", "video_id": vid})
            self._send_json(res)
            return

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

        # --- À ajouter dans do_POST(self) de app.py (avant le contrôle CSRF global pour les endpoints fetch AJAX) ---

        if path == "/api_like.php":
            if not sess.get("user_id"):
                self._send_json({"ok": False}, 401)
                return
            res = executer_commande({
                "action": "toggle_video_like",
                "video_id": int(form.get("video_id", "0") or 0),
                "user_id": int(sess["user_id"]),
                "actor": str(sess.get("user_nom", "membre")),
            })
            self._send_json(res)
            return

        if path == "/api_follow.php":
            if not sess.get("user_id"):
                self._send_json({"ok": False}, 401)
                return
            res = executer_commande({
                "action": "toggle_video_follow",
                "createur_id": int(form.get("createur_id", "0") or 0),
                "follower_id": int(sess["user_id"]),
                "actor": str(sess.get("user_nom", "membre")),
            })
            self._send_json(res)
            return

        if path == "/api_commentaires.php":
            if not sess.get("user_id"):
                self._send_json({"success": False, "message": "Connecte-toi pour commenter."}, 401)
                return
            res = executer_commande({
                "action": "add_video_comment",
                "video_id": int(form.get("video_id", "0") or 0),
                "user_id": int(sess["user_id"]),
                "texte": form.get("texte", ""),
                "actor": str(sess.get("user_nom", "membre")),
            })
            self._send_json(res)
            return

        if path in ("/api_partage.php", "/push_subscribe.php"):
            self._send_json({"ok": True})
            return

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