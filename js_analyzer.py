#!/usr/bin/env python3
"""
JS Analyzer — Post-crawl JavaScript analysis for web application pentesting.

Conçu pour traiter la sortie de Katana/gospider/hakrawler et extraire :
- Endpoints API depuis les bundles JS
- Sourcemaps (et reconstruction du code source)
- Routes React/Vue/Angular
- Rôles et logique d'autorisation côté front
- Secrets, clés API, tokens hardcodés
- URLs internes et microservices

Architecture :
    - Phase 1 : Chargement et catégorisation des URLs crawlées
    - Phase 2 : Téléchargement des fichiers JS accessibles (avec retry + rate limit)
    - Phase 3 : Détection et extraction des sourcemaps
    - Phase 4 : Analyse statique par regex sur les bundles
    - Phase 5 : Génération du rapport

Chaque phase est indépendante et loggée. Si une phase échoue, les suivantes
continuent avec ce qui est disponible.

Usage :
    python3 js_analyzer.py -u https://target.com -f urls.txt -t <bearer_token>
    python3 js_analyzer.py -f urls.txt -t <token> --no-download  # analyse locale uniquement
    python3 js_analyzer.py -d js_dump/  # analyser un dossier déjà téléchargé
"""

import argparse
import hashlib
import json
import logging
import os
import re
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from urllib.parse import urljoin, urlparse

# ---------------------------------------------------------------------------
# On essaie d'importer requests. S'il n'est pas là, on propose de l'installer.
# ---------------------------------------------------------------------------
try:
    import requests
    from requests.adapters import HTTPAdapter
    from urllib3.util.retry import Retry
except ImportError:
    print("[!] 'requests' n'est pas installé.")
    print("    pip install requests --break-system-packages")
    sys.exit(1)

# ---------------------------------------------------------------------------
# Configuration du logging — deux handlers : console (couleur) + fichier
# ---------------------------------------------------------------------------
LOG_FORMAT = "%(asctime)s [%(levelname)-5s] %(message)s"
LOG_DATE = "%H:%M:%S"


class ColorFormatter(logging.Formatter):
    """Ajoute de la couleur ANSI au logging console."""

    COLORS = {
        logging.DEBUG: "\033[36m",     # Cyan
        logging.INFO: "\033[32m",      # Vert
        logging.WARNING: "\033[33m",   # Jaune
        logging.ERROR: "\033[31m",     # Rouge
        logging.CRITICAL: "\033[1;31m",# Rouge gras
    }
    RESET = "\033[0m"

    def format(self, record):
        color = self.COLORS.get(record.levelno, self.RESET)
        record.levelname = f"{color}{record.levelname}{self.RESET}"
        return super().format(record)


def setup_logging(output_dir: Path, verbose: bool = False) -> logging.Logger:
    logger = logging.getLogger("js_analyzer")
    logger.setLevel(logging.DEBUG if verbose else logging.INFO)

    # Console
    ch = logging.StreamHandler()
    ch.setLevel(logging.DEBUG if verbose else logging.INFO)
    ch.setFormatter(ColorFormatter(LOG_FORMAT, datefmt=LOG_DATE))
    logger.addHandler(ch)

    # Fichier (toujours debug pour avoir la trace complète)
    log_file = output_dir / "analyzer.log"
    fh = logging.FileHandler(log_file, mode="w", encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(logging.Formatter(LOG_FORMAT, datefmt=LOG_DATE))
    logger.addHandler(fh)

    return logger


# ---------------------------------------------------------------------------
# Dataclasses pour structurer les résultats
# ---------------------------------------------------------------------------
@dataclass
class Finding:
    """Un résultat d'analyse individuel."""
    category: str       # api_endpoint, route, role, secret, internal_url, sourcemap
    value: str          # La valeur trouvée
    source_file: str    # Fichier JS source
    line_number: int = 0
    context: str = ""   # Ligne complète pour le contexte
    severity: str = "info"  # info, low, medium, high, critical


@dataclass
class AnalysisReport:
    """Agrège tous les findings."""
    target: str = ""
    findings: list = field(default_factory=list)
    stats: dict = field(default_factory=dict)

    def add(self, finding: Finding):
        self.findings.append(finding)

    def by_category(self, cat: str) -> list:
        return [f for f in self.findings if f.category == cat]

    def summary(self) -> dict:
        cats = set(f.category for f in self.findings)
        return {cat: len(self.by_category(cat)) for cat in sorted(cats)}


# ---------------------------------------------------------------------------
# Phase 1 : Chargement et catégorisation des URLs
# ---------------------------------------------------------------------------
# Pourquoi ces extensions ? On veut séparer ce qui est analysable (JS)
# de ce qui est juste du bruit (images, fonts). Les CSS peuvent parfois
# contenir des URLs intéressantes mais c'est secondaire.
# ---------------------------------------------------------------------------
JS_EXTENSIONS = {".js", ".mjs", ".jsx", ".ts", ".tsx"}
STATIC_EXTENSIONS = {".css", ".png", ".jpg", ".jpeg", ".gif", ".svg",
                     ".woff", ".woff2", ".ttf", ".eot", ".ico", ".map"}


def load_urls(filepath: str, logger: logging.Logger) -> dict:
    """
    Charge le fichier d'URLs et les catégorise.

    Returns dict avec clés : js, css, routes, static, sourcemaps, all
    """
    categories = {
        "js": [], "css": [], "routes": [], "static": [],
        "sourcemaps": [], "all": []
    }

    if not os.path.isfile(filepath):
        logger.error(f"Fichier introuvable : {filepath}")
        logger.error("Vérifie le chemin. Si tu viens de lancer katana, "
                     "le fichier est peut-être pas encore écrit (flush).")
        return categories

    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        raw_lines = f.readlines()

    logger.info(f"Fichier chargé : {len(raw_lines)} lignes brutes")

    seen = set()
    for line in raw_lines:
        url = line.strip()
        if not url or url in seen:
            continue
        seen.add(url)
        categories["all"].append(url)

        parsed = urlparse(url)
        ext = Path(parsed.path).suffix.lower()

        if ext == ".map":
            categories["sourcemaps"].append(url)
        elif ext in JS_EXTENSIONS:
            categories["js"].append(url)
        elif ext == ".css":
            categories["css"].append(url)
        elif ext in STATIC_EXTENSIONS:
            categories["static"].append(url)
        else:
            # Pas d'extension statique connue → probablement une route applicative
            categories["routes"].append(url)

    for cat, urls in categories.items():
        if cat != "all":
            logger.info(f"  {cat:>12s} : {len(urls):>4d} URLs")

    return categories


# ---------------------------------------------------------------------------
# Phase 2 : Téléchargement des fichiers JS
# ---------------------------------------------------------------------------
# On utilise un pool de threads avec retry automatique.
# Pourquoi requests + retry plutôt que aiohttp ? Plus simple à debugger,
# et pour du pentest on n'a pas besoin de 10K requêtes/sec.
# ---------------------------------------------------------------------------

def build_session(token: Optional[str] = None, proxy: Optional[str] = None,
                  logger: logging.Logger = None,
                  extra_headers: list = None) -> requests.Session:
    """
    Construit une session requests avec :
    - Retry automatique (3 tentatives, backoff exponentiel)
    - Headers réalistes (User-Agent Chrome)
    - Bearer token si fourni
    - Proxy si fourni (pour Burp)
    """
    session = requests.Session()

    # Retry strategy : 3 essais, backoff x2, sur 429/500/502/503/504
    retry = Retry(
        total=3,
        backoff_factor=1,
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET"],
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("http://", adapter)
    session.mount("https://", adapter)

    session.headers.update({
        "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                       "AppleWebKit/537.36 (KHTML, like Gecko) "
                       "Chrome/131.0.0.0 Safari/537.36"),
        "Accept": "*/*",
        "Accept-Language": "en-US,en;q=0.9",
    })

    if token:
        # Nettoyer le token si l'utilisateur a passé le header complet
        # Gère : "Authorization: Bearer xxx", "Bearer xxx", ou juste "xxx"
        clean_token = token.strip()
        if clean_token.lower().startswith("authorization:"):
            clean_token = clean_token.split(":", 1)[1].strip()
        if clean_token.lower().startswith("bearer "):
            clean_token = clean_token[7:].strip()

        session.headers["Authorization"] = f"Bearer {clean_token}"
        if logger:
            if clean_token != token.strip():
                logger.info("Token nettoyé (préfixe Authorization/Bearer retiré)")
            logger.debug(f"Token configuré (longueur: {len(clean_token)} chars)")

    if proxy:
        session.proxies = {"http": proxy, "https": proxy}
        session.verify = False  # Burp/ZAP avec cert self-signed
        if logger:
            logger.info(f"Proxy configuré : {proxy}")
        # Supprimer les warnings SSL quand on utilise un proxy
        import urllib3
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    # Headers custom (ex: Cookie, X-CSRF-Token, etc.)
    if extra_headers:
        for h in extra_headers:
            if ":" in h:
                key, val = h.split(":", 1)
                session.headers[key.strip()] = val.strip()
                if logger:
                    logger.debug(f"Header custom ajouté : {key.strip()}")
            else:
                if logger:
                    logger.warning(f"Header ignoré (pas de ':') : {h}")

    return session


def download_file(session: requests.Session, url: str, output_dir: Path,
                  logger: logging.Logger) -> Optional[Path]:
    """
    Télécharge un fichier et le sauvegarde.
    Le nom est un hash MD5 de l'URL + l'extension originale pour pouvoir
    retrouver quel fichier correspond à quelle URL.
    """
    try:
        resp = session.get(url, timeout=15)
        logger.debug(f"GET {url} → {resp.status_code} "
                     f"({len(resp.content)} bytes)")

        if resp.status_code == 403:
            logger.warning(f"403 Forbidden : {url} — "
                          "probablement derrière un WAF ou nécessite un cookie de session")
            return None
        elif resp.status_code == 404:
            logger.debug(f"404 Not Found : {url}")
            return None
        elif resp.status_code != 200:
            logger.warning(f"HTTP {resp.status_code} : {url}")
            return None

        # Vérifier que c'est bien du JS et pas une redirection vers le SPA
        content_type = resp.headers.get("Content-Type", "")
        if "text/html" in content_type and url.endswith(".js"):
            logger.warning(f"Redirection SPA détectée pour {url} "
                          "(Content-Type: text/html au lieu de JS)")
            return None

        # Nommage : hash_url + extension originale
        ext = Path(urlparse(url).path).suffix or ".js"
        filename = hashlib.md5(url.encode()).hexdigest()[:12] + ext
        output_path = output_dir / filename

        output_path.write_bytes(resp.content)

        # Créer un index URL → fichier pour la traçabilité
        index_file = output_dir / "url_index.txt"
        with open(index_file, "a", encoding="utf-8") as f:
            f.write(f"{filename}\t{url}\n")

        return output_path

    except requests.exceptions.ConnectionError as e:
        logger.error(f"Connexion échouée pour {url}: {e}")
        logger.debug("  → Vérifie que la cible est up et que ton réseau est OK")
        return None
    except requests.exceptions.Timeout:
        logger.error(f"Timeout (15s) pour {url}")
        return None
    except requests.exceptions.RequestException as e:
        logger.error(f"Erreur requête pour {url}: {e}")
        return None


def download_all_js(urls: list, output_dir: Path, session: requests.Session,
                    logger: logging.Logger, max_workers: int = 5,
                    delay: float = 0.2) -> list:
    """
    Télécharge tous les JS en parallèle.

    max_workers=5 et delay=0.2 : compromis entre vitesse et discrétion.
    En pentest on ne veut pas se faire bloquer par un WAF rate-limit.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    downloaded = []
    failed = []

    logger.info(f"Téléchargement de {len(urls)} fichiers JS "
                f"({max_workers} threads, {delay}s delay)")

    # Vider l'index précédent
    index_file = output_dir / "url_index.txt"
    if index_file.exists():
        index_file.unlink()

    def _download_with_delay(url):
        time.sleep(delay)
        return url, download_file(session, url, output_dir, logger)

    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = {executor.submit(_download_with_delay, url): url
                   for url in urls}

        for future in as_completed(futures):
            url = futures[future]
            try:
                _, result = future.result()
                if result:
                    downloaded.append(result)
                else:
                    failed.append(url)
            except Exception as e:
                logger.error(f"Exception non gérée pour {url}: {e}")
                failed.append(url)

    logger.info(f"Téléchargement terminé : {len(downloaded)} OK, "
                f"{len(failed)} échoués")

    if failed:
        failed_file = output_dir / "failed_downloads.txt"
        failed_file.write_text("\n".join(failed), encoding="utf-8")
        logger.info(f"URLs échouées sauvegardées dans {failed_file}")

    return downloaded


# ---------------------------------------------------------------------------
# Phase 3 : Détection et extraction des sourcemaps
# ---------------------------------------------------------------------------
# Les sourcemaps sont le jackpot en pentest : elles contiennent le code
# source original (React, Vue, etc.) non minifié. On cherche :
# 1. Les URLs .map déjà trouvées par Katana
# 2. Les commentaires //# sourceMappingURL= dans les JS téléchargés
# 3. Le header HTTP SourceMap: dans les réponses
# ---------------------------------------------------------------------------

def find_sourcemaps_in_files(js_dir: Path, logger: logging.Logger) -> list:
    """Cherche les références sourcemap dans les fichiers JS téléchargés."""
    sourcemap_refs = []
    pattern = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)")

    for js_file in js_dir.glob("*.js"):
        try:
            content = js_file.read_text(encoding="utf-8", errors="ignore")
            # La directive sourcemap est toujours à la fin du fichier
            # On ne lit que les 500 derniers caractères pour être efficace
            tail = content[-500:]
            match = pattern.search(tail)
            if match:
                map_ref = match.group(1)
                logger.info(f"Sourcemap trouvée dans {js_file.name}: {map_ref}")
                sourcemap_refs.append((js_file, map_ref))
        except Exception as e:
            logger.debug(f"Erreur lecture {js_file}: {e}")

    return sourcemap_refs


def download_sourcemaps(sourcemap_refs: list, base_url: str,
                        session: requests.Session, output_dir: Path,
                        logger: logging.Logger,
                        crawled_sourcemaps: list = None) -> list:
    """
    Télécharge les sourcemaps trouvées.
    Gère les URLs relatives et absolues.
    """
    maps_dir = output_dir / "sourcemaps"
    maps_dir.mkdir(exist_ok=True)
    downloaded = []

    # Commencer par les .map découvertes directement par Katana
    all_map_urls = set()
    if crawled_sourcemaps:
        all_map_urls.update(crawled_sourcemaps)

    # Résoudre les URLs des sourcemaps trouvées dans les JS
    # Charger l'index URL pour résoudre les chemins relatifs
    url_index = {}
    index_file = output_dir / "url_index.txt"
    if index_file.exists():
        for line in index_file.read_text().strip().split("\n"):
            if "\t" in line:
                fname, url = line.split("\t", 1)
                url_index[fname] = url

    for js_file, map_ref in sourcemap_refs:
        if map_ref.startswith(("http://", "https://")):
            all_map_urls.add(map_ref)
        elif map_ref.startswith("data:"):
            # Sourcemap inline (base64) — on la décode directement
            logger.info(f"Sourcemap inline détectée dans {js_file.name}")
            try:
                import base64
                b64_data = map_ref.split(",", 1)[1]
                decoded = base64.b64decode(b64_data)
                out = maps_dir / f"{js_file.stem}_inline.map"
                out.write_bytes(decoded)
                downloaded.append(out)
                logger.info(f"  → Décodée : {out}")
            except Exception as e:
                logger.error(f"  → Erreur décodage inline map: {e}")
        else:
            # URL relative — résoudre par rapport à l'URL originale du JS
            original_url = url_index.get(js_file.name, base_url)
            resolved = urljoin(original_url, map_ref)
            all_map_urls.add(resolved)

    logger.info(f"Sourcemaps à télécharger : {len(all_map_urls)}")

    for map_url in all_map_urls:
        try:
            resp = session.get(map_url, timeout=15)
            if resp.status_code == 200 and "html" not in resp.headers.get("Content-Type", ""):
                fname = hashlib.md5(map_url.encode()).hexdigest()[:12] + ".map"
                out = maps_dir / fname
                out.write_bytes(resp.content)
                downloaded.append(out)
                logger.info(f"Sourcemap téléchargée : {map_url}")

                # Tenter d'extraire les fichiers sources du .map
                extract_sourcemap_sources(out, maps_dir, logger)
            else:
                logger.debug(f"Sourcemap inaccessible ({resp.status_code}): {map_url}")
        except Exception as e:
            logger.warning(f"Erreur téléchargement sourcemap {map_url}: {e}")

    return downloaded


def extract_sourcemap_sources(map_file: Path, output_dir: Path,
                              logger: logging.Logger):
    """
    Parse un fichier .map JSON et extrait les fichiers sources originaux.
    Structure d'un sourcemap : { sources: [...], sourcesContent: [...] }
    """
    try:
        data = json.loads(map_file.read_text(encoding="utf-8", errors="ignore"))
    except json.JSONDecodeError:
        logger.warning(f"Sourcemap invalide (pas du JSON) : {map_file}")
        return

    sources = data.get("sources", [])
    contents = data.get("sourcesContent", [])

    if not contents:
        logger.info(f"Sourcemap sans sourcesContent (juste les mappings) : {map_file}")
        return

    logger.info(f"Extraction de {len(contents)} fichiers source depuis {map_file.name}")
    extracted_dir = output_dir / "extracted" / map_file.stem

    for i, (src, content) in enumerate(zip(sources, contents)):
        if content is None:
            continue

        # Nettoyer le chemin (enlever webpack:// etc.)
        clean_path = re.sub(r"^(webpack://[^/]*/|\.?/)", "", src)
        # Éviter les path traversal
        clean_path = clean_path.replace("..", "_").lstrip("/")

        if not clean_path:
            clean_path = f"unknown_{i}"

        out_path = extracted_dir / clean_path
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(content, encoding="utf-8")
            logger.debug(f"  Extrait : {clean_path}")
        except (OSError, ValueError) as e:
            logger.debug(f"  Erreur écriture {clean_path}: {e}")

    logger.info(f"  → Sources extraites dans {extracted_dir}")


# ---------------------------------------------------------------------------
# Phase 4 : Analyse statique des fichiers JS
# ---------------------------------------------------------------------------
# Chaque fonction d'extraction utilise des regex compilées pour la perf.
# On retourne des objets Finding pour standardiser les résultats.
# ---------------------------------------------------------------------------

# --- Patterns compilés (performance sur de gros bundles) ---

# Endpoints API : /api/v1/users, /v2/auth/login, etc.
RE_API_ENDPOINTS = re.compile(
    r"""(?:["'`])"""                        # Ouverture quote
    r"""("""
    r"""/(?:api|v[0-9]+)"""                 # Commence par /api ou /v1, /v2...
    r"""(?:/[a-zA-Z0-9_\-\{\}\.\:]+)+"""    # Segments de path
    r""")"""
    r"""(?:["'`])""",                       # Fermeture quote
    re.VERBOSE
)

# Routes applicatives : path="/admin/users", to="/dashboard"
RE_ROUTES = re.compile(
    r"""(?:path|to|href|navigate|push|replace)\s*[:=(\s]+\s*"""
    r"""["'`](/[a-zA-Z0-9/_\-\.\:\*]+)["'`]""",
    re.IGNORECASE
)

# Appels fetch/axios avec URL
RE_FETCH_CALLS = re.compile(
    r"""(?:fetch|axios\.(?:get|post|put|patch|delete)|\.(?:get|post|put|delete))\s*\(\s*"""
    r"""["'`]([^"'`\s]+)["'`]""",
    re.IGNORECASE
)

# Rôles et permissions
RE_ROLES = re.compile(
    r"""(?:role|permission|isAdmin|is_admin|isOperator|canAccess|userRole|"""
    r"""requiredRole|allowedRoles|hasPermission|checkRole|ROLE_|role_)"""
    r"""[\s:='"(]+\s*"""
    r"""["'`]?([A-Za-z_]+)["'`]?""",
    re.IGNORECASE
)

# Secrets et clés API
# Pourquoi ces patterns ? Ce sont les noms de variables les plus courants
# pour stocker des secrets dans du code frontend (erreur classique de dev)
RE_SECRETS = re.compile(
    r"""(?:"""
    r"""(?:api[_-]?key|apikey|secret[_-]?key|access[_-]?key|"""
    r"""private[_-]?key|auth[_-]?token|jwt[_-]?secret|"""
    r"""REACT_APP_|NEXT_PUBLIC_|VUE_APP_|VITE_)"""
    r"""[\s:='"]+"""
    r"""["'`]([^"'`\s]{8,})["'`]"""     # Au moins 8 chars pour éviter le bruit
    r""")""",
    re.IGNORECASE
)

# URLs internes / microservices
RE_INTERNAL_URLS = re.compile(
    r"""["'`](https?://(?:"""
    r"""(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|"""
    r"""192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)"""
    r"""(?::\d+)?"""
    r"""(?:/[a-zA-Z0-9/_\-\.]*)?"""
    r"""|"""
    r"""[a-zA-Z0-9\-]+\.(?:internal|local|corp|intra|dev|staging|test)"""
    r"""(?:\.[a-z]+)?"""
    r"""(?::\d+)?"""
    r"""(?:/[a-zA-Z0-9/_\-\.]*)?"""
    r"""))["'`]""",
    re.IGNORECASE
)

# Auth patterns : localStorage.getItem("token"), jwt_decode, etc.
RE_AUTH_PATTERNS = re.compile(
    r"""(?:"""
    r"""localStorage\.(?:get|set)Item\s*\(\s*["'`]([^"'`]+)["'`]"""
    r"""|sessionStorage\.(?:get|set)Item\s*\(\s*["'`]([^"'`]+)["'`]"""
    r"""|document\.cookie"""
    r"""|jwt[_-]?decode|jwtDecode|jose\.|jsonwebtoken"""
    r"""|atob\s*\("""
    r""")""",
    re.IGNORECASE
)

# Headers custom (souvent révélateurs de l'architecture)
RE_HEADERS = re.compile(
    r"""["'`](X-[A-Za-z\-]+|Authorization|x-api-key|x-tenant-id|"""
    r"""x-org-id|x-user-role)["'`]\s*:\s*""",
    re.IGNORECASE
)

# Components protégés (React Router patterns)
RE_PROTECTED_ROUTES = re.compile(
    r"""<\s*(?:PrivateRoute|ProtectedRoute|RoleProtectedRoute|"""
    r"""AuthRoute|AdminRoute|RequireAuth)"""
    r"""[^>]*(?:path|element|component|render)\s*=\s*"""
    r"""[{'"](.*?)['"}]""",
    re.IGNORECASE | re.DOTALL
)

# Commentaires de debug laissés par les devs (gold mine)
RE_DEBUG_COMMENTS = re.compile(
    r"""(?://|/\*)\s*(?:TODO|FIXME|HACK|BUG|XXX|TEMP|DEBUG|SECURITY)\s*:?\s*(.+?)(?:\*/|\n|$)""",
    re.IGNORECASE
)


def analyze_file(filepath: Path, logger: logging.Logger) -> list:
    """
    Analyse un fichier JS unique et retourne une liste de Finding.
    """
    findings = []

    try:
        content = filepath.read_text(encoding="utf-8", errors="ignore")
    except Exception as e:
        logger.error(f"Impossible de lire {filepath}: {e}")
        return findings

    lines = content.split("\n")
    fname = filepath.name

    # Pour chaque pattern, on scanne le contenu complet pour les regex simples
    # et ligne par ligne pour avoir le numéro de ligne et le contexte

    # --- API Endpoints ---
    for match in RE_API_ENDPOINTS.finditer(content):
        endpoint = match.group(1)
        # Trouver le numéro de ligne approximatif
        pos = match.start()
        line_num = content[:pos].count("\n") + 1
        findings.append(Finding(
            category="api_endpoint",
            value=endpoint,
            source_file=fname,
            line_number=line_num,
            context=_get_context(content, pos),
            severity="medium"
        ))

    # --- Fetch/Axios calls ---
    for match in RE_FETCH_CALLS.finditer(content):
        url = match.group(1)
        pos = match.start()
        line_num = content[:pos].count("\n") + 1
        findings.append(Finding(
            category="api_endpoint",
            value=f"[CALL] {url}",
            source_file=fname,
            line_number=line_num,
            context=_get_context(content, pos),
            severity="medium"
        ))

    # --- Routes ---
    for match in RE_ROUTES.finditer(content):
        route = match.group(1)
        # Filtrer les routes trop génériques
        if route in ("/", "/#", "/undefined") or len(route) < 3:
            continue
        pos = match.start()
        line_num = content[:pos].count("\n") + 1
        findings.append(Finding(
            category="route",
            value=route,
            source_file=fname,
            line_number=line_num,
            context=_get_context(content, pos),
            severity="info"
        ))

    # --- Rôles et permissions ---
    for match in RE_ROLES.finditer(content):
        role = match.group(1)
        # Filtrer le bruit (noms de variables trop courts)
        if len(role) < 3 or role.lower() in ("get", "set", "new", "the", "for"):
            continue
        pos = match.start()
        line_num = content[:pos].count("\n") + 1
        findings.append(Finding(
            category="role",
            value=role,
            source_file=fname,
            line_number=line_num,
            context=_get_context(content, pos),
            severity="high"
        ))

    # --- Secrets ---
    for match in RE_SECRETS.finditer(content):
        secret_val = match.group(1)
        pos = match.start()
        line_num = content[:pos].count("\n") + 1
        findings.append(Finding(
            category="secret",
            value=_mask_secret(secret_val),
            source_file=fname,
            line_number=line_num,
            context=_get_context(content, pos, mask=True),
            severity="critical"
        ))

    # --- URLs internes ---
    for match in RE_INTERNAL_URLS.finditer(content):
        url = match.group(1)
        pos = match.start()
        line_num = content[:pos].count("\n") + 1
        findings.append(Finding(
            category="internal_url",
            value=url,
            source_file=fname,
            line_number=line_num,
            context=_get_context(content, pos),
            severity="high"
        ))

    # --- Auth patterns ---
    for match in RE_AUTH_PATTERNS.finditer(content):
        storage_key = match.group(1) or match.group(2) or match.group(0)
        pos = match.start()
        line_num = content[:pos].count("\n") + 1
        findings.append(Finding(
            category="auth_pattern",
            value=storage_key.strip(),
            source_file=fname,
            line_number=line_num,
            context=_get_context(content, pos),
            severity="high"
        ))

    # --- Headers custom ---
    for match in RE_HEADERS.finditer(content):
        header = match.group(1)
        pos = match.start()
        line_num = content[:pos].count("\n") + 1
        findings.append(Finding(
            category="header",
            value=header,
            source_file=fname,
            line_number=line_num,
            context=_get_context(content, pos),
            severity="info"
        ))

    # --- Protected Routes (composants React) ---
    for match in RE_PROTECTED_ROUTES.finditer(content):
        route_info = match.group(0)[:200]
        pos = match.start()
        line_num = content[:pos].count("\n") + 1
        findings.append(Finding(
            category="protected_route",
            value=route_info.strip(),
            source_file=fname,
            line_number=line_num,
            context=_get_context(content, pos),
            severity="high"
        ))

    # --- Debug comments ---
    for match in RE_DEBUG_COMMENTS.finditer(content):
        comment = match.group(1).strip()
        if len(comment) < 5:
            continue
        pos = match.start()
        line_num = content[:pos].count("\n") + 1
        findings.append(Finding(
            category="debug_comment",
            value=comment[:200],
            source_file=fname,
            line_number=line_num,
            severity="low"
        ))

    logger.debug(f"  {fname}: {len(findings)} findings")
    return findings


def _get_context(content: str, pos: int, length: int = 150, mask: bool = False) -> str:
    """Extrait le contexte autour d'un match pour le rapport."""
    start = max(0, pos - 50)
    end = min(len(content), pos + length)
    ctx = content[start:end].replace("\n", " ").strip()
    if mask:
        # Masquer les potentiels secrets dans le contexte
        ctx = re.sub(r'["\'`]([A-Za-z0-9+/=_\-]{12,})["\'\`]',
                     '"[MASKED]"', ctx)
    return ctx


def _mask_secret(value: str) -> str:
    """Masque un secret en gardant le début et la fin pour identification."""
    if len(value) <= 8:
        return value[:2] + "***" + value[-2:]
    return value[:4] + "***" + value[-4:]


def analyze_all_files(js_dir: Path, logger: logging.Logger) -> list:
    """Analyse tous les fichiers JS d'un répertoire."""
    all_findings = []
    js_files = list(js_dir.glob("*.js"))

    # Aussi analyser les sources extraites des sourcemaps
    extracted_dir = js_dir / "sourcemaps" / "extracted"
    if extracted_dir.exists():
        for ext in ["*.js", "*.jsx", "*.ts", "*.tsx"]:
            js_files.extend(extracted_dir.rglob(ext))

    logger.info(f"Analyse de {len(js_files)} fichiers...")

    for js_file in js_files:
        findings = analyze_file(js_file, logger)
        all_findings.extend(findings)

    # Dédupliquer par (category, value) en gardant le premier
    seen = set()
    unique = []
    for f in all_findings:
        key = (f.category, f.value)
        if key not in seen:
            seen.add(key)
            unique.append(f)

    logger.info(f"Total : {len(unique)} findings uniques "
                f"(sur {len(all_findings)} bruts)")

    return unique


# ---------------------------------------------------------------------------
# Phase 5 : Génération du rapport
# ---------------------------------------------------------------------------

def generate_report(report: AnalysisReport, output_dir: Path,
                    logger: logging.Logger):
    """
    Génère 3 formats de rapport :
    - Texte structuré (lecture rapide dans le terminal)
    - JSON (pour intégration pipeline)
    - Markdown (pour le rapport de pentest)
    """
    # --- Rapport texte ---
    txt_path = output_dir / "report.txt"
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write(f"{'='*70}\n")
        f.write(f" JS ANALYZER REPORT — {report.target}\n")
        f.write(f" {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"{'='*70}\n\n")

        summary = report.summary()
        f.write("SUMMARY\n")
        f.write("-" * 40 + "\n")
        for cat, count in sorted(summary.items(), key=lambda x: -x[1]):
            f.write(f"  {cat:<20s} : {count}\n")
        f.write(f"\n  {'TOTAL':<20s} : {len(report.findings)}\n\n")

        # Grouper par catégorie, trier par sévérité
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        for cat in sorted(summary.keys()):
            findings = sorted(report.by_category(cat),
                            key=lambda x: severity_order.get(x.severity, 5))
            f.write(f"\n{'='*70}\n")
            f.write(f" [{cat.upper()}] — {len(findings)} findings\n")
            f.write(f"{'='*70}\n\n")

            for finding in findings:
                sev = finding.severity.upper()
                f.write(f"  [{sev:>8s}] {finding.value}\n")
                f.write(f"            Source: {finding.source_file}")
                if finding.line_number:
                    f.write(f":{finding.line_number}")
                f.write("\n")
                if finding.context:
                    f.write(f"            Context: {finding.context[:120]}\n")
                f.write("\n")

    logger.info(f"Rapport texte : {txt_path}")

    # --- Rapport JSON ---
    json_path = output_dir / "report.json"
    json_data = {
        "target": report.target,
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "summary": summary,
        "findings": [
            {
                "category": f.category,
                "value": f.value,
                "source_file": f.source_file,
                "line_number": f.line_number,
                "severity": f.severity,
                "context": f.context,
            }
            for f in report.findings
        ]
    }

    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(json_data, f, indent=2, ensure_ascii=False)

    logger.info(f"Rapport JSON  : {json_path}")

    # --- Rapport Markdown ---
    md_path = output_dir / "report.md"
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(f"# JS Analyzer Report\n\n")
        f.write(f"**Target:** `{report.target}`  \n")
        f.write(f"**Date:** {time.strftime('%Y-%m-%d %H:%M:%S')}  \n")
        f.write(f"**Total findings:** {len(report.findings)}\n\n")

        f.write("## Summary\n\n")
        f.write("| Category | Count |\n|---|---|\n")
        for cat, count in sorted(summary.items(), key=lambda x: -x[1]):
            f.write(f"| {cat} | {count} |\n")

        for cat in sorted(summary.keys()):
            findings = sorted(report.by_category(cat),
                            key=lambda x: severity_order.get(x.severity, 5))
            f.write(f"\n## {cat.replace('_', ' ').title()}\n\n")

            for finding in findings:
                sev_badge = {"critical": "🔴", "high": "🟠", "medium": "🟡",
                           "low": "🔵", "info": "⚪"}.get(finding.severity, "⚪")
                f.write(f"- {sev_badge} **{finding.value}**\n")
                f.write(f"  - Source: `{finding.source_file}")
                if finding.line_number:
                    f.write(f":{finding.line_number}")
                f.write("`\n")
                if finding.context:
                    f.write(f"  - Context: `{finding.context[:100]}`\n")

    logger.info(f"Rapport MD    : {md_path}")


# ---------------------------------------------------------------------------
# Phase bonus : Extraction des routes depuis le HTML principal
# ---------------------------------------------------------------------------

def extract_js_from_html(base_url: str, session: requests.Session,
                         logger: logging.Logger) -> list:
    """
    Récupère la page d'accueil et extrait les URLs des bundles JS.
    Utile quand on n'a pas de fichier Katana mais qu'on veut quand même
    analyser les JS de l'app.
    """
    js_urls = []
    try:
        resp = session.get(base_url, timeout=15)
        if resp.status_code != 200:
            logger.warning(f"Page d'accueil inaccessible ({resp.status_code})")
            return js_urls

        # Chercher les <script src="...">
        for match in re.finditer(r'<script[^>]+src=["\'](.*?)["\']', resp.text):
            src = match.group(1)
            full_url = urljoin(base_url, src)
            js_urls.append(full_url)
            logger.debug(f"  JS trouvé dans HTML : {full_url}")

        # Chercher aussi dans les preload/modulepreload
        for match in re.finditer(r'<link[^>]+href=["\'](.*?\.m?js)["\']', resp.text):
            href = match.group(1)
            full_url = urljoin(base_url, href)
            js_urls.append(full_url)

        logger.info(f"JS extraits du HTML : {len(js_urls)}")

    except Exception as e:
        logger.error(f"Erreur extraction HTML : {e}")

    return js_urls


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="JS Analyzer — Post-crawl JavaScript analysis for pentest",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples :
  # Analyse complète depuis un fichier Katana
  python3 js_analyzer.py -u https://target.com -f urls.txt -t <bearer>

  # Avec proxy Burp
  python3 js_analyzer.py -f urls.txt -t <token> --proxy http://127.0.0.1:8080

  # Analyser un dossier JS déjà téléchargé
  python3 js_analyzer.py -d js_dump/

  # Juste crawler le HTML et analyser les bundles
  python3 js_analyzer.py -u https://target.com -t <token>

  # Mode verbose pour debug
  python3 js_analyzer.py -f urls.txt -t <token> -v
        """
    )
    parser.add_argument("-u", "--url", help="URL de base de la cible")
    parser.add_argument("-f", "--file", help="Fichier d'URLs (sortie Katana/gospider)")
    parser.add_argument("-d", "--dir",
                        help="Dossier de fichiers JS déjà téléchargés (skip download)")
    parser.add_argument("-t", "--token",
                        help="Bearer token (JWT brut, 'Bearer xxx', ou 'Authorization: Bearer xxx')")
    parser.add_argument("-H", "--header", action="append", default=[],
                        help="Header custom, repeatable (ex: -H 'Cookie: sess=abc' -H 'X-Tenant: 1')")
    parser.add_argument("-o", "--output", default="js_analysis",
                        help="Répertoire de sortie (défaut: js_analysis)")
    parser.add_argument("--proxy", help="Proxy HTTP (ex: http://127.0.0.1:8080)")
    parser.add_argument("--threads", type=int, default=5,
                        help="Threads de téléchargement (défaut: 5)")
    parser.add_argument("--delay", type=float, default=0.2,
                        help="Délai entre requêtes en secondes (défaut: 0.2)")
    parser.add_argument("--no-download", action="store_true",
                        help="Skip le téléchargement, analyser uniquement")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Mode debug verbose")

    args = parser.parse_args()

    # Validation des arguments
    if not any([args.file, args.dir, args.url]):
        parser.error("Il faut au moins --file, --dir, ou --url")

    # Créer le répertoire de sortie
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)
    js_dir = output_dir / "js_dump"
    js_dir.mkdir(exist_ok=True)

    logger = setup_logging(output_dir, args.verbose)
    logger.info("=" * 60)
    logger.info(" JS Analyzer — Starting analysis")
    logger.info("=" * 60)

    # Initialiser le rapport
    report = AnalysisReport(target=args.url or args.dir or "local")

    # --- Phase 1 : Chargement des URLs ---
    categories = {"js": [], "css": [], "routes": [], "static": [],
                  "sourcemaps": [], "all": []}
    if args.file:
        logger.info(f"\n[Phase 1] Chargement des URLs depuis {args.file}")
        categories = load_urls(args.file, logger)

    # Si on a une URL de base, extraire aussi les JS du HTML
    if args.url and not args.no_download:
        session = build_session(args.token, args.proxy, logger, args.header)
        html_js = extract_js_from_html(args.url, session, logger)
        # Ajouter les JS du HTML qui ne sont pas déjà dans la liste
        existing = set(categories["js"])
        for url in html_js:
            if url not in existing:
                categories["js"].append(url)

    # Ajouter les routes découvertes comme findings
    for route_url in categories["routes"]:
        parsed = urlparse(route_url)
        report.add(Finding(
            category="route",
            value=parsed.path,
            source_file="katana_crawl",
            severity="info"
        ))

    # --- Phase 2 : Téléchargement ---
    if args.dir:
        js_dir = Path(args.dir)
        if not js_dir.is_dir():
            logger.error(f"Répertoire introuvable : {args.dir}")
            sys.exit(1)
        logger.info(f"\n[Phase 2] Skip download — utilisation de {js_dir}")
    elif not args.no_download and categories["js"]:
        logger.info(f"\n[Phase 2] Téléchargement de {len(categories['js'])} fichiers JS")
        session = build_session(args.token, args.proxy, logger, args.header)
        downloaded = download_all_js(
            categories["js"], js_dir, session, logger,
            max_workers=args.threads, delay=args.delay
        )
        report.stats["downloaded"] = len(downloaded)
    else:
        logger.info("\n[Phase 2] Téléchargement skippé")

    # --- Phase 3 : Sourcemaps ---
    logger.info(f"\n[Phase 3] Recherche de sourcemaps...")
    sourcemap_refs = find_sourcemaps_in_files(js_dir, logger)

    if sourcemap_refs or categories["sourcemaps"]:
        if not args.no_download:
            session = build_session(args.token, args.proxy, logger, args.header)
            maps = download_sourcemaps(
                sourcemap_refs, args.url or "", session, js_dir, logger,
                crawled_sourcemaps=categories["sourcemaps"]
            )
            report.stats["sourcemaps_found"] = len(sourcemap_refs)
            report.stats["sourcemaps_downloaded"] = len(maps)

            if maps:
                for m in maps:
                    report.add(Finding(
                        category="sourcemap",
                        value=str(m),
                        source_file="sourcemap_discovery",
                        severity="critical"
                    ))
        else:
            logger.info("  Sourcemaps trouvées mais download désactivé")
    else:
        logger.info("  Aucune sourcemap détectée")

    # --- Phase 4 : Analyse statique ---
    logger.info(f"\n[Phase 4] Analyse statique des fichiers JS...")
    findings = analyze_all_files(js_dir, logger)
    for f in findings:
        report.add(f)

    # --- Phase 5 : Rapport ---
    logger.info(f"\n[Phase 5] Génération des rapports...")
    generate_report(report, output_dir, logger)

    # Résumé final
    logger.info("\n" + "=" * 60)
    logger.info(" ANALYSE TERMINÉE")
    logger.info("=" * 60)
    summary = report.summary()
    for cat, count in sorted(summary.items(), key=lambda x: -x[1]):
        severity_label = ""
        high_sev = [f for f in report.by_category(cat)
                    if f.severity in ("critical", "high")]
        if high_sev:
            severity_label = f" (⚠ {len(high_sev)} critical/high)"
        logger.info(f"  {cat:<20s} : {count:>4d}{severity_label}")

    logger.info(f"\n  Total findings     : {len(report.findings)}")
    logger.info(f"  Rapports dans      : {output_dir}/")
    logger.info(f"  Log complet        : {output_dir}/analyzer.log")


if __name__ == "__main__":
    main()
