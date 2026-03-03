# JS Analyzer

**Post-crawl JavaScript analysis for web application pentesting.**

Outil CLI Python conçu pour la phase de reconnaissance JS lors d'audits d'applications web modernes (SPA). Il prend en entrée la sortie d'un crawler (Katana, gospider, hakrawler) ou une URL cible, télécharge les bundles JavaScript, extrait les sourcemaps si elles sont exposées, et effectue une analyse statique par regex pour cartographier la surface d'attaque côté client.

Développé par [RESISTEZ AUX HACKEURS](https://resistez-aux-hackeurs.com) — testé en conditions réelles sur des audits de plateformes SaaS multi-tenant (Laravel + Next.js).

---

## Pourquoi cet outil

Les scanners classiques (Burp crawl, Nikto, nuclei) explorent l'application comme un utilisateur : ils cliquent, ils suivent les liens, ils testent ce qu'ils voient. Mais dans une SPA moderne, **80% de la surface d'attaque est invisible au crawl** — cachée dans les bundles JavaScript : endpoints API non liés dans l'UI, routes d'administration, logique d'autorisation front-only, clés hardcodées.

Des outils comme LinkFinder ou SecretFinder extraient des endpoints par regex. JS Analyzer va plus loin :

- **Extraction et reconstruction des sourcemaps** : quand un développeur oublie de désactiver les sourcemaps en production, l'outil récupère le code source original (React, Vue, Angular) et l'analyse comme du code lisible — pas du JavaScript minifié.
- **Détection multi-catégories** : pas juste des URLs, mais aussi les rôles/permissions, les patterns d'authentification (localStorage, JWT), les URLs internes (localhost, .internal, .staging), les composants de routes protégées (PrivateRoute, RequireAuth), et les commentaires de debug.
- **Adapté au pentest** : rate limiting, support proxy Burp/ZAP, masquage automatique des secrets dans les rapports, logging complet pour traçabilité.

---

## Architecture

L'outil fonctionne en 5 phases séquentielles et indépendantes. Si une phase échoue, les suivantes continuent avec ce qui est disponible.

```
Phase 1 — Chargement          Catégorise les URLs crawlées (JS, CSS, routes, sourcemaps, static)
   │
Phase 2 — Téléchargement      Télécharge les fichiers JS en parallèle (threads + retry + rate limit)
   │
Phase 3 — Sourcemaps          Détecte les références sourcemap dans les JS, télécharge et extrait le code source
   │
Phase 4 — Analyse statique    10 catégories de regex compilées sur les bundles + les sources extraites
   │
Phase 5 — Rapport             Génère 3 formats : texte, JSON, Markdown
```

### Phase 1 — Chargement et catégorisation

Lit un fichier d'URLs (sortie Katana/gospider) et trie chaque URL par type : fichiers JS (`.js`, `.mjs`, `.jsx`, `.ts`, `.tsx`), sourcemaps (`.map`), CSS, assets statiques, et routes applicatives (tout le reste). Si une URL de base est fournie (`-u`), l'outil récupère aussi la page d'accueil et extrait les bundles JS depuis les balises `<script>` et `<link rel="modulepreload">`.

### Phase 2 — Téléchargement

Télécharge les fichiers JS identifiés via un pool de threads (`ThreadPoolExecutor`). Chaque fichier est nommé par hash MD5 de son URL + extension originale, avec un fichier d'index `url_index.txt` pour la traçabilité.

Caractéristiques :
- **Retry automatique** : 3 tentatives avec backoff exponentiel sur les codes 429/500/502/503/504
- **Rate limiting** : délai configurable entre chaque requête (défaut 0.2s) pour éviter les blocages WAF
- **Détection de redirection SPA** : si un `.js` retourne du `text/html`, c'est une redirection vers le SPA, pas un vrai fichier JS — l'outil le détecte et le skip
- **Support proxy** : trafic routé via Burp/ZAP avec désactivation automatique de la vérification SSL
- **Headers custom** : bearer token, cookies de session, headers de tenant

### Phase 3 — Sourcemaps

Les sourcemaps sont le jackpot en pentest : elles contiennent le code source original non minifié. L'outil cherche à 3 endroits :

1. Les URLs `.map` déjà découvertes par le crawler
2. Les directives `//# sourceMappingURL=` dans les derniers 500 caractères de chaque JS téléchargé
3. Les sourcemaps inline en base64 (`data:application/json;base64,...`)

Quand une sourcemap est trouvée, l'outil :
- La télécharge
- Parse le JSON pour extraire `sources` et `sourcesContent`
- Reconstruit l'arborescence originale du projet (en nettoyant les préfixes `webpack://`)
- Protège contre les path traversal (`..` → `_`)

Le code source extrait est ensuite analysé par la Phase 4 comme n'importe quel fichier JS — mais cette fois, c'est du code lisible avec les noms de variables originaux, les composants React, les services API.

### Phase 4 — Analyse statique

10 catégories de patterns regex compilées, chacune ciblant un type d'information utile pour le pentest :

| Catégorie | Ce que ça détecte | Sévérité | Exemples |
|---|---|---|---|
| `api_endpoint` | Chemins d'API dans les strings | Medium | `/api/v1/users`, `/v2/auth/login` |
| `api_endpoint` [CALL] | Appels fetch/axios explicites | Medium | `fetch("/api/admin/impersonate")` |
| `route` | Routes applicatives (React Router, Vue Router) | Info | `path="/admin/users"`, `navigate("/dashboard")` |
| `role` | Rôles et permissions | High | `isAdmin`, `requiredRole: "operator"`, `ROLE_ADMIN` |
| `secret` | Clés API, tokens hardcodés | Critical | `REACT_APP_API_KEY`, `jwt_secret` |
| `internal_url` | URLs internes/microservices | High | `http://localhost:8092`, `api.staging.corp` |
| `auth_pattern` | Logique d'authentification front | High | `localStorage.getItem("token")`, `jwtDecode` |
| `header` | Headers custom révélant l'architecture | Info | `X-Tenant-Id`, `x-user-role` |
| `protected_route` | Composants de route protégés React | High | `<PrivateRoute>`, `<RoleProtectedRoute>` |
| `debug_comment` | Commentaires TODO/FIXME/HACK/SECURITY | Low | `// TODO: remove hardcoded creds` |

Chaque finding inclut le fichier source, le numéro de ligne, et le contexte (150 caractères autour du match). Les secrets sont automatiquement masqués dans les rapports (`sk-proj-****1234`).

Les résultats sont dédupliqués par couple `(catégorie, valeur)`.

### Phase 5 — Rapport

Trois formats de sortie :

- **`report.txt`** — Rapport texte structuré, lisible dans le terminal. Trié par catégorie puis par sévérité.
- **`report.json`** — JSON structuré pour intégration dans un pipeline ou traitement automatisé. Chaque finding est un objet avec category, value, source_file, line_number, severity, context.
- **`report.md`** — Markdown avec badges de sévérité (🔴🟠🟡🔵⚪), prêt à être inséré dans un rapport de pentest.

---

## Installation

```bash
# Dépendance unique
pip install requests

# C'est tout. Pas de framework, pas de dépendance lourde.
```

**Prérequis** : Python 3.8+

---

## Usage

### Analyse complète depuis un crawl Katana

```bash
# 1. Crawler avec Katana
katana -u https://target.com -jc -d 3 -o urls.txt

# 2. Analyser
python3 js_analyzer.py -u https://target.com -f urls.txt -t <bearer_token>
```

### Avec proxy Burp pour voir le trafic

```bash
python3 js_analyzer.py -f urls.txt -t <token> --proxy http://127.0.0.1:8080
```

### Analyser un dossier JS déjà téléchargé

```bash
python3 js_analyzer.py -d js_dump/
```

### Depuis une URL uniquement (sans fichier de crawl)

L'outil récupère la page d'accueil et extrait les bundles JS des balises `<script>` :

```bash
python3 js_analyzer.py -u https://target.com -t <token>
```

### Headers custom (cookies, tenant, CSRF)

```bash
python3 js_analyzer.py -f urls.txt \
  -t <token> \
  -H 'Cookie: session=abc123' \
  -H 'X-Tenant-Id: 42'
```

### Mode verbose

```bash
python3 js_analyzer.py -f urls.txt -t <token> -v
```

---

## Options CLI

| Option | Description | Défaut |
|---|---|---|
| `-u, --url` | URL de base de la cible | — |
| `-f, --file` | Fichier d'URLs (sortie Katana/gospider/hakrawler) | — |
| `-d, --dir` | Dossier de fichiers JS déjà téléchargés (skip download) | — |
| `-t, --token` | Bearer token — accepte `<jwt>`, `Bearer <jwt>`, ou `Authorization: Bearer <jwt>` | — |
| `-H, --header` | Header HTTP custom, répétable | — |
| `-o, --output` | Répertoire de sortie | `js_analysis` |
| `--proxy` | Proxy HTTP (Burp/ZAP) | — |
| `--threads` | Nombre de threads de téléchargement | `5` |
| `--delay` | Délai entre requêtes en secondes | `0.2` |
| `--no-download` | Skip le téléchargement, analyse locale uniquement | `false` |
| `-v, --verbose` | Mode debug verbose | `false` |

Au moins un de `--file`, `--dir`, ou `--url` est requis.

---

## Structure de sortie

```
js_analysis/
├── analyzer.log            # Log complet (debug) de l'exécution
├── report.txt              # Rapport texte structuré
├── report.json             # Rapport JSON pour intégration pipeline
├── report.md               # Rapport Markdown pour le rapport de pentest
├── js_dump/                # Fichiers JS téléchargés
│   ├── url_index.txt       # Mapping hash → URL originale
│   ├── a1b2c3d4e5f6.js     # Fichier JS (nommé par MD5 de l'URL)
│   ├── ...
│   └── sourcemaps/
│       ├── *.map           # Fichiers sourcemap bruts
│       └── extracted/      # Code source reconstruit
│           └── <map_name>/
│               ├── src/
│               │   ├── components/
│               │   ├── services/
│               │   └── ...
│               └── ...
└── failed_downloads.txt    # URLs qui ont échoué (pour retry manuel)
```

---

## Workflow pentest recommandé

```
1. CRAWL          katana -u $TARGET -jc -d 3 -o urls.txt
                  ↓
2. JS ANALYZER    python3 js_analyzer.py -u $TARGET -f urls.txt -t $TOKEN
                  ↓
3. TRIAGE         Lire report.md → identifier les endpoints admin,
                  les patterns d'auth front-only, les rôles découverts
                  ↓
4. TEST BAC       Construire la matrice endpoint × rôle depuis les findings
                  Configurer AuthMatrix (Burp) avec les endpoints découverts
                  ↓
5. EXPLOIT        Tester chaque endpoint avec chaque rôle (escalade verticale)
                  Tester les IDOR sur les endpoints avec UUIDs/IDs
                  ↓
6. RAPPORT        Les findings JSON sont intégrables directement dans le rapport
```

---

## Limites connues

- **Faux positifs sur les rôles** : les regex capturent des mots-clés comme `role` qui peuvent être des attributs ARIA, des noms de colonnes CSS, ou des variables de librairies. Un tri manuel est nécessaire. L'outil filtre les valeurs < 3 caractères et certains mots-clés génériques, mais le bruit reste d'environ ~30-60% sur les findings de type `role`.
- **JavaScript obfusqué** : l'analyse par regex fonctionne sur du JS minifié (jsbeautifier n'est pas nécessaire pour la plupart des patterns) mais pas sur du JS volontairement obfusqué (WebPack module IDs remplacés, string encoding, control flow flattening).
- **Pas de fingerprint de stack** : l'outil ne détecte pas automatiquement si la cible est du Next.js App Router, du React SPA classique, du Vue, ou de l'Angular. Le fingerprint (RSC payload, Build ID, structure des chunks) est à faire manuellement en amont.
- **Pas de test actif** : l'outil fait de la reconnaissance passive (lecture du code client). Il ne teste pas les endpoints découverts. La phase de test BAC est à faire avec Burp/AuthMatrix ou un script dédié.
- **Single-threaded pour l'analyse** : la Phase 4 est séquentielle. Sur de très gros projets (500+ fichiers JS), ça peut prendre quelques secondes. Non bloquant en pratique.

---

## Contexte d'outils existants

JS Analyzer n'est pas une révolution — il s'inscrit dans un écosystème existant :

| Outil | Ce qu'il fait | Ce qu'il ne fait pas |
|---|---|---|
| **LinkFinder** | Extraction d'endpoints par regex | Pas de sourcemaps, pas de rôles, pas de téléchargement |
| **SecretFinder** | Extraction de secrets/clés API | Pas d'endpoints, pas de contexte d'auth |
| **JSFScan.sh** | Wrapper complet (LinkFinder + SecretFinder + ...) | Pas d'extraction sourcemap, pas d'analyse d'auth patterns |
| **MapperPlus** | Extraction de code source via .js.map | Pas d'analyse statique du code extrait |
| **Source Mapper** (Burp) | Injection de sourcemaps dans le navigateur | Extension Burp uniquement, pas de rapport |
| **JS Analyzer** | Téléchargement + sourcemaps + 10 catégories d'analyse + rapports | Pas de test actif, pas de fingerprint de stack |

La valeur ajoutée est l'**intégration** : un seul outil qui fait le crawl → download → sourcemaps → analyse multi-catégories → rapport, avec un focus pentest (masquage secrets, proxy support, logging traçable).

---

## Licence

Usage interne CYBERESIST. Pas encore open source.

---

## Auteur

**Cédric** — CYBERESIST  
OSCP | AWAE | CHFI  
