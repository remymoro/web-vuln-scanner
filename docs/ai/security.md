# Sécurité de l'outil lui-même

Point le plus important : un scanner mal protégé devient une arme.

## Preuve de propriété

Aucun scan sans enregistrement DNS TXT validé. Chaque cible reçoit un jeton propre,
à publier sous la forme exacte `scanner-verify=<jeton>` sur le nom d'hôte déclaré
(normalisé en minuscules et IDNA, sans point final). Prouver `example.com` n'autorise
pas `www.example.com` : chaque nom doit être déclaré et vérifié séparément.

Les fragments d'un même TXT sont concaténés, puis décodés en UTF-8. Après suppression
des espaces aux extrémités (`strip()`), la valeur complète est comparée strictement,
en temps constant (`hmac.compare_digest`) : aucun préfixe, suffixe ou changement de
casse n'est accepté. Une cible déjà vérifiée conserve sa date sans nouvelle requête
DNS. `RegisteredTarget.scan_target()` refuse toute cible non vérifiée ; les routes
masquent les cibles des autres utilisateurs avec un 404.

## Anti-SSRF (`security/`)

- Seuls les schémas `http` et `https` et les ports 80/443 sont autorisés ; les URL avec userinfo (`user:pass@`) sont refusées.
- Résoudre le nom de domaine et refuser toute IP non globale, privée, locale, réservée, multicast ou non spécifiée : `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `::1`, etc. Si une seule IP résolue est interdite, refuser toute la destination. Une résolution impossible ou vide est également refusée.
- Démasquer les IPv4 encapsulées dans IPv6 : IPv4 mapped, 6to4, Teredo (serveur et client), NAT64 `64:ff9b::/96` ; vérifier aussi les IPv4 intérieures.
- Vérifier **au moment de la connexion** avec `GuardedNetworkBackend`, pour bloquer le DNS rebinding : résoudre à nouveau, valider toutes les adresses, puis connecter le backend à une IP validée, jamais au nom d'hôte. Le nom d'origine reste utilisé pour TLS (SNI et vérification du certificat). Les sockets Unix sont refusées.
- Quand résoudre : `safe_get()` contrôle l'URL et résout le nom avant chaque requête ; un appel direct `client.get()` contrôle l'URL à chaque requête et résout le nom à chaque **nouvelle connexion TCP**. Une connexion réutilisée (keep-alive) reste reliée à une IP déjà validée.
- `create_safe_client()` est le **seul** moyen de créer un client HTTP (httpx) vers une cible : vérification TLS activée, aucun proxy, `trust_env=False` pour ignorer notamment `HTTP_PROXY` et `HTTPS_PROXY`, redirections automatiques désactivées.
- Utiliser `safe_get` pour suivre les redirections une par une (cinq au maximum par défaut), revérifier chaque destination avant la requête et fermer chaque réponse intermédiaire. La garde à la connexion reste active en complément du contrôle d'URL.
- Tests obligatoires sans réseau ni DNS réels : 127.0.0.1, 10.x, 169.254.x, ::1, redirection vers une IP privée, rebinding.

### Outils qui ouvrent leurs propres connexions (sslyze, ZAP)

Ces outils ne peuvent pas utiliser `create_safe_client()`. Appeler `check_url()` juste avant ne suffit pas : l'outil refait sa propre résolution DNS, ce qui rouvre le DNS rebinding. Chaque adaptateur doit donc :

- résoudre la cible avec `resolve_and_check()` et donner à l'outil l'IP validée quand il le permet, en gardant le nom d'origine pour TLS ;
- s'exécuter dans le réseau isolé décrit plus bas, qui bloque les plages privées même si l'outil se trompe ;
- pour ZAP en plus : limiter l'exploration au domaine vérifié et n'utiliser que le scan passif.

Le scanner TLS applique cette règle avant tout appel à sslyze :
`resolve_and_check(host, 443, allowed_hosts=...)` valide toute la réponse DNS, puis
`ServerNetworkLocation(host, 443, ip_address=ip)` épingle la première IP validée.
sslyze ne refait pas de DNS et ne reçoit aucun proxy ; le nom est conservé pour
le SNI et la vérification du certificat. Une IP refusée lève `SsrfBlockedError`
et donne un scanner `error`. Seules les commandes TLS nécessaires sont activées.

Le scanner ZAP valide également l'hôte avec `resolve_and_check(host, 443, allowed_hosts=...)`
avant tout appel, mais ZAP effectue ensuite ses propres requêtes et résolutions DNS.
Sa sécurité repose donc sur l'isolation réseau (réseaux internes `zap-control` et
`targets` dans Compose), sur un contexte ZAP restreint au domaine vérifié et sur le
seul scan passif. Tant que le pare-feu de sortie k3s (`NetworkPolicy`, ligne 13) n'est
pas en place pour bloquer les plages privées, le scanner `zap` est désactivé hors
`APP_ENV=development` (retiré de la liste effective du worker et refusé par sa fabrique).
Pour joindre l'API de ZAP sur son IP privée interne, `ZapHttpProbe` utilise
`create_zap_internal_client()`, un client `httpx` interne dédié qui bloque toute
requête hors de l'origine `/JSON/` configurée, n'active ni redirection ni proxy et
filtre `apikey` des journaux HTTP. Ce client interne ne sert jamais à contacter une cible.

### WAF : remplacement du réseau de wafw00f

wafw00f 2.4.2 n'est pas utilisé tel quel : son `Request` utilise `requests` avec
`verify=False`, des redirections automatiques, ses propres DNS et des proxies
possibles. Cela contournerait la protection anti-SSRF. `Wafw00fProbe` remplace
entièrement cette méthode par le client `create_safe_client()` du contexte : TLS
vérifié, DNS validé et IP épinglée par ce client, aucun proxy, redirections toujours
refusées. La version exacte et la signature de `Request` sont vérifiées avant les
requêtes ; les tests font échouer tout appel à `requests` pendant un scan complet.

Les en-têtes et paramètres demandés sont conservés. L'URL reste celle de la cible :
comme le `Request` de la version auditée, l'adaptateur ignore `path` (donc aussi les
variations de chemin LFI). Les signatures lisent seulement statut, raison,
en-têtes et texte ; `matchCookie` lit `Set-Cookie`. Le corps décodé est lu en flux,
tronqué à 100 Kio puis fermé. Les délais par opération ne dépassent ni celui du
client ni `network_timeout` (3 s par défaut, 1–10 s configurables), avec une échéance
contrôlée entre blocs de lecture. HTTPX n'impose pas une échéance absolue, notamment
pour DNS ; le délai global RQ reste le filet de sécurité.

L'arrêt au premier nom (`findall=False`) et le repli générique donnent deux à sept
GET, plafonnés à sept. Toute erreur réseau ou dépassement de budget remonte vers
l'orchestrateur : scanner non évalué. Renvoyer `None` serait ambigu : wafw00f peut
transformer une connexion impossible en WAF générique ou en absence apparente.

**Ces sondes envoient des chaînes ressemblant à des attaques** : XSS, SQL,
lecture de fichier, et selon les méthodes de wafw00f, XXE ou commande système.
Elles peuvent déclencher les alertes de sécurité du propriétaire et être
interprétées par une application vulnérable ; elles ne sont pas qualifiées
d'inoffensives. Elles ne sont exécutées que sur son site, dont la propriété est
prouvée par DNS. Les descriptions des constats WAF rendent cette activité explicite.

### Exceptions de démonstration (développement uniquement)

`APP_ENV` vaut `production` par défaut (`development`, `test`, `production` acceptés).
La configuration refuse de démarrer avec `DEV_SSRF_ALLOWED_HOSTS` ou
`DEV_TARGET_ORIGINS` non vides, ou `DEV_EXTRA_CA_FILE` renseigné, si `APP_ENV` n'est pas `development`. Le worker
valide les réglages avant de lancer RQ et sa fabrique ne transmet ces exceptions
qu'en développement. Aucune exception n'est activée par défaut.

- `DEV_SSRF_ALLOWED_HOSTS` est une liste JSON de noms exacts en minuscules ASCII,
  sans joker, URL ni point final. Pour ces seuls noms, la garde autorise les plages
  RFC 1918 et `fc00::/7`. Loopback, link-local (dont `169.254.169.254`), multicast,
  adresses réservées, non spécifiées et autres plages non publiques restent bloqués,
  ainsi que les IPv4 privées encapsulées en IPv6. Toute réponse DNS contenant une
  adresse interdite fait échouer la destination entière. La liste s'applique à
  chaque contrôle de `safe_get` et à chaque connexion TCP : une redirection vers
  un autre nom privé reste bloquée, comme le rebinding vers une adresse interdite.
- `DEV_EXTRA_CA_FILE` ajoute la CA locale au contexte TLS existant : autorités
  habituelles conservées, certificat et nom vérifiés, SNI d'origine conservé,
  aucun proxy ni réglage TLS lu dans l'environnement. Le worker ne reçoit que
  le certificat public de CA ; les clés restent dans les volumes du générateur
  et du serveur de démonstration.
- Le résolveur TXT de la démo est CoreDNS dans un réseau interne, sans DNS public.
  `DNS_NAMESERVERS` (liste JSON d'IP ou absent) choisit les résolveurs dnspython ;
  c'est un réglage DNS autorisé dans tous les environnements, pas une exception
  anti-SSRF. Il ne change pas la résolution à la connexion du client HTTP.

- `DEV_TARGET_ORIGINS` est un objet JSON `{"nom": "http://nom:port/"}`. Chaque nom
  doit déjà figurer dans `DEV_SSRF_ALLOWED_HOSTS` ; l'origine reprend ce nom exact, avec
  un port explicite, le chemin `/` et ni userinfo, ni requête, ni fragment. Le worker
  remplace alors l'URL `https://nom/` de la cible vérifiée par cette origine (schéma `http`
  possible), et la garde n'accepte le port supplémentaire que pour ce couple nom-port :
  à chaque contrôle d'URL, à chaque connexion TCP et dans les scanners TLS et ZAP. Une
  redirection vers un autre port reste bloquée. Usage : le lab Proxmox
  (`docker-compose.lab.yml`, `deploy/lab/README.md`), dont le réseau sortant `lab` est
  limité par `scripts/lab-firewall.sh` à Juice Shop.

La preuve de propriété reste obligatoire. `ScannerContext` transmet aux outils
externes les hôtes autorisés (ensemble gelé) et la CA supplémentaire, uniquement
si `app_env == "development"`, comme au client HTTP. `SslyzeProbe` passe cette CA
via `CertificateInfoExtraArgument(custom_ca_file=...)` : sslyze ajoute ce magasin
à ses magasins par défaut. Hors développement, aucune CA ni exception d'hôte
n'est transmise. L'épinglage et l'isolation restent obligatoires.

## Plugins de scanners

Un plugin est du code de confiance exécuté dans le processus du worker : ce
mécanisme ne fournit ni bac à sable ni isolation de ses effets. Installer uniquement
des paquets de confiance. Le chargeur lit les métadonnées du groupe
`web_vuln_scanner.scanners`, puis importe et instancie uniquement les noms de la
liste d’autorisation `backend/config/scanners.yaml`. Un plugin installé mais non
listé n’est jamais chargé par ce mécanisme.

Sa fabrique reçoit un `ScannerContext` gelé contenant le client créé par
`create_safe_client()` avec les réglages de démonstration existants. Le plugin
réutilise ce client anti-SSRF et ne crée pas le sien. Les outils qui ouvrent
leurs propres connexions utilisent les champs `allowed_hosts` et `extra_ca_file`
du contexte et restent soumis aux règles d’épinglage et d’isolation ci-dessus.
Le client partagé est fermé par le worker, pas par le plugin.

L’isolation des exceptions protège la disponibilité du rapport, sans rendre un
plugin non fiable sûr. Le rapport expose uniquement le type d’exception tronqué à
100 caractères, jamais son message ou sa trace. Chaque scanner respecte son propre
délai ; le délai RQ du scan est le filet de sécurité global.

## Limites

- `ratelimit` réutilise uniquement le client anti-SSRF injecté par le worker :
  GET séquentiels, sans redirection, au plus 30 requêtes en 3 s par défaut
  (configuration bornée à 5–100 requêtes et 1–10 s, booléens refusés).
  Arrêt au premier refus 429 ou 503 avec `Retry-After`, ainsi qu'au premier
  en-tête de limitation reconnu. Chaque réponse est fermée sans charger son corps.
  L'horloge monotone interdit tout nouveau départ après le budget ; les délais
  HTTP sont plafonnés au temps restant sans allonger ceux du client. HTTPX applique
  ses délais par opération réseau : la requête en cours peut dépasser ce budget,
  notamment en résolution DNS ou si les en-têtes arrivent lentement. Le délai RQ
  global reste le filet de sécurité. Une erreur réseau remonte sans constat d'absence,
  sauf un délai dépassé à l'échéance du budget après au moins une réponse : c'est la fin
  normale de la rafale.
- `feat/queue-workers` : un seul scan actif par cible (verrou en base) et délai maximum par scan (le scan passe à `failed` au-delà).
- Plus tard : quota de scans par utilisateur, limite d'appels à `POST /targets/{id}/verify` (chaque appel déclenche une requête DNS), preuve de propriété alternative par fichier dans `/.well-known/`.

## Isolation réseau

- Les workers accèdent à PostgreSQL (états, constats, notes) et à Redis (file), jamais à l'API.
- Le trafic vers les cibles (workers vers Internet, conteneur ZAP) sort par un réseau qui bloque les plages privées et réservées.
- ZAP n'a accès ni à PostgreSQL, ni à Redis, ni à l'API : seuls les workers le pilotent.

Le Compose de démo sépare API et worker sur deux réseaux de données internes,
avec PostgreSQL et Redis sur les deux. Un réseau interne supplémentaire relie
uniquement worker et site de démo ; un autre relie uniquement API et CoreDNS.
L’API et le frontend publient leurs ports sur la boucle locale via le réseau non
interne `edge`. Le réseau interne `web` ne relie que ces deux services. Le worker n'a aucun
accès à Internet ; TLS n'y scanne que la démo explicitement autorisée. Le filtrage
de sortie des plages privées reste à implémenter avant d'ouvrir les scans d'outils
externes vers Internet.

Le mode Internet (`docker-compose.internet.yml`, développement) donne au worker et à ZAP
une sortie par le bridge `br-scanner-out`. `scripts/internet-firewall.sh` la limite à
l'IPv4 publique du site (TCP 80 et 443), qui ne peut être ni privée ni réservée, et au
port 53 du résolveur `INTERNET_DNS`. Ce résolveur peut être privé (le routeur, quand le
réseau bloque le DNS extérieur) : le worker et ZAP peuvent alors lui demander des noms,
mais ne joignent aucune autre adresse. C'est une liste d'autorisation par site, posée à
la main : elle ne remplace pas le filtrage général attendu en production.
`scripts/internet-scan.sh` vérifie que `1.1.1.1:443` est refusé au worker et à ZAP avant
le scan (`deploy/internet/README.md`).

## Navigateur et frontend

Le JWT est conservé dans `sessionStorage` : il survit à un rechargement dans le même
onglet, sans persister après sa fermeture comme le ferait `localStorage`. Il reste
accessible à JavaScript : ce choix pédagogique ne protège pas d’une XSS. Aucun
jeton n’est stocké dans l’URL ; l’intercepteur ne transmet Bearer qu’aux routes
relatives `/api/`. Un 401 efface le jeton et redirige vers la connexion.

nginx génère un nonce avec `$request_id`, remplace le marqueur `ngCspNonce` de
`app-root` et utilise la même valeur dans `style-src`. Angular applique ce nonce
aux styles créés à l’exécution. `inlineCritical` est désactivé ; scripts et feuilles
CSS du build sont externes, sans `unsafe-inline` ni `unsafe-eval`. La CSP limite
les connexions à l’origine, interdit objets et frames (`frame-ancestors 'none'`),
et s’accompagne de nosniff, Referrer-Policy, Permissions-Policy et HSTS d’un an.
Le HTML et ses en-têtes ne sont pas mis en cache, pour garder nonce et CSP cohérents.
HSTS sera effectif derrière une terminaison HTTPS ; la démo locale est servie en HTTP.
Playwright échoue sur les violations CSP, contrôle le nonce et parcourt l’application
servie par nginx. Les preuves des constats sont rendues comme texte, sans `innerHTML`.
