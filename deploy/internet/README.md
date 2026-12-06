# Mode Internet : scanner un vrai site

Le scanner tourne sur Debian01 avec Docker Compose et scanne un site public dont vous
êtes propriétaire. La propriété se prouve comme en production : un TXT publié dans la
vraie zone DNS du domaine, chez son registrar.

Réservé au développement (`APP_ENV=development`, comme toute la pile Compose).
`docker-compose.yml` seul ne change pas. Ne pas combiner cet override avec
`docker-compose.lab.yml` : les deux redéfinissent le DNS et la sortie du worker.

## Ce que change `docker-compose.internet.yml`

| Élément | Effet |
| --- | --- |
| `DNS_NAMESERVERS` de l'API | Le TXT est lu par le résolveur `INTERNET_DNS`, via le réseau `edge`. La preuve de `demo.scanner.test` ne fonctionne plus dans ce mode. |
| `dns: INTERNET_DNS` du worker et de ZAP | Le DNS de Docker résout toujours `postgres`, `redis` et `zap`, puis transmet le reste à ce résolveur. |
| Réseau `internet` (bridge `br-scanner-out`) | Seule sortie du worker et de ZAP, filtrée par `scripts/internet-firewall.sh`. |

Aucune exception anti-SSRF n'est ajoutée : le site a une IP publique, que la garde
accepte déjà. `DEV_SSRF_ALLOWED_HOSTS` reste limité à la démo.

## Résolveur DNS (`INTERNET_DNS`)

Un seul résolveur IPv4, `1.1.1.1` (Cloudflare) par défaut. Compose et le pare-feu le
lisent tous les deux dans `.env`, ce qui les garde d'accord. Certains réseaux bloquent le
DNS vers l'extérieur et n'acceptent que leur propre résolveur : le test est
`dig +short @1.1.1.1 example.com` sur l'hôte. S'il échoue, mettre dans `.env` le résolveur
de l'hôte (`/etc/resolv.conf`), par exemple `INTERNET_DNS=10.10.20.1`. Une adresse privée
est admise pour le DNS, mais seul son port 53 est ouvert.

## Lancer un scan

```bash
dig +short A example.com                                   # IPv4 du site
sudo INTERNET_TARGET_IP=203.0.113.10 scripts/internet-firewall.sh
docker compose -f docker-compose.yml -f docker-compose.internet.yml up -d --build --wait
read -rsp "Mot de passe : " SCAN_PASSWORD && export SCAN_PASSWORD
SCAN_EMAIL=moi@example.com scripts/internet-scan.sh example.com
```

Après un changement d'`INTERNET_DNS`, reposer le pare-feu puis relancer la même commande
`docker compose ... up -d` : Compose recrée l'API, le worker et ZAP.

`internet-scan.sh` :

1. crée le compte au premier lancement (mot de passe de 12 caractères au moins), puis le
   réutilise ;
2. déclare la cible et affiche le TXT à publier, puis appelle la vérification toutes
   les 30 s pendant `SCAN_DNS_WAIT_SECONDS` (900 s par défaut). Une erreur 503 (l'API ne
   joint pas son résolveur) arrête le script tout de suite ;
3. vérifie que la sortie est filtrée : `1.1.1.1:443` doit être refusé au worker et à ZAP,
   sinon il s'arrête avant le scan ;
4. vérifie que le worker résout le domaine et joint son IP sur 443, et que ZAP obtient
   une réponse HTTPS (avec `INTERNET_TARGET_IP` exporté, il compare aussi l'IP) ;
5. lance le scan, attend au plus `SCAN_WAIT_SECONDS` (420 s) et affiche le rapport.

La preuve ne passe que par l'API : le TXT s'affiche même si le réseau du worker n'est pas
encore prêt. Le compte est obligatoire : le jeton TXT reste le même à chaque lancement, et
une cible vérifiée ne demande plus de TXT. Le scan apparaît aussi dans le frontend
(`http://127.0.0.1:4200` sur Debian01, ou par tunnel SSH comme pour le lab).
Deux scans du même site sont espacés de `SCAN_COOLDOWN_SECONDS` (10 minutes par défaut).

## Preuve TXT

- Type `TXT`, nom `@` (le domaine lui-même), valeur `scanner-verify=...`. Les autres TXT
  du domaine (vérification Google, SPF...) peuvent rester : la valeur est cherchée parmi tous.
- Un nom en CNAME, souvent `www`, ne peut pas porter de TXT : scanner le domaine nu.
- Pour contrôler la publication sans passer par un cache, interroger directement les
  serveurs du domaine : `dig +short NS example.com`, puis `dig +short @<serveur> TXT example.com`.
- Si le domaine avait déjà des TXT, le résolveur peut garder l'ancien ensemble en cache
  jusqu'à son TTL (souvent 4 h) : relancer le script plus tard, le jeton ne change pas.
  Avec Cloudflare, ce cache se vide sur https://one.one.one.one/purge-cache/ (type TXT).
- Une fois la cible vérifiée, la preuve n'est plus refaite : le TXT peut être retiré.

## Pare-feu (`scripts/internet-firewall.sh`)

Le réseau `internet` n'est pas interne : sans filtrage, ZAP, qui ouvre ses propres
connexions sans la garde anti-SSRF, joindrait tout le LAN. Le script ajoute dans
`DOCKER-USER` une chaîne `SCANNER-OUT` pour le trafic entrant par `br-scanner-out` :

1. réponses des connexions établies : acceptées ;
2. DNS (UDP et TCP 53) vers `INTERNET_DNS` : accepté ;
3. nouvelle connexion TCP vers `INTERNET_TARGET_IP` sur 80 ou 443 : acceptée ;
4. tout le reste : rejeté immédiatement (`REJECT`).

`INTERNET_TARGET_IP` accepte une ou plusieurs IPv4 publiques séparées par des virgules ;
une adresse privée, réservée ou IPv6 est refusée. `INTERNET_DNS` est lu dans
l'environnement, sinon dans `.env` ; une adresse de bouclage, link-local ou multicast est
refusée. Si l'IP du site change, relancer le script avec la nouvelle. `status` affiche les
compteurs, `remove` retire les règles.

Les règles ne survivent pas à un redémarrage, et aucune unité systemd n'est fournie :
ce mode sert à des scans ponctuels. Les poser **avant** `docker compose up`. Le script
de scan refuse de démarrer si elles manquent.

## Ce que le scan envoie au site

| Scanner | Trafic |
| --- | --- |
| `headers` | Une requête GET sur la page d'accueil |
| `tls` | Poignées de main TLS sur le port 443 (sslyze) |
| `ratelimit` | Jusqu'à 30 GET en 3 s |
| `waf` | 2 à 7 GET contenant des chaînes de type attaque (XSS, SQL, lecture de fichier) |
| `zap` | Exploration de 50 pages au plus (profondeur 3, 60 s), analyse passive seulement |

Les requêtes du scanner WAF peuvent déclencher les alertes de l'hébergeur ou un
bannissement de l'IP publique de Debian01 par le serveur (fail2ban, CrowdSec) : la mettre
en liste blanche, ou s'attendre à ce blocage. Vérifier aussi que les conditions de
l'hébergeur autorisent les tests de sécurité sur vos propres ressources.
Ne scanner que des sites dont vous êtes propriétaire.

## Arrêter

```bash
docker compose -f docker-compose.yml -f docker-compose.internet.yml down
sudo scripts/internet-firewall.sh remove
```
