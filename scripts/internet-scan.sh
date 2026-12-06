#!/usr/bin/env bash
# Scan d'un vrai site depuis Debian01 : preuve TXT publiée chez le registrar, puis scan.
# Prérequis (deploy/internet/README.md) :
#   sudo INTERNET_TARGET_IP=<IPv4 du site> scripts/internet-firewall.sh
#   docker compose -f docker-compose.yml -f docker-compose.internet.yml up -d --build --wait
# Usage :
#   read -rsp "Mot de passe : " SCAN_PASSWORD && export SCAN_PASSWORD
#   SCAN_EMAIL=moi@example.com scripts/internet-scan.sh example.com
set -euo pipefail

if [[ ! -f docker-compose.internet.yml ]]; then
    echo "Lancer ce script depuis la racine du dépôt." >&2
    exit 1
fi
if [[ $# -ne 1 ]]; then
    echo "Usage : $0 <domaine>   (exemple : $0 example.com)" >&2
    exit 1
fi

python3 - "$1" <<'PY'
import json
import os
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

api = "http://127.0.0.1:8000"
domain = sys.argv[1].strip().lower()
compose = ["docker", "compose", "-f", "docker-compose.yml", "-f", "docker-compose.internet.yml"]
http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
token = None
# Port 443 de Cloudflare : ouvert sur Internet, mais fermé par le pare-feu (qui n'ouvre que
# le site et le port 53 du résolveur). Le joindre prouverait que la sortie n'est pas filtrée.
CLOSED_PROBE = "1.1.1.1"
DOMAIN_PATTERN = re.compile(r"(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}")
TCP_PROBE = """
import socket, sys
s = socket.socket()
s.settimeout(5)
try:
    s.connect((sys.argv[1], 443))
    print("open")
except OSError as exc:
    print(f"closed ({type(exc).__name__})")
finally:
    s.close()
"""


class ApiError(RuntimeError):
    def __init__(self, method, path, code, detail, retry_after):
        super().__init__(f"{method} {path} : HTTP {code} : {detail}")
        self.code = code
        self.retry_after = retry_after


def request(method, path, body=None):
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(api + path, data=data, headers=headers, method=method)
    try:
        with http.open(req, timeout=15) as response:
            return json.load(response)
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")
        raise ApiError(method, path, exc.code, detail, exc.headers.get("Retry-After")) from None


def run_in(service, *command, check=True):
    return subprocess.run(
        [*compose, "exec", "-T", service, *command],
        check=check, capture_output=True, text=True, timeout=30,
    )


def check_network():
    # 1. Sortie filtrée : sans le pare-feu, ZAP (hors garde anti-SSRF) joindrait tout le LAN.
    worker = run_in("worker", "python", "-c", TCP_PROBE, CLOSED_PROBE).stdout.strip()
    zap = run_in(
        "zap", "curl", "-sS", "--max-time", "5", "-o", "/dev/null",
        f"https://{CLOSED_PROBE}/", check=False,
    ).returncode
    if not worker.startswith("closed") or zap == 0:
        raise RuntimeError(
            f"pare-feu absent : {CLOSED_PROBE}:443 joignable depuis le worker ou ZAP. "
            "Lancer : sudo INTERNET_TARGET_IP=<IPv4 du site> scripts/internet-firewall.sh"
        )
    print(f"Pare-feu actif : {CLOSED_PROBE}:443 refusé au worker et à ZAP", flush=True)

    # 2. Le site est résolu et joignable, donc son IP est bien celle du pare-feu.
    answer = run_in("worker", "getent", "hosts", domain, check=False).stdout.split()
    if not answer:
        raise RuntimeError(
            f"le worker ne résout pas {domain}. Le réseau bloque-t-il le DNS extérieur ? "
            f"Sur l'hôte : dig +short @<INTERNET_DNS> {domain} ; sinon mettre dans .env "
            "INTERNET_DNS=<résolveur de /etc/resolv.conf>, puis reposer le pare-feu et "
            "relancer docker compose ... up -d"
        )
    ip = answer[0]
    print(f"worker : {domain} -> {ip}", flush=True)
    expected = os.environ.get("INTERNET_TARGET_IP")
    if expected and ip not in expected.split(","):
        raise RuntimeError(f"{domain} résout en {ip}, pas en INTERNET_TARGET_IP={expected}")
    reach = run_in("worker", "python", "-c", TCP_PROBE, ip).stdout.strip()
    if not reach.startswith("open"):
        raise RuntimeError(
            f"le worker ne joint pas {ip}:443 ({reach}). Le pare-feu autorise-t-il cette IP ? "
            f"sudo INTERNET_TARGET_IP={ip} scripts/internet-firewall.sh"
        )
    status = run_in(
        "zap", "curl", "-sS", "--max-time", "10", "-o", "/dev/null", "-w", "%{http_code}",
        f"https://{domain}/", check=False,
    )
    if status.returncode != 0:
        raise RuntimeError(f"ZAP ne joint pas https://{domain}/ : {status.stderr.strip()}")
    print(f"worker et ZAP : https://{domain}/ répond (HTTP {status.stdout.strip()})", flush=True)


def verify_ownership(target):
    record = target["dns_record"]
    value = record["value"]
    if re.fullmatch(r"scanner-verify=[A-Za-z0-9_-]+", value) is None:
        raise ValueError("Jeton DNS inattendu")
    print(
        "\nPublier ce TXT dans la zone DNS du domaine (Hostinger : hPanel → Domaines → DNS) :\n"
        f"  type TXT   nom @ ({record['name']})   valeur {value}\n"
        "Le jeton reste le même à chaque lancement avec ce compte.\n",
        flush=True,
    )
    wait = int(os.environ.get("SCAN_DNS_WAIT_SECONDS", "900"))
    if not 0 <= wait <= 7200:
        raise ValueError("SCAN_DNS_WAIT_SECONDS doit être compris entre 0 et 7200")
    deadline = time.monotonic() + wait
    while True:
        try:
            if request("POST", f"/targets/{target['id']}/verify")["verified"]:
                return
        except ApiError as exc:
            if exc.code == 503:
                # Pas une question de délai : l'API ne joint pas son résolveur du tout.
                raise RuntimeError(
                    "l'API n'arrive pas à interroger son résolveur DNS (INTERNET_DNS dans "
                    ".env, 1.1.1.1 par défaut). Le corriger puis relancer docker compose "
                    "... up -d ; le TXT publié reste valable"
                ) from None
            if exc.code != 400:
                raise
        if time.monotonic() >= deadline:
            raise TimeoutError(
                "TXT toujours invisible pour le résolveur de l'API. Relancer plus tard (le "
                "jeton ne change pas) : un ancien TXT du domaine peut rester en cache jusqu'à "
                "son TTL, souvent 4 h"
            )
        print("  TXT pas encore visible, nouvel essai dans 30 s…", flush=True)
        time.sleep(30)


def main():
    global token
    if DOMAIN_PATTERN.fullmatch(domain) is None:
        raise ValueError(f"{domain!r} : nom de domaine attendu, sans https:// ni chemin")
    # Pas SCAN_TIMEOUT_SECONDS : ce nom est déjà le délai RQ côté backend.
    timeout = int(os.environ.get("SCAN_WAIT_SECONDS", "420"))
    if not 1 <= timeout <= 3600:
        raise ValueError("SCAN_WAIT_SECONDS doit être compris entre 1 et 3600")
    # Compte obligatoire : la cible vérifiée reste attachée au compte, le TXT ne se publie
    # qu'une fois et le scan apparaît dans le frontend.
    email = os.environ.get("SCAN_EMAIL")
    password = os.environ.get("SCAN_PASSWORD")
    if not email or not password:
        raise ValueError("Renseigner SCAN_EMAIL et SCAN_PASSWORD (voir deploy/internet/README.md)")

    # La preuve de propriété ne passe que par l'API : le TXT s'affiche même si le réseau
    # du worker n'est pas encore prêt. Ce réseau n'est contrôlé que juste avant le scan.
    credentials = {"email": email, "password": password}
    try:
        request("POST", "/auth/register", credentials)
        print(f"Compte créé : {email}", flush=True)
    except ApiError as exc:
        if exc.code != 409:
            raise
        print(f"Compte existant : {email}", flush=True)
    token = request("POST", "/auth/login", credentials)["access_token"]

    target = next((t for t in request("GET", "/targets") if t["domain"] == domain), None)
    if target is None:
        target = request("POST", "/targets", {"url": domain})
        print(f"Cible déclarée : {target['domain']}", flush=True)
    if target["verified"]:
        print("Propriété déjà vérifiée.", flush=True)
    else:
        verify_ownership(target)
        print("Propriété vérifiée par DNS.", flush=True)

    check_network()
    try:
        scan = request("POST", "/scans", {"target_id": target["id"]})
    except ApiError as exc:
        if exc.code == 429:
            raise RuntimeError(
                f"scan trop proche du précédent : réessayer dans {exc.retry_after} s"
            ) from None
        if exc.code == 409:
            raise RuntimeError("un scan de cette cible est déjà en cours") from None
        raise
    print(f"Scan {scan['id']} lancé (suivi aussi dans le frontend).", flush=True)
    deadline = time.monotonic() + timeout
    while True:
        state = request("GET", f"/scans/{scan['id']}")
        if state["status"] == "done":
            break
        if state["status"] == "failed":
            raise RuntimeError(f"Scan échoué : {state['error']}")
        if time.monotonic() >= deadline:
            raise TimeoutError(f"Scan non terminé après {timeout} secondes")
        time.sleep(2)
    report = request("GET", f"/scans/{scan['id']}/report")
    partial = " (rapport partiel)" if report["partial"] else ""
    print(f"\nNote : {report['grade']} — {report['score']}/100{partial}")
    for scanner in report["scanners"]:
        detail = f"erreur {scanner['error']}" if scanner["status"] == "error" else "ok"
        print(f"  scanner {scanner['name']} : {detail}, {scanner['findings_count']} constat(s)")
    for category in report["categories"]:
        note = "non évaluée" if category["score"] is None else f"{category['score']}/100"
        print(f"  catégorie {category['category']} : {note}")
    for finding in report["findings"]:
        print(f"- [{finding['severity']}] {finding['title']}")
        print(f"  {finding['evidence']}")


try:
    main()
except Exception as exc:
    print(f"Scan interrompu : {exc}", file=sys.stderr)
    sys.exit(1)
PY
