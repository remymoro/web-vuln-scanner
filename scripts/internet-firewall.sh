#!/usr/bin/env bash
# Pare-feu du mode Internet : le bridge br-scanner-out (réseau `internet` de
# docker-compose.internet.yml, relié uniquement au worker et à ZAP) ne peut joindre que
# le site scanné, en TCP 80 et 443, et les résolveurs DNS de Cloudflare.
#
# Usage, sur Debian01 :
#   sudo INTERNET_TARGET_IP=203.0.113.10 scripts/internet-firewall.sh   # pose ou remet les règles
#   sudo scripts/internet-firewall.sh remove                            # retire les règles
#   sudo scripts/internet-firewall.sh status                            # affiche la chaîne
#
# INTERNET_TARGET_IP : une ou plusieurs IPv4 publiques du site, séparées par des virgules.
# Les règles sont perdues au redémarrage : les reposer avant `docker compose up`.
set -euo pipefail

BRIDGE=br-scanner-out
CHAIN=SCANNER-OUT
# Doivent correspondre au `dns:` du worker et de ZAP dans docker-compose.internet.yml.
DNS_SERVERS=(1.1.1.1 1.0.0.1)

if [[ $EUID -ne 0 ]]; then
    echo "Lancer ce script avec sudo." >&2
    exit 1
fi

# DOCKER-USER est créée par Docker et vue par tout le trafic routé vers ou depuis
# un conteneur, avant les règles de Docker ; Docker ne la vide jamais.
if ! iptables -n -L DOCKER-USER >/dev/null 2>&1; then
    echo "Chaîne DOCKER-USER absente : démarrer Docker d'abord." >&2
    exit 1
fi

jump=(DOCKER-USER -i "$BRIDGE" -j "$CHAIN")

case "${1:-apply}" in
    apply)
        targets=${INTERNET_TARGET_IP:?Renseigner INTERNET_TARGET_IP (IPv4 publique du site)}
        # Jamais d'adresse privée ou réservée : ZAP fait ses propres connexions, sans notre
        # garde anti-SSRF, et le pare-feu est alors sa seule barrière vers le LAN.
        python3 - "$targets" <<'PY'
import ipaddress
import sys

for raw in sys.argv[1].split(","):
    try:
        ip = ipaddress.IPv4Address(raw)
    except ValueError:
        ip = None
    if ip is None or not ip.is_global:
        sys.exit(f"INTERNET_TARGET_IP : {raw!r} n'est pas une IPv4 publique")
PY
        IFS=, read -ra target_ips <<<"$targets"

        # Chaîne dédiée : la vider puis la remplir rend le script rejouable sans doublon.
        iptables -N "$CHAIN" 2>/dev/null || iptables -F "$CHAIN"
        # Réponses aux connexions déjà acceptées.
        iptables -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
        # Résolution des noms par le DNS de Docker, qui interroge ces serveurs.
        for dns in "${DNS_SERVERS[@]}"; do
            iptables -A "$CHAIN" -p udp -d "$dns" --dport 53 -j RETURN
            iptables -A "$CHAIN" -p tcp -d "$dns" --dport 53 -m conntrack --ctstate NEW -j RETURN
        done
        # Le site scanné, en HTTP et HTTPS seulement.
        for ip in "${target_ips[@]}"; do
            iptables -A "$CHAIN" -p tcp -d "$ip" -m multiport --dports 80,443 \
                -m conntrack --ctstate NEW -j RETURN
        done
        # Tout le reste (LAN, box, autres sites, ports de Cloudflare hors DNS) est refusé
        # tout de suite : REJECT plutôt que DROP pour qu'un outil échoue sans attendre.
        iptables -A "$CHAIN" -p tcp -j REJECT --reject-with tcp-reset
        iptables -A "$CHAIN" -j REJECT --reject-with icmp-port-unreachable
        # Brancher la chaîne en tête de DOCKER-USER, une seule fois.
        iptables -C "${jump[@]}" 2>/dev/null || iptables -I "${jump[@]}"
        echo "Règles posées : $BRIDGE -> ${target_ips[*]} (80, 443) et DNS ${DNS_SERVERS[*]}."
        ;;
    remove)
        while iptables -D "${jump[@]}" 2>/dev/null; do :; done
        iptables -F "$CHAIN" 2>/dev/null || true
        iptables -X "$CHAIN" 2>/dev/null || true
        echo "Règles retirées."
        ;;
    status)
        iptables -n -v -L DOCKER-USER --line-numbers
        iptables -n -v -L "$CHAIN" --line-numbers
        ;;
    *)
        echo "Usage : $0 [apply|remove|status]" >&2
        exit 1
        ;;
esac
