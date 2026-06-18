#!/usr/bin/env python3
"""
Générateur de logs SSH fictifs
============================
Crée un fichier fake_auth.log qui simule des attaques par brute-force
pour tester le ssh_detector.py sans risque.

Usage:
    python3 generate_fake_logs.py              # génère fake_auth.log (100 lignes)
    python3 generate_fake_logs.py -n 500 -o logs.txt  # 500 lignes dans logs.txt
"""

import random
import argparse
from datetime import datetime, timedelta


def generate_fake_logs(filename='fake_auth.log', num_lines=100, attacker_ratio=0.4):
    """Génère un fichier de logs SSH réalistes avec des attaques simulées."""
    
    # IPs : certaines seront des attaquants, d'autres légitimes
    ips = [
        '192.168.1.55',    # Attaquant principal (beaucoup de tentatives)
        '10.0.0.12',       # Attaquant secondaire
        '203.0.113.45',    # IP externe suspecte
        '172.16.0.5',      # Quelques tentatives
        '127.0.0.1',       # Localhost (whitelist par défaut)
        '10.0.0.50',       # IP légitime (1 échec puis succès)
    ]
    
    users = ['root', 'admin', 'test', 'user', 'oracle', 'postgres', 'ubuntu', 'nobody', 'guest']
    
    # Pondération des IPs pour créer des attaquants réalistes
    ip_weights = [40, 20, 15, 10, 5, 10]  # 192.168.1.55 apparaît souvent
    
    now = datetime.now()
    
    with open(filename, 'w', encoding='utf-8') as f:
        for i in range(num_lines):
            # Timestamp réparti sur les 30 dernières minutes
            offset_minutes = random.randint(0, 30)
            offset_seconds = random.randint(0, 59)
            ts = now - timedelta(minutes=offset_minutes, seconds=offset_seconds)
            ts_str = ts.strftime('%b %d %H:%M:%S')
            
            ip = random.choices(ips, weights=ip_weights, k=1)[0]
            user = random.choice(users)
            pid = random.randint(1000, 99999)
            port = random.randint(10000, 65000)
            
            # 40% de lignes = tentatives échouées (attaques)
            # 30% = connexions acceptées
            # 30% = autres événements (fermeture, déconnexion...)
            roll = random.random()
            
            if roll < attacker_ratio:
                # Tentative échouée
                if random.random() < 0.6:
                    # Failed password for [user] from [ip]
                    line = f"{ts_str} server sshd[{pid}]: Failed password for {user} from {ip} port {port} ssh2\n"
                else:
                    # Invalid user [user] from [ip]
                    line = f"{ts_str} server sshd[{pid}]: Invalid user {user} from {ip} port {port}\n"
            
            elif roll < 0.7:
                # Connexion acceptée (légitime)
                line = f"{ts_str} server sshd[{pid}]: Accepted publickey for {user} from {ip} port {port} ssh2: RSA SHA256:xxxxxxxxxxxx\n"
            
            else:
                # Autre événement (fermeture, preauth, etc.)
                events = [
                    f"{ts_str} server sshd[{pid}]: Connection closed by authenticating user {user} {ip} port {port} [preauth]\n",
                    f"{ts_str} server sshd[{pid}]: Received disconnect from {ip} port {port}:11: Bye Bye [preauth]\n",
                    f"{ts_str} server sshd[{pid}]: Disconnected from {ip} port {port} [preauth]\n",
                    f"{ts_str} server sshd[{pid}]: pam_unix(sshd:session): session opened for user {user}(uid=0) by (uid=0)\n",
                ]
                line = random.choice(events)
            
            f.write(line)
    
    print(f"[+] Fichier généré : {filename}")
    print(f"[+] Lignes totales : {num_lines}")
    print(f"[+] Période couverte : {ts_str if 'ts_str' in locals() else 'N/A'} → {now.strftime('%H:%M:%S')}")
    print(f"[+] IPs attaquantes simulées : 192.168.1.55, 10.0.0.12, 203.0.113.45 (forte concentration)")
    print(f"[+] Conseil : lance maintenant → python3 ssh_detector.py --log-file {filename} --dry-run --threshold 3 --static")


def main():
    parser = argparse.ArgumentParser(description='Générateur de logs SSH fictifs')
    parser.add_argument('-o', '--output', default='fake_auth.log', help='Nom du fichier de sortie')
    parser.add_argument('-n', '--num-lines', type=int, default=100, help='Nombre de lignes à générer')
    parser.add_argument('-r', '--ratio', type=float, default=0.4, help='Ratio de tentatives échouées (0.0-1.0)')
    args = parser.parse_args()
    
    generate_fake_logs(args.output, args.num_lines, args.ratio)


if __name__ == '__main__':
    main()
