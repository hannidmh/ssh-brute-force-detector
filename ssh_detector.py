#!/usr/bin/env python3
"""
SSH Brute Force Detector
========================
Détecteur de tentatives de brute-force sur SSH en temps réel.
Parse les logs système, détecte les patterns d'attaque et bloque automatiquement
les IPs via iptables/ufw.

Usage:
    # Mode simulation (recommandé pour tester)
    python3 ssh_detector.py --log-file fake_auth.log --dry-run --threshold 3 --static

    # Mode temps réel (nécessite sudo et un vrai fichier auth.log)
    sudo python3 ssh_detector.py --log-file /var/log/auth.log --threshold 5 --window 10

    # Avec whitelist et rapport
    python3 ssh_detector.py --log-file /var/log/auth.log --whitelist "127.0.0.1,10.0.0.5" --output alertes.log
"""

import re
import sys
import time
import subprocess
import argparse
from datetime import datetime, timedelta
from collections import defaultdict
from pathlib import Path


class SSHBruteForceDetector:
    """Détecte et bloque les attaques par brute-force SSH."""

    def __init__(self, log_file, threshold=5, window=10, dry_run=False,
                 whitelist=None, output_file="blocked_ips.log"):
        self.log_file = Path(log_file)
        self.threshold = threshold          # Nb max de tentatives autorisées
        self.window = timedelta(minutes=window)  # Fenêtre temporelle
        self.dry_run = dry_run              # True = simulation sans blocage
        self.output_file = output_file
        self.blocked = set()                # IPs déjà bloquées
        self.attempts = defaultdict(list)   # IP -> liste de timestamps

        # Whitelist : IPs qu'on ne bloquera jamais
        self.whitelist = set(whitelist) if whitelist else {"127.0.0.1", "::1"}

        # Regex pour capturer les échecs SSH
        # Ligne type : Failed password for root from 192.168.1.55 port 54322 ssh2
        self.pattern_fail = re.compile(
            r'Failed password for.*from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)\s+port'
        )
        # Ligne type : Invalid user admin from 192.168.1.55 port 54322
        self.pattern_invalid = re.compile(
            r'Invalid user\s+\S+\s+from\s+(?P<ip>\d+\.\d+\.\d+\.\d+)\s+port'
        )
        # Pattern pour le timestamp en début de ligne : May 15 09:23:41
        self.pattern_timestamp = re.compile(
            r'^(?P<ts>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})'
        )

    # ------------------------------------------------------------------
    # Parsing
    # ------------------------------------------------------------------
    def parse_timestamp(self, line):
        """Extrait le timestamp d'une ligne de log système."""
        match = self.pattern_timestamp.search(line)
        if not match:
            return datetime.now()

        ts_str = match.group('ts')
        year = datetime.now().year
        try:
            dt = datetime.strptime(f"{year} {ts_str}", "%Y %b %d %H:%M:%S")
            # Si la date parsée est dans le futur (ex: log de décembre, on est en janvier)
            if dt > datetime.now() + timedelta(days=1):
                dt = dt.replace(year=year - 1)
            return dt
        except ValueError:
            return datetime.now()

    def extract_ip(self, line):
        """Extrait l'IP d'une ligne de log d'échec SSH."""
        for pattern in (self.pattern_fail, self.pattern_invalid):
            match = pattern.search(line)
            if match:
                return match.group('ip')
        return None

    # ------------------------------------------------------------------
    # Détection
    # ------------------------------------------------------------------
    def add_attempt(self, ip, timestamp):
        """Ajoute une tentative pour une IP et nettoie les anciennes."""
        now = timestamp
        cutoff = now - self.window
        # Garder uniquement les tentatives dans la fenêtre temporelle
        self.attempts[ip] = [t for t in self.attempts[ip] if t > cutoff]
        self.attempts[ip].append(now)
        return len(self.attempts[ip])

    def should_block(self, ip, count):
        """Détermine si une IP doit être bloquée."""
        if ip in self.blocked:
            return False
        if ip in self.whitelist:
            return False
        return count >= self.threshold

    # ------------------------------------------------------------------
    # Action / Réponse
    # ------------------------------------------------------------------
    def block_ip(self, ip):
        """Bloque une IP via iptables ou ufw."""
        if ip in self.blocked or ip in self.whitelist:
            return False

        if self.dry_run:
            print(f"[DRY-RUN] 🔒 L'IP {ip} aurait été bloquée ({len(self.attempts[ip])} tentatives)")
            self.blocked.add(ip)
            self.log_action(ip, "BLOCKED_DRYRUN")
            return True

        # Essayer iptables en premier
        try:
            cmd = ['iptables', '-A', 'INPUT', '-s', ip, '-j', 'DROP']
            result = subprocess.run(cmd, capture_output=True, text=True)
            if result.returncode == 0:
                print(f"[ACTION] 🔒 IP bloquée via iptables : {ip}")
                self.blocked.add(ip)
                self.log_action(ip, "BLOCKED_IPTABLES")
                return True
        except FileNotFoundError:
            pass  # iptables non disponible, essayer ufw
        except Exception as e:
            print(f"[ERREUR] iptables : {e}")

        # Fallback sur ufw
        try:
            cmd = ['ufw', 'deny', 'from', ip]
            result = subprocess.run(cmd, capture_output=True, text=True)
            if result.returncode == 0:
                print(f"[ACTION] 🔒 IP bloquée via ufw : {ip}")
                self.blocked.add(ip)
                self.log_action(ip, "BLOCKED_UFW")
                return True
        except FileNotFoundError:
            print("[ERREUR] Ni iptables ni ufw ne sont disponibles. Utilisez --dry-run pour tester.")
        except Exception as e:
            print(f"[ERREUR] ufw : {e}")

        return False

    def log_action(self, ip, action):
        """Écrit l'action dans le fichier de rapport."""
        if self.output_file:
            with open(self.output_file, 'a', encoding='utf-8') as f:
                f.write(f"{datetime.now().isoformat()} | {action} | {ip} | tentatives={len(self.attempts[ip])}\n")

    # ------------------------------------------------------------------
    # Pipeline principal
    # ------------------------------------------------------------------
    def process_line(self, line):
        """Traite une ligne de log : parse → détecte → bloque si besoin."""
        ip = self.extract_ip(line)
        if not ip:
            return

        timestamp = self.parse_timestamp(line)
        count = self.add_attempt(ip, timestamp)

        print(f"[INFO] Tentative depuis {ip} → {count}/{self.threshold} (dernière : {timestamp.strftime('%H:%M:%S')})")

        if self.should_block(ip, count):
            self.block_ip(ip)

    # ------------------------------------------------------------------
    # Modes d'exécution
    # ------------------------------------------------------------------
    def run_static(self):
        """Analyse le fichier de logs une seule fois (mode batch)."""
        if not self.log_file.exists():
            print(f"[ERREUR] Fichier introuvable : {self.log_file}")
            sys.exit(1)

        print(f"[*] Analyse statique de {self.log_file}")
        print(f"[*] Seuil : {self.threshold} tentatives en {self.window}")
        print(f"[*] Whitelist : {self.whitelist}")
        if self.dry_run:
            print("[*] MODE DRY-RUN : aucun blocage réel\n")

        with open(self.log_file, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                self.process_line(line)

        print(f"\n[*] Résumé : {len(self.blocked)} IP(s) bloquée(s) / à bloquer")
        if self.blocked:
            for ip in self.blocked:
                print(f"    - {ip}")

    def run_tail(self):
        """Surveille le fichier en temps réel (tail -f en Python)."""
        if not self.log_file.exists():
            print(f"[ERREUR] Fichier introuvable : {self.log_file}")
            sys.exit(1)

        print(f"[*] Surveillance temps réel de {self.log_file}")
        print(f"[*] Seuil : {self.threshold} tentatives en {self.window}")
        print(f"[*] Whitelist : {self.whitelist}")
        if self.dry_run:
            print("[*] MODE DRY-RUN : aucun blocage réel")
        print("[*] Ctrl+C pour arrêter\n")

        with open(self.log_file, 'r', encoding='utf-8', errors='ignore') as f:
            # Aller à la fin du fichier
            f.seek(0, 2)
            while True:
                line = f.readline()
                if not line:
                    time.sleep(0.5)
                    continue
                self.process_line(line)

    def print_summary(self):
        """Affiche le résumé final."""
        print(f"\n{'='*50}")
        print("RÉSUMÉ DE LA DÉTECTION")
        print(f"{'='*50}")
        print(f"Fichier analysé      : {self.log_file}")
        print(f"Seuil de blocage     : {self.threshold} tentatives / {self.window}")
        print(f"IPs en whitelist     : {', '.join(self.whitelist)}")
        print(f"IPs bloquées         : {len(self.blocked)}")
        if self.blocked:
            for ip in self.blocked:
                print(f"  - {ip} ({len(self.attempts[ip])} tentatives)")
        print(f"Rapport sauvegardé   : {self.output_file if self.output_file else 'Aucun'}")
        print(f"{'='*50}")


# ===================================================================
# Point d'entrée
# ===================================================================
def main():
    parser = argparse.ArgumentParser(
        description="Détecteur de brute-force SSH - SOC Project",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples :
  # Simulation sans risque
  python3 ssh_detector.py --log-file fake_auth.log --dry-run --threshold 3 --static

  # Analyse temps réel sur un vrai serveur (nécessite sudo pour iptables)
  sudo python3 ssh_detector.py --log-file /var/log/auth.log --threshold 5 --window 10

  # Avec whitelist et rapport personnalisé
  python3 ssh_detector.py --log-file /var/log/auth.log --whitelist "127.0.0.1,10.0.0.5" --output alertes_soc.log --static
        """
    )
    parser.add_argument('--log-file', default='/var/log/auth.log',
                        help='Chemin du fichier de logs SSH (défaut: /var/log/auth.log)')
    parser.add_argument('--threshold', type=int, default=5,
                        help='Nombre de tentatives échouées avant blocage (défaut: 5)')
    parser.add_argument('--window', type=int, default=10,
                        help='Fenêtre temporelle en minutes (défaut: 10)')
    parser.add_argument('--dry-run', action='store_true',
                        help='Mode simulation : détecte mais ne bloque pas')
    parser.add_argument('--whitelist', default='127.0.0.1',
                        help='IPs à ignorer, séparées par des virgules (défaut: 127.0.0.1)')
    parser.add_argument('--output', default='blocked_ips.log',
                        help='Fichier de rapport des blocages (défaut: blocked_ips.log)')
    parser.add_argument('--static', action='store_true',
                        help='Analyse le fichier une fois (batch) au lieu de temps réel')

    args = parser.parse_args()

    # Parse la whitelist
    whitelist = {ip.strip() for ip in args.whitelist.split(',') if ip.strip()}

    # Instancier le détecteur
    detector = SSHBruteForceDetector(
        log_file=args.log_file,
        threshold=args.threshold,
        window=args.window,
        dry_run=args.dry_run,
        whitelist=whitelist,
        output_file=args.output
    )

    try:
        if args.static:
            detector.run_static()
        else:
            detector.run_tail()
    except KeyboardInterrupt:
        print("\n[!] Arrêt demandé par l'utilisateur (Ctrl+C)")
    finally:
        detector.print_summary()


if __name__ == '__main__':
    main()
