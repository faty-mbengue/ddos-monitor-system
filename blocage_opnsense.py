import requests
import urllib3
from requests.auth import HTTPBasicAuth

# Désactiver les avertissements SSL pour les certificats auto-signés d'OPNsense
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ==========================================
# CONFIGURATION (Vos clés sont intégrées)
# ==========================================
OPNSENSE_IP = "192.168.10.129" 
API_KEY = "ZeSnuUY6UVPXdWa02tg+68zqO4ioXKFlU0coFWlPmRebJivKf+h+m/CiYsOnBAgtVNqIwSskAzTFnMQC"
API_SECRET = "q0K6C3Ukp+dJwXNlXB2yEoerxDTZlEBzTgbWEiKnybtVwPPculk1jzOP7tz9AsmsGeH70MIGr/FQtKNR"
ALIAS_NAME = "BLOCKLIST_DDOS" # Le nom de l'alias que vous avez créé dans OPNsense

def bloquer_ip(ip_malveillante):
    """
    Ajoute l'IP à l'alias OPNsense et applique immédiatement la règle.
    """
    url_add = f"https://{OPNSENSE_IP}/api/firewall/alias_util/add/{ALIAS_NAME}"
    url_reconfigure = f"https://{OPNSENSE_IP}/api/firewall/alias/reconfigure"
    
    payload = {"address": ip_malveillante}
    auth = HTTPBasicAuth(API_KEY, API_SECRET)

    print(f"\n[*] Tentative de blocage de l'IP : {ip_malveillante}...")

    try:
        # 1. Ajouter l'IP dans l'alias
        response_add = requests.post(url_add, json=payload, auth=auth, verify=False, timeout=5)
        
        if response_add.status_code == 200:
            print(f"[+] Succès : L'IP {ip_malveillante} a été ajoutée à la liste noire.")
            
            # 2. Forcer OPNsense à recharger la configuration pour bloquer immédiatement
            response_reconf = requests.post(url_reconfigure, auth=auth, verify=False, timeout=5)
            
            if response_reconf.status_code == 200:
                print(f"[+] Pare-feu rechargé. L'IP est maintenant bloquée !")
            else:
                print(f"[-] Attention : Erreur lors du rechargement ({response_reconf.status_code}).")
        else:
            print(f"[-] Erreur lors de l'ajout : Code {response_add.status_code} - {response_add.text}")
            
    except requests.exceptions.RequestException as e:
        print(f"[-] Erreur de connexion au pare-feu : {e}")

# ==========================================
# TEST
# ==========================================
if __name__ == "__main__":
    # Test avec l'IP de votre machine attaquante (Kali Linux)
    ip_attaquant = "192.168.50.128" 
    bloquer_ip(ip_attaquant)
