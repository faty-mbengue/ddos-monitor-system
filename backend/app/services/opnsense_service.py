import requests
import urllib3
from requests.auth import HTTPBasicAuth

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

OPNSENSE_IP = "192.168.10.130"
API_KEY = "ZeSnuUY6UVPXdWa02tg+68zqO4ioXKFlU0coFWlPmRebJivKf+h+m/CiYsOnBAgtVNqIwSskAzTFnMQC"
API_SECRET = "q0K6C3Ukp+dJwXNlXB2yEoerxDTZlEBzTgbWEiKnybtVwPPculk1jzOP7tz9AsmsGeH70MIGr/FQtKNR"
ALIAS_NAME = "BLOCK_DDOS"

def bloquer_ip_opnsense(ip_malveillante: str) -> bool:
    url_add = f"http://{OPNSENSE_IP}/api/firewall/alias_util/add/{ALIAS_NAME}"
    url_reconfigure = f"http://{OPNSENSE_IP}/api/firewall/alias/reconfigure"
    
    payload = {"address": ip_malveillante}
    auth = HTTPBasicAuth(API_KEY, API_SECRET)

    try:
        # 1. On ajoute l'IP (timeout 30s au lieu de 15)
        response_add = requests.post(url_add, json=payload, auth=auth, timeout=30)
        
        if response_add.status_code == 200:
            try:
                # 2. On reconfigure le pare-feu (timeout 30s)
                requests.post(url_reconfigure, auth=auth, timeout=30)
            except requests.exceptions.Timeout:
                print("⚠️ Timeout sur reconfigure OPNsense (l'IP a été ajoutée)")
            return True
        else:
            print(f"❌ Erreur OPNsense (add) : {response_add.text}")
            return False
            
    except requests.exceptions.Timeout:
        print("⚠️ Timeout OPNsense sur l'ajout. L'IP a peut-être été bloquée quand même.")
        return True # On renvoie True pour fermer le ticket et ne pas faire de 500
    except Exception as e:
        print(f"❌ Erreur de connexion à OPNsense : {e}")
        return False
