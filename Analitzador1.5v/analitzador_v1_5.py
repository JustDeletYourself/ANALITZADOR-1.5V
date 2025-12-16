# ========================================
# ANALITZADOR DE LOGS - v1.5
# AUTOR: CWNN(JUSTDELETEYOURSELF)
# Descripcio:
#     Analitza logs de seguretat i detecta
#     possibles atacs per força bruta
# ========================================

import re
from collections import defaultdict
from datetime import datetime

# ------ CONFIGURACIO -------
ARXIU_LOG = "logs.txt"
ARXIU_INFORME = "informe.txt"
INTENTS_MAXIMS = 5
# ---------------------------


def extreure_ip(linia):
    """
    Extreu una adreça IP utilizant regex
    """
    patro_ip = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    resultat = re.search(patro_ip, linia)
    return resultat.group() if resultat else None


def es_intent_fallit(linia):
    """
    Comrpova si la linia indica un eror d'autenticacio
    """
    paraules_clau = ["Failed", "invalid", "authentication failure"]
    linia = linia.lower()
    return any(p in linia for p in paraules_clau)


def analitzar_logs():
    comptador_ips = defaultdict(int)
    total_linies = 0
    total_fallits = 0
    
    try:
        with open(ARXIU_LOG, "r") as arxiu:
            for linia in arxiu:
                total_linies += 1
                ip = extreure_ip(linia)
                
                if ip and es_intent_fallit(linia):
                    comptador_ips[ip] += 1
                    total_fallits += 1
    
    except FileNotFoundError:
        print("❌ Error: No s'ha trobat el fitxer de logs")
        return
    
    generar_informe(comptador_ips, total_linies, total_fallits)
    
    
def generar_informe(comptador_ips, total_linies, total_fallits):
    """
    Mostra resultats per pantalla i crea un informe
    """
    data = datetime.now().strftime("%d/#m/%Y %H:%M:%S")
    
    print("\n===========================")
    print(" INFORME D'ANALISI DE LOGS")
    print("===========================")
    print(f"Data: {data}")
    print(f"Linies analitzades: {total_linies}")
    print(f"intents fallits total: {total_fallits}\n")
    
    sospitoses = 0
    
    with open(ARXIU_INFORME, "w") as informe:
        informe.write("INFORME D'ANALISI DE LOGS\n")
        informe.write(f"Data: {data}\n\n")
        
        for ip, intents in comptador_ips.items():
            if intents >= INTENTS_MAXIMS:
                sospitoses += 1
                missatge = f"⚠️ IP sospitosa: {ip} → {intents} intents fallits"
                print(missatge)
                informe.write("No s'han detectat IPs sospitoses\n")
                
    print(f"\n📄 Informe guardat a: {ARXIU_INFORME}")
    
    
if __name__ == "__main__":
    analitzar_logs()   
    
    
# SURTIRA UN INFORME.TXT cuan ejecutis el Analitzador
    