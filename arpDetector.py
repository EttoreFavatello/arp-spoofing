# ============================================================
# ARP Spoofing - Strumento di rilevamento (difensivo)
# ------------------------------------------------------------
# Cattura passivamente il traffico ARP e segnala quando un MAC
# inizia a dichiarare un IP diverso da quello gia' osservato,
# anomalia tipica dell'ARP cache poisoning.
#
# USO DIDATTICO IN LABORATORIO ISOLATO.
# ============================================================

from scapy.all import sniff   # importiamo solo la funzione sniff dalla libreria scapy

# Dizionario che usiamo come "memoria": associa ogni MAC visto all'IP che ha dichiarato.
# Chiave = indirizzo MAC, Valore = indirizzo IP.
IP_MAC_Map = {}

# Questa funzione viene richiamata automaticamente su OGNI pacchetto ARP catturato.
def processPacket(packet):
    # IP sorgente dichiarato nel pacchetto ARP (psrc = "protocol source address")
    src_IP = packet['ARP'].psrc
    # MAC sorgente reale, preso dal frame Ethernet che trasporta l'ARP
    src_MAC = packet['Ether'].src

    # Caso 1: questo MAC lo abbiamo già visto (è già registrato nel dizionario)
    if src_MAC in IP_MAC_Map.keys():
        # Controlliamo se ORA lo stesso MAC dichiara un IP DIVERSO da quello memorizzato.
        # Se è diverso è sospetto: una macchina sta cambiando l'IP che si attribuisce.
        if IP_MAC_Map[src_MAC] != src_IP:
            # Recuperiamo l'IP "storico" di quel MAC per citarlo nel messaggio.
            # Il try/except è una sicurezza in più nel caso la chiave mancasse.
            try:
                old_IP = IP_MAC_Map[src_MAC]
            except:
                old_IP = "unknown"   # se non lo troviamo, scriviamo "sconosciuto"

            # Costruiamo il messaggio di allerta
            message = ("\n Possible ARP Attack detected \n"
                + "It is possible that machine with IP address \n"
                + str(old_IP) + " is pretending to be " + str(src_IP)
                + "\n"
                )
            # Restituendo la stringa, scapy la stampa automaticamente a schermo
            return message
    # Caso 2: è la PRIMA volta che vediamo questo MAC -> lo registriamo nel dizionario
    else:
        IP_MAC_Map[src_MAC] = src_IP

# Avvio della cattura:
# count=0       -> cattura all'infinito (nessun limite di pacchetti)
# filter="arp"  -> ci interessano SOLO i pacchetti ARP (è un filtro BPF)
# store=0       -> non teniamo i pacchetti in memoria (utile se gira a lungo)
# prn=processPacket -> per ogni pacchetto catturato chiama la nostra funzione
sniff(count = 0, filter = "arp", store = 0, prn = processPacket)
