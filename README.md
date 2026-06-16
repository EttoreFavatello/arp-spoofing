# ARP Spoofing & Detection

Strumenti Python per l'esecuzione e il rilevamento di attacchi ARP cache poisoning
(Man-in-the-Middle), sviluppati a scopo didattico durante il percorso ITS in Cybersecurity.

> ATTENZIONE — Disclaimer
> L'intero progetto è stato sviluppato e testato in un laboratorio isolato
> (macchine virtuali su rete privata) esclusivamente a scopo didattico ed educativo.
> L'utilizzo di questi strumenti su reti o dispositivi senza autorizzazione esplicita
> è illegale. L'autore non si assume alcuna responsabilità per usi impropri.

## Contesto

Il protocollo ARP non prevede alcun meccanismo di autenticazione: un host si fida
ciecamente delle risposte ARP che riceve. Questa debolezza consente a un attaccante
di associare il proprio indirizzo MAC all'IP di un altro host (tipicamente il gateway),
inserendosi nel mezzo della comunicazione e intercettando il traffico.

Il progetto affronta sia il lato offensivo (attacco e automazione) sia quello
difensivo (rilevamento passivo).

## Ambiente di laboratorio

| Macchina | Ruolo |
|----------|-------|
| Kali Linux | Attaccante (Man-in-the-Middle) |
| Metasploitable | Vittima |
| pfSense | Firewall / Router (gateway) |

Tutte le macchine sono virtualizzate su una rete privata isolata.

## Strumenti

### arpSpoof.py — Attacco e ripristino

Avvelena entrambi gli estremi della comunicazione: comunica alla vittima che il gateway
si trova al MAC dell'attaccante e, simmetricamente, comunica al gateway che la vittima
si trova al MAC dell'attaccante.

L'invio avviene in un ciclo continuo per mantenere le cache avvelenate. Viene abilitato
l'IP forwarding sulla macchina attaccante per inoltrare il traffico al gateway reale,
così la vittima continua a navigare normalmente (evitando un Denial of Service) mentre
il traffico resta intercettabile.

Alla chiusura (Ctrl+C), una routine di ripristino invia risposte ARP con i MAC originali,
riportando le tabelle allo stato corretto.

### arpDetector.py — Rilevamento

Agisce in modo passivo: cattura il traffico ARP della rete e costruisce una tabella delle
associazioni IP-MAC osservate. Quando un MAC inizia a dichiarare un IP diverso da quello
già registrato (anomalia tipica dell'avvelenamento) genera un messaggio di allerta.

## Requisiti

- Python 3
- Scapy (https://scapy.net/)
- Privilegi di root (manipolazione pacchetti raw)

Installazione di Scapy:

    pip install scapy

## Utilizzo

Abilitare l'IP forwarding e avviare l'attacco:

    sudo sysctl -w net.ipv4.ip_forward=1
    sudo python3 arp_attack.py <ip_vittima> <ip_gateway>

Avviare il rilevatore in ascolto passivo:

    sudo python3 arp_detector.py

## Licenza

Distribuito con licenza MIT. Vedi il file LICENSE.
