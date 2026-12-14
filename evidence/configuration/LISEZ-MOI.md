# Configuration du laboratoire

Copie exacte des fichiers qui definissent l'environnement, au moment
de l'execution des scenarios.

| Fichier | Role |
|---|---|
| `docker-compose.yml` | cinq conteneurs, reseau 172.28.0.0/24, volumes |
| `.env` | mode d'authentification actif (`AUTH_MODE`) |
| `dns/zones/*.db` | enregistrements SPF, DKIM et DMARC des deux domaines |
| `dns/Corefile` | serveur CoreDNS faisant autorite pour les deux zones |
| `app/receiver.py` | recepteur SMTP : SPF, DKIM, alignement DMARC, politique |
| `app/send.py` | emetteur : enveloppe, From, signature DKIM, `--tamper`, `--replay` |
| `app/forwarder.py` | relais SMTP utilise par le scenario 9 |
| `run_all.sh` | enchaine les douze captures, gere `.env` et le serial SOA |
| `capture.sh` | collecte les preuves d'un scenario |
