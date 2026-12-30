# NETCONTROL V1.47.0 — découverte locale Windows

- Ajout du parsing de la table ARP Windows `arp -a`, y compris les sorties localisées en français.
- L'agent de découverte sélectionne automatiquement le collecteur Windows ou Linux selon le système d'exploitation.
- Normalisation des adresses MAC et filtrage des entrées broadcast/multicast.
- Ajout de tests unitaires pour le parsing et l'exécution de la commande Windows fixe en lecture seule.
- La découverte reste limitée au cache local ; elle ne garantit pas l'inventaire complet des appareils connectés.

# NETCONTROL V1.46.0 — commande de découverte LAN de l'agent local

- Ajout de `python -m netcontrol_host.agent_discovery` pour lire le cache voisin local et transmettre les appareils connus à NETCONTROL.
- Configuration via variables d'environnement ; HTTPS obligatoire ; aucun secret n'est affiché.
- Fonctionnement strictement passif : aucun scan, ping, scan de ports, accès à l'interface ZTE ou changement de configuration.
- Documentation précisant que la commande doit être exécutée sur une machine Linux connectée au LAN ; Render Cloud ne peut pas observer directement le réseau local.
- Tests ciblés ajoutés pour la validation de configuration et le comportement CLI.

# NETCONTROL V1.44.0 — fraîcheur des mesures de trafic

- L'API de consommation par appareil renvoie l'heure et l'âge du dernier échantillon.
- État de fraîcheur explicite : récent (≤ 5 minutes), ancien (> 5 minutes) ou indisponible.
- L'interface FR/EN avertit lorsque les mesures sont périmées.
- Aucun trafic n'est estimé ; les compteurs doivent provenir d'un collecteur compatible.

# NETCONTROL V1.43.0 — mesure de consommation par appareil

- Extension du rapport de découverte pour accepter les compteurs cumulés `rx_bytes` et `tx_bytes`, obligatoirement fournis ensemble et validés comme entiers non négatifs.
- Historisation tenant-scoped des échantillons de trafic par agent et MAC.
- Nouvelle API administrateur `/admin/agents/{agent_id}/devices/{mac_address}/usage` avec fenêtre de 1 à 720 heures, calcul des deltas et gestion des remises à zéro de compteurs.
- Ajout d’un panneau de consommation bilingue dans l’inventaire des appareils.
- L’interface distingue les mesures réelles des données insuffisantes ; la découverte ARP/voisins seule ne fournit pas de compteurs de trafic.

# NETCONTROL V1.42.0 — classification explicite des appareils

- Ajout d’une classification administrateur par appareil et par agent : téléphone, ordinateur, tablette, téléviseur, imprimante, caméra, équipement réseau, objet connecté, console, autre ou non classé.
- Classification tenant-scoped, validation stricte des catégories et contrôle administrateur.
- Aucune inférence automatique fragile à partir du fabricant/OUI ; l’état initial reste « non classé ».
- Tableau d’inventaire bilingue avec modification immédiate de la catégorie.

# NETCONTROL V1.41.0 — association précise appareil/routeur

- Portée de l’association limitée au couple agent local + adresse MAC.
- Évite qu’une MAC identique observée sur plusieurs agents/sites hérite d’une modification d’association globale.
- Endpoint d’association tenant-scoped et administrateur, avec vérification du routeur dans la même organisation.
- Tableau de bord mis à jour pour cibler l’agent et la MAC de la ligne sélectionnée.

# NETCONTROL V1.40.0 — alertes sur les changements d’adresse IP

- Génération d’une alerte d’inventaire de sévérité « warning » lors de chaque changement réel d’adresse IP d’un appareil déjà connu.
- Le message contient la MAC, l’ancienne et la nouvelle adresse IP ainsi que le nom de l’agent local.
- Les observations répétées avec la même adresse ne génèrent pas d’alertes supplémentaires.
- Conservation de l’historique IP détaillé et des alertes « nouvel appareil détecté ».

# NETCONTROL V1.39.0 — rattachement des appareils découverts aux routeurs

- Ajout de la liste des routeurs de la même organisation dans l’inventaire des agents.
- Association ou dissociation d’un appareil découvert avec un routeur depuis le tableau de bord.
- Contrôle de l’existence du routeur et isolation tenant sur chaque opération.
- Conservation de l’historique IP introduit en V1.38.0.

# NETCONTROL V1.38.0 — historique des changements IP des appareils

- Ajout d’un historique horodaté des premières observations et changements d’adresse IP par appareil et par agent.
- Les observations identiques ne génèrent pas de doublons.
- Ajout d’une API administrateur tenant-scoped pour consulter l’historique IP, avec validation MAC et limite de résultats.
- Ajout d’un inventaire bilingue des appareils découverts et d’un panneau de consultation de l’historique IP.


# NETCONTROL V1.37.0 — tableau de bord des diagnostics réseau des agents

- Ajout d’une action « Voir réseau » dans chaque ligne agent.
- Affichage bilingue des passerelles, interfaces, adresses, DNS, plateforme, voisins en cache et horodatage du diagnostic.
- Gestion explicite des diagnostics absents et rappel des limites de collecte en lecture seule.
- Le panneau consomme exclusivement l’API administrateur V1.36 et ne déclenche aucune sonde réseau.

# NETCONTROL V1.36.0 — transmission sécurisée des diagnostics

- Ajout d’un endpoint agent authentifié pour envoyer un instantané réseau en lecture seule.
- Validation stricte du schéma, des limites de taille et des indicateurs de sécurité.
- Stockage du dernier instantané par agent et par tenant.
- Endpoint administrateur tenant-scoped pour consulter la passerelle, les interfaces, le DNS et les métadonnées de l’agent.
- Client agent : `report_diagnostics()` et `collect_and_report_diagnostics()`.
- Aucun accès distant au shell, aucune commande routeur et aucune modification réseau.

# NETCONTROL V1.35.0 — diagnostic réseau local de l’agent

- Ajout de `netcontrol_host.agent_diagnostics` et de la commande `python -m netcontrol_host.agent_diagnostics --json`.
- Collecte locale des interfaces/adresses, passerelles par défaut, DNS et nombre d’entrées du cache voisin.
- Exécution de commandes système fixes sans shell, avec timeout court.
- Aucun scan réseau, ping, scan de ports, identifiant ou secret collecté ; aucune configuration modifiée.
- Le résultat documente les limites : cache voisin incomplet et absence de preuve de joignabilité de la passerelle ou d’Internet.
- Cette fonction diagnostique l’hôte qui exécute l’agent ; elle ne se connecte pas au modem ZTE.

## Validation

Les tests ciblés couvrent le parsing DNS, interfaces, passerelles et les garanties de lecture seule.
