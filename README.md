## NETCONTROL V1.46.0 — commande de découverte LAN de l'agent local

Pour transmettre les voisins déjà connus du système local vers NETCONTROL, l'agent fournit maintenant une commande exécutable sur une machine Linux du même réseau que les équipements :

```bash
export NETCONTROL_API_URL="https://netcontrol-c20x.onrender.com"
export NETCONTROL_AGENT_ID="<identifiant-agent>"
export NETCONTROL_AGENT_SECRET="<secret-agent>"
python -m netcontrol_host.agent_discovery
```

Le secret doit être conservé dans l'environnement sécurisé de la machine locale, jamais dans Git, une capture d'écran ou un message. L'agent doit être créé depuis NETCONTROL par un administrateur ; le secret n'est communiqué qu'à sa création. La commande exige HTTPS et n'affiche jamais le secret.

Cette commande lit uniquement le cache voisin ARP/IPv6 du système local, puis transmet les entrées valides à l'API. Elle ne balaie pas le réseau, ne sonde aucun port, ne se connecte pas à l'interface ZTE et ne change aucune configuration. Elle doit être exécutée depuis un ordinateur ou mini-PC Linux connecté au LAN du ZTE ; un service NETCONTROL hébergé dans le Cloud ne peut pas lire directement le cache réseau de ce domicile/site. La liste obtenue peut être incomplète et dépend des appareils récemment connus par le système.

## Version actuelle : V1.45.0 — diagnostic conservateur du portail CanalBox

La V1.45.0 ajoute `assess_canalbox_portal_capabilities`, une évaluation sans effet de bord des fonctions du portail CanalBox explicitement observées par un administrateur. Elle peut consigner la visibilité des réglages Wi-Fi 2,4/5 GHz, de la plage DHCP et du formulaire de réservation DHCP fixe IP/MAC. Ces observations décrivent uniquement les fonctions visibles dans le portail client ; elles ne prouvent pas l'existence d'une API exploitable par NETCONTROL.

L'évaluation garde désactivées la découverte des appareils connectés, le blocage, la limitation de débit par appareil et la gestion Hotspot. Le pilotage programmatique ne devient disponible que si une API officielle documentée **et** une autorisation d'accès opérateur sont toutes deux confirmées. Le module ne se connecte pas au compte CanalBox, ne collecte aucun identifiant, n'appelle aucun endpoint non documenté et ne modifie aucune configuration. En attendant une documentation officielle, les réglages observés restent des opérations manuelles dans le portail.

## Version actuelle : V1.44.0 — fraîcheur des mesures de trafic

La V1.44.0 expose l'heure du dernier échantillon de compteurs, son âge en secondes et un état de fraîcheur (`fresh`, `stale`, `unavailable`). Un relevé est considéré récent pendant 5 minutes ; au-delà, l'interface avertit que les valeurs peuvent être périmées. Cette indication ne crée pas de trafic et ne transforme pas la découverte ARP/voisins en mesure de consommation.

## Version actuelle : V1.43.0 — mesure de consommation par appareil

La V1.43.0 ajoute la réception sécurisée de compteurs cumulés de trafic (octets reçus et envoyés) par appareil, leur historisation et le calcul des deltas sur 24 heures (ou une période de 1 à 720 heures). Les remises à zéro de compteurs sont traitées sans produire de valeurs négatives. L’API et le tableau de bord indiquent explicitement lorsqu’il n’existe pas encore assez d’échantillons. **Important :** la découverte passive actuelle via le cache ARP/voisins ne mesure pas le trafic ; des valeurs réelles ne sont affichées que si un collecteur compatible transmet les compteurs. Aucun trafic n’est estimé ou inventé.

## Version actuelle : V1.42.0 — classification manuelle des appareils

La V1.42.0 ajoute une classification explicite des appareils découverts : téléphone, ordinateur, tablette, téléviseur, imprimante, caméra, équipement réseau, objet connecté, console, autre ou non classé. L’administrateur peut modifier cette catégorie depuis l’inventaire. La catégorie est enregistrée par couple agent/MAC et reste isolée par organisation. Aucune catégorie n’est déduite automatiquement d’une adresse MAC ou d’un indice OUI : les appareils non classés restent « non classés » jusqu’à validation humaine.


La V1.41.0 rattache un appareil découvert à un routeur pour un couple agent/MAC précis. Si une même adresse MAC est observée par plusieurs agents (par exemple sur des sites distincts), l’association effectuée dans un inventaire ne modifie plus les autres inventaires. Les contrôles administrateur et tenant restent appliqués.

La V1.40.0 ajoute une alerte de sécurité/inventaire lorsqu’un appareil déjà connu change d’adresse IP. L’alerte indique l’adresse précédente, la nouvelle adresse, l’adresse MAC et l’agent source. Les rapports répétés avec la même adresse ne créent pas de doublons. L’historique IP existant reste la source d’audit détaillée.

## Version précédente : V1.39.0 — rattachement des appareils découverts aux routeurs

La V1.39.0 permet d’associer chaque appareil découvert par un agent local à un routeur enregistré dans la même organisation, ou de retirer cette association. Le tableau de bord propose les routeurs autorisés et enregistre le choix immédiatement. La liste des routeurs et les associations restent isolées par organisation. L’historique des changements IP de V1.38.0 est conservé.

La V1.37.0 ajoute un panneau bilingue de consultation des diagnostics réseau par agent (passerelles, interfaces, adresses, DNS, système, voisins connus et date de collecte), accessible depuis la liste des agents. Les valeurs distantes sont affichées avec échappement HTML et les champs descriptifs sont rendus en texte. La V1.36.0 ajoute la transmission authentifiée des instantanés de diagnostic vers le tableau de bord (`POST /agents/diagnostics`) et leur consultation administrateur par agent (`GET /admin/agents/{agent_id}/network-snapshot`). Les données sont bornées, validées et reconstruites à partir d’une liste de champs autorisés avant stockage. Le client agent expose `collect_and_report_diagnostics()`. La V1.35.0 avait ajouté `python -m netcontrol_host.agent_diagnostics --json` pour afficher un instantané local (interfaces, adresses, passerelles par défaut, DNS et nombre de voisins déjà en cache). La collecte est en lecture seule : elle n’effectue aucun ping, scan de plage, scan de ports ou changement de configuration et ne collecte aucun identifiant. Les commandes `ip -j address show` et `ip -j route show default` sont fixes, exécutées sans shell et avec délai maximal. Les voisins proviennent exclusivement du cache du noyau.

Le diagnostic concerne la machine où tourne l’agent, pas directement l’interface d’administration du modem. Il ne prouve ni l’accès au routeur ni la connectivité Internet.

### Diagnostic passif ZTE ZXHN F670L (V1.34.0)


- Ajout d'une fiche de modèle précise pour le ZTE ZXHN F670L GPON ONT, cible matérielle CanalBox identifiée à partir de l'étiquette fournie.
- Le modèle est reconnu pendant l'onboarding sans être déclaré compatible ou pilotable.
- Le protocole d'administration locale est une piste de diagnostic, pas un connecteur opérationnel. Aucune capacité de lecture, blocage, QoS, Hotspot ou redémarrage n'est annoncée.
- Les contrôles d'onboarding restent passifs : aucune connexion réseau, tentative d'identifiants ou commande n'est effectuée.
- Le connecteur opérationnel disponible reste MikroTik RouterOS v7. Pour le ZTE, il faut d'abord obtenir un accès local autorisé et vérifier les fonctions exposées par le firmware CanalBox.

Limite : cette version ne débloque pas l'interface du modem et ne contourne pas les restrictions de l'opérateur. Le diagnostic du F670L doit être validé sur le réseau local du client avant d'implémenter une API de contrôle.

---

## Version actuelle : V1.32.0 — inventaire des appareils par site

- Fiches de site avec adresse, ville, pays, responsable et contacts.
- Création, modification, suppression contrôlée et rattachement des agents locaux.
- Migration automatique des anciens noms de site, avec séparation par organisation.
- Compteurs d’agents et d’agents en ligne, interface FR/EN.
- Rattachement et désaffectation des routeurs aux fiches de site, avec validation de l’organisation.
- Inventaire réseau par site : état des routeurs, appareils connus/en ligne et trafic du jour.
- Suppression interdite tant qu’un agent ou un routeur reste affecté au site.
- Les appareils sont agrégés par le routeur auquel ils sont déjà rattachés ; ils n’ont pas de relation site indépendante.

Limite : les sites et agents sont encore stockés dans SQLite. Les statistiques de trafic sont celles collectées par routeur pour la journée UTC courante.

---

## Version actuelle : V1.29.0 — supervision multi-sites

La supervision des agents locaux permet désormais de les affecter à un site, de modifier cette affectation, de consulter les indicateurs agrégés par site et d’exporter les résultats en CSV. Les agents préexistants sont migrés vers le groupe « Site principal ». Les sites sont des regroupements nommés d’agents (pas encore des entités d’inventaire autonomes). Les indicateurs s’appuient sur l’historique de disponibilité effectivement collecté depuis V1.27.0.

## Version actuelle : V1.28.0 — disponibilité avancée des agents locaux

Cette version calcule, pour chaque agent, la disponibilité observée, le temps cumulé en ligne et hors ligne, les interruptions et le MTTR. Le tableau de bord propose une période de 24 heures, 7 jours ou 30 jours ainsi qu’un export CSV protégé contre l’injection de formules. Les calculs sont tenant-scoped. La couverture commence au premier événement enregistré depuis V1.27.0 : aucune disponibilité antérieure n’est extrapolée. Un incident toujours ouvert contribue au temps d’arrêt, mais pas au MTTR des incidents rétablis. Les événements proviennent des heartbeats et des balayages d’état du serveur ; ils ne constituent pas une sonde réseau indépendante. Le stockage opérationnel des agents reste SQLite.

## Version actuelle : V1.19.0 — tableau de bord graphique des rapports

## Version actuelle : V1.17.0 — administration des notifications externes

Cette version ajoute un export CSV protégé contre l’injection de formules et affiche les anomalies de rapprochement déjà calculées. Voir la section V1.08.0 en fin de document.

# NETCONTROL V0.72.0

Cette version ajoute au dépôt d’authentification PostgreSQL une opération atomique pour créer une organisation et son premier compte propriétaire. Les deux écritures utilisent la même transaction et le contexte tenant est fixé avant les requêtes. Les valeurs d’identifiant doivent être générées côté serveur. Cette méthode n’est pas encore reliée à une route HTTP ou au bootstrap automatique. SQLite demeure le stockage par défaut et les domaines réseau, Hotspot et SaaS ne sont pas migrés par cette version.

## Validation

Exécuter `pytest -q` depuis la racine du projet. Les tests du dépôt PostgreSQL utilisent un pilote simulé ; ils valident le contrat transactionnel mais ne remplacent pas un test sur une instance PostgreSQL réelle.

---

# NETCONTROL V0.58.0 — cycle de vie des abonnements SaaS

NETCONTROL est une plateforme de supervision réseau multi-organisations. Cette version ajoute un centre d’alertes par organisation, avec génération de notifications lors de la découverte de nouveaux appareils et acquittement par les administrateurs.

## V0.40.0 — synchronisation des règles QoS

- Consultation des Simple Queues NETCONTROL directement depuis le routeur.
- Affichage des IP, limites upload/download et état de synchronisation dans le tableau QoS.
- Marqueur `NETCONTROL-QOS` sur les règles créées ou mises à jour.
- Suppression limitée aux règles portant le marqueur NETCONTROL et la cible IPv4 exacte ; les queues administratives non marquées sont préservées.
- API tenant-scoped `GET /routers/{router_id}/mikrotik/devices/bandwidth`, protégée par `device.qos.manage`.

## V0.39.0 — suivi de consommation par appareil

- Lecture en lecture seule des compteurs `bytes` des Simple Queues RouterOS déjà configurées.
- Agrégation quotidienne RX+TX par queue dont la cible est une adresse IP unique (`/32` IPv4 ou `/128` IPv6). Les queues couvrant plusieurs adresses sont exclues.
- Première observation utilisée comme référence ; les remises à zéro de compteurs ne soustraient pas de trafic.
- Consultation tenant-scoped via `GET /routers/{router_id}/monitoring/traffic/devices/usage`.
- Aucun profil de queue n'est créé ou modifié automatiquement. Il faut une Simple Queue par appareil ; sans cette configuration, la liste peut être vide. Les données ne sont pas encore adaptées à la facturation.

## V0.37.0 — suivi de consommation et alertes par routeur

- Calcul du trafic quotidien total RX+TX à partir des compteurs cumulatifs des interfaces RouterOS.
- Première observation utilisée comme référence ; les remises à zéro de compteurs ne soustraient pas de trafic.
- Règles `daily_traffic_bytes` avec seuil configurable en octets et déclenchement uniquement au franchissement du seuil.
- Consultation tenant-scoped via `GET /routers/{router_id}/monitoring/traffic/usage` (date UTC, octets, Mo, Go).
- Les mesures restent agrégées par routeur ; le suivi par appareil nécessite des compteurs fiables par client sur le routeur et n'est pas inclus ici.

## V0.36.0 — worker périodique des agents locaux

- Le worker de supervision vérifie désormais périodiquement la fraîcheur des heartbeats agents en arrière-plan.
- Les transitions `online` vers `offline` génèrent une seule alerte ; le retour du heartbeat génère une alerte de rétablissement.
- Le balayage continue même si la consultation de routeurs échoue ; les erreurs sont journalisées.
- Le worker est piloté par `NETCONTROL_MONITORING_ENABLED` et `NETCONTROL_MONITORING_INTERVAL_SECONDS`.

## V0.35.0 — surveillance des agents locaux

- État `unknown`, `online` ou `offline` pour chaque agent actif ayant déjà envoyé un heartbeat.
- Détection du silence après un délai configurable via `NETCONTROL_AGENT_TIMEOUT_SECONDS` (défaut 180 s, borné entre 60 et 3600 s).
- Création d'une alerte lors du passage hors ligne et d'une alerte de rétablissement au prochain heartbeat.
- Transitions idempotentes : pas de nouvelle alerte tant que l'état ne change pas.
- Évaluation des délais lors de la consultation des agents ou du centre d'alertes ; ce n'est pas un processus de fond permanent.
- Migration SQLite additive des colonnes d'état.

## Inclus

- Authentification par jeton Bearer signé HMAC avec expiration.
- Hachage des mots de passe par `scrypt` avec sel aléatoire.
- Création initiale d'un compte propriétaire via variables d'environnement (aucune inscription publique).
- Contexte d'organisation dérivé du compte authentifié, jamais du navigateur.
- Rôles `owner`, `admin`, `operator`, `viewer` et contrôle d'accès par action.
- Registre routeurs avec chiffrement Fernet des mots de passe de routeurs.
- API routeurs, supervision, alertes, inventaire appareils et QoS MikroTik.
- Tableau de bord web servi à la racine et assets sous `/web/`.
- Dockerfile et modèle Render Blueprint.

## Exécution locale

Python 3.12 recommandé.

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

Générez des secrets stables :

```bash
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Renseignez `.env`, puis exportez ses variables dans le shell (ou utilisez un chargeur dotenv en local) et démarrez :

```bash
uvicorn netcontrol_host.main:app --host 127.0.0.1 --port 8000
```

`NETCONTROL_BOOTSTRAP_EMAIL` et `NETCONTROL_BOOTSTRAP_PASSWORD` créent le premier propriétaire uniquement lorsque la base utilisateurs est vide. Le mot de passe doit contenir au moins 12 caractères. Il n'existe pas d'inscription publique.

## Administration d'organisation

Les routes suivantes nécessitent le rôle `owner` ou `admin` et ne retournent que les données du tenant authentifié :
- `GET /admin/tenant` : profil de l'organisation et nombre de comptes actifs.
- `GET /admin/users` : liste des comptes (sans hash ni secret).
- `POST /admin/users` : création d'un compte avec mot de passe initial (12 caractères minimum) et rôle `admin`, `operator` ou `viewer`.
- `PATCH /admin/users/{user_id}/status` : activation/désactivation d'un compte.

Seul le propriétaire peut accorder le rôle `admin` ou modifier un compte administrateur. Un utilisateur ne peut pas désactiver son propre compte, et le propriétaire ne peut pas être désactivé via cette route.

## Interface web — connexion et utilisateurs

La fenêtre « Connexion API » permet de configurer l'URL du backend, puis de se connecter avec l'adresse e-mail et le mot de passe du compte. Le jeton Bearer obtenu est conservé dans `sessionStorage` du navigateur (il est supprimé à la fermeture de la session navigateur). Le tableau « Utilisateurs » permet aux propriétaires et administrateurs de créer des comptes et de gérer leur activation. L'API demeure l'autorité pour les rôles et les permissions.

## Connexion API

- `POST /auth/login` : email et mot de passe, retourne un jeton Bearer.
- `GET /auth/me` : identité et organisation de la session.
- `GET /health` : contrôle de santé.
- `GET /api/docs` : documentation OpenAPI.
- `GET /dashboard/overview` : vue synthétique protégée.

Les routes métier existantes sont décrites dans les modules `netcontrol_mikrotik/` et dans les tests.

## Variables obligatoires

- `NETCONTROL_AUTH_SECRET` : secret aléatoire stable d'au moins 32 caractères.
- `NETCONTROL_ENCRYPTION_KEY` : clé Fernet stable, générée avec `Fernet.generate_key()`.
- `NETCONTROL_BOOTSTRAP_EMAIL` et `NETCONTROL_BOOTSTRAP_PASSWORD` : compte initial.
- `NETCONTROL_DATA_DIR` : dossier de données persistant et inscriptible.
- `NETCONTROL_CORS_ORIGINS` : origines front autorisées, séparées par virgules, si frontend séparé.

Ne changez jamais les secrets après avoir chiffré des identifiants routeurs : une nouvelle clé rendrait ces secrets illisibles. Sauvegardez le dossier de données et les deux clés.

## Déploiement Render — attention aux coûts et à la persistance

`render.yaml` est un modèle de déploiement, pas une ressource déjà créée. Il prévoit un service Starter et un disque persistant de 1 Go, car la version actuelle utilise SQLite. **Ne l'appliquez qu'après vérification et approbation du tarif affiché par Render.** Une instance gratuite sans disque persistant perdrait les comptes, routeurs et historiques au redémarrage ; elle n'est donc pas adaptée à cette configuration.

Le déploiement Render exige que le dépôt Git soit accessible au compte Render. L'archive ZIP ne peut pas être poussée directement vers Render via l'intégration disponible dans cette session.

## Limites à connaître

- Le backend hôte est maintenant exécutable, mais V0.20 reste une première base SaaS : la gestion commerciale, facturation, portail captif et moteur de tickets hotspot ne sont pas encore intégrés.
- Le stockage SQLite convient à une instance unique avec disque persistant. Une architecture SaaS à grande échelle devra migrer vers PostgreSQL et appliquer des politiques RLS.
- Le collecteur de supervision est déclenché via API ; un worker planifié, la gestion multi-marques et l'agent local restent à intégrer.
- Les opérations réseau réelles nécessitent un routeur MikroTik RouterOS v7 accessible, TLS valide et droits API adéquats. Les tests ne remplacent pas un test sur matériel réel.
- Les commandes de blocage s'appuient sur la règle RouterOS préconfigurée décrite dans le module connecteur.

## Tests

```bash
pytest -q
node --check web/app.js
```

## PostgreSQL migration preparation (0.23.0)

This release adds a PostgreSQL schema and a guarded one-time data-copy utility. It does **not** switch the API runtime to PostgreSQL yet: the current API continues to read/write the SQLite stores. Do not deploy the migrated database as the live application database until the runtime adapter and tenant row-level security are completed and tested.

1. Back up `auth.sqlite3` and `network.sqlite3` and stop writes during the copy window.
2. Provision an empty PostgreSQL database and set `NETCONTROL_DATABASE_URL` to its connection URL.
3. Install dependencies with `pip install -r requirements.txt`.
4. Run `python -m netcontrol_host.migrate_postgres --auth-db /path/auth.sqlite3 --network-db /path/network.sqlite3`.
5. Verify the printed row counts and keep the original SQLite files until the final cutover is validated.
6. Keep the exact same `NETCONTROL_ENCRYPTION_KEY`; otherwise stored router passwords cannot be decrypted.

The migration refuses to copy into a destination whose `tenants` table already contains data. It never deletes or modifies the SQLite source files. Treat the PostgreSQL URL as a secret and do not commit it.


## Automatic router monitoring (V0.24.0)

The API starts a supervised background polling task at application startup. It enumerates registered tenants and routers server-side, collects read-only RouterOS metrics, stores samples, and evaluates configured alert rules. The task stops during graceful application shutdown.

Configuration:
- `NETCONTROL_MONITORING_ENABLED=true` enables automatic polling (default). Set `false` to disable it.
- `NETCONTROL_MONITORING_INTERVAL_SECONDS=60` sets the interval; values below 15 seconds are rejected.

**Deployment constraint:** run exactly one API instance while using the current SQLite storage and persistent disk. Multiple replicas would duplicate polling and cannot safely share the same local SQLite files. This worker does not replace the planned PostgreSQL runtime migration. Router polling requires network reachability and valid RouterOS API credentials.


## Isolation PostgreSQL par organisation (V0.25.0)

Le fichier `migrations/002_tenant_row_level_security.sql` prépare des politiques RLS strictes pour toutes les tables qui portent un identifiant d’organisation. Les tables utilisent `FORCE ROW LEVEL SECURITY`; sans contexte `netcontrol.tenant_id`, aucune ligne ne correspond.

**Important : cette migration SQL est une étape préparatoire, pas une activation en production.** L’API utilise toujours SQLite en V0.25.0. Ne l’appliquez pas à une base de production avant le basculement du runtime : chaque transaction PostgreSQL devra définir `SET LOCAL netcontrol.tenant_id = ...` à partir du tenant vérifié par l’authentification, jamais à partir d’une valeur fournie par le navigateur. Il faudra aussi tester les rôles SQL, les tâches de fond et les connexions de pool avant ouverture du service.


## Hotspot — moteur de tickets indépendant (V0.26.0)

Cette version ajoute un premier moteur Hotspot indépendant d'un constructeur de routeur. Les forfaits et tickets sont isolés par organisation dans la base réseau SQLite.

Routes protégées par authentification :
- `GET /hotspot/plans` : liste des forfaits de l'organisation.
- `POST /hotspot/plans` : crée un forfait (durée, quota de données, débits et prix en USD/CDF).
- `POST /hotspot/vouchers` : génère jusqu'à 500 codes aléatoires par lot. Les codes ne sont stockés que sous forme d'empreinte SHA-256 et ne sont affichés qu'à la création.
- `GET /hotspot/vouchers` : liste les tickets sans révéler les codes.
- `POST /hotspot/redeem` : consomme un ticket une seule fois et retourne sa durée et ses limites configurées.

Les rôles `owner`, `admin` et `operator` peuvent créer des forfaits et émettre des tickets. Tout compte authentifié peut tenter d'utiliser un ticket de sa propre organisation. Un ticket d'une autre organisation n'est pas reconnu.

**Limites du moteur Hotspot :** le moteur conserve les quotas et débits configurés, mais ne mesure pas encore le trafic réellement consommé et ne coupe pas automatiquement l’accès réseau lorsqu’une session expire. Il n’est pas encore relié aux paiements Mobile Money ni à l’application effective des profils QoS sur les routeurs. Le stockage réseau est encore SQLite ; PostgreSQL n’est pas activé dans le runtime.


## Portail captif et sessions (V0.27.0)

Un opérateur configure le portail avec `PUT /hotspot/portal/config` (authentifié). La réponse contient une clé publique aléatoire `portal_key`. L’URL à partager avec les clients est `https://VOTRE-HOTE/portal?site=CLE_PORTAIL`. La page publique récupère le nom du Wi-Fi, le texte d’accueil, le contact d’assistance et les forfaits actifs. Le client saisit ensuite son ticket ; l’API le consomme une seule fois et crée une session applicative.

Routes principales :
- `PUT /hotspot/portal/config` : configuration et activation/désactivation du portail.
- `GET /hotspot/portal/config` : lecture de la configuration par un utilisateur authentifié.
- `GET /hotspot/public/{portal_key}` : informations publiques et forfaits.
- `POST /hotspot/public/{portal_key}/redeem` : activation publique d’un ticket.
- `GET /hotspot/public/session/{session_token}` : état de session, temps restant et quota restant configuré.
- `GET /portal?site={portal_key}` : page web du portail captif.

**Limite importante :** il s’agit d’un portail applicatif, pas encore d’une passerelle captive imposée par le routeur. L’autorisation réelle du trafic Internet, le comptage des octets et la déconnexion réseau à expiration nécessitent encore l’agent local et les adaptateurs des équipements. La consommation affichée reste donc à zéro tant que la comptabilisation du trafic n’est pas intégrée. Utilisez HTTPS et traitez la clé du portail comme un identifiant public.

### Agents locaux (V0.28.0–V0.30.0)

Un administrateur peut enregistrer un agent via `POST /admin/agents` avec `{"name":"Site client"}`. Le secret `agent_secret` n'est retourné qu'une fois ; conservez-le dans un gestionnaire de secrets sur le site client. L'agent envoie ensuite `POST /agents/heartbeat` avec un Bearer secret, un identifiant, un numéro de séquence croissant et un horodatage Unix. L'API refuse les secrets révoqués, les timestamps vieux de plus de cinq minutes et les séquences rejouées. `GET /admin/agents` liste l'état et `PATCH /admin/agents/{id}/revoke` révoque un agent.

Cette première version ne collecte pas encore les équipements du LAN et n'accepte aucune commande distante. Utiliser HTTPS en production, limiter l'accès réseau à l'API et stocker le secret hors du code source.


### Découverte locale des équipements (V0.29.0–V0.30.0)

L'agent peut maintenant lire la table ARP IPv4 déjà connue du noyau Linux (`/proc/net/arp`) et transmettre les voisins découverts à l'API via HTTPS. L'API valide le secret de l'agent, l'horodatage et le numéro de séquence, puis conserve les appareils par organisation. Les administrateurs consultent l'inventaire avec `GET /admin/agents/devices`.

Exemple d'utilisation depuis le site client :

```python
from netcontrol_host.agent_client import AgentClient
client = AgentClient(API_URL, AGENT_ID, AGENT_SECRET)
result = client.discover_local_network()
print(result)
```

Cette découverte est passive : elle ne balaie pas les plages IP, ne sonde aucun port et ne modifie pas les équipements. Elle ne voit que les voisins présents dans le cache ARP du système ; les appareils silencieux ou uniquement IPv6 peuvent ne pas apparaître. Elle ne configure pas encore les routeurs et ne mesure pas la consommation Internet.


### Inventaire LAN — événements et fraîcheur (V0.32.0)

- `GET /admin/agents/events` retourne les 100 événements de découverte les plus récents du tenant.
- `GET /admin/agents/devices` inclut `presence_state` (`recent`, `not_seen_recently`, `unknown`).
- `not_seen_recently` indique uniquement l'absence de rapport récent de l'agent ; ce n'est pas une preuve de déconnexion. La découverte actuelle s'appuie sur le cache ARP Linux et peut donc être incomplète.


### Centre d'alertes (V0.34.0)

- `GET /admin/alerts?status=all|open|acknowledged&limit=100` liste les alertes de l'organisation connectée et retourne `open_count`. La limite est comprise entre 1 et 200.
- `PATCH /admin/alerts/{alert_id}/acknowledge` permet à un propriétaire ou administrateur d'acquitter une alerte. Les alertes d'une autre organisation ne sont pas accessibles.
- Une première alerte informative est créée automatiquement lorsqu'un agent découvre un nouvel appareil. Les événements répétés pour le même appareil ne créent pas de doublons.
- Les alertes de panne routeur, d'agent injoignable et de seuil de consommation ne sont pas encore générées automatiquement dans cette version.

### V0.39.0 — consommation dans l'inventaire
L'inventaire web affiche désormais une colonne « Trafic du jour ». Les compteurs des Simple Queues existantes sont rapprochés des appareils à partir d'une cible IP unique. Les cibles ambiguës ou absentes ne sont pas attribuées. Le tableau ne transforme pas ces compteurs en données de facturation et n'active pas automatiquement les queues.


### QoS groupée (V0.41.0)
Le tableau de bord propose les profils Économique, Standard et Premium et leur application à plusieurs appareils (jusqu'à 100 IPv4 distinctes par requête). L'API retourne un résultat individuel pour chaque appareil. Les profils sont appliqués immédiatement sur le routeur MikroTik; la planification horaire n'est pas encore prise en charge.


## Planification QoS récurrente (V0.42.0)

NETCONTROL permet désormais d'enregistrer une plage horaire récurrente par appareil et routeur : jours de la semaine (0=lundi à 6=dimanche), heure de début/fin, fuseau IANA, profil pendant la plage et profil de repli hors plage. Le fuseau par défaut de l'interface est `Africa/Kinshasa`. Les plages traversant minuit ne sont pas prises en charge dans cette version.

Un worker côté API évalue les programmations toutes les 30 secondes (minimum 15 secondes configurable via `NETCONTROL_QOS_INTERVAL_SECONDS`) et applique la Simple Queue au routeur seulement lors d'un changement d'état. Les programmations sont stockées dans SQLite, isolées par organisation, et protégées par l'autorisation `device.qos.manage`. Une seule instance API est requise avec le stockage SQLite actuel. L'exécution dépend de la disponibilité de l'API et du routeur ; les erreurs sont retentées au cycle suivant. Une programmation désactivée ou supprimée n'applique pas automatiquement de profil de repli.


## Ventes et lots Hotspot (V0.43.0)

Les forfaits Hotspot déjà tarifés peuvent désormais être vendus depuis le tableau de bord. `POST /hotspot/sales` crée, dans une transaction, une vente, un lot et les tickets associés. Les tickets restent stockés sous forme d'empreintes SHA-256 ; leurs codes en clair ne sont retournés qu'à la création. `GET /hotspot/sales` fournit l'historique et un résumé par devise/statut ; `GET /hotspot/batches` fournit le suivi des tickets inutilisés et utilisés.

Modes enregistrés : espèces, Mobile Money manuel, virement et accès gratuit. Les statuts de paiement sont `paid` et `pending`. Le prix total est calculé à partir du `price_minor` du forfait multiplié par la quantité ; la devise USD ou CDF est conservée sans conversion. Les rôles `owner`, `admin` et `operator` peuvent créer les ventes ; la lecture est limitée au tenant authentifié.

**Limites V0.43.0 :** le mode Mobile Money est uniquement déclaratif (aucun opérateur/API de paiement n'est connecté), et il n'y a pas encore de remboursement ni de rapprochement de caisse. Les codes ne sont pas récupérables en clair après leur affichage initial.


## Impression des tickets Hotspot (V0.44.0)

Après l'enregistrement d'une vente, l'interface propose le téléchargement d'un PDF A4 contenant des cartes de tickets avec le nom du forfait, le code d'accès et un QR code encodant ce code. L'endpoint authentifié `POST /hotspot/batches/{batch_id}/print` reçoit les codes affichés à la création, vérifie chaque identifiant et empreinte SHA-256 contre le lot et l'organisation authentifiés, puis génère le PDF en mémoire (`Cache-Control: no-store`). Les codes en clair ne sont pas conservés dans la base. Pour réimprimer, il faut conserver le PDF obtenu lors de la vente ; les anciens lots dont les codes ne sont plus disponibles ne peuvent pas être reconstruits. Dépendances ajoutées : ReportLab et qrcode.

**Limites V0.44.0 :** le QR contient le code brut et non une URL de portail universelle, car l'adresse publique du portail dépend du déploiement. Il faut scanner le QR puis saisir/coller le code sur le portail captif. Le format est A4 standard, sans gabarit thermique personnalisable.

### Caisse Hotspot (V0.45.0)
Les opérateurs peuvent ouvrir une caisse distincte par devise (USD/CDF), déclarer les fonds d'ouverture, enregistrer les entrées et dépenses, puis clôturer avec comptage physique. NETCONTROL calcule le solde théorique et l'écart. Les ventes réglées en espèces et leurs remboursements alimentent le journal de caisse ; les paiements Mobile Money saisis manuellement et les virements restent hors du solde espèces.

Les remboursements sont intégraux et soumis à contrôle : la vente doit être payée et aucun ticket du lot ne doit avoir été consommé ou changé. Les tickets encore inutilisés sont invalidés. Les remboursements partiels, l'annulation après consommation et l'intégration automatique Mobile Money ne sont pas inclus.


### Rapports financiers Hotspot (V0.46.0)
Les routes authentifiées `GET /hotspot/reports/financial?start_date=YYYY-MM-DD&end_date=YYYY-MM-DD` et `GET /hotspot/reports/financial.csv?...` fournissent une synthèse tenant-scoped sur une période UTC inclusive (367 jours maximum). Le rapport ventile les ventes par devise, statut et mode de paiement, les ventes par jour, les volumes par vendeur, les remboursements et les mouvements de caisse. Le CSV est encodé en UTF-8 avec BOM pour Excel. USD et CDF sont toujours séparés : aucune conversion de change n'est supposée.

**Limites V0.46.0 :** les commissions ne sont pas calculées, car aucun taux ni règle de commission vendeur n'est configuré. Ces rapports ne remplacent pas une comptabilité réglementaire et ne rapprochent pas automatiquement les paiements Mobile Money. Les dates et agrégats utilisent l'horodatage UTC stocké par l'application.

### Règlement des commissions vendeurs (V0.49.0)
Les commissions acquises peuvent être réglées partiellement ou totalement via `POST /hotspot/seller-payouts`. NETCONTROL affecte chaque règlement aux commissions non réglées les plus anciennes, calcule le solde par vendeur et devise via `GET /hotspot/sellers/{seller_id}/commission-balance`, et expose l'historique par `GET /hotspot/seller-payouts`. Les montants restent en unités mineures et USD/CDF ne sont jamais convertis. Les règlements espèces exigent une caisse ouverte et créent une dépense dans son journal. Les méthodes Mobile Money et virement sont enregistrées manuellement : aucun transfert réel n'est déclenché ni vérifié. Les règlements dépassant le solde dû, les commissions annulées et les vendeurs d'un autre tenant sont refusés.

### Hotspot seller accounts (0.49.0)
Organization owners/admins can create a seller login with `POST /admin/hotspot/seller-accounts` using `seller_id`, `email`, and a password of at least 12 characters. The email must match the seller record when one is set. Sellers authenticate through `/auth/login` and can access only `GET /hotspot/seller/me` and `GET /hotspot/seller/me/payouts`; administrative hotspot operations remain forbidden.


### Espace commercial vendeur (V0.50.0)
Ouvrir `/seller` pour accéder à l'interface vendeur. Le vendeur peut consulter les forfaits actifs, effectuer une vente réglée, recevoir les codes générés, les copier/imprimer et consulter ses propres ventes et paiements de commissions. Les routes vendeur fixent l'identité du vendeur côté serveur et isolent les historiques. Les ventes vendeur ne peuvent pas être en attente. Mobile Money et virements restent des références saisies manuellement, sans confirmation du fournisseur. Les codes ne sont visibles qu'au moment de leur émission.


### Paiements Mobile Money (V0.51.0)

NETCONTROL crée des intentions de paiement vendeur (montant en centimes, devise USD/CDF, forfait, quantité et expiration 15 minutes) pour Orange Money, Airtel Money, M-Pesa et Afrimoney. Les callbacks sont reçus sur `POST /hotspot/payments/webhooks/{provider}` et doivent inclure `X-NETCONTROL-Signature`, signature HMAC-SHA256 du corps HTTP brut. Les secrets se configurent dans l'environnement (`NETCONTROL_ORANGE_MONEY_WEBHOOK_SECRET`, `NETCONTROL_AIRTEL_MONEY_WEBHOOK_SECRET`, `NETCONTROL_MPESA_WEBHOOK_SECRET`, `NETCONTROL_AFRIMONEY_WEBHOOK_SECRET`). Le JSON signé doit contenir `intent_id`, `provider_reference`, `status` (`confirmed` ou `failed`), `amount_minor` et `currency`. Une confirmation valide autorise ensuite le vendeur à générer les tickets ; l'intention ne peut être consommée qu'une fois.

**Limite importante :** V0.51.0 ne déclenche pas encore de demande de débit auprès des API opérateurs. Le callback est prêt à recevoir les confirmations d'un fournisseur/agrégateur, mais l'adaptateur sortant, les identifiants marchands, le format exact des API et la configuration HTTPS publique restent à intégrer après choix du fournisseur. La création d'une intention n'est donc pas une preuve de paiement.

### Connecteurs sortants Mobile Money (V0.52.0)

NETCONTROL peut maintenant transmettre une demande de collecte à un endpoint REST configuré pour chaque fournisseur. Variables : `NETCONTROL_<OPERATEUR>_PAYMENT_CREATE_URL`, `NETCONTROL_<OPERATEUR>_API_TOKEN`, `NETCONTROL_<OPERATEUR>_MERCHANT_ID`, ainsi que `NETCONTROL_MOBILE_MONEY_CALLBACK_URL` (base publique HTTPS se terminant par `/hotspot/payments/webhooks`). Les noms d'opérateurs sont `ORANGE_MONEY`, `AIRTEL_MONEY`, `MPESA` et `AFRIMONEY`. Les secrets restent dans l'environnement du serveur.

Le contrat JSON envoyé comprend `merchant_id`, `merchant_reference` (clé d'idempotence), `amount_minor`, `currency`, `customer_msisdn`, `callback_url`, `expires_at` et `metadata`. L'endpoint doit retourner du JSON avec `provider_reference` (ou `transaction_id`) et, si nécessaire, `checkout_url` (ou `payment_url`). La réponse d'initiation ne confirme jamais le paiement : seul un webhook signé, avec la référence, le montant et la devise exacts, peut le faire. Le lien de paiement est affiché dans l'espace vendeur lorsqu'il est retourné.

**Compatibilité réelle :** ce connecteur est un adaptateur de contrat REST commun, pas quatre implémentations certifiées des API natives. Chaque opérateur ou agrégateur doit fournir un endpoint compatible ou un adaptateur spécifique, des identifiants marchands, un secret webhook, une URL HTTPS publique et un environnement de test. Sans configuration sortante complète, le système conserve le mode webhook-only historique et ne prétend pas avoir envoyé de demande de débit.


## V0.53.0 — Configuration des fournisseurs Mobile Money

Les rôles `owner`, `admin` et `operator` peuvent configurer un fournisseur avec `PUT /hotspot/providers/{provider}` et consulter les paramètres non secrets via `GET /hotspot/providers`. Les fournisseurs pris en charge par le contrat REST générique sont `orange_money`, `airtel_money`, `mpesa` et `afrimoney`. Chaque configuration contient une URL de création, une URL de santé (GET sans débit), un identifiant marchand, un jeton API, un secret webhook et une URL de callback. `POST /hotspot/providers/{provider}/test` vérifie uniquement la disponibilité HTTP de l'URL de santé.

Avant d'enregistrer les secrets, définir `NETCONTROL_SECRETS_KEY` avec une clé Fernet stable générée par `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`. Conserver cette clé dans le gestionnaire de secrets de l'hébergement et dans une sauvegarde sécurisée : la perdre rend les secrets enregistrés indéchiffrables. Ne jamais la committer. Les URL externes doivent utiliser HTTPS. Les fournisseurs doivent exposer le contrat REST NETCONTROL documenté dans `netcontrol_hotspot/gateways.py` ; cette configuration ne constitue pas une certification des API natives des opérateurs.


## V0.54.0 — Centre graphique Mobile Money

Le tableau de bord principal ajoute le centre Mobile Money dans la section Hotspot. Les administrateurs peuvent configurer les quatre fournisseurs génériques, remplacer les secrets (les champs secrets restent vides après sauvegarde), activer/désactiver un fournisseur sans ressaisir ses clés et lancer un contrôle GET de disponibilité. Le journal de transactions est limité aux rôles `owner` et `admin`, filtré par organisation et masque les numéros de téléphone. Routes ajoutées : `PATCH /hotspot/providers/{provider}/enabled` et `GET /hotspot/payments/transactions`. Le contrôle de disponibilité ne déclenche aucun débit.

Pour le navigateur, autoriser `PATCH` dans `NETCONTROL_CORS_ORIGINS` si le tableau de bord est hébergé sur une origine différente. La configuration ne transforme pas le contrat REST générique en intégration native certifiée ; les identifiants marchands et l'API compatible du fournisseur restent nécessaires.

## V0.55.0 — Rapprochement financier Mobile Money

Le centre Mobile Money propose `GET /hotspot/payments/reconciliation?start_date=YYYY-MM-DD&end_date=YYYY-MM-DD` (rôles `owner` et `admin`). Le rapport compare les intentions opérateur aux ventes et classe les concordances exactes, écarts, paiements confirmés non vendus, ventes liées introuvables, ventes sans intention confirmée et intentions non réglées. Les dates sont facultatives. Ce contrôle est strictement consultatif : il ne déclenche aucun débit, remboursement ou écriture de caisse.


## V0.56.0 — abonnements SaaS et quotas

- Catalogue des plans Starter, Business et Enterprise, avec limites de routeurs, utilisateurs actifs et volume indicatif de tickets mensuels.
- Attribution d'un essai Starter de 14 jours aux organisations existantes ou nouvellement rencontrées, sans interrompre les tenants déjà créés.
- Consultation tenant-scoped de l'abonnement, de l'usage routeurs/utilisateurs et des factures.
- Centre Super Admin protégé par `NETCONTROL_SUPERADMIN_EMAILS` (liste d'adresses séparées par virgule) : vue des organisations, revenus facturés/encaissés et attribution d'un plan, d'une durée et d'un statut.
- Génération d'une facture lors de chaque attribution/renouvellement ; états `pending`, `paid` et `waived`, avec référence de paiement.
- Blocage des nouvelles créations de routeurs et d'utilisateurs lorsque l'abonnement est expiré/suspendu ou que le quota correspondant est atteint. Les opérations de lecture et l'export des données restent accessibles.

**Limites V0.56.0 :** les règlements d'abonnement SaaS sont enregistrés manuellement par le Super Admin ; aucun débit Mobile Money ou paiement automatique d'abonnement n'est branché. Le quota mensuel de tickets est affiché comme limite de plan mais son compteur/enforcement sera ajouté dans une version ultérieure. Le stockage runtime reste SQLite ; la migration PostgreSQL/RLS existante n'est pas encore le moteur runtime.

Configuration : renseigner `NETCONTROL_SUPERADMIN_EMAILS` et créer ces comptes via le bootstrap ou un processus d'administration sécurisé. Ne pas exposer l'adresse Super Admin à un compte client.


## V0.57.0 — paiements des abonnements SaaS et quotas Hotspot

- Un propriétaire ou administrateur peut créer une demande de renouvellement Business ou Enterprise via Orange Money, Airtel Money, M-Pesa ou Afrimoney.
- Les demandes sont idempotentes côté fournisseur, expirent après 15 minutes et génèrent une facture en attente.
- Le renouvellement et l'activation du forfait n'interviennent qu'après webhook HMAC-SHA256 valide, référence opérateur unique, montant et devise exacts. Les notifications répétées sont idempotentes.
- Le callback SaaS est séparé du callback des ventes Hotspot : configurez `NETCONTROL_SAAS_MOBILE_MONEY_CALLBACK_URL` vers `https://<domaine>/billing/payments/webhooks`. Le fournisseur doit signer le corps brut avec `x-netcontrol-signature` (HMAC-SHA256 hex ou préfixe `sha256=`).
- Les demandes de paiement réutilisent la configuration fournisseur de l'organisation dans le centre Hotspot. Le `callback_url` de cette configuration reste destiné aux paiements Hotspot ; le callback SaaS est défini séparément par variable d'environnement.
- L'interface organisation permet de lancer le paiement, ouvrir le checkout éventuel et vérifier l'état.
- Le quota Starter/Business/Enterprise de tickets est désormais contrôlé avant la vente et l'émission de stock ; il compte tous les vouchers effectivement créés pendant le mois UTC en cours.
- SQLite reste le moteur runtime. Les rappels automatiques avant expiration, les prélèvements récurrents et les API natives certifiées des opérateurs ne sont pas inclus.


## V0.58.0 — cycle de vie des abonnements

- Rappels internes avant échéance, consultables dans l’espace administrateur de l’organisation. Les événements sont idempotents par organisation, type et période.
- À l’échéance d’un abonnement payant actif, passage à `past_due` et ouverture d’une période de grâce configurable pendant laquelle le service reste disponible. Après cette période, passage à `suspended`.
- Les essais Starter expirés passent à `expired` sans période de grâce.
- Le webhook SaaS Mobile Money validé réactive l’abonnement et efface son échéance de grâce ; une attribution Super Admin fait de même.
- Worker périodique intégré au cycle de vie FastAPI, avec arrêt propre. Paramètres : `NETCONTROL_SAAS_GRACE_DAYS` (0–30, défaut 3), `NETCONTROL_SAAS_REMINDER_DAYS` (1–30, défaut 3) et `NETCONTROL_SAAS_LIFECYCLE_INTERVAL_SECONDS` (minimum effectif 30 s, défaut 300).
- Les notifications sont internes à NETCONTROL ; aucun courriel, SMS ou WhatsApp n’est envoyé sans intégration externe configurée.
- Validation locale : 139 tests automatisés réussis, compilation Python et vérification syntaxique JavaScript réussies.


## V0.59.0 — prévalidation et vérification de migration PostgreSQL

Avant de lancer une copie, créez une sauvegarde cohérente des deux bases SQLite puis inspectez leur contenu :

```bash
python -m netcontrol_host.migrate_postgres --auth-db /var/lib/netcontrol/auth.sqlite3 --network-db /var/lib/netcontrol/network.sqlite3 --dry-run --manifest /tmp/netcontrol-migration-manifest.json
```

Le mode normal refuse toute table cible non vide et vérifie les nombres de lignes copiées avant le commit. En cas d’écart, la transaction PostgreSQL est annulée. La migration ne couvre que les tables listées dans `netcontrol_host/migrate_postgres.py` et `migrations/001_initial_postgresql.sql`. **Le runtime NETCONTROL utilise toujours SQLite** : cette version améliore l’outil de transfert, elle ne constitue pas le basculement applicatif PostgreSQL. Les modules Hotspot, QoS, trafic détaillé, agents et abonnements SaaS ne sont pas encore tous migrés. Ne supprimez pas les fichiers SQLite.

## V0.60.0 — préparation cloud et sauvegarde SQLite

Cette version ajoute deux contrôles HTTP distincts : `GET /health/live` vérifie que le processus API répond, tandis que `GET /health/ready` vérifie que les deux bases SQLite runtime (`auth.sqlite3` et `network.sqlite3`) sont accessibles. `/health` reste disponible pour compatibilité. Le Dockerfile utilise le contrôle readiness et le Blueprint Render modèle pointe également vers `/health/ready`.

### Sauvegarder et restaurer

Depuis la racine du projet :

```bash
# Sauvegarder les bases présentes dans NETCONTROL_DATA_DIR
python -m netcontrol_host.backup_restore backup --data-dir /var/lib/netcontrol --backup-root /var/backups/netcontrol

# Arrêter NETCONTROL avant la restauration, puis confirmer explicitement
python -m netcontrol_host.backup_restore restore \\
  --data-dir /var/lib/netcontrol \\
  --backup-root /var/backups/netcontrol \\
  --backup-dir /var/backups/netcontrol/netcontrol-YYYYMMDDTHHMMSSZ \\
  --confirm
```

Les copies sont réalisées avec l'API de sauvegarde SQLite en ligne, puis contrôlées (`integrity_check`) et accompagnées d'un manifeste SHA-256. La commande `verify` contrôle le manifeste, les tailles, les empreintes SHA-256 et l'intégrité SQLite sans modifier les données. Une restauration effectue ces contrôles avant toute modification, crée une sauvegarde pré-restauration et tente une remise en état automatique depuis cette sauvegarde si l'application de la restauration échoue. **Arrêter le service avant restauration** pour éviter les écritures concurrentes. En cas d'échec du rollback automatique, le chemin de la sauvegarde de secours est indiqué dans l'erreur : conserver le service arrêté et intervenir manuellement. Conserver une copie hors machine : le dossier local de sauvegarde ne protège pas contre la perte du serveur. Tester périodiquement les restaurations.

### Préparation de production

- Utiliser des secrets uniques et longs ; ne jamais conserver les valeurs `REPLACE_*` de `.env.example`.
- Conserver `NETCONTROL_DATA_DIR` sur un disque persistant et sauvegarder les fichiers hors hôte.
- Garder une seule instance API tant que SQLite est le stockage runtime ; ne pas monter plusieurs réplicas sur ces bases.
- Vérifier HTTPS, les origines CORS, les permissions du disque et la rotation des sauvegardes avant ouverture publique.
- `render.yaml` et le Dockerfile sont des modèles/configurations préparatoires. Aucun service cloud n'est créé ou déployé par cette version.

**Limites V0.60.0 :** SQLite reste le stockage effectif ; PostgreSQL n'est toujours pas branché au runtime. Les sauvegardes produites sont locales et aucune copie distante automatique n'est configurée. Les contrôles readiness vérifient l'accès SQL, pas la disponibilité des routeurs, des fournisseurs Mobile Money ou de tous les workers. La restauration de plusieurs bases n'est pas une transaction SQLite globale ; le rollback automatique réduit le risque mais ne remplace pas une procédure de reprise testée. Arrêter l'API, conserver la sauvegarde pré-restauration et suivre les journaux en cas d'incident.


## V0.61.0 — frontière transactionnelle PostgreSQL

Cette version ajoute `netcontrol_host.postgres_runtime.tenant_transaction(database_url, tenant_id)`, une primitive destinée aux modules migrés progressivement. Elle refuse les URL non PostgreSQL et les identifiants de tenant vides. Le contexte `netcontrol.tenant_id` est défini côté serveur avec `set_config(..., true)` avant toute requête applicative dans la transaction ; PostgreSQL le réinitialise à la fin de celle-ci. Le tenant doit provenir de l'identité authentifiée côté serveur, jamais d'une valeur libre envoyée par le navigateur.

Exemple d'intégration future :

```python
from netcontrol_host.postgres_runtime import tenant_transaction

with tenant_transaction(database_url, authenticated_user["tenant_id"]) as conn:
    row = conn.execute("SELECT id, name FROM tenants WHERE id = %s",
                       (authenticated_user["tenant_id"],)).fetchone()
```

**Important :** ce module est une fondation testée, pas un basculement du runtime. Les stores actuels (authentification, routeurs, QoS, Hotspot, trafic, agents et abonnements) utilisent toujours SQLite. Les politiques RLS PostgreSQL existantes ne doivent pas être considérées comme actives sur le runtime actuel. Ne déployez pas plusieurs instances et ne supprimez pas les bases SQLite. La connexion réelle à un serveur PostgreSQL et l'application des migrations restent à valider dans un environnement de test dédié avant toute activation.

### PostgreSQL authentication repository (V0.62.0)

`netcontrol_host.postgres_auth.PostgresAuthRepository` provides an opt-in,
tenant-scoped repository for tenant and user records. It uses the existing
`NETCONTROL_DATABASE_URL` PostgreSQL transaction boundary and expects the
PostgreSQL baseline migrations to have been applied. This repository is not
yet wired into the HTTP authentication routes: SQLite remains the active
authentication store until a separately tested cutover is completed. Do not
point production traffic at this repository without applying migrations,
configuring database roles/RLS, and running integration tests against a real
PostgreSQL instance.

### Tests d'intégration PostgreSQL (V0.63.0)

La suite `tests/test_postgres_auth_integration.py` valide l'isolation RLS sur une vraie base PostgreSQL. Elle est désactivée par défaut. Pour l'activer, fournir `NETCONTROL_TEST_POSTGRES_URL` pointant vers une base **jetable** dont l'utilisateur peut créer et supprimer des schémas, puis lancer :

```bash
NETCONTROL_TEST_POSTGRES_URL='postgresql://user:password@localhost:5432/netcontrol_test' pytest -q tests/test_postgres_auth_integration.py
```

Chaque test crée son propre schéma PostgreSQL et le supprime à la fin. Ne jamais utiliser une base de production. Cette suite ne signifie pas que le runtime NETCONTROL est déjà migré vers PostgreSQL.

### Authentification PostgreSQL en lecture (V0.64.0)

Le module HTTP d'authentification accepte désormais un mode PostgreSQL explicite :

```bash
NETCONTROL_AUTH_STORAGE=postgres
NETCONTROL_DATABASE_URL='postgresql://…'
```

Dans ce mode, `POST /auth/login` exige `tenant_id` dans le JSON (`email`, `password`, `tenant_id`). La recherche des identifiants et la validation ultérieure du jeton (`GET /auth/me` et dépendance `current_user`) passent par `PostgresAuthRepository`, dans une transaction qui définit le contexte `netcontrol.tenant_id`. Aucun repli vers SQLite n'est effectué si PostgreSQL est indisponible. Le champ `tenant_id` doit être un identifiant connu et vérifié par l'organisation cliente ; il ne remplace pas une authentification forte ni un mécanisme de découverte de tenant.

**Périmètre incomplet — ne pas considérer cette option comme une migration totale de l'authentification.** Les créations et modifications de comptes (`/admin/users`, comptes vendeurs et bootstrap) restent sur SQLite à cette version. Les tables métier, abonnements et autres stores restent également sur SQLite. Avant d'activer ce mode, appliquer les migrations PostgreSQL, migrer et vérifier les comptes/empreintes de mots de passe, configurer les politiques RLS et rôles SQL, puis tester sur une base PostgreSQL réelle. Pendant cette phase, la gestion des comptes doit rester effectuée selon la procédure SQLite existante ; ne pas activer le mode sur une instance de production sans procédure cohérente de provisionnement et de retour arrière.

Tests locaux : `pytest -q` couvre la sélection explicite du backend, l'exigence du tenant, la vérification de session via le dépôt PostgreSQL simulé et l'absence de fallback implicite. Les tests ne constituent pas une validation contre un serveur PostgreSQL réel ; utiliser `NETCONTROL_TEST_POSTGRES_URL` pour la suite d'intégration dédiée.


### Authentification PostgreSQL — étape V0.65

Le mode PostgreSQL est opt-in : configurez `NETCONTROL_AUTH_STORAGE=postgres` et `NETCONTROL_DATABASE_URL` après avoir appliqué les migrations SQL et provisionné les organisations/utilisateurs. Dans ce mode, la connexion, la validation de session, la consultation de l'organisation, la liste des utilisateurs et leur création/activation/désactivation passent par le dépôt PostgreSQL tenant-scopé. Le `tenant_id` de ces opérations administratives provient de la session authentifiée.

SQLite reste le mode par défaut (`NETCONTROL_AUTH_STORAGE=sqlite`). Le bootstrap, le calcul des quotas, les comptes vendeurs Hotspot et les autres domaines métier ne sont pas encore migrés. Ne considérez pas ce mode comme un basculement complet ni comme une validation de production avant d'avoir exécuté les tests d'intégration avec `NETCONTROL_TEST_POSTGRES_URL` sur une base PostgreSQL jetable.


### V0.66.0 — authentification PostgreSQL des vendeurs Hotspot

Lorsque `NETCONTROL_AUTH_STORAGE=postgres` est activé, la création des comptes de connexion des vendeurs Hotspot écrit maintenant dans PostgreSQL. Le quota des utilisateurs actifs est calculé dans le même stockage d'authentification. Le profil commercial du vendeur, les tickets, les ventes, les abonnements et le bootstrap initial restent sur SQLite ; la bascule complète n'est donc pas encore réalisée.

### PostgreSQL SaaS registration (V0.68.0)

When `NETCONTROL_AUTH_STORAGE=postgres` and `NETCONTROL_DATABASE_URL` points to a
PostgreSQL database with migrations `001_initial_postgresql.sql` and
`002_tenant_row_level_security.sql` applied, `POST /auth/register` creates a
new organization, its owner account, and a 14-day Starter trial in one database
transaction. The API generates the tenant identifier server-side. Registration
is intentionally unavailable in SQLite mode. Existing billing lifecycle and
payment workflows are not yet fully migrated from SQLite; this endpoint only
creates the initial PostgreSQL subscription record.

### PostgreSQL subscription lifecycle (V0.69.0)

With `NETCONTROL_AUTH_STORAGE=postgres` and `NETCONTROL_DATABASE_URL` configured, `/billing/subscription` reads the tenant subscription from PostgreSQL and advances expired subscriptions through `past_due` and `suspended` using `NETCONTROL_SAAS_GRACE_DAYS`. The tenant context is set transaction-locally and the subscription row is locked while transitions are evaluated. Apply the updated `migrations/001_initial_postgresql.sql` before enabling this path.

This is a staged migration: invoice history, payment intents, Mobile Money confirmation/renewal, lifecycle notifications, and the rest of the business data still use SQLite. PostgreSQL integration against a live server is not claimed by the automated fake-driver tests.

### V0.71.0 PostgreSQL SaaS payment-intent foundation
When `NETCONTROL_AUTH_STORAGE=postgres`, invoice listing and creation of SaaS payment intents use PostgreSQL with the authenticated tenant context. The invoice and payment-intent rows are inserted in one transaction; gateway references, gateway failures, and expiry updates are also tenant-scoped. Apply migrations in order: `001_initial_postgresql.sql`, `003_saas_invoices.sql`, `004_saas_payment_intents.sql`, then `002_tenant_row_level_security.sql`. The RLS migration must be applied only after all referenced tables exist and after reviewing the deployment database role. La confirmation webhook signée et le renouvellement d’abonnement ont été migrés dans l’étape V0.72.0 décrite ci-dessous. La configuration des fournisseurs, les événements de cycle de vie et certaines agrégations administratives restaient sur SQLite avant V0.73.0. En mode PostgreSQL, le webhook doit inclure le tenant ID dans le corps signé. Ce parcours reste une migration progressive ; aucun serveur PostgreSQL réel n’a été validé par la suite automatisée.


### V0.73.0 — configuration des fournisseurs SaaS dans PostgreSQL

Lorsque `NETCONTROL_AUTH_STORAGE=postgres` est actif, les configurations Mobile Money utilisées par la facturation SaaS sont lues et écrites dans `saas_provider_configs` avec le contexte du tenant authentifié. Les jetons API et secrets webhook restent chiffrés par Fernet avec `NETCONTROL_SECRETS_KEY`; la clé doit rester stable entre redémarrages et être sauvegardée hors de la base. Les opérations de lecture, sauvegarde et activation/désactivation sont tenant-scopées. Les configurations Hotspot de vente restent sur leur stockage propre et ne sont pas migrées par cette version.

Appliquer les migrations dans cet ordre : `001_initial_postgresql.sql`, `003_saas_invoices.sql`, `004_saas_payment_intents.sql`, `005_saas_provider_configs.sql`, puis `002_tenant_row_level_security.sql`. La migration RLS doit être exécutée après création de toutes les tables référencées. SQLite reste le mode par défaut. Les tests utilisent un pilote PostgreSQL simulé ; aucune validation sur serveur PostgreSQL réel ni certification d'API opérateur n'est revendiquée.


### V0.72.0 — confirmation Mobile Money SaaS dans PostgreSQL

En mode PostgreSQL, le webhook de confirmation vérifie le tenant ID présent dans le corps signé, contrôle la référence, le montant et la devise, puis confirme le paiement, règle la facture et renouvelle l’abonnement dans une transaction tenant-scopée. La configuration du fournisseur utilisée pour vérifier le secret webhook restait encore dans SQLite avant V0.73.0. Les tests automatisés utilisent un pilote simulé ; ils ne remplacent pas une validation sur une base PostgreSQL réelle et un environnement opérateur de test.

## V0.74.0 — exécution ordonnée des migrations PostgreSQL

L'outil de copie applique désormais, après l'import et la vérification des tables de base, les migrations SaaS `003_saas_invoices`, `004_saas_payment_intents` et `005_saas_provider_configs`. Les versions appliquées sont enregistrées dans `schema_migrations`, ce qui rend leur exécution idempotente. Le script SQL complet est transmis à PostgreSQL sans découpage naïf par point-virgule, afin de préserver les blocs `DO $$`.

La migration RLS `002_tenant_row_level_security.sql` n'est **pas activée par défaut**. Pour l'appliquer explicitement après avoir vérifié que tous les chemins runtime PostgreSQL définissent `SET LOCAL netcontrol.tenant_id` dans leurs transactions, utilisez :

```bash
python -m netcontrol_host.migrate_postgres \
  --auth-db /var/lib/netcontrol/auth.sqlite3 \
  --network-db /var/lib/netcontrol/network.sqlite3 \
  --apply-rls
```

Attention : `--apply-rls` suppose une base cible adaptée et une application qui utilise effectivement le contexte tenant sur tous les chemins concernés. L'activation RLS ne transforme pas les modules encore SQLite en modules PostgreSQL. Effectuez d'abord une sauvegarde et validez la procédure sur une base de test. Aucun test contre un serveur PostgreSQL réel n'est inclus dans cette livraison.

### PostgreSQL — registre financier Hotspot (V0.75.0)

La migration `006_hotspot_financial_ledger.sql` prépare les tables PostgreSQL `hotspot_sales` et `hotspot_payment_intents`, avec clés de tenant, contraintes de montant/devise/statut, index de rapprochement et unicité des références fournisseur. Le runner l'applique après les migrations SaaS 003 à 005. Les deux tables sont protégées par une migration RLS incrémentale 007 (et incluses dans le schéma RLS 002 pour les nouvelles installations). Cette protection reste explicitement optionnelle (`--apply-rls`) tant que tous les chemins d'exécution ne définissent pas le contexte tenant.

**Important :** cette livraison ne bascule pas le moteur Hotspot sur PostgreSQL. Les ventes, intentions, webhooks, caisses, commissions et rapports continuent d'utiliser SQLite. La migration ne copie pas encore les données Hotspot existantes. Effectuer une sauvegarde et tester sur une base PostgreSQL de préproduction avant toute activation.

### V0.76.0 — intentions Mobile Money Hotspot dans PostgreSQL

Avec `NETCONTROL_AUTH_STORAGE=postgres` et `NETCONTROL_DATABASE_URL` configurés, les intentions Mobile Money Hotspot sont créées, lues et mises à jour dans PostgreSQL avec un contexte de tenant transactionnel. Le cycle couvre la création, la lecture vendeur, la liste administrative, l'enregistrement de la référence de passerelle, les erreurs d'initiation, les webhooks signés, l'expiration et les transitions `confirmed` → `processing` → `consumed`. En mode PostgreSQL, le corps JSON du webhook signé doit inclure `tenant_id`; le dépôt refuse toute recherche non tenant-scopée afin de rester compatible avec FORCE RLS.

Le rapprochement lit les intentions dans PostgreSQL et les ventes historiques dans SQLite pendant cette phase de transition. **Les ventes et l'émission des vouchers restent SQLite** : la création d'une vente et la consommation d'une intention ne constituent donc pas encore une transaction distribuée atomique. Les configurations/secrets Hotspot restent également dans leur stockage existant. SQLite reste le mode par défaut. Appliquer `006_hotspot_financial_ledger.sql` avant d'activer ce chemin. Ne pas activer RLS avant d'avoir vérifié tous les chemins runtime et effectué un test sur une base de préproduction. Aucun test PostgreSQL réel ni test opérateur Mobile Money n'est revendiqué.


### V0.77.0 — transfert contrôlé du registre des ventes Hotspot

Cette version ajoute `netcontrol_hotspot.migrate_sales_postgres` pour transférer le registre `hotspot_sales` depuis SQLite vers la table PostgreSQL créée par la migration `006_hotspot_financial_ledger.sql`. L'outil est idempotent par identifiant de vente, filtre éventuellement par organisation (`--tenant-id`), lit la source SQLite en lecture seule et vérifie chaque champ des ventes copiées avant de valider la transaction.

Inspecter d'abord la source sans connexion PostgreSQL :

```bash
python -m netcontrol_hotspot.migrate_sales_postgres --sqlite-db /var/lib/netcontrol/hotspot.sqlite3 --dry-run
```

Après avoir sauvegardé les deux bases et appliqué les migrations PostgreSQL jusqu'à `006_hotspot_financial_ledger` :

```bash
NETCONTROL_DATABASE_URL=postgresql://... \
python -m netcontrol_hotspot.migrate_sales_postgres --sqlite-db /var/lib/netcontrol/hotspot.sqlite3
```

Le script n'efface et ne modifie jamais la source SQLite. Il ne migre que les lignes de ventes : les plans, lots et codes de vouchers, caisses, mouvements de caisse, commissions, paiements vendeurs et remboursements associés restent à migrer. Le runtime Hotspot continue d'utiliser SQLite pour les ventes et l'émission des vouchers ; ce transfert est une étape de migration de données, pas encore un basculement du runtime. Effectuer une sauvegarde et tester sur une copie avant toute migration de production.

## V0.78.0 — Fondations PostgreSQL des caisses Hotspot

La migration `008_hotspot_cash_registers.sql` ajoute les tables tenant-scopées `hotspot_cash_registers`, `hotspot_cash_movements` et `hotspot_refunds`, avec contraintes de devise et montants, unicité d'une caisse ouverte par organisation/devise et lien de remboursement vers une vente. Le runner versionné applique 008 après 006. La politique RLS incrémentale `009_hotspot_cash_rls.sql` est ajoutée à l'option `--apply-rls` ; elle ne doit être activée qu'après migration de tous les chemins runtime concernés.

**Limite :** cette étape crée le schéma PostgreSQL mais ne migre pas encore les données des caisses/mouvements/remboursements et ne bascule pas leur runtime hors SQLite. Aucun serveur PostgreSQL réel n'a été testé.

### V0.79.0 — PostgreSQL seller commissions schema

La migration `010_hotspot_seller_commissions.sql` ajoute les tables PostgreSQL tenant-scopées des vendeurs Hotspot, commissions, versements et allocations de versements. Elle impose des bornes sur les taux de commission (0–10000 points de base), les montants positifs, les devises USD/CDF et l'unicité d'une allocation par couple versement/commission. La migration RLS incrémentale `011_hotspot_seller_commissions_rls.sql` est opt-in via `--apply-rls` et ne doit être activée qu'après bascule de tous les chemins runtime concernés vers un contexte tenant PostgreSQL. **Les opérations vendeurs, commissions et versements en production restent SQLite à ce stade ; aucune migration des données ni bascule runtime n'est incluse dans cette version.**


### V0.80.0 — transfert des commissions et versements vendeurs vers PostgreSQL

La commande `netcontrol_hotspot.migrate_seller_commissions_postgres` transfère les quatre tables `hotspot_sellers`, `hotspot_commissions`, `hotspot_seller_payouts` et `hotspot_seller_payout_allocations`. Elle respecte l'ordre des clés étrangères, filtre par tenant, lit SQLite en lecture seule, n'écrase jamais une ligne PostgreSQL existante et compare chaque champ des lignes source après insertion. Les ventes (`hotspot_sales`) doivent avoir été transférées au préalable, car les commissions référencent leurs identifiants.

Inspection sans connexion PostgreSQL :

```bash
python -m netcontrol_hotspot.migrate_seller_commissions_postgres --sqlite-db /var/lib/netcontrol/hotspot.sqlite3 --dry-run
```

Transfert après application des migrations PostgreSQL 006, 008 et 010 et transfert préalable des ventes :

```bash
python -m netcontrol_hotspot.migrate_seller_commissions_postgres --sqlite-db /var/lib/netcontrol/hotspot.sqlite3
```

Ajouter `--tenant-id <tenant>` pour limiter l'opération à une organisation. La source SQLite n'est jamais modifiée. Cette commande ne bascule pas le runtime vendeur : les opérations courantes de l'application continuent d'utiliser SQLite. La connexion PostgreSQL réelle doit être validée dans l'environnement cible avant toute bascule.


## Migration des caisses Hotspot vers PostgreSQL (V0.82.0)

La commande suivante inspecte les caisses, mouvements et remboursements sans modifier la base SQLite :

```bash
python -m netcontrol_hotspot.migrate_cash_postgres --sqlite-db /var/lib/netcontrol/hotspot.sqlite3 --dry-run
```

Pour transférer une organisation après migration préalable des ventes :

```bash
NETCONTROL_DATABASE_URL=postgresql://... python -m netcontrol_hotspot.migrate_cash_postgres --sqlite-db /var/lib/netcontrol/hotspot.sqlite3 --tenant-id TENANT_ID
```

Le transfert est tenant-scoped, idempotent et vérifie chaque champ. Il ne modifie pas le runtime actif. Les tests automatisés ne remplacent pas un essai sur une instance PostgreSQL réelle.


## Console Super Admin (V0.82.0)

- `GET /superadmin/overview?q=...&plan_id=business&status=active&limit=50&offset=0` : annuaire filtrable et paginé des organisations, synthèse des abonnements et recettes.
- `GET /superadmin/tenants/{tenant_id}` : fiche d'une organisation avec abonnement, consommation (utilisateurs, routeurs, tickets mensuels) et factures récentes.

Ces routes exigent que l'adresse du compte authentifié figure dans `NETCONTROL_SUPERADMIN_EMAILS`. La pagination est plafonnée à 200 résultats par page.

## Audit de préparation PostgreSQL (V0.83.0)

Avant toute bascule, exécuter un audit catalogue en lecture seule :

```bash
NETCONTROL_DATABASE_URL='postgresql://…' python -m netcontrol_host.postgres_readiness
```

Le rapport contrôle la présence des tables métier, des migrations attendues, ainsi que l'activation, le mode FORCE et la politique `tenant_scope` RLS pour chaque table tenant. Le code de sortie vaut `0` si les contrôles catalogue sont complets, `2` sinon. Un rapport JSON peut être écrit avec `--output readiness.json`.

Cet audit ne migre aucune donnée, ne modifie aucun schéma et n'active aucune politique. Même si les contrôles réussissent, cela ne prouve pas que toutes les routes applicatives utilisent PostgreSQL ni que le cloisonnement a été validé sous charge. Le runtime reste SQLite jusqu'à une bascule planifiée et testée.


## Adaptateurs multi-marques et identification des modèles (V0.84.0)

NETCONTROL introduit un contrat commun (`RouterAdapter`), un registre de connecteurs (`AdapterRegistry`) et des fonctions de normalisation des équipements (`normalize_device`, `normalize_mac`, `normalize_ip`). Le catalogue `identify_model` aide à reconnaître certaines familles à partir de leur modèle déclaré.

**État réel de compatibilité :** seul `mikrotik-routeros` est enregistré comme connecteur opérationnel dans le registre par défaut, pour RouterOS v7 REST. Les entrées Ubiquiti, TP-Link, Huawei et ZTE sont des pistes d’identification uniquement : elles ne valident ni l’API, ni le firmware, ni les fonctions de blocage/QoS/Hotspot. Un nom commercial ou un préfixe de modèle ne suffit pas à établir la compatibilité. Les appareils non reconnus restent désactivés par défaut.

Exemple :

```python
from netcontrol_mikrotik import identify_model, normalize_device, default_adapter_registry

print(identify_model("RB5009UG+S+", vendor_hint="MikroTik"))
print(normalize_device({"mac-address": "AA-BB-CC-DD-EE-FF", "address": "192.0.2.10"}, source="dhcp"))
print(default_adapter_registry().providers())  # ['mikrotik-routeros']
```

Le catalogue ne tente aucune connexion réseau et n’envoie aucune commande aux routeurs. La détection automatique par interrogation du matériel, les connecteurs Ubiquiti/TP-Link/Huawei/ZTE et la validation de leurs fonctions restent à réaliser sur des équipements et firmwares réels.

## Découverte locale des voisins IPv4/IPv6 (V0.85.0)

L'agent local peut maintenant lire la table de voisins du noyau Linux avec la commande fixe `ip -j neigh show`. Les entrées IPv4 et IPv6 sont normalisées puis transmises à l'API de découverte existante. Les états `FAILED` et `INCOMPLETE`, les adresses invalides et les entrées sans adresse MAC sont ignorés. Si l'utilitaire `ip` est absent, dépasse le délai de trois secondes ou ne fournit aucune entrée exploitable, l'agent revient au cache ARP `/proc/net/arp`.

Cette fonction est strictement passive : elle ne balaie aucun sous-réseau, n'effectue aucun scan de ports, n'injecte aucun paquet et ne modifie pas la configuration des équipements. La présence dans le cache voisin ne garantit pas qu'un appareil soit actuellement joignable ; les états de présence restent indicatifs.

## Évaluation avant ajout d'un routeur (V0.86.0)

Avant d'enregistrer un équipement, l'interface peut appeler `POST /routers/onboarding/assess` avec son nom, son hôte, son port, le fabricant/modèle/firmware déclarés, le protocole et les paramètres TLS. La route exige la permission tenant `router.create` et retourne une liste de contrôles, un indicateur `ready_for_connection` et les capacités autorisées.

Cette évaluation est volontairement passive : elle ne tente aucune connexion, ne valide pas à distance les informations déclarées, ne collecte pas d'identifiants et ne crée aucune entrée. Pour l'instant, la validation opérationnelle reste limitée au connecteur MikroTik RouterOS v7 REST avec TLS et vérification du certificat. Les autres fabricants restent en mode identification uniquement. Un résultat positif signifie que les prérequis déclarés sont cohérents, pas que le routeur a été testé en production.

Exemple de payload :

```json
{
  "name": "Routeur principal",
  "host": "192.168.88.1",
  "port": 443,
  "vendor": "MikroTik",
  "model": "RB5009UG+S+",
  "firmware": "7.15.3",
  "protocol": "routeros-rest",
  "tls_enabled": true,
  "tls_verify": true
}
```


## Inventaire des appareils renforcé (V0.88.0)

L’inventaire normalise les MAC, valide les IP, conserve les sources ARP/DHCP et enregistre leur provenance dans l’historique de présence. Les entrées incohérentes sont écartées sans attribuer d’adresse IP douteuse. Les snapshots de découverte réussis mettent à jour l’état en ligne/hors ligne ; une erreur de lecture du routeur ne doit jamais être enregistrée comme un snapshot vide. La mise à niveau des bases SQLite existantes ajoute automatiquement les colonnes de provenance.

## Vérification réelle d'un routeur enregistré (V0.87.0)

Après l'enregistrement sécurisé d'un routeur, un utilisateur autorisé peut lancer `POST /routers/{router_id}/mikrotik/connection-check`. L'API résout le routeur dans le périmètre du tenant, récupère ses identifiants côté serveur et exécute uniquement deux lectures REST HTTPS : `/rest/system/identity` et `/rest/system/resource`. La vérification exige une identité, une version de firmware et RouterOS majeur 7. Le certificat TLS reste vérifié par la configuration du connecteur.

La réponse indique l'identité, la version, les informations matérielles disponibles et les endpoints effectivement vérifiés. Elle ne prétend pas que le blocage d'appareils ou la QoS sont opérationnels : les capacités d'écriture restent à `false` et `write_operations_tested` reste à `false`. Aucun identifiant n'est renvoyé au client. La requête ne permet pas de fournir une URL ou un hôte arbitraire ; elle cible exclusivement un routeur déjà enregistré et autorisé pour le tenant.

Exemple :

```http
POST /routers/ROUTER_ID/mikrotik/connection-check
Authorization: Bearer TENANT_TOKEN
```

Les tests automatisés utilisent un transport HTTP simulé. Ils valident les chemins, la version RouterOS et l'absence de requêtes d'écriture, mais ne remplacent pas une validation sur un routeur physique.


## Centre d'événements réseau (V0.89.0)

Les snapshots complets d'inventaire produisent des événements `device_discovered`, `ip_changed`, `device_offline` et `device_returned`. Consultation : `GET /routers/{router_id}/mikrotik/events?unacknowledged_only=true`. Acquittement : `POST /routers/{router_id}/mikrotik/events/{event_id}/acknowledge` (permission `alerts.acknowledge`). Les événements sont isolés par tenant et routeur. Les notifications externes ne sont pas encore configurées.

## Audit local de sécurité (V0.90.0)

Exécuter un contrôle local sans modifier les bases ni afficher les secrets :

```bash
python -m netcontrol_host.security_audit --data-dir /var/lib/netcontrol --output security-audit.json
```

Le rapport vérifie la présence et la robustesse minimale des secrets applicatifs, les permissions POSIX du répertoire et des bases SQLite, ainsi que `PRAGMA integrity_check` en lecture seule. Le code de sortie vaut `2` si un constat critique est détecté. Ce contrôle ne remplace pas un audit d'intrusion ni une validation de déploiement cloud.


## V0.91.0 — sauvegardes planifiables et rétention vérifiée

Un exécuteur de sauvegarde compatible cron est disponible :

```bash
python -m netcontrol_host.backup_scheduler \
  --data-dir /var/lib/netcontrol \
  --backup-root /var/backups/netcontrol \
  --retain 14
```

Exemple de planification quotidienne à 02:15 (à installer dans le crontab de l'utilisateur système qui possède les données) :

```cron
15 2 * * * cd /opt/netcontrol && /opt/netcontrol/.venv/bin/python -m netcontrol_host.backup_scheduler --data-dir /var/lib/netcontrol --backup-root /var/backups/netcontrol --retain 14 >> /var/log/netcontrol-backup.log 2>&1
```

Le traitement crée une copie SQLite en ligne, valide son manifeste SHA-256 et l'intégrité SQLite, puis applique la rétention. La purge ne cible que les dossiers directs portant le nom NETCONTROL attendu et dont le manifeste, les empreintes et les bases sont valides. Les dossiers inconnus, liens symboliques et sauvegardes endommagées sont laissés intacts. La rétention conserve au minimum une sauvegarde ; elle n'est exécutée qu'après création et vérification réussies. Les noms incluent les microsecondes pour éviter les collisions de deux exécutions rapprochées.

La tâche peut être lancée par cron, systemd timer ou un ordonnanceur externe. **Aucun ordonnanceur permanent n'est démarré dans l'API** : la planification reste explicite et indépendante du nombre de réplicas. Les copies restent locales ; `offsite_copy` indique `not_configured`. Configurez séparément une copie chiffrée hors machine et testez régulièrement la restauration. SQLite reste le runtime effectif.


## V0.92.0 — vérification et restauration avec rollback de secours

La commande de vérification non destructive permet de contrôler une sauvegarde avant une opération de reprise :

```bash
python -m netcontrol_host.backup_restore verify \
  --backup-dir /var/backups/netcontrol/netcontrol-YYYYMMDDTHHMMSSffffffZ
```

Le contrôle valide le manifeste, les noms de bases autorisés, les tailles déclarées, les empreintes SHA-256 et `PRAGMA integrity_check`. Il refuse les manifestes mal formés, les fichiers manquants et les chemins symboliques. La restauration vérifie les cibles, crée d'abord une sauvegarde pré-restauration, prépare les bases dans un répertoire temporaire puis applique les copies. Si une étape échoue, elle tente de restaurer les bases présentes depuis la sauvegarde de secours. Si ce rollback échoue également, le message d'erreur fournit le chemin de secours à préserver.

**Procédure impérative :** arrêter NETCONTROL avant la restauration, vérifier d'abord la sauvegarde, conserver la sauvegarde de secours et ne redémarrer qu'après contrôle applicatif. Le rollback est une protection best-effort, pas une transaction atomique multi-bases. Aucun test sur une instance de production ou un serveur réel n'est revendiqué.

# NETCONTROL V0.93.0 — rôles et permissions centralisés

- Politique RBAC centralisée dans `netcontrol_host.rbac` : `owner`, `admin`, `operator`, `viewer` et `hotspot_seller`.
- Permissions effectives explicites et refus par défaut pour tout rôle ou droit inconnu ; `owner` et `admin` conservent les droits administratifs complets.
- `GET /admin/permissions` expose le catalogue des rôles aux seuls administrateurs de l'organisation.
- `PATCH /admin/users/{user_id}/role` permet au propriétaire de gérer les rôles ; un administrateur peut attribuer `operator` ou `viewer`, mais pas `admin`.
- Le rôle propriétaire est immuable via cette route, le changement de son propre rôle est interdit et toutes les opérations restent limitées au tenant authentifié.
- Les vendeurs Hotspot sont créés via leur route dédiée, ne peuvent pas être attribués comme rôle générique et leur rôle ne peut pas être modifié via la route générique de gestion des utilisateurs.

**Limites :** les permissions sont définies dans le code et ne sont pas personnalisables par organisation. Le stockage runtime reste SQLite par défaut ; la méthode PostgreSQL de changement de rôle est couverte par un test simulé, pas par une base PostgreSQL réelle. Cette version ne constitue pas encore une refonte de toutes les routes historiques qui appliquent leurs contrôles métier propres.

# NETCONTROL V0.94.0 — sécurité des comptes

- `POST /auth/change-password` : changement avec vérification du mot de passe actuel (12 caractères minimum pour le nouveau mot de passe).
- `POST /admin/users/{user_id}/reset-password` : réinitialisation par un owner/admin dans son tenant ; seul le owner peut réinitialiser le mot de passe d'un admin. Le compte owner et les réinitialisations de son propre compte sont protégés.
- Chaque changement/réinitialisation incrémente `auth_version`, ce qui révoque les jetons déjà émis. L'utilisateur doit se reconnecter.
- `GET /admin/auth-events?limit=50` : journal des événements du tenant (limite 1 à 200).
- Les événements ne contiennent jamais de mot de passe ou de jeton. L'adresse IP et le User-Agent sont conservés comme métadonnées opérationnelles.
- Migration PostgreSQL préparatoire : `migrations/012_auth_sessions_and_password_events.sql`. Le compteur de version des sessions est pris en charge par le dépôt PostgreSQL ; le journal d'événements reste local SQLite en mode PostgreSQL dans cette version.


## Protection des connexions et rétention des événements (V0.95.0)

La connexion applique un verrouillage temporaire par couple IP+adresse e-mail et une limite supplémentaire par IP. Les valeurs par défaut sont 8 échecs par couple et 40 par IP sur 15 minutes, avec un verrouillage de 15 minutes. Réglages : `NETCONTROL_LOGIN_WINDOW_SECONDS`, `NETCONTROL_LOGIN_LOCK_SECONDS`, `NETCONTROL_LOGIN_PAIR_MAX_FAILURES` et `NETCONTROL_LOGIN_IP_MAX_FAILURES`. La réponse de blocage est HTTP 429 avec `Retry-After`. Le compteur IP+email est effacé après une connexion réussie ; le compteur IP n'est pas effacé par un succès isolé.

Les administrateurs peuvent prévisualiser les événements d'authentification anciens avec `DELETE /admin/auth-events?older_than_days=90` (simulation par défaut), puis confirmer la purge avec `dry_run=false`. La période est bornée de 30 à 3650 jours et la suppression reste limitée au tenant courant. Les compteurs de limitation et les événements restent dans SQLite locale. Aucun envoi d'e-mail ou mécanisme de récupération autonome par jeton n'est inclus dans cette version.

# NETCONTROL V0.95.0 — protection contre les tentatives répétées

Voir la section « Protection des connexions et rétention des événements (V0.95.0) » ci-dessus pour les seuils configurables et l'API de purge avec simulation par défaut.

### Active login sessions (V0.96.0)

Authenticated users can inspect their own sessions with `GET /auth/sessions`, revoke one session with `DELETE /auth/sessions/{session_id}`, or revoke all other sessions while preserving the current one with `DELETE /auth/sessions`. Login-issued tokens are bound to a server-side session record; revoked records are rejected by authentication middleware. Session metadata includes IP address and user-agent, so access to this endpoint should be treated as security-sensitive.

**Deployment limitation:** session records are currently stored in the local auth SQLite database, including when PostgreSQL is selected for user authentication. Do not run multiple application instances with this configuration until sessions are moved to a shared PostgreSQL store. Self-service account recovery is not exposed until a verified email delivery/ownership flow is configured.

### Password recovery and PostgreSQL sessions (V0.97.0)

Self-service recovery endpoints:

- `POST /auth/password-recovery/request` with `{ "email": "..." }` in SQLite mode; include `tenant_id` when PostgreSQL authentication is selected.
- `POST /auth/password-recovery/complete` with `{ "tenant_id": "...", "token": "...", "new_password": "..." }`.

Tokens are random, stored only as SHA-256 digests, expire after 20 minutes and are single-use. A successful reset invalidates all active sessions and outstanding sibling reset tokens. Public request responses are intentionally generic for unknown accounts and mail delivery failures.

Configure delivery before enabling the flow:

```bash
NETCONTROL_SMTP_HOST=smtp.example.com
NETCONTROL_SMTP_PORT=465
NETCONTROL_SMTP_USER=netcontrol@example.com
NETCONTROL_SMTP_PASSWORD=<secret>
NETCONTROL_SMTP_FROM=NETCONTROL <netcontrol@example.com>
NETCONTROL_PASSWORD_RESET_URL=https://app.example.com/reset-password
```

SMTP is sent over implicit TLS. The reset URL must be HTTPS. The app does not provide a built-in mail provider; without these settings, no recovery email is sent. In PostgreSQL mode, apply migration `013_auth_sessions_and_recovery.sql` through the opt-in RLS migration stage before enabling shared sessions. PostgreSQL requires a real database integration test before production use; this release's automated tests mock the repository boundary.

# NETCONTROL V0.97.0 — récupération de compte et sessions partagées

La récupération autonome est disponible via `POST /auth/password-recovery/request` et `POST /auth/password-recovery/complete`. Les jetons sont aléatoires, hachés en base, à usage unique et expirent après 20 minutes. La demande ne révèle pas si l'adresse existe ; un échec SMTP ne divulgue pas davantage d'information. Après réinitialisation, le mot de passe est changé, `auth_version` est incrémenté et toutes les sessions ainsi que les autres jetons de récupération sont révoqués.

L'envoi nécessite SMTP sur TLS implicite et une URL de formulaire HTTPS configurée avec `NETCONTROL_PASSWORD_RESET_URL`. Sans configuration valide, aucun jeton n'est retourné à l'appelant et aucun e-mail n'est envoyé. Les sessions utilisent désormais le dépôt PostgreSQL tenant-scoped lorsque `NETCONTROL_AUTH_STORAGE=postgres`; appliquer la migration `013_auth_sessions_and_recovery.sql` via la phase RLS avant d'activer ce mode. SQLite reste le mode par défaut.

**Validation :** 263 tests réussis, 1 ignoré ; compilation Python, syntaxe JavaScript et génération OpenAPI (105 routes) vérifiées. Le flux SMTP et PostgreSQL n'ont pas été testés contre des services réels dans cette version.


### Journal de sécurité partagé et limitation multi-instance (V0.98.0)

Lorsque `NETCONTROL_AUTH_STORAGE=postgres` est activé, les événements d'authentification, la rétention du journal et les compteurs de limitation des connexions sont conservés dans PostgreSQL. Les compteurs IP+email et IP sont partagés entre les instances de l'application et mis à jour atomiquement. Les clés des compteurs sont des empreintes SHA-256 ; aucune adresse e-mail ou adresse IP brute n'est stockée dans ces clés. Les lignes sont isolées par tenant via RLS.

Appliquez la séquence de migrations avec la phase RLS activée avant le basculement : `012_auth_sessions_and_password_events.sql`, `013_auth_sessions_and_recovery.sql`, puis `014_postgres_auth_audit_and_login_limits.sql`. Le mode SQLite reste le défaut. Les migrations et tests simulés ne remplacent pas un test d'intégration sur une base PostgreSQL réelle ; ne considérez pas ce mode comme validé en production avant cette vérification.


### Contrôles de santé opérationnelle (V0.99.0)

- `GET /health/live` vérifie uniquement que le processus API répond ; il ne dépend pas des bases de données.
- `GET /health/ready` vérifie en lecture seule les magasins SQLite requis et, si `NETCONTROL_AUTH_STORAGE=postgres`, la connexion PostgreSQL d'authentification.
- Une dépendance indisponible produit HTTP 503 avec uniquement le nom et l'état des contrôles ; aucune URL de base, aucun chemin local et aucun message de pilote n'est exposé.
- Les contrôles SQLite utilisent `mode=ro` et ne créent pas de base manquante.
- Ces routes ne remplacent pas une vérification de bout en bout des migrations, de RLS, des routeurs, du SMTP ou des fournisseurs de paiement.


### Audit de couverture des migrations SQLite vers PostgreSQL (V1.01.0)

Avant toute migration de données, inspectez les deux bases runtime sans exposer les enregistrements :

```bash
python -m netcontrol_host.sqlite_migration_coverage \
  --auth-db /var/lib/netcontrol/auth.sqlite3 \
  --network-db /var/lib/netcontrol/network.sqlite3 \
  --output /tmp/netcontrol-migration-coverage.json
```

Le rapport donne, pour chaque table SQLite trouvée, son nombre de lignes et l'un des statuts suivants : `core_migrator`, `dedicated_migrator`, `schema_only_no_data_migrator` ou `no_known_postgres_target`. `--strict` renvoie le code 2 lorsqu'une table n'a pas encore de migrateur de données. Les sources sont ouvertes en lecture seule ; aucune connexion PostgreSQL n'est tentée.

Cet audit met en évidence les tables qui disposent seulement d'un schéma PostgreSQL (par exemple les sessions/événements d'authentification ou les abonnements SaaS), ainsi que les domaines SQLite sans cible PostgreSQL connue (par exemple les plans/vouchers Hotspot, les métriques détaillées, les programmations QoS et les agents locaux). Les migrateurs Hotspot existants couvrent séparément les ventes, les caisses/remboursements et les vendeurs/commissions ; ils ne migrent pas l'ensemble du domaine Hotspot. Le rapport est une cartographie de couverture, pas une preuve que les données ont été copiées. Le runtime demeure SQLite et `runtime_cutover` reste `NOT_VERIFIED`.


### Version applicative

La version déclarée par les contrôles de santé est `1.01.0`.


### Audit multi-bases SQLite (V1.02.0)

L’audit de couverture inspecte les trois bases locales séparées. Il est strictement en lecture seule et ne contacte pas PostgreSQL :

```bash
python -m netcontrol_host.sqlite_migration_coverage \
  --auth-db /var/lib/netcontrol/auth.sqlite3 \
  --network-db /var/lib/netcontrol/network.sqlite3 \
  --hotspot-db /var/lib/netcontrol/hotspot.sqlite3 \
  --output /var/lib/netcontrol/migration-coverage.json --strict
```

`--hotspot-db` peut aussi être défini via `NETCONTROL_HOTSPOT_DB`. Les tables Hotspot plans, vouchers, batches, portals et sessions sont actuellement sans migrateur de données PostgreSQL; les intentions de paiement ont un schéma PostgreSQL mais aucun transfert de données dédié. Un audit réussi ne signifie donc pas que le basculement PostgreSQL est prêt. La version déclarée par les contrôles de santé est `1.02.0`.

### Migration opérationnelle Hotspot vers PostgreSQL (V1.03.0)

La migration `netcontrol_hotspot.migrate_operations_postgres` transfère, par organisation et dans l'ordre des dépendances, les forfaits, lots, vouchers, portails captifs et sessions. La base SQLite source est ouverte en lecture seule. Seuls les condensats (`code_hash` et `token_hash`) sont copiés, jamais les codes ou jetons en clair. Chaque organisation est traitée dans une transaction avec contexte tenant PostgreSQL; les lignes sont ensuite relues et comparées. Les conflits divergents provoquent un échec au lieu d'écraser silencieusement les données.

Le schéma est ajouté par `015_hotspot_operations.sql`; les politiques RLS dédiées sont dans `016_hotspot_operations_rls.sql`. L'application des politiques reste soumise au choix explicite `--apply-rls` du migrateur central et ne signifie pas que tous les chemins applicatifs NETCONTROL utilisent déjà PostgreSQL. Pour inspecter sans connexion PostgreSQL :

```bash
python -m netcontrol_hotspot.migrate_operations_postgres --sqlite-db /var/lib/netcontrol/hotspot.sqlite3 --dry-run
```

Pour migrer, définir `NETCONTROL_DATABASE_URL` puis omettre `--dry-run`. Sauvegarder les bases avant toute migration et arrêter les écritures Hotspot pendant l'opération. Cette version n'effectue pas de bascule du runtime vers PostgreSQL et n'a pas été testée contre une instance PostgreSQL réelle dans cet environnement.

### Migration des paiements Hotspot (V1.05.0)

Le module `netcontrol_hotspot.migrate_financial_postgres` transfère les intentions Mobile Money de `hotspot_payment_intents` et les configurations chiffrées de `hotspot_provider_configs` vers la table PostgreSQL `hotspot_payment_intents` et la table canonique `saas_provider_configs`. La version 1.05.0 corrige la correspondance source/cible : le migrateur n’écrit plus dans une table PostgreSQL `hotspot_provider_configs` inexistante. Il réutilise les schémas et politiques RLS déjà introduits dans les migrations 002, 005, 006 et 007 : aucune nouvelle migration SQL n'est nécessaire.

Inspection sans connexion PostgreSQL :

```bash
python -m netcontrol_hotspot.migrate_financial_postgres \
  --sqlite-db /var/lib/netcontrol/hotspot.sqlite3 --dry-run
```

Migration : définir `NETCONTROL_DATABASE_URL` puis exécuter la même commande sans `--dry-run`. Le migrateur ouvre SQLite en lecture seule, valide chaque tenant, insère sans écraser les conflits et vérifie chaque valeur après insertion. Les blobs `api_token_enc` et `webhook_secret_enc` sont copiés tels quels. **Il faut conserver exactement la même `NETCONTROL_SECRETS_KEY` dans le runtime cible** ; si cette clé est perdue ou différente, les secrets migrés ne pourront pas être déchiffrés. Faire une sauvegarde et suspendre les écritures Hotspot avant la migration.

La migration ne configure pas automatiquement les fournisseurs et ne prouve pas la compatibilité de leurs API. Le runtime global reste en transition et le basculement PostgreSQL n'est pas vérifié. Version santé : `1.07.0`.


### V1.06.0 — protection contre les références Mobile Money réutilisées

Le dépôt PostgreSQL Hotspot valide maintenant le fournisseur avant d'ouvrir une transaction webhook et refuse les références fournisseur vides ou déjà associées à une autre intention du même tenant. La même protection s'applique à la réponse d'initiation de passerelle. Les références sont nettoyées des espaces périphériques et limitées à 128 caractères. L'index unique PostgreSQL existant sur `(provider, provider_reference)` reste la protection finale en cas de concurrence, y compris entre tenants. Ces contrôles n'éliminent pas la nécessité de tester les contraintes sur une base PostgreSQL de préproduction. Version santé : `1.06.0`.


### V1.07.0 — rapprochement financier renforcé

Le rapport de rapprochement Mobile Money compare désormais les ventes et intentions par identifiant de vente et par référence fournisseur, afin de repérer une vente dont le lien `sale_id` manque. Les rapprochements exacts contrôlent également le montant, la devise, le forfait, la quantité et le statut payé. Les références associées à plusieurs ventes sont signalées comme `duplicate_sale_reference` au lieu d'être comptées comme un rapprochement normal. La lecture est étendue à 10 000 lignes par organisation et reste limitée au tenant courant. Le même comportement est appliqué au dépôt SQLite et au dépôt PostgreSQL pendant la période de transition. Version santé : `1.07.0`.

### V1.08.0 — export du rapprochement Mobile Money

Le rapprochement Mobile Money peut être exporté en CSV depuis l'interface et via `GET /hotspot/payments/reconciliation.csv`. L'export est réservé aux rôles `owner` et `admin`, valide les dates calendaires, utilise UTF-8 avec BOM et neutralise les cellules susceptibles d'être interprétées comme des formules par un tableur. Le tableau de bord affiche également les états `sale_link_missing` et `duplicate_sale_reference`. Cet export reflète les données de rapprochement disponibles dans NETCONTROL et ne remplace pas la confirmation de règlement fournie par l'opérateur Mobile Money. Version santé : `1.10.0`.


### V1.10.0 — rapprochement financier étendu

Ajout de `GET /hotspot/payments/reconciliation/financial`, réservé aux rôles `owner` et `admin`. Le rapport combine le rapprochement des intentions Mobile Money avec les totaux de remboursements, commissions par statut, paiements de commissions et soldes de commissions (acquis, annulés, payés et dus). Toutes les requêtes financières sont limitées au tenant et à une période maximale de 367 jours. Les remboursements et commissions restent des écritures distinctes : le rapport ne les déduit pas une seconde fois des encaissements Mobile Money. Version santé : `1.10.0`.

### V1.10.0 — rapprochement des clôtures de caisse

Ajout de `GET /hotspot/cash/reconciliation`, réservé aux rôles `owner` et `admin`. Le rapport détaille les clôtures de caisse par organisation et période, les montants attendus et comptés, les écarts, les déficits/excédents et les caisses encore ouvertes. Les périodes sont validées et limitées à 367 jours. Ce rapport est distinct du rapprochement Mobile Money et ne prétend pas confirmer les soldes auprès d'un opérateur externe.


### V1.11.0 — journal financier opérationnel

Ajout de `GET /hotspot/financial/journal` et `GET /hotspot/financial/journal.csv`, réservés aux rôles `owner` et `admin`. Le journal regroupe chronologiquement les ventes, remboursements, commissions acquises/annulées, paiements des vendeurs et mouvements de caisse, avec leurs références croisées, devise, montant, statut et acteur lorsqu’il est disponible. Les données restent filtrées par tenant ; les périodes sont limitées à 367 jours et le résultat à 1 000 entrées maximum. L’export CSV neutralise les cellules susceptibles d’être interprétées comme des formules. Il s’agit d’un journal opérationnel de sources existantes, pas d’un grand livre comptable en partie double ; un mouvement de caisse peut donc être relié à une vente ou un paiement déjà visible comme événement distinct. Version santé : `1.11.0`.


### V1.13.0 — centre de notifications multi-sources

Ajout de `GET /notifications` pour agréger les alertes réseau, les alertes des agents locaux, les événements de cycle de vie de facturation SaaS et les événements d’audit hotspot. Les notifications restent strictement filtrées par tenant. Chaque utilisateur dispose de son propre état lu/non lu via `PATCH /notifications/{source}/{notification_id}/read` et de préférences par catégorie via `PUT /notifications/preferences` (catégories `network`, `agent`, `billing`, `hotspot`). Les préférences sont activées par défaut. Les reçus de lecture et préférences sont conservés dans la base d’authentification SQLite. Cette version fournit un centre in-app/API ; elle n’active pas l’envoi externe par e-mail, SMS, WhatsApp ou push.

### V1.12.0 — audit des opérations financières

Ajout de `GET /hotspot/audit/events`, réservé aux rôles `owner` et `admin`, avec filtres de période, pagination par curseur temporel et limite de 500 événements. Le journal d’audit enregistre les ventes, remboursements, paiements de commissions vendeurs, ouvertures/fermetures de caisse et mouvements de caisse, avec acteur, action, ressource et détails métier minimaux. Les événements sont append-only dans SQLite (déclencheurs interdisant UPDATE et DELETE) et isolés par tenant. Les détails enregistrés excluent les codes de vouchers, mots de passe, jetons et secrets de paiement. Cette piste d’audit couvre les opérations financières instrumentées ; elle ne constitue pas encore un audit exhaustif de toutes les modifications de configuration, et son stockage n’est pas encore migré vers PostgreSQL. Version santé : `1.12.0`.


## Centre de notifications web (V1.14.0)

Le tableau de bord intègre le centre de notifications via les endpoints `/notifications` et `/notifications/preferences`. Les utilisateurs peuvent filtrer les événements par catégorie, afficher uniquement les éléments non lus, marquer un événement comme lu et activer/désactiver chaque catégorie. Le centre prend en charge les catégories réseau, agents, facturation et Hotspot. Les états de lecture et préférences sont individuels par utilisateur.

## Notifications externes (V1.15.0)

NETCONTROL ajoute une file d'attente tenant-scoped pour les notifications sortantes par e-mail (SMTP), Telegram Bot API et WhatsApp Business Cloud API. Les identifiants des fournisseurs sont lus depuis les variables d'environnement et ne sont jamais retournés par l'API.

- `POST /notifications/deliveries` : mettre un message en file (owner/admin, réponse HTTP 202).
- `GET /notifications/deliveries` : consulter les statuts de sa propre organisation (owner/admin).
- `python -m netcontrol_host.notification_worker --limit 20` : traiter un lot d'envois dus. Planifier cette commande avec un cron ou un worker supervisé.
- Les échecs sont retentés avec un délai exponentiel ; après cinq tentatives, le message passe à `failed`.
- Configurer les variables `NETCONTROL_SMTP_*`, `NETCONTROL_TELEGRAM_BOT_TOKEN` et/ou `NETCONTROL_WHATSAPP_*` dans l'environnement du service. Ne jamais committer les valeurs réelles.

La file est persistée dans SQLite dans cette version. Les messages ne sont pas envoyés tant qu'un worker n'est pas exécuté et que le canal correspondant n'est pas configuré. Les événements du centre in-app ne sont pas encore automatiquement routés vers les canaux externes ; l'API d'enqueue est disponible pour les intégrations.


## Routage automatique des notifications (V1.16.0)

Les événements in-app réseau, agents, facturation et Hotspot peuvent être routés automatiquement vers les canaux e-mail, Telegram ou WhatsApp Business. Les règles sont propres à chaque tenant et associent une catégorie, un canal et un destinataire. L'API d'administration expose :

- `GET /notifications/delivery-rules` : consulter les règles du tenant.
- `POST /notifications/delivery-rules` : créer ou mettre à jour une règle (`category`, `channel`, `recipient`, `enabled`).
- `DELETE /notifications/delivery-rules/{rule_id}` : supprimer une règle du tenant.

Le worker `python -m netcontrol_host.notification_worker --limit 20` détecte les événements créés après l'activation de chaque règle, les place une seule fois dans la file de livraison puis traite le lot dû. `--no-automation` désactive le routage pour ne traiter que la file existante. Les règles et marqueurs d'idempotence sont stockés dans SQLite avec la file.

Les fournisseurs doivent toujours être configurés via variables d'environnement. Les envois réels nécessitent un worker actif et des identifiants valides ; les tests automatisés utilisent un expéditeur simulé.


## Administration des notifications externes (V1.17.0)
- Ajout au tableau de bord bilingue d'un écran d'administration des règles de livraison.
- Création, activation/désactivation et suppression des règles par catégorie, canal et destinataire.
- Ajout d'un formulaire de mise en file d'un message de test SMTP, Telegram ou WhatsApp Business.
- Historique des 100 dernières livraisons avec statut, nombre de tentatives et classe d'erreur fournisseur.
- L'interface ne collecte ni n'affiche les secrets fournisseurs ; ils restent configurés côté serveur.
- Les actions d'administration restent protégées par les endpoints owner/admin existants.
- L'envoi réel est exécuté par le worker indépendant ; la mise en file ne signifie pas que le message est déjà livré.


## Rapports opérationnels et financiers (V1.18.0)

Les propriétaires et administrateurs peuvent consulter `GET /reports?start_date=YYYY-MM-DD&end_date=YYYY-MM-DD` pour obtenir un rapport consolidé tenant-scoped. Les exports sont disponibles sur `/reports.pdf` et `/reports.xlsx` avec les mêmes paramètres. La période est limitée à 367 jours. Le rapport agrège le trafic collecté, la disponibilité calculée à partir des échantillons de supervision, la consommation par file/appareil et les ventes/remboursements Hotspot. Les valeurs restent basées sur les données effectivement collectées.


## Tableau de bord des rapports (V1.19.0)

- Ajout d’un écran de rapports opérationnels et financiers dans l’interface web, bilingue français/anglais.
- Sélection d’une période et affichage des indicateurs agrégés : trafic total, routeurs mesurés, disponibilité calculée sur les échantillons et lignes de consommation par appareil/file.
- Visualisation comparative du trafic par routeur, tableaux de consommation et synthèse des ventes/remboursements Hotspot.
- Téléchargement PDF et XLSX via requêtes authentifiées (Bearer ou cookie), sans placer le jeton dans l’URL.
- L’API conserve les contrôles owner/admin, l’isolation par tenant et la période maximale de 367 jours. Les rapports affichent uniquement les mesures disponibles.


## Rapports périodiques par e-mail (V1.21.0)

Les rôles `owner` et `admin` peuvent gérer les programmations propres à leur organisation :

- `GET /reports/schedules` : lister les programmations du tenant ;
- `POST /reports/schedules` : créer une programmation JSON, par exemple `{"recipient":"admin@example.com","frequency":"daily","time_utc":"07:00","enabled":true}` ;
- `PATCH /reports/schedules/{id}` : suspendre ou réactiver une programmation avec `{"enabled":false}` ou `{"enabled":true}` ;
- `DELETE /reports/schedules/{id}` : supprimer une programmation du tenant.

Le tableau de bord web bilingue permet de créer, lister, suspendre, réactiver et supprimer les programmations. Les actions restent limitées aux rôles `owner` / `admin` du tenant connecté.

`frequency` accepte `daily`, `weekly` ou `monthly`. `time_utc` est au format `HH:MM` UTC. Le worker est exécuté par cron ou systemd avec `python -m netcontrol_host.report_scheduler --limit 20`. Il envoie le rapport de la période précédente par e-mail, avec un CSV de trafic et disponibilité.

Configurer côté serveur `NETCONTROL_SMTP_HOST`, `NETCONTROL_SMTP_FROM`, `NETCONTROL_SMTP_PORT` (587 par défaut), `NETCONTROL_SMTP_USER`, `NETCONTROL_SMTP_PASSWORD`, `NETCONTROL_SMTP_STARTTLS` (true par défaut), ou `NETCONTROL_SMTP_SSL=true` pour TLS implicite. Ne jamais placer les secrets SMTP dans le dépôt. Le worker doit être planifié séparément (par exemple chaque 5 à 10 minutes). Aucun envoi réel n'est effectué par la simple création d'une programmation.


## Historique des rapports programmés (V1.22.0)

Les exécutions de rapports programmés sont enregistrées dans `report_schedule_runs`. Le tableau de bord affiche les 100 dernières tentatives et l'API `GET /reports/schedules/history?limit=100` permet aux rôles `owner` et `admin` de consulter jusqu'à 200 entrées de leur organisation. Chaque entrée indique le destinataire, la fréquence, la période, l'heure UTC, le résultat et, en cas d'échec, un message d'erreur limité. NETCONTROL conserve les 500 tentatives les plus récentes par organisation. Le journal reste disponible après suppression de la programmation correspondante.


## Formats des rapports périodiques (V1.23.0)

Chaque programmation peut joindre un rapport en CSV, PDF, XLSX ou les trois formats. Le choix est modifiable dans le tableau de bord ou via `PATCH /reports/schedules/{schedule_id}` avec `attachment_format`. Les valeurs acceptées sont `csv`, `pdf`, `xlsx` et `all`. La valeur par défaut reste `csv` pour préserver les programmations existantes. Le worker doit être exécuté par un ordonnanceur externe et les variables SMTP doivent être configurées pour expédier les messages.

## Diagnostic détaillé des agents locaux (V1.24.0)

Les administrateurs peuvent consulter `GET /admin/agents/{agent_id}/diagnostics` pour obtenir un instantané en lecture seule : fraîcheur du heartbeat, délai de détection, séquence, inventaire connu, événements de découverte, appareils récemment signalés et alertes agents ouvertes. La route est limitée au tenant courant et aux rôles `owner`/`admin`. Elle ne révèle aucun secret d'agent et n'exécute aucune commande distante.

## Vue consolidée des agents locaux (V1.25.0)

`GET /admin/agents/overview` fournit aux rôles `owner` et `admin` une synthèse tenant-scoped des agents locaux : répartition par état, nombre d'appareils découverts, alertes ouvertes, version de l'agent, séquence et ancienneté du dernier heartbeat. La réponse ne contient ni secret ni hash d'authentification. Cette API est en lecture seule et n'introduit aucune exécution de commande distante.


## Découverte locale Windows (V1.47.0)

L'agent de découverte locale prend désormais en charge Windows 10 et Windows Server via la table de voisinage intégrée `arp -a`. La commande reste identique à Linux :

```powershell
python -m netcontrol_host.agent_discovery
```

Configurer au préalable `NETCONTROL_API_URL` (HTTPS), `NETCONTROL_AGENT_ID` et `NETCONTROL_AGENT_SECRET` dans l'environnement du processus. Sous Windows, la collecte lit uniquement le cache ARP local, normalise les adresses MAC et ignore les entrées broadcast/multicast. Elle ne lance aucun ping, scan de sous-réseau, scan de ports ni commande de configuration du routeur. Le cache ARP peut être incomplet : seuls les voisins récemment résolus par Windows sont rapportés.
