# daedalus-gateway

Entrée SSH du labyrinthe (rôle A). L'attaquant se connecte ici avec un mot de passe ;
la gateway ouvre une seconde connexion vers web-01 et copie les octets dans les deux
sens, donc elle voit les frappes en clair.

```sh
cargo run -p daedalus-gateway -- --config crates/daedalus-gateway/gateway.example.toml
```

## Ce qu'elle fait

- **Auth** : mot de passe seulement, contre un fichier de comptes. Le mot de passe tenté n'est ni gardé ni transporté.
- **Bus** : émet `session_opened` (adresse pseudonymisée, jamais l'IP en clair), `session_input` (une ligne par Entrée, caractères de contrôle échappés) et `session_closed` (`disconnect`, `timeout` ou `killed`). Lit `order` et arrête la session sur `kill`.
- **Enregistrement** : un fichier asciicast par session, en ajout seul, droits `0600`, taille plafonnée.
- **Refus** : redirection de port, X11, sous-systèmes (sftp), un seul canal par connexion.
- **Avant l'authentification** : limite de connexions globale et par adresse (IPv6 regroupé par /64), refusées sans rien lire ; une connexion qui ne s'authentifie pas dans `login_grace_secs` (même si elle n'envoie rien) est coupée. Après la fin d'une session, la connexion est coupée au bout de `linger_secs`, et une connexion ne dépasse jamais la durée maximale d'une session plus une marge.
- **Limites** : sessions simultanées, durée maximale, inactivité, délai pour ouvrir un shell, taille d'une ligne, essais d'authentification. Un superviseur par session les impose, même si une écriture réseau est bloquée.
- **Web-01** : sa clé d'hôte doit être celle indiquée dans la configuration, sinon aucun identifiant n'est envoyé.
- **Dernière ligne** : une commande tapée sans Entrée est quand même envoyée au bus à la fermeture.
- **Sans bus** : une connexion n'est pas acceptée, et les sessions en cours sont arrêtées, plutôt que de laisser l'attaquant agir sans trace.

## Pas encore fait

- Comptes d'entrée lus dans un fichier ; ils viendront du registre (point B6).
