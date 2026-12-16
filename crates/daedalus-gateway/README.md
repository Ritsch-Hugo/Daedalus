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
- **Limites** : sessions simultanées, durée maximale, inactivité, taille d'une ligne, essais d'authentification.
- **Sans bus** : une connexion n'est pas acceptée, plutôt que de laisser l'attaquant agir sans trace.

## Pas encore fait

- Limite globale de connexions avant authentification.
- Clé d'hôte de web-01 non vérifiée (réseau interne supposé isolé).
- Comptes d'entrée lus dans un fichier ; ils viendront du registre (point B6).
