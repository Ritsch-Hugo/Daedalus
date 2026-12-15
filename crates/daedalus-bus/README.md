# daedalus-bus

Bus du contrat v0 (`bus-messages.md`) : socket Unix, une ligne JSON par message, journal JSONL.

```sh
cargo run -p daedalus-bus -- --socket /run/daedalus/bus.sock \
  --journal journal.jsonl --config crates/daedalus-bus/bus.example.toml
```

Côté composant :

```rust
let mut bus = daedalus_bus::Client::connect("/run/daedalus/bus.sock").await?;
bus.send(&Envelope::new("s-1", Message::Pivot(pivot))).await?;
while let Some(envelope) = bus.recv().await? { /* ... */ }
```

## Ce que fait le bus

- **Identité** : compte Linux de l'émetteur (`SO_PEERCRED`), associé à un composant par la config. Un UID inconnu est refusé et journalisé (`unknown_peer`).
- **Envoi** : un type que le composant n'a pas le droit d'envoyer est refusé (`not_allowed`). Une ligne mal formée (`invalid`) ou de plus de 64 Kio (`too_large`) aussi. La connexion reste ouverte.
- **Lecture** : un message n'est remis qu'aux composants qui ont le droit de le lire, jamais à son émetteur. L'agent ne reçoit aucun type qui porte du texte d'attaquant (`session_opened`, `session_input`, `exec`).
- **`id` et `time`** : posés par le bus (`m-000001`, RFC 3339 en ms), même si l'émetteur en fournit.
- **Journal** : une entrée par événement (`accepted` avec l'émetteur, `refused`, `connected`, `disconnected`, `unknown_peer`). Une ligne refusée n'est jamais recopiée : seuls l'émetteur, la raison, la taille et le type (s'il est du contrat) sont gardés.
- **Lecteur lent** : plus de 1024 messages en attente, il est déconnecté (`slow_reader`). Le bus ne bloque pas pour lui.
- **Ordre** : une seule tâche traite tout, donc le journal et chaque lecteur voient le même ordre.

Le socket est créé en `0660` : les comptes des composants doivent partager le groupe du bus.

## Droits (`src/policy.rs`)

Les droits sont du code : les changer modifie le contrat. Écarts avec la colonne « Lecteurs » de `bus-messages.md`, **à valider en équipe** :

| Écart | Pourquoi |
| --- | --- |
| Le bus filtre aussi à la lecture (le contrat ne parle que de l'envoi) | Sans ça, l'agent recevrait le texte de l'attaquant |
| « IA » = `profiler` et `rules` ; `agent` seulement pour `pivot` et `session_closed` | `session_opened` porte `username`, texte d'attaquant |
| `order` lu aussi par `gateway` | Elle ferme la session sur `kill` (`repartition.md`) |
| `rejected` et `fact_state` lus aussi par `rules` | `rules` propose comme l'agent |
| `exec` émis par `audit_collector` | Propriétaire encore à trancher (proposition : A) |
| Composant `simulator` : envoie tout, ne lit rien | Outil de dev, à ne pas déclarer en déploiement réel |

## Pas encore fait

- Rejouer le journal vers un client qui se connecte en retard.
- Test avec de vrais comptes Linux distincts : les tests simulent l'identité, ou utilisent l'UID du processus de test.
