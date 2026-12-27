# Dashboard

Lecture seule. Dessine le labyrinthe de chaque session à partir du bus.

| Crate | Rôle |
| --- | --- |
| `daedalus-maze` | Plie les messages en graphe (machines, états, liens). Sans E/S, compile en natif et en wasm |
| `daedalus-dashboard` | Backend `axum` : lit le bus ou du JSONL, sert `/api/maze`, `/api/events` (SSE) et le front |
| `daedalus-dashboard-ui` | Front Leptos (rendu dans le navigateur) : un graphe SVG par session |

## Lancer avec le simulateur, sans bus

Une fois :

```bash
rustup target add wasm32-unknown-unknown
cargo install --locked trunk
```

Puis, depuis la racine du dépôt :

```bash
(cd crates/daedalus-dashboard-ui && trunk build --release)
cargo run -q -p daedalus-sim -- --stdout --delay-ms 400 \
  | cargo run -q -p daedalus-dashboard -- --stdin --ui crates/daedalus-dashboard-ui/dist
```

Ouvrir http://127.0.0.1:8080.

## Avec le bus

```bash
daedalus-dashboard --socket /run/daedalus/bus.sock --ui crates/daedalus-dashboard-ui/dist
```

Le processus doit tourner sous le compte déclaré `dashboard` dans la config du bus.

## Ce que la vue contient

- Machines et leur état (`planned`, `announced`, `reached`), ports, machine où se trouve l'attaquant.
- Liens : `pivot`, `connect`, `scan`, et `seen` (déduit, voir plus bas).
- Techniques ATT&CK, propositions refusées, ordres en échec.
- **Aucun texte d'attaquant** : `session_input`, `exec` et `username` sont ignorés. Le rejeu du terminal viendra après le MVP.

## Limites connues

- Le dashboard ne lit ni `proposal` ni `order` (droits du bus), donc pas `behind`. Le lien vers une machine `announced` est déduit : depuis la machine où se trouve l'attaquant à ce moment. Une machine `planned` apparaît seule, à droite. À trancher : ajouter `behind` à `fact_state`, ou laisser le dashboard lire `order`.
- Chaque événement SSE envoie la vue complète. Suffisant pour quelques sessions.
- Pas encore de `kill_session`.
- La CI compile le front en natif, pas en wasm.
