# daedalus-sim

Émetteur d'événements simulés. Un attaquant traverse `web-01 → db-02 → bkp-01` : commandes, TTP, profils, une proposition acceptée, une refusée (`frozen`), les `fact_state` et les pivots. Tous les types du contrat y sont, sauf `kill_session`. Les valeurs sont inventées.

```sh
# Sur le bus : déclarer l'UID qui lance le simulateur comme "simulator" dans la config du bus.
cargo run -p daedalus-sim -- --socket /run/daedalus/bus.sock --delay-ms 300 --sessions 3

# Sans bus, en JSONL (dashboard, rejeu pour le rôle C) :
cargo run -p daedalus-sim -- --stdout --delay-ms 0 > scenario.jsonl
```

Le composant `simulator` peut tout envoyer et ne lit rien. C'est un outil de dev, à ne pas déclarer en déploiement réel.
