# daedalus-validator

Registre des faits et validateur. Seul écrivain du registre, seul émetteur de `order`, `rejected` et `fact_state`.

```sh
cargo run -p daedalus-validator -- --socket /run/daedalus/bus.sock   # compte déclaré "validator"
```

`Validator::handle(&Envelope) -> Vec<Envelope>` est pur : tous les tests passent sans bus (`tests/validator.rs`), plus un test de bout en bout sur un vrai bus (`tests/over_bus.rs`).

## Ce qu'il fait

| Reçoit | Fait |
| --- | --- |
| `session_opened` | Crée la session depuis la topologie fixe (`web-01` → `db-02` par défaut), fige l'entrée (`reached`), annonce ses voisins |
| `proposal` | Applique les règles ; accepte (`order` puis `fact_state: planned`) ou refuse (`rejected`) |
| `pivot` | La cible passe `reached`, les machines derrière elle passent `announced` |
| `kill_session` | `order: kill` pour cette session |
| `session_closed` | Plus aucune proposition acceptée pour la session |

## Règles, dans l'ordre (`src/rules.rs`)

| Raison | Refusé si |
| --- | --- |
| `schema` | (types : champ inconnu, valeur hors liste) ; nom de machine hors `[a-z][a-z0-9-]{0,31}` ; `proposal_id` vide, trop long ou avec d'autres caractères que lettres, chiffres, `-` |
| `not_allowed` | Auteur non permis par le mode (`fixed` : aucun depuis le bus ; `rules` : `rules` ; `llm` : `llm` ou `rules`) ; service hors de la liste du type ; pas de SSH ; service en double |
| `quota` | Plus de 20 propositions (refusées comprises) ou 8 machines par session ; plus de 4 identifiants ou 4 indices ; un texte de plus de 1 Kio |
| `incoherent` | Session inconnue ou fermée ; `proposal_id` déjà vu ; `behind` ou `found_on` inconnu ; aucun identifiant ; nom d'une machine `planned` existante |
| `frozen` | `behind` ou un `found_on` est `reached` ; nom d'une machine `announced` ou `reached` |
| `unsafe_content` | Texte d'indice avec caractère de contrôle (donc ANSI), balise HTML, caractère invisible ou bidirectionnel, ou phrase visant un agent (liste non exhaustive) |

Liste des services par type : `web` ssh/http, `database` ssh/postgres, `git` ssh/http, `backup` ssh. Quotas et listes : valeurs de départ, à ajuster.

## Points ouverts (à trancher en équipe)

- **Modifier une machine `planned`** : l'invariant le permet, le v0 le refuse (`incoherent`).
- **Faits `account` et `file`** : seuls `machine` et `port` sont émis.
- **`applied` en échec** : la machine reste `planned`, rien d'autre.
- **Recopie du texte de l'attaquant** : non vérifiée, le validateur ne lit pas `session_input`.
- **Auteur déclaré** : le validateur croit le champ `author`. Le bus sait qui a envoyé (journal), mais ne le transmet pas.
- **Topologie fixe** : codée en dur (`Topology::default`), à passer en config. Le validateur émet l'`order` des machines fixes ; l'entrée elle-même est créée par la gateway.
- **Annonce** : une machine passe `announced` quand l'attaquant atteint celle de devant, même si `applied` n'est pas encore arrivé.
