# Daedalus

Honeypot de microVMs où chaque attaquant obtient son propre labyrinthe, construit par une IA pendant qu'il avance.

## Créer une crate

Depuis la racine du dépôt :

```bash
cargo new --lib crates/<nom>
```

- Ne pas modifier le `Cargo.toml` racine : `members = ["crates/*"]` prend la nouvelle crate automatiquement.
- Chaque membre nomme ses crates.
- Nom en minuscules avec des tirets (kebab-case), c'est la convention Rust.

## Contribuer

- `main` est protégée : aucun push direct, tout passe par une pull request.
- Une branche par tâche, nommée `type/crate-sujet` (ex. `feat/gateway-session`). On commit et on pousse librement sur sa branche.
- Messages de commit au format [Conventional Commits](https://www.conventionalcommits.org/).

### Rester à jour avec `main`

À faire régulièrement, surtout si une crate commune a changé :

```bash
git fetch origin && git merge origin/main
cargo build
```

### Terminer une tâche

1. `git push -u origin <branche>`
2. Ouvrir la PR avec le lien affiché par Git (ou avec le bouton « Compare & pull request » sur GitHub).
3. Quand la CI est verte, cliquer sur « Merge ». La PR doit être à jour avec `main` pour être fusionnée.

En option, depuis le terminal avec [`gh`](https://cli.github.com/) :

```bash
gh pr create --fill
gh pr checks --watch
gh pr merge --squash --delete-branch
```
