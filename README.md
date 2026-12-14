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
