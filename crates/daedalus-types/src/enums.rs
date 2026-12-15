//! Valeurs fermées du contrat (`bus-messages.md`, section « Valeurs fermées »).
//!
//! Une valeur absente de ces listes échoue à la désérialisation : la règle
//! `schema` du validateur vient gratuitement. Ajouter une variante modifie le
//! contrat.

use serde::{Deserialize, Serialize};

macro_rules! closed_enum {
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name {
            $($(#[$vmeta])* $variant),+
        }

        impl $name {
            /// Toutes les valeurs, dans l'ordre du contrat (utile pour le schéma JSON de l'agent).
            pub const ALL: &'static [$name] = &[$($name::$variant),+];
        }
    };
}

closed_enum! {
    /// Qui a pris une décision.
    Author { Fixed, Rules, Llm }
}

closed_enum! {
    /// Mode d'une session. Jamais visible de l'attaquant.
    Mode { Fixed, Rules, Llm }
}

closed_enum! {
    NodeType { Web, Database, Git, Backup }
}

closed_enum! {
    Service { Ssh, Postgres, Http }
}

closed_enum! {
    CredKind { SshKey, Password }
}

closed_enum! {
    /// Type d'indice. Le code déduit le chemin du fichier à partir du bloc.
    Block { ShellHistory, ConfigFile, CronScript, Note }
}

closed_enum! {
    /// État d'un fait du registre. Seul `Planned` est modifiable par l'IA.
    FactState { Planned, Announced, Reached }
}

closed_enum! {
    Interest { Credentials, Database, Code, Backup, Network }
}

closed_enum! {
    RejectReason { Schema, NotAllowed, Quota, Frozen, Incoherent, UnsafeContent }
}

closed_enum! {
    /// Champ `kind` de `contact`.
    ContactKind { Scan, Connect }
}

closed_enum! {
    /// Champ `reason` de `session_closed`.
    CloseReason { Disconnect, Timeout, Killed }
}

closed_enum! {
    /// Champ `kind` de `fact_state`.
    ///
    /// Absent de la liste du contrat v0 : valeurs reprises d'`architecture-v3.md`
    /// (« machine, port, compte, fichier »). À valider en équipe.
    FactKind { Machine, Port, Account, File }
}
