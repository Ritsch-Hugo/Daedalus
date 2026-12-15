use serde::{Deserialize, Serialize};

/// Texte écrit par l'attaquant (champs marqués « hostile » dans le contrat).
///
/// Type distinct pour que le compilateur empêche de le glisser dans ce que
/// reçoit l'agent LLM : `Profile` et `Proposal` ne contiennent aucun `Hostile`.
/// Pas d'implémentation de `Display`, pour qu'il ne finisse pas dans un
/// `format!` par accident. Le dashboard l'affiche comme texte brut.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Hostile(String);

impl Hostile {
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    /// Accès explicite au texte brut. Ne jamais l'envoyer au modèle.
    pub fn as_untrusted_str(&self) -> &str {
        &self.0
    }
}
