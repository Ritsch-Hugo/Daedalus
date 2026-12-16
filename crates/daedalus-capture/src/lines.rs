//! Découpage du flux tapé par l'attaquant en lignes, et échappement.
//!
//! Tout ce qui sort d'ici est du texte d'attaquant : il est destiné à un champ
//! `Hostile` du bus, jamais à l'agent LLM.

/// Marque ajoutée à une ligne coupée parce qu'elle dépasse la taille limite.
pub const TRUNCATED_MARK: &str = "…[tronqué]";

/// Remplace les caractères de contrôle par une notation visible (`\x1b`, `\n`).
///
/// Le texte reste lisible dans un journal ou un terminal sans pouvoir y
/// injecter de séquence ANSI.
pub fn escape_control(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

/// Reconstitue les lignes validées (touche Entrée) à partir des octets reçus.
///
/// - `\r`, `\n` et `\r\n` terminent une ligne ; les lignes vides sont ignorées.
/// - Retour arrière (`0x7f`, `0x08`) : avec un terminal (`edit_keys`), le
///   terminal de la machine efface lui aussi, donc la ligne est ce que
///   l'attaquant a réellement validé. Sans terminal, la machine reçoit ces
///   octets tels quels : on les garde (échappés), sinon la ligne journalisée
///   différerait de ce que la machine a lu.
/// - Une ligne de plus de `max_line_bytes` est coupée et marquée. La mémoire
///   reste bornée même si l'attaquant colle un flux sans fin.
#[derive(Debug)]
pub struct LineSplitter {
    max_line_bytes: usize,
    edit_keys: bool,
    buf: Vec<u8>,
    truncated: bool,
    after_cr: bool,
}

impl LineSplitter {
    pub fn new(max_line_bytes: usize, edit_keys: bool) -> Self {
        Self {
            max_line_bytes: max_line_bytes.max(1),
            edit_keys,
            buf: Vec::new(),
            truncated: false,
            after_cr: false,
        }
    }

    /// Ajoute des octets et rend les lignes terminées, dans l'ordre.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<String> {
        let mut lines = Vec::new();
        for &b in bytes {
            if b == b'\n' && self.after_cr {
                self.after_cr = false;
                continue;
            }
            self.after_cr = b == b'\r';
            match b {
                b'\r' | b'\n' => {
                    if let Some(line) = self.take_line() {
                        lines.push(line);
                    }
                }
                0x7f | 0x08 if self.edit_keys => {
                    if !self.truncated {
                        self.buf.pop();
                    }
                }
                _ if self.buf.len() < self.max_line_bytes => self.buf.push(b),
                _ => self.truncated = true,
            }
        }
        lines
    }

    /// Rend ce qui a été tapé sans Entrée final (déconnexion, fin de flux).
    /// À appeler quand l'entrée se termine, pour qu'une commande non validée
    /// ne disparaisse pas du journal.
    pub fn finish(&mut self) -> Option<String> {
        self.after_cr = false;
        self.take_line()
    }

    fn take_line(&mut self) -> Option<String> {
        let truncated = std::mem::take(&mut self.truncated);
        let bytes = std::mem::take(&mut self.buf);
        if bytes.is_empty() && !truncated {
            return None;
        }
        let mut line = escape_control(&String::from_utf8_lossy(&bytes));
        if truncated {
            line.push_str(TRUNCATED_MARK);
        }
        Some(line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_on_enter() {
        let mut s = LineSplitter::new(100, true);
        assert_eq!(s.push(b"ls -la\rwhoami\r"), vec!["ls -la", "whoami"]);
    }

    #[test]
    fn keeps_partial_line_until_enter() {
        let mut s = LineSplitter::new(100, true);
        assert!(s.push(b"ls ").is_empty());
        assert_eq!(s.push(b"-la\n"), vec!["ls -la"]);
    }

    #[test]
    fn crlf_is_one_terminator_even_across_chunks() {
        let mut s = LineSplitter::new(100, true);
        assert_eq!(s.push(b"id\r"), vec!["id"]);
        assert!(s.push(b"\n").is_empty());
        assert_eq!(s.push(b"id\r\nid\r\n"), vec!["id", "id"]);
    }

    #[test]
    fn empty_lines_are_ignored() {
        let mut s = LineSplitter::new(100, true);
        assert_eq!(s.push(b"\r\r\nls\r"), vec!["ls"]);
    }

    #[test]
    fn backspace_removes_the_last_byte() {
        let mut s = LineSplitter::new(100, true);
        assert_eq!(s.push(b"lss\x7f\r"), vec!["ls"]);
        assert_eq!(s.push(b"abc\x08\x08x\r"), vec!["ax"]);
    }

    #[test]
    fn without_a_terminal_backspace_is_kept_and_visible() {
        let mut s = LineSplitter::new(100, false);
        assert_eq!(s.push(b"lss\x7f\r"), vec!["lss\\x7f"]);
    }

    #[test]
    fn finish_returns_the_unterminated_line_once() {
        let mut s = LineSplitter::new(100, true);
        assert!(s.push(b"rm -rf /tmp/x").is_empty());
        assert_eq!(s.finish().as_deref(), Some("rm -rf /tmp/x"));
        assert_eq!(s.finish(), None);
    }

    #[test]
    fn finish_on_empty_input_is_none() {
        assert_eq!(LineSplitter::new(100, true).finish(), None);
    }

    #[test]
    fn backspace_on_empty_line_does_nothing() {
        let mut s = LineSplitter::new(100, true);
        assert_eq!(s.push(b"\x7f\x7fls\r"), vec!["ls"]);
    }

    #[test]
    fn long_line_is_truncated_and_marked() {
        let mut s = LineSplitter::new(8, true);
        let lines = s.push(b"0123456789abcdef\r");
        assert_eq!(lines, vec![format!("01234567{TRUNCATED_MARK}")]);
        // La ligne suivante repart normalement.
        assert_eq!(s.push(b"ls\r"), vec!["ls"]);
    }

    #[test]
    fn memory_stays_bounded_without_newline() {
        let mut s = LineSplitter::new(16, true);
        s.push(&vec![b'a'; 1_000_000]);
        assert!(s.buf.len() <= 16);
    }

    #[test]
    fn control_characters_are_escaped() {
        let mut s = LineSplitter::new(100, true);
        assert_eq!(s.push(b"echo \x1b[31mred\r"), vec!["echo \\x1b[31mred"]);
    }

    #[test]
    fn invalid_utf8_does_not_panic() {
        let mut s = LineSplitter::new(100, true);
        let lines = s.push(b"a\xff\xfeb\r");
        assert_eq!(lines.len(), 1);
        assert!(lines[0].starts_with('a') && lines[0].ends_with('b'));
    }

    #[test]
    fn escape_control_covers_backslash_and_newline() {
        assert_eq!(escape_control("a\\b\nc\x07"), "a\\\\b\\nc\\x07");
    }
}
