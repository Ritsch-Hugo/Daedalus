//! Limite des connexions TCP, avant même l'authentification.
//!
//! Sans elle, un seul client pourrait ouvrir des milliers de connexions
//! inachevées et épuiser la gateway avant d'avoir donné un mot de passe.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

/// Clé de comptage d'une adresse : l'IPv4 entière, mais pour l'IPv6 le bloc
/// /64, que se partage un seul abonné. Sinon un attaquant qui possède un /64
/// aurait 2^64 adresses pour contourner la limite par adresse.
fn key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let mut octets = v6.octets();
            octets[8..].fill(0);
            IpAddr::V6(octets.into())
        }
        v4 => v4,
    }
}

#[derive(Default)]
struct State {
    total: usize,
    per_ip: HashMap<IpAddr, usize>,
}

pub struct ConnLimiter {
    max_total: usize,
    max_per_ip: usize,
    state: Mutex<State>,
}

/// Place de connexion prise. Elle est rendue quand cette valeur est détruite.
pub struct Admission {
    limiter: Arc<ConnLimiter>,
    key: IpAddr,
}

impl ConnLimiter {
    pub fn new(max_total: usize, max_per_ip: usize) -> Arc<Self> {
        Arc::new(Self {
            max_total,
            max_per_ip,
            state: Mutex::new(State::default()),
        })
    }

    /// `None` si la gateway est pleine ou si cette adresse a déjà trop de
    /// connexions : l'appelant ferme alors le socket sans rien lire.
    pub fn admit(self: &Arc<Self>, ip: IpAddr) -> Option<Admission> {
        let key = key(ip);
        let mut state = self.state.lock().ok()?;
        let from_this_ip = state.per_ip.get(&key).copied().unwrap_or(0);
        if state.total >= self.max_total || from_this_ip >= self.max_per_ip {
            return None;
        }
        state.total += 1;
        *state.per_ip.entry(key).or_insert(0) += 1;
        Some(Admission {
            limiter: self.clone(),
            key,
        })
    }

    #[cfg(test)]
    fn total(&self) -> usize {
        self.state.lock().map(|s| s.total).unwrap_or(0)
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        if let Ok(mut state) = self.limiter.state.lock() {
            state.total = state.total.saturating_sub(1);
            if let Some(n) = state.per_ip.get_mut(&self.key) {
                *n -= 1;
                if *n == 0 {
                    state.per_ip.remove(&self.key);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn per_address_limit_applies_and_other_addresses_are_unaffected() {
        let l = ConnLimiter::new(100, 2);
        let a = l.admit(ip("203.0.113.1")).unwrap();
        let _b = l.admit(ip("203.0.113.1")).unwrap();
        assert!(l.admit(ip("203.0.113.1")).is_none());
        assert!(l.admit(ip("203.0.113.2")).is_some());
        drop(a);
        assert!(l.admit(ip("203.0.113.1")).is_some());
    }

    #[test]
    fn total_limit_applies_to_everyone() {
        let l = ConnLimiter::new(2, 5);
        let _a = l.admit(ip("203.0.113.1")).unwrap();
        let _b = l.admit(ip("203.0.113.2")).unwrap();
        assert!(l.admit(ip("203.0.113.3")).is_none());
    }

    #[test]
    fn places_are_given_back_and_state_is_cleaned() {
        let l = ConnLimiter::new(10, 10);
        for _ in 0..100 {
            let _a = l.admit(ip("203.0.113.1")).unwrap();
        }
        assert_eq!(l.total(), 0);
        assert!(l.state.lock().unwrap().per_ip.is_empty());
    }

    #[test]
    fn ipv6_addresses_of_the_same_slash_64_share_one_limit() {
        let l = ConnLimiter::new(100, 1);
        let _a = l.admit(ip("2001:db8:1:2::1")).unwrap();
        assert!(l.admit(ip("2001:db8:1:2:ffff::9")).is_none());
        assert!(l.admit(ip("2001:db8:1:3::1")).is_some());
    }

    #[test]
    fn ipv4_mapped_ipv6_counts_as_the_ipv4_address() {
        let l = ConnLimiter::new(100, 1);
        let _a = l.admit(ip("203.0.113.1")).unwrap();
        assert!(l.admit(ip("::ffff:203.0.113.1")).is_none());
    }
}
