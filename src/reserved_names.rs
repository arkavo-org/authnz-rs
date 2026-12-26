//! Usernames the operator reserves (owner decision 2026-12-08).
//!
//! Viewers show a creator's username, so names that look official are
//! refused at registration. The lists are the operator's configuration,
//! never committed: authnz-rs carries no branding.
//!
//! - `RESERVED_USERNAME_WORDS`: comma-separated words refused as a whole
//!   username or as any whole hyphen-separated part of one (`support` refuses
//!   `support` and `team-support`, not `supportive`).
//! - `RESERVED_USERNAME_SUBSTRINGS`: comma-separated words refused anywhere
//!   in a username, hyphens removed (`arkavo` refuses `myarkavo` and
//!   `ark-avo`).
//!
//! Both compare after folding look-alike characters ([`fold`]): `0` is `o`,
//! `1` and `i` are `l`, then `rn` is `m`. Each entry is 1 to 63 lowercase
//! ASCII letters and digits; anything else fails startup.
//!
//! Checked only for a name no account with a passkey holds
//! (`authn::name_status`): an existing account keeps its name and may add
//! passkeys under it. The answer is the existing `reserved` one.

/// The longest entry: a username's limit.
const MAX_ENTRY_LEN: usize = 63;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ReservedNames {
    /// Folded whole words.
    words: Vec<String>,
    /// Folded substrings.
    substrings: Vec<String>,
}

impl ReservedNames {
    /// Parse the two lists, as read from the environment.
    pub fn parse(words: Option<&str>, substrings: Option<&str>) -> Result<Self, String> {
        Ok(ReservedNames {
            words: parse_list("RESERVED_USERNAME_WORDS", words)?,
            substrings: parse_list("RESERVED_USERNAME_SUBSTRINGS", substrings)?,
        })
    }

    /// The startup line: counts only.
    pub fn log_state(&self) {
        log::info!(
            "Reserved usernames: {} words, {} substrings (RESERVED_USERNAME_WORDS, \
             RESERVED_USERNAME_SUBSTRINGS)",
            self.words.len(),
            self.substrings.len()
        );
    }

    /// Whether `username` (already a valid username) is reserved.
    pub fn reserves(&self, username: &str) -> bool {
        if username
            .split('-')
            .map(fold)
            .any(|part| self.words.contains(&part))
        {
            return true;
        }
        let joined = fold(&username.replace('-', ""));
        self.substrings.iter().any(|s| joined.contains(s.as_str()))
    }
}

fn parse_list(name: &str, raw: Option<&str>) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for entry in raw.unwrap_or_default().split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        if entry.len() > MAX_ENTRY_LEN
            || !entry
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        {
            return Err(format!(
                "{name}: \"{entry}\" is not 1 to {MAX_ENTRY_LEN} lowercase ASCII letters and digits"
            ));
        }
        let folded = fold(entry);
        if !out.contains(&folded) {
            out.push(folded);
        }
    }
    Ok(out)
}

/// Fold look-alike characters: `0` → `o`, `1` and `i` → `l`, then `rn` → `m`.
/// Applied to both the lists and the username, so a list entry matches
/// every spelling that folds to the same text.
pub fn fold(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            '0' => 'o',
            '1' | 'i' => 'l',
            c => c,
        })
        .collect::<String>()
        .replace("rn", "m")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decided() -> ReservedNames {
        ReservedNames::parse(
            Some("admin, support,help,official,staff,security,moderator"),
            Some("arkavo"),
        )
        .unwrap()
    }

    #[test]
    fn unset_reserves_nothing() {
        let none = ReservedNames::parse(None, None).unwrap();
        assert_eq!(none, ReservedNames::default());
        assert!(!none.reserves("admin"));
        assert_eq!(ReservedNames::parse(Some(""), Some(" , ")).unwrap(), none);
    }

    #[test]
    fn words_match_a_whole_name_or_a_whole_part() {
        let r = decided();
        for name in [
            "admin",
            "support",
            "arkavo-support",
            "team-support",
            "help-desk",
            "the-official-one",
            "staff",
            "security-team",
            "moderator",
        ] {
            assert!(r.reserves(name), "{name}");
        }
        for name in [
            "supportive-sam",
            "helper",
            "officially",
            "staffing",
            "adminton",
            "sam",
            "x-moderators",
        ] {
            assert!(!r.reserves(name), "{name}");
        }
    }

    #[test]
    fn substrings_match_anywhere_with_hyphens_removed() {
        let r = decided();
        for name in [
            "arkavo",
            "myarkavo",
            "arkavo1",
            "ark-avo",
            "a-r-k-a-v-o",
            "real-arkavo-news",
            "darkavocado",
        ] {
            assert!(r.reserves(name), "{name}");
        }
        for name in ["arkav", "ark", "avo", "kavo-ar"] {
            assert!(!r.reserves(name), "{name}");
        }
    }

    #[test]
    fn look_alikes_fold() {
        let r = decided();
        for name in [
            "arkav0",
            "ark4vo-not",
            "supp0rt",
            "he1p",
            "adm1n",
            "admln",
            "0fficial",
            "offlclal",
            "rnoderator",
            "securlty",
            "arkav0-team",
        ] {
            let expected = name != "ark4vo-not";
            assert_eq!(r.reserves(name), expected, "{name}");
        }
        assert_eq!(fold("rnod1fi0"), "modlflo");
    }

    #[test]
    fn a_bad_entry_fails_startup() {
        for bad in ["Admin", "help-desk", "ädmin", "admin!", &"a".repeat(64)] {
            assert!(ReservedNames::parse(Some(bad), None).is_err(), "{bad}");
            assert!(ReservedNames::parse(None, Some(bad)).is_err(), "{bad}");
        }
        assert!(ReservedNames::parse(Some(&"a".repeat(63)), None).is_ok());
    }
}
