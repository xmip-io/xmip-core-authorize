//! The identity as a policy engine reads it: the record every technology
//! that hands an identity to an engine says, in the words a policy names it
//! by, written once (ADR-0019 clause 6).
//!
//! ```text
//! mechanism   class      assurance   value   verified
//! party       (where the identity resolved to one)
//! evidence    one entry per name, the first the gate recorded under it
//! ```
//!
//! No proof is in it, because no proof is on the record (ADR-0050,
//! amendment 2026-09-16): what reaches an engine is what may be recorded.

use context::AuthenticatedIdentity;
use std::iter;
use xcore::Assurance;

/// How a policy names an assurance: `identifies` or `authenticates`.
#[must_use]
pub const fn assurance(assurance: Assurance) -> &'static str {
    match assurance {
        Assurance::Identifies => "identifies",
        Assurance::Authenticates => "authenticates",
    }
}

/// The record of `identity`, as the map an engine reads — a JSON object for
/// one, any map of names to values for another — with the evidence a map of
/// its own under `evidence`. The first entry under an evidence name is the
/// one a policy reads; a later one under the same name is not copied.
#[must_use]
pub fn of<M, V>(identity: &AuthenticatedIdentity) -> M
where
    M: FromIterator<(String, V)>,
    V: From<String> + From<M>,
{
    let evidence: M = identity
        .evidence
        .iter()
        .enumerate()
        .filter(|&(at, (name, _))| {
            identity
                .evidence
                .iter()
                .take(at)
                .all(|(earlier, _)| earlier != name)
        })
        .map(|(_, (name, value))| (name.clone(), V::from(value.clone())))
        .collect();

    let words = [
        ("mechanism", identity.mechanism.name().to_owned()),
        ("class", identity.class().to_string()),
        (
            "assurance",
            assurance(identity.mechanism.assurance()).to_owned(),
        ),
        ("value", identity.value.clone()),
        ("verified", identity.verified.word().to_owned()),
    ];
    let party = identity.party_id.map(|party| ("party", party.to_string()));

    words
        .into_iter()
        .chain(party)
        .map(|(name, word)| (name.to_owned(), V::from(word)))
        .chain(iter::once(("evidence".to_owned(), V::from(evidence))))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use context::Verified;
    use std::collections::BTreeMap;
    use xcore::mechanism::stand_in;
    use xcore::{Established, PartyId};

    /// A map of names to text or to a map: the least an engine's map is.
    #[derive(Debug, Eq, PartialEq)]
    enum Held {
        Word(String),
        Map(BTreeMap<String, Held>),
    }

    impl From<String> for Held {
        fn from(word: String) -> Self {
            Self::Word(word)
        }
    }

    impl From<BTreeMap<String, Self>> for Held {
        fn from(map: BTreeMap<String, Self>) -> Self {
            Self::Map(map)
        }
    }

    fn word(text: &str) -> Held {
        Held::Word(text.to_owned())
    }

    #[test]
    fn the_record_holds_the_words_and_the_first_evidence_under_each_name() {
        let identity = AuthenticatedIdentity::new(
            stand_in::mutual_tls(),
            "CN=party-x.example",
            Established::Passed,
            Verified::Proven,
        )
        .resolving_to(PartyId::new(7))
        .with_evidence("issuer", "CN=Example CA")
        .with_evidence("issuer", "CN=Another CA");

        let record: BTreeMap<String, Held> = of(&identity);

        assert_eq!(record.get("mechanism"), Some(&word("mutual-tls")));
        assert_eq!(record.get("class"), Some(&word("highAssurance")));
        assert_eq!(record.get("assurance"), Some(&word("authenticates")));
        assert_eq!(record.get("value"), Some(&word("CN=party-x.example")));
        assert_eq!(record.get("verified"), Some(&word("proven")));
        assert_eq!(
            record.get("party"),
            Some(&word("00000000-0000-0000-0000-000000000007"))
        );
        assert_eq!(
            record.get("evidence"),
            Some(&Held::Map(BTreeMap::from([(
                "issuer".to_owned(),
                word("CN=Example CA")
            )])))
        );
        assert_eq!(record.len(), 7);
    }

    #[test]
    fn an_identity_resolved_to_no_party_has_no_party_in_its_record() {
        let identity = AuthenticatedIdentity::new(
            stand_in::basic(),
            "alice",
            Established::Passed,
            Verified::Proven,
        );

        let record: BTreeMap<String, Held> = of(&identity);

        assert_eq!(record.get("party"), None);
        assert_eq!(record.get("assurance"), Some(&word("authenticates")));
        assert_eq!(record.get("evidence"), Some(&Held::Map(BTreeMap::new())));
    }
}
