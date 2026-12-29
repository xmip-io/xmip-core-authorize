//! The identity as a policy engine reads it: the record every technology
//! that hands an identity to an engine says, in the words a policy names it
//! by, written once (ADR-0019 clause 6).
//!
//! ```text
//! mechanism   class      assurance   value   verified
//! party       (where the identity resolved to one)
//! evidence    one list per name, every value the gate recorded under it
//! ```
//!
//! No proof is in it, because no proof is on the record (ADR-0050,
//! amendment 2026-09-16): what reaches an engine is what may be recorded.

use context::{AuthenticatedIdentity, IdentityFacts};
use std::collections::BTreeMap;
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

/// Every value of the evidence `name`, the transport identity's and then the
/// message identity's: what a policy that reads a claim by its name reads,
/// whichever identity the gate recorded it on.
pub fn evidence<'a>(identity: &'a IdentityFacts, name: &str) -> impl Iterator<Item = &'a str> {
    identity
        .held()
        .flat_map(move |held| held.evidence_values(name))
}

/// The record of `identity`, as the map an engine reads — a JSON object for
/// one, any map of names to values for another — with the evidence a map of
/// its own under `evidence`. Each evidence name holds a list, of one value
/// too, so a policy written over it reads one shape whoever calls.
#[must_use]
pub fn of<M, V>(identity: &AuthenticatedIdentity) -> M
where
    M: FromIterator<(String, V)>,
    V: From<String> + From<M> + From<Vec<String>>,
{
    let mut held: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for (name, value) in &identity.evidence {
        held.entry(name).or_default().push(value.clone());
    }
    let evidence: M = held
        .into_iter()
        .map(|(name, values)| (name.to_owned(), V::from(values)))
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
    use xcore::mechanism::stand_in;
    use xcore::{Established, PartyId};

    /// A map of names to text or to a map: the least an engine's map is.
    #[derive(Debug, Eq, PartialEq)]
    enum Held {
        Word(String),
        List(Vec<String>),
        Map(BTreeMap<String, Held>),
    }

    impl From<String> for Held {
        fn from(word: String) -> Self {
            Self::Word(word)
        }
    }

    impl From<Vec<String>> for Held {
        fn from(list: Vec<String>) -> Self {
            Self::List(list)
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
    fn the_record_holds_the_words_and_every_value_under_each_evidence_name() {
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
                Held::List(vec!["CN=Example CA".to_owned(), "CN=Another CA".to_owned()])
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
