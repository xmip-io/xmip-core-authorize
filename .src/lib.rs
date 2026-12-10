#![forbid(unsafe_code)]

//! The second gate: may this identity do this, here.
//!
//! ADR-0019 clause 2 orders them, and the order does not vary by transport:
//!
//! ```text
//! identity  ->  authentication  ->  authorization
//! who is claimed    is the claim true    may this true identity do this
//! ```
//!
//! **This runs before any actual work, at all three points.** Receiving,
//! processing and sending each ask a different question of the same identity —
//! whether this connection may post here, whether this Party's work may run in
//! this Process, whether Xmip may present this identity to that target — and
//! none of them is answered by the others.
//!
//! Authentication happens once, where the credential arrives. Authorization
//! happens every time something is about to be done.

pub mod pattern;
/// Who may ask a plane Xmip serves to its own parts what, decided once.
pub mod plane;
/// The identity as a policy engine reads it, said once for every engine.
pub mod record;
/// Who a policy's rule is about, named once for every technology.
pub mod subject;

use context::{AlignmentResult, IdentityFacts, Minimum, OnMisalignment};
use std::fmt;
use xcore::{Clock as _, Layer, NANOS_A_SECOND, SystemClock};

/// Which of the three points is asking.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    /// May this connection post a Stream into this Receive Location.
    Receive,
    /// May this Party's work run in this Work Process.
    Process,
    /// May Xmip present this identity to this target.
    Send,
}

impl Action {
    /// The three points, in the order an attempt meets them.
    pub const ALL: [Self; 3] = [Self::Receive, Self::Process, Self::Send];

    /// The point's word, as a policy names it: `receive`, `process`, `send`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Receive => "receive",
            Self::Process => "process",
            Self::Send => "send",
        }
    }

    /// The point a policy names by `word`, or `None` where it names none.
    #[must_use]
    pub fn worded(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|action| action.word() == word)
    }
}

impl fmt::Display for Action {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.word())
    }
}

/// What is about to be done, and where.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Attempt {
    pub action: Action,
    /// The artifact — a Receive Location, a Work Process, a Send Location.
    pub artifact: String,
    /// The Contract, where one has been identified.
    pub contract: Option<String>,
    /// The Path, where one applies.
    pub path: Option<String>,

    /// When the work is being attempted, in unix nanoseconds.
    ///
    /// Not when the identity arrived. A Message may have waited days for a
    /// human between the two, and the gap is the whole reason this gate runs
    /// again rather than trusting what receive concluded.
    pub at: i128,
}

impl Attempt {
    /// `action` on `artifact`, attempted at `at` in unix nanoseconds
    /// (`Clock::unix_timestamp_nanos`). The time is required: an attempt
    /// that says no time would be judged fresh against any identity.
    #[must_use]
    pub fn new(action: Action, artifact: impl Into<String>, at: i128) -> Self {
        Self {
            action,
            artifact: artifact.into(),
            contract: None,
            path: None,
            at,
        }
    }

    /// `action` on `artifact`, attempted now by the estate's one clock
    /// (`xcore::SystemClock`): for a caller that holds no clock of its own.
    /// A caller that holds one passes its time to [`Attempt::new`].
    #[must_use]
    pub fn now(action: Action, artifact: impl Into<String>) -> Self {
        Self::new(action, artifact, SystemClock.unix_timestamp_nanos())
    }

    #[must_use]
    pub fn on_contract(mut self, contract: impl Into<String>) -> Self {
        self.contract = Some(contract.into());
        self
    }

    #[must_use]
    pub fn on_path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }

    /// When the work is attempted, in whole unix seconds: what a policy
    /// engine's document says. `None` where the time is zero, which says no
    /// time, or does not fit 64 bits.
    #[must_use]
    pub fn unix_seconds(&self) -> Option<i64> {
        i64::try_from(self.at / NANOS_A_SECOND)
            .ok()
            .filter(|seconds| *seconds != 0)
    }
}

/// What the gate concluded.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Decision {
    Allowed,
    /// Refused, and by whom.
    ///
    /// Both halves matter to an operator: "denied" without the rule that denied
    /// it is a message that sends someone reading policy for an afternoon.
    Denied {
        by: String,
        reason: String,
    },
}

impl Decision {
    #[must_use]
    pub const fn allowed(&self) -> bool {
        matches!(self, Self::Allowed)
    }

    #[must_use]
    pub fn denied(by: impl Into<String>, reason: impl Into<String>) -> Self {
        Self::Denied {
            by: by.into(),
            reason: reason.into(),
        }
    }
}

impl fmt::Display for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allowed => f.write_str("allowed"),
            Self::Denied { by, reason } => write!(f, "denied by {by}: {reason}"),
        }
    }
}

xcore::declare_error!(AuthorizeError);

/// One policy, implemented by one module.
///
/// A policy may abstain. Returning `None` means "no opinion", which is not the
/// same as allowing: see [`authorize`] for what happens when nothing has one.
pub trait Authorizer: Send + Sync {
    fn name(&self) -> &str;

    /// The layer this policy judges.
    ///
    /// ADR-0019 clause 6: authorization is evaluated per layer, and neither
    /// implies the other. Transport authorization answers whether this
    /// connection may post here at all; message authorization answers whether
    /// this named Party may send this contract on this Path.
    fn layer(&self) -> Layer;

    fn decide(&self, identity: &IdentityFacts, attempt: &Attempt) -> Option<Decision>;
}

/// Run the authorization gate before any work is done.
///
/// Four things happen, in this order:
///
/// 1. **Each layer's verdict meets its minimum.** A claim weaker than the
///    Location takes on its layer is refused before any policy is asked, so
///    no technology can grant on it (ADR-0019, amendment 2026-10-31).
/// 2. **Misalignment is settled.** ADR-0019 clause 7 puts `reject` here
///    rather than at routing, because misalignment is a policy outcome and not
///    a routing fault.
/// 3. **Every policy for every applicable layer is asked.** Both must pass
///    where both apply, and a policy that abstains does not count as assent.
///    The message layer applies where there is a message identity or the
///    attempt names a Contract (ADR-0019, amendment 2026-11-11).
/// 4. **Nothing having an opinion is a denial.** An unconfigured gate is
///    closed, exactly as an unconfigured Receive Location accepts nothing.
///    A policy engine that defaults to yes is a policy engine that is not
///    consulted the day it matters.
#[must_use]
pub fn authorize(
    policies: &[&dyn Authorizer],
    identity: &IdentityFacts,
    attempt: &Attempt,
    on_misalignment: OnMisalignment,
    minimum: Minimum,
) -> Decision {
    let layers = [
        ("transport", Some(&identity.transport), minimum.transport),
        ("message", identity.message.as_ref(), minimum.message),
    ];
    for (layer, held, required) in layers {
        if let Some(held) = held.filter(|held| !held.verified.meets(required)) {
            return Decision::denied(
                "verification",
                format!(
                    "the {layer} identity is {}, and '{}' takes {} at least",
                    held.verified.word(),
                    attempt.artifact,
                    required.verdict().word()
                ),
            );
        }
    }

    if identity.alignment == AlignmentResult::Misaligned
        && on_misalignment == OnMisalignment::Reject
    {
        return Decision::denied(
            "alignment",
            "the transport identity and the message identity resolved to different Parties, \
             and this location rejects misalignment",
        );
    }

    // Message-layer policies apply where a message identity exists, or where
    // the attempt names a Contract: content bound to one is judged by the
    // identity the sender proved, the transport's where the content proved
    // none (ADR-0019, amendment 2026-11-11). Most of the estate has neither —
    // a raw CSV carries no message identity and no Contract.
    let applicable = |layer: Layer| match layer {
        Layer::Transport => true,
        Layer::Message => identity.message.is_some() || attempt.contract.is_some(),
    };

    // Asked and answered are two counts. Until 2026-09-19 the gate counted
    // the first and called it the second: one policy that abstained — an OPA
    // the node may not reach while offline — left the gate open, against the
    // second and third rules above and against the test's own comment.
    let mut consulted = 0_usize;
    let mut permitted = 0_usize;

    for policy in policies.iter().filter(|policy| applicable(policy.layer())) {
        consulted += 1;

        match policy.decide(identity, attempt) {
            Some(Decision::Denied { by, reason }) => return Decision::Denied { by, reason },
            Some(Decision::Allowed) => permitted += 1,
            None => {}
        }
    }

    if consulted == 0 {
        return Decision::denied(
            "xmip",
            format!(
                "no policy is configured for {} on '{}'",
                attempt.action, attempt.artifact
            ),
        );
    }

    if permitted == 0 {
        return Decision::denied(
            "xmip",
            format!(
                "no policy had an opinion on {} on '{}': {consulted} asked, none permitted",
                attempt.action, attempt.artifact
            ),
        );
    }

    Decision::Allowed
}

/// Refuses an identity that was proven too long ago, or never said when.
///
/// The policy a waiting Message needs. A Process that sat for three days
/// waiting for a human resumes holding a record of an authentication that
/// happened before the weekend, and whether that is still good enough is a
/// question only a rule with a clock can answer.
///
/// Transport layer, because that is where proof of the connection lives. A
/// message-layer signature does not go stale in the same way — it proves what
/// the content was when it was signed, not that anybody is still trusted.
///
/// A constraint, never a grant: a fresh identity is answered with no
/// opinion, so freshness alone, or beside policies that all abstain, never
/// opens the gate. An identity authenticated after the attempt it is asked
/// about is refused: one of the two times is wrong, and neither is trusted.
#[derive(Clone, Copy, Debug)]
pub struct Freshness {
    /// How old an authentication may be, in nanoseconds.
    pub within: i128,
}

impl Freshness {
    /// Whatever the deployment considers a working session.
    #[must_use]
    pub const fn within_seconds(seconds: i64) -> Self {
        Self {
            within: (seconds as i128) * NANOS_A_SECOND,
        }
    }
}

impl Authorizer for Freshness {
    fn name(&self) -> &'static str {
        "freshness"
    }

    fn layer(&self) -> Layer {
        Layer::Transport
    }

    fn decide(&self, identity: &IdentityFacts, attempt: &Attempt) -> Option<Decision> {
        match identity.transport.age_at(attempt.at) {
            None => Some(Decision::denied(
                "freshness",
                "the identity does not record when it was authenticated",
            )),
            Some(age) if age < 0 => Some(Decision::denied(
                "freshness",
                format!(
                    "authenticated {} seconds after the attempt it is asked about",
                    (-age) / NANOS_A_SECOND
                ),
            )),
            Some(age) if age > self.within => Some(Decision::denied(
                "freshness",
                format!(
                    "authenticated {} seconds ago, and this allows {}",
                    age / NANOS_A_SECOND,
                    self.within / NANOS_A_SECOND
                ),
            )),
            Some(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use context::{Alignment, AuthenticatedIdentity, Verified};
    use std::assert_matches;
    use xcore::Established;
    use xcore::PartyId;
    use xcore::mechanism::stand_in;

    struct Policy {
        name: &'static str,
        layer: Layer,
        answer: Option<Decision>,
    }

    impl Authorizer for Policy {
        fn name(&self) -> &str {
            self.name
        }

        fn layer(&self) -> Layer {
            self.layer
        }

        fn decide(&self, _identity: &IdentityFacts, _attempt: &Attempt) -> Option<Decision> {
            self.answer.clone()
        }
    }

    fn allows(name: &'static str, layer: Layer) -> Policy {
        Policy {
            name,
            layer,
            answer: Some(Decision::Allowed),
        }
    }

    fn denies(name: &'static str, layer: Layer, why: &'static str) -> Policy {
        Policy {
            name,
            layer,
            answer: Some(Decision::denied(name, why)),
        }
    }

    fn abstains(name: &'static str, layer: Layer) -> Policy {
        Policy {
            name,
            layer,
            answer: None,
        }
    }

    fn tls(party: Option<PartyId>) -> AuthenticatedIdentity {
        let identity = AuthenticatedIdentity::new(
            stand_in::mutual_tls(),
            "CN=party-x.example",
            Established::Passed,
            Verified::Proven,
        );

        match party {
            Some(party_id) => identity.resolving_to(party_id),
            None => identity,
        }
    }

    fn isa06(party: Option<PartyId>) -> AuthenticatedIdentity {
        let identity = AuthenticatedIdentity::new(
            stand_in::edi_x12_interchange(),
            "ISA06=PARTYX",
            Established::Detected,
            Verified::Claimed,
        );

        match party {
            Some(party_id) => identity.resolving_to(party_id),
            None => identity,
        }
    }

    fn transport_only() -> IdentityFacts {
        IdentityFacts::evaluate(Alignment::None, tls(Some(PartyId::new(1))), None)
    }

    fn receiving() -> Attempt {
        Attempt::new(Action::Receive, "party-x", 1_000 * SECOND)
    }

    #[test]
    fn nothing_configured_is_a_denial_rather_than_an_allowance() {
        // The same failure mode as an unconfigured Receive Location. A policy
        // engine that defaults to yes is one that is not consulted the day it
        // matters.
        let decision = authorize(
            &[],
            &transport_only(),
            &receiving(),
            OnMisalignment::Accept,
            Minimum::TAKEN,
        );

        assert!(!decision.allowed());
        assert_eq!(
            decision.to_string(),
            "denied by xmip: no policy is configured for receive on 'party-x'"
        );
    }

    #[test]
    fn a_verdict_short_of_the_minimum_is_refused_before_any_policy_is_asked() {
        // A drop folder's circumstance and an ISA06 are claimed. A Location
        // takes proven unless its configuration writes a weaker minimum, and
        // an open policy changes nothing: it is never asked.
        let yes = allows("open", Layer::Transport);
        let policies: [&dyn Authorizer; 1] = [&yes];
        let edi = IdentityFacts::evaluate(Alignment::None, tls(None), Some(isa06(None)));

        let proven = authorize(
            &policies,
            &edi,
            &receiving(),
            OnMisalignment::Accept,
            Minimum::default(),
        );
        assert_eq!(
            proven.to_string(),
            "denied by verification: the message identity is claimed, and 'party-x' takes \
             proven at least"
        );

        let claimed_message = Minimum {
            message: context::Required::Claimed,
            ..Minimum::default()
        };
        let taken = authorize(
            &policies,
            &edi,
            &receiving(),
            OnMisalignment::Accept,
            claimed_message,
        );
        assert!(taken.allowed(), "{taken}");

        let refused = IdentityFacts::evaluate(
            Alignment::None,
            AuthenticatedIdentity::new(
                stand_in::mutual_tls(),
                "CN=party-x.example",
                Established::Passed,
                Verified::Refused,
            ),
            None,
        );
        let never = authorize(
            &policies,
            &refused,
            &receiving(),
            OnMisalignment::Accept,
            Minimum::TAKEN,
        );
        assert!(!never.allowed(), "a refused claim meets no minimum");
    }

    #[test]
    fn one_denial_ends_it_however_many_others_allow() {
        let yes = allows("open", Layer::Transport);
        let no = denies("rate-limit", Layer::Transport, "over quota");
        let policies: [&dyn Authorizer; 2] = [&yes, &no];

        let decision = authorize(
            &policies,
            &transport_only(),
            &receiving(),
            OnMisalignment::Accept,
            Minimum::TAKEN,
        );

        assert_eq!(decision.to_string(), "denied by rate-limit: over quota");
    }

    #[test]
    fn abstaining_is_not_assent() {
        // A policy with no opinion leaves the gate exactly as it found it. If
        // it is the only one applicable, nothing has been authorized.
        let quiet = abstains("quiet", Layer::Transport);
        let policies: [&dyn Authorizer; 1] = [&quiet];

        let decision = authorize(
            &policies,
            &transport_only(),
            &receiving(),
            OnMisalignment::Accept,
            Minimum::TAKEN,
        );

        assert!(!decision.allowed(), "asked is not answered");
        assert_matches!(
            &decision,
            Decision::Denied { by, reason } if by == "xmip" && reason.contains("none permitted"),
            "{decision:?}"
        );
    }

    #[test]
    fn a_message_policy_is_not_consulted_when_there_is_no_message_identity() {
        // Most of the estate. A raw CSV carries no message identity, so a
        // message-layer rule has nothing to judge — and its absence must not
        // leave the gate looking unconfigured either.
        let transport = allows("connection", Layer::Transport);
        let message = denies("contract", Layer::Message, "would have denied");
        let policies: [&dyn Authorizer; 2] = [&transport, &message];

        let decision = authorize(
            &policies,
            &transport_only(),
            &receiving(),
            OnMisalignment::Accept,
            Minimum::TAKEN,
        );

        assert!(decision.allowed(), "got {decision}");
    }

    #[test]
    fn a_message_policy_is_asked_where_the_attempt_names_a_contract() {
        // Content bound to a Contract is judged by the identity the sender
        // proved, the connection's where the content proved none: a contract
        // policy that would deny is asked, and denies (ADR-0019, amendment
        // 2026-11-11).
        let transport = allows("connection", Layer::Transport);
        let message = denies("contract", Layer::Message, "agreed with another Party");
        let policies: [&dyn Authorizer; 2] = [&transport, &message];

        let decision = authorize(
            &policies,
            &transport_only(),
            &receiving().on_contract("X12-850"),
            OnMisalignment::Accept,
            Minimum::TAKEN,
        );

        assert_eq!(
            decision.to_string(),
            "denied by contract: agreed with another Party"
        );
    }

    #[test]
    fn both_layers_must_pass_where_both_apply() {
        let facts = IdentityFacts::evaluate(
            Alignment::None,
            tls(Some(PartyId::new(1))),
            Some(isa06(Some(PartyId::new(2)))),
        );

        let transport = allows("connection", Layer::Transport);
        let message = denies("contract", Layer::Message, "not this contract");
        let policies: [&dyn Authorizer; 2] = [&transport, &message];

        let decision = authorize(
            &policies,
            &facts,
            &receiving(),
            OnMisalignment::Accept,
            Minimum::TAKEN,
        );

        assert_eq!(
            decision.to_string(),
            "denied by contract: not this contract"
        );
    }

    #[test]
    fn misalignment_is_refused_here_and_not_at_routing() {
        // ADR-0019 clause 7. Misalignment is a policy outcome, not a routing
        // fault, so `reject` lands in authorization.
        let facts = IdentityFacts::evaluate(
            Alignment::Strict,
            tls(Some(PartyId::new(1))),
            Some(isa06(Some(PartyId::new(2)))),
        );
        let yes = allows("open", Layer::Transport);
        let policies: [&dyn Authorizer; 1] = [&yes];

        let rejected = authorize(
            &policies,
            &facts,
            &receiving(),
            OnMisalignment::Reject,
            Minimum::TAKEN,
        );
        let accepted = authorize(
            &policies,
            &facts,
            &receiving(),
            OnMisalignment::Accept,
            Minimum::TAKEN,
        );

        assert!(!rejected.allowed());
        assert!(accepted.allowed(), "the default records it and proceeds");
    }

    const SECOND: i128 = 1_000_000_000;

    #[test]
    fn a_journey_that_waited_too_long_is_refused_when_it_resumes() {
        // The Process waited three days for a human. The certificate that got
        // the Message in may have expired in the meantime, and the record of
        // that authentication is not a license to act now.
        let arrived_at = 1_000 * SECOND;
        let facts = IdentityFacts::evaluate(
            Alignment::None,
            tls(Some(PartyId::new(1))).at(arrived_at),
            None,
        );

        let fresh = Freshness::within_seconds(3600);
        let grant = allows("rbac", Layer::Transport);
        let policies: [&dyn Authorizer; 2] = [&fresh, &grant];

        let straight_away = authorize(
            &policies,
            &facts,
            &Attempt::new(Action::Send, "Billing", arrived_at + 60 * SECOND),
            OnMisalignment::Accept,
            Minimum::TAKEN,
        );
        let three_days_later = authorize(
            &policies,
            &facts,
            &Attempt::new(Action::Send, "Billing", arrived_at + 3 * 86_400 * SECOND),
            OnMisalignment::Accept,
            Minimum::TAKEN,
        );

        assert!(straight_away.allowed());
        assert!(!three_days_later.allowed());
        assert!(
            three_days_later.to_string().contains("259200 seconds ago"),
            "got: {three_days_later}"
        );
    }

    fn fresh_facts() -> IdentityFacts {
        IdentityFacts::evaluate(
            Alignment::None,
            tls(Some(PartyId::new(1))).at(1_000 * SECOND),
            None,
        )
    }

    #[test]
    fn freshness_beside_a_policy_with_no_grant_is_denied_and_alone_is_denied_too() {
        // The attack: a fresh identity, and an rbac that holds no grant for
        // it. Freshness is a constraint and must not stand in for the grant.
        let fresh = Freshness::within_seconds(3600);
        let rbac = abstains("rbac", Layer::Transport);
        let now = 1_000 * SECOND + 60 * SECOND;

        let beside: [&dyn Authorizer; 2] = [&fresh, &rbac];
        let alone: [&dyn Authorizer; 1] = [&fresh];
        for policies in [&beside[..], &alone[..]] {
            let decision = authorize(
                policies,
                &fresh_facts(),
                &Attempt::new(Action::Receive, "party-x", now),
                OnMisalignment::Accept,
                Minimum::TAKEN,
            );

            assert!(!decision.allowed(), "{decision}");
            assert!(
                decision.to_string().contains("none permitted"),
                "{decision}"
            );
        }
    }

    #[test]
    fn an_identity_authenticated_after_the_attempt_is_refused() {
        let fresh = Freshness::within_seconds(3600);
        let grant = allows("rbac", Layer::Transport);
        let policies: [&dyn Authorizer; 2] = [&fresh, &grant];

        let decision = authorize(
            &policies,
            &fresh_facts(),
            &Attempt::new(Action::Receive, "party-x", 0),
            OnMisalignment::Accept,
            Minimum::TAKEN,
        );

        assert_eq!(
            decision.to_string(),
            "denied by freshness: authenticated 1000 seconds after the attempt it is asked about"
        );
    }

    #[test]
    fn an_identity_that_cannot_say_when_it_was_proven_is_not_fresh() {
        // Unrecorded and stale are different failures, and both are denials.
        let fresh = Freshness::within_seconds(3600);
        let policies: [&dyn Authorizer; 1] = [&fresh];

        let decision = authorize(
            &policies,
            &transport_only(),
            &Attempt::new(Action::Process, "Approval", 9_999 * SECOND),
            OnMisalignment::Accept,
            Minimum::TAKEN,
        );

        assert_eq!(
            decision.to_string(),
            "denied by freshness: the identity does not record when it was authenticated"
        );
    }

    #[test]
    fn the_three_points_ask_different_questions_of_one_identity() {
        // Authentication happened once. Authorization happens three times, and
        // allowing a Party to post here says nothing about whether its work may
        // run in a Process or whether Xmip may present an identity to a target.
        struct ByAction;

        impl Authorizer for ByAction {
            fn name(&self) -> &'static str {
                "by-action"
            }

            fn layer(&self) -> Layer {
                Layer::Transport
            }

            fn decide(&self, _identity: &IdentityFacts, attempt: &Attempt) -> Option<Decision> {
                match attempt.action {
                    Action::Receive => Some(Decision::Allowed),
                    Action::Process | Action::Send => {
                        Some(Decision::denied("by-action", "inbound only"))
                    }
                }
            }
        }

        let receive_only = Policy {
            name: "inbound-only",
            layer: Layer::Transport,
            answer: None,
        };
        let by_action = ByAction;
        let policies: [&dyn Authorizer; 2] = [&receive_only, &by_action];
        let facts = transport_only();

        for (action, artifact, expected) in [
            (Action::Receive, "party-x", true),
            (Action::Process, "Approval", false),
            (Action::Send, "Billing", false),
        ] {
            let decision = authorize(
                &policies,
                &facts,
                &Attempt::new(action, artifact, 1_000 * SECOND),
                OnMisalignment::Accept,
                Minimum::TAKEN,
            );

            assert_eq!(decision.allowed(), expected, "{action} on {artifact}");
        }
    }
}
