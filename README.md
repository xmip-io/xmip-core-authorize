# xmip-core-authorize

The last gate: may this true identity do this, here. It is asked before any
actual work at three points, each an `Action` — whether this connection may
post here (`Receive`), whether this Party's work may run in this Work
Process (`Process`), whether Xmip may present this identity to that target
(`Send`) — and answers with a `Decision`. The runtime asks `Receive` as a
Stream arrives and `Send` as a Send Location delivers; no runtime asks
`Process` yet.

Authorization verifies nothing presented; it is handed an authenticated
identity and decides. It is not a role model: a Party is recognized, a role is
granted (ADR-0009).

ADR-0019 orders the gates and ADR-0050 makes each technology under this
repository one mechanism at this gate; `architecture.toml` names them.
`xmip-service` links the `location` policy, behind `authorize-location`
([built, in the assembled service](../../../../doc/architecture/estate-map.md#arrival)),
and none of the other technologies here.

## A grant, never a constraint, opens the gate

Every `Attempt` carries the time it is attempted, given to `Attempt::new`.
`Freshness` refuses an identity proven too long before that time, one that
does not say when it was proven, and one proven after it; a fresh identity
gets no opinion from it. A constraint never counts as a permit, so
`Freshness` beside policies that all abstain is a denial: the gate opens
only where a policy grants.

## One admission for every plane

`authorize::plane::admit` is the admission every plane Xmip serves its own
parts asks after its handshake and before it reads a call: from who the
connection proved and its standing, ranked least first, against the plane's
`Rule`s — the least standing that may ask an action and an operation, `*`
the action's every other. Nothing proved asks nothing, an operation no rule
names is refused. The Storage wire and a node's operate listener ask it
(ADR-0009, amendment 2026-10-29).

## One subject, one evidence walk

`authorize::subject::Subject` is whom a rule is about in every technology —
anyone, a Party, or a recorded value under one mechanism or any — matched
one way and said one way in a denial: `anyone`, `Party <id>`, `'<value>'`,
`<mechanism>='<value>'`. `acl`, `artifact` and `contract` name it as it is;
`role` extends it with a claim and an organizational unit (`Assignee`). A
policy that reads evidence reads it through `authorize::record::evidence`,
or an engine the record written there: one entry per value, never split and
none left out, so `abac`, `policy`, `rbac`, `role`, `cedar` and `opa` all
read every one of a caller's groups. `claim` judges the message identity
only, as its layer says (ADR-0050 section 5); the transport-layer policies
that read evidence read both layers. The gate asks a message-layer policy
where there is a message identity or the attempt names a Contract, so
content bound to a Contract is judged even where the content proved no
identity of its own (`contract` then judges the transport's; ADR-0019,
amendment 2026-11-11).
