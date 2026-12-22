# FAIR — Fairness Automated Integrity Register

## Comprehensive Project Documentation — Master Reference

- **Document Type:** Project Whitepaper & Master Blueprint
- **Project Origin:** Bangladesh
- **Founder:** Minhaz Uddin Majumder
- **Project Stage:** Working system — Phase-1 core (Resolver, Recorder,
  Engine, Router) built and test-verified; simulation harness validated;
  Android client not yet built.
- **Positioning:** System today · Protocol by design · Infrastructure ambition

> **Status note:** Scoring parameters, party-held keys (H-02), the
> proximity trust root (H-03), terminal resolution (H-11), and the
> Bluetooth proximity field (D-1) are open core questions. Where this
> document describes them, it describes the design space, not a final
> decision. See `docs/threat-model.md` for the current register.

---

## 1. Executive Overview

FAIR (Fairness Automated Integrity Register) is a system designed to make commitments between people and organizations more reliable through automated enforcement, objective outcome recording, and behavior-based reputation.

> **[Updated 2026-12-10]** "Automated enforcement" is narrowed by the
> FAIR's settled governance: FAIR records outcomes and the Engine
> flags suspicious patterns automatically, but contested judgment is
> arbitrated through an evidence-based, auditable process. There is no silent,
> unappealable automated punishment.

It addresses a fundamental problem in human coordination: people frequently make commitments without facing meaningful consequences for repeatedly breaking them.

Examples include:

- Buyers and sellers agreeing to meet but never showing up.
- People abandoning agreements after wasting another person's time.
- Service providers failing to fulfill commitments.
- Organizations repeatedly missing declared deadlines.
- Public officials delaying services without transparent accountability.
- Institutions recording activities without independently verifiable evidence of completion.

Most existing platforms can record interactions, provide reviews, or process transactions. However, they generally do not provide a reusable mechanism for enforcing commitments and building independently verifiable behavioral histories across different environments.

FAIR aims to fill that gap.

Its fundamental principle is:

People should establish trust through demonstrated behavior, not merely through promises, financial status, popularity, or personal connections.

FAIR is designed to become a general-purpose trust and accountability layer that applications, businesses, institutions, and eventually governments can integrate through APIs.

It begins with a relatively simple application: second-hand textbook exchanges.

> **[Updated 2026-12-10]** See the roadmap / §4 amendment: the first integration
> client is a services marketplace; textbook exchange is the Phase-1 pilot vertical.

However, the underlying architecture is designed for much broader applications.

## 2. Vision and Philosophy

### 2.1 The problem: The invisible cost of broken commitments

Every failed commitment creates costs.

These costs can include:

- Lost time.
- Transportation expenses.
- Lost business opportunities.
- Administrative delays.
- Repeated verification.
- Reduced willingness to cooperate with strangers.
- Dependence on personal connections or informal payments.

In low-trust environments, people compensate for unreliable systems by demanding advance payments, relying on personal references, using intermediaries, or avoiding unfamiliar people entirely.

This creates barriers for people who have limited money, social connections, or institutional influence.

FAIR aims to make reliability measurable without requiring users to know each other beforehand.

### 2.2 The central question

Traditional systems often ask:

"Who is this person?"

FAIR asks:

"How reliably does this person honor their commitments?"

These are different questions.

Identity establishes who someone claims to be. Behavioral history provides evidence of how they have acted in previous interactions.

Neither should automatically substitute for the other.

### 2.3 Foundational principles

1. Outcome over opinion: Reputation should primarily reflect verifiable outcomes rather than subjective reviews.
2. Proportionality: Consequences should correspond to the seriousness and context of a failed commitment.
3. Transparency: Participants should understand the rules before committing.
4. Neutrality: FAIR should not favor a participant because of wealth, popularity, or institutional power.
5. Privacy: Collect only information necessary for the intended verification.
6. Portability: Users should eventually be able to reuse verified trust information across compatible platforms.
7. Accountability: Historical outcomes should be difficult to manipulate or secretly rewrite.
8. Accessibility: Basic participation should not require wealth or access to sophisticated technology.

## 3. What FAIR Is

FAIR has three distinct architectural identities.

System

FAIR initially operates as a functional application with commitment management, verification, resolution, and recordkeeping.

Protocol

Its rules, data structures, interfaces, and verification mechanisms are designed to become standardized and reusable by independent applications.

Infrastructure

Its long-term ambition is to provide a shared trust and accountability layer that other organizations can build upon.

Canonical positioning:

FAIR is a commitment-enforcement and behavioral accountability system designed as a reusable fairness protocol, with the ambition of becoming global trust infrastructure.

### 3.1 What FAIR is not

FAIR is not:

- A conventional marketplace.
- A social network.
- A payment processor.
- A bank or credit institution.
- A criminal justice system.
- A surveillance platform.
- A universal moral judgment engine.
- A system that guarantees someone will never break a promise.

It provides evidence-based trust signals and predefined commitment mechanisms, not absolute guarantees about human behavior.

## 4. The Initial Market: Second-Hand Textbook Exchange

> **[Updated 2026-12-10]** Settled ship order : the launch vehicle
> is **a services marketplace + FAIR-core**. Textbook exchange remains the Phase-1 pilot
> vertical — it is one of the three rule-config verticals already seeded in
> the Engine — and §4 stands as the rationale for that vertical.

FAIR begins with second-hand textbook exchanges among students.

The textbook market is an intentionally narrow starting point.

It provides an environment in which:

- Transactions are relatively low-value.
- Buyers and sellers are frequently strangers.
- Participants often arrange physical meetups.
- No-shows and ghosting create unnecessary costs.
- Existing social platforms provide discovery but limited commitment enforcement.

Rather than attempting to build another marketplace with more inventory, FAIR focuses on improving the reliability of interactions.

### 4.1 Why books matter beyond business

The initial application also has social and environmental benefits.

Reducing the cost of education

Students can access second-hand textbooks at lower prices rather than purchasing new copies.

Reducing textbook waste

Books can circulate between successive students instead of becoming unused after one academic year.

Reducing unnecessary paper demand

Increasing the useful lifespan of existing textbooks can reduce demand for newly printed replacement copies over time.

Supporting resource efficiency

If adopted at sufficient scale, more efficient textbook circulation could contribute to lower paper consumption and reduce pressure on resources used in paper production.

These are secondary benefits of the initial book-reselling application, not the complete purpose or potential of FAIR.

FAIR's primary mission extends far beyond books.

### 4.2 Initial product scope

The initial product should concentrate on:

- Student onboarding.
- Book listings and requests.
- Buyer-seller communication.
- Commitment creation.
- Fairness Weight locking.
- Meetup verification.
- Automated resolution.
- Behavioral recordkeeping.

Campus recruitment, rentals, and complicated service marketplaces are not part of the initial grant-funded product scope.

## 5. The FAIR Commitment Mechanism

The commitment mechanism is the foundation of FAIR.

It introduces a measurable weight to agreements so that participants have an incentive to follow through.

### 5.1 Commitment declaration

Participants establish an agreement containing relevant information:

- Parties involved.
- Agreed activity.
- Time window.
- Meeting location or verification context.
- Verification method.
- Required Fairness Weight, if applicable.

The agreement becomes a structured commitment.

### 5.2 Fairness Weight

Participants place points on the commitment scale.

The points represent the seriousness of their commitment.

They are not a payment to the other participant.

They are not transaction money.

They are not a financial deposit held by FAIR.

The conceptual mechanism is:

A participant places weight on the scale to demonstrate commitment and support fair treatment of all parties.

The system applies the same declared rules to both participants.

### 5.3 Successful completion

When the commitment is successfully verified:

- Locked Fairness Points are returned.
- The outcome is recorded.
- Participants receive the applicable reputation credit.
- Their future participation remains unaffected by a penalty.

### 5.4 Failed commitment

When a failure is established under the agreed rules:

- The Resolver evaluates the available verification evidence.
- The applicable penalty is calculated.
- The event is recorded.
- The participant's behavioral history is updated.
- Appropriate future restrictions or additional requirements may apply.

The important distinction is that FAIR does not need to transfer money to enforce its internal commitment mechanism.

It uses non-monetary points and access friction.

> **[Updated 2026-12-10]** §5.3/§5.4 describe intended behaviour. In the
> current build the Resolver records outcomes and state transitions, but
> point deltas are **not yet applied** — the scoring stub returns null
> pending Appendix B parameters 1–4 .

## 6. Dual Point System

FAIR uses two conceptually different point categories.

| Point type | Purpose |
|---|---|
| Activity Points | Engagement, participation, and basic platform activities |
| Fairness Points | Commitment weights and fairness-related mechanisms |

### 6.1 Activity Points

Activity Points support ordinary platform participation.

Potential uses include:

- Basic engagement.
- Platform activities.
- Participation incentives.
- Limited access-related benefits.

They may be earned through activities that do not necessarily prove reliability.

Therefore, they must never directly inflate behavioral reputation.

### 6.2 Fairness Points

Fairness Points are associated with the commitment system.

Their intended characteristics:

- Earned through successful participation.
- Used to support commitment weights.
- Returned after successful completion.
- Subject to predefined deductions when applicable.
- Not directly purchasable in the current legacy-first design.

The intention is to prevent wealthy users from purchasing a better reputation.

### 6.3 New-user protection

New users should not be excluded simply because they have no previous behavioral history.

The blueprint includes:

- An initial participation allowance.
- Probationary protection.
- Frozen rather than immediately deducted points in specified first-dispute situations.
- A successful first commitment as a route to establishing initial trust.

The exact initial allowance and freeze rules still require calibration.

Previous examples included 40 initial Fairness Points and 50-point textbook commitments. These are illustrative design values, not yet validated final parameters.

## 7. Verification and Dynamic Location Anchoring

FAIR needs a way to determine whether participants fulfilled their commitments.

### 7.1 Primary verification: QR

QR verification is the preferred basic mechanism for physical meetups.

A participant can display a QR code and another participant scans it to establish a verification event.

The event can include:

- Participant references.
- Commitment identifier.
- Timestamp.
- Verification result.
- Cryptographic event reference.

### 7.2 Dynamic Anchor Pin

The proposed dynamic location mechanism avoids requiring users to select a map location before a meeting.

The intended flow:

1. The first participant arrives.
2. They select "I Am Here."
3. FAIR captures the available location evidence.
4. Their location establishes the temporary Anchor Pin.
5. The second participant attempts verification against that anchor.
6. The system evaluates whether the second participant is within the permitted radius.

The proposed proximity threshold was 50 metres.

This mechanism is intended to reduce arguments over inaccurate preselected meeting locations.

It still requires testing against GPS inaccuracies, indoor environments, location spoofing, and accessibility limitations.

### 7.3 Permission strategy

FAIR follows a minimum-permission approach.

Normal operation:

- No continuous GPS tracking.
- No persistent location access.
- QR-based verification where possible.
- Time-window and event consistency checks.

Dispute operation:

- Request one-time foreground location permission where appropriate.
- Use location evidence only for the relevant resolution.
- Avoid background tracking.

IP matching was previously proposed as an additional signal, but it should not be treated as reliable physical-presence verification. Shared networks, mobile carrier routing, and VPNs can make IP proximity misleading.

Bluetooth is excluded from the current design.

> **[Updated 2026-12-10 — DIVERGENCE D-1]** The paragraph above is the
> design position. The implementation currently exposes a `ble_challenge`
> field, and the 2026-12-10 contract patch documented it rather than
> removing it. **Owner ruling required:** strike BLE from the code, or
> amend this section. Until ruled, the code and this document disagree.

## 8. Automated Dispute Resolution

FAIR aims to minimize subjective human intervention by applying predefined rules.

The earlier proposed location-based dispute model contained two zones.

| Zone | Proposed condition | Proposed treatment |
|---|---|---|
| Zone A | More than 1 km mismatch | Full penalty for the participant determined to be absent |
| Zone B | Less than 1 km mismatch | Confusion classification and a smaller Safety Tax |

The earlier design also included a 10-minute presence timer for Zone B.

The purpose was to distinguish genuine location confusion from someone making a false no-show claim without attending.

A proposed abuse-detection rule flagged users whose confusion claims exceeded 20%.

However, these rules are not yet a validated fairness algorithm.

Important engineering and policy questions remain:

- What happens when GPS accuracy is poor?
- What if the first participant establishes an incorrect anchor?
- What happens when both participants arrive but QR verification fails?
- How are network outages handled?
- Can users appeal an incorrect automated result?
- How do disability, emergencies, and unsafe meeting conditions affect resolution?

A reliable protocol must provide an exception and correction process. Eliminating all human judgment is not automatically fair.

> **[Updated 2026-12-10]** The Zone A/B machinery exists in the FSM, but
> its inputs are the subject of open decision **H-11** : today the
> presence inputs are caller-asserted, which is exactly the abuse this
> section worries about. The hybrid option derives no-shows from each
> party's own recorded check-ins instead. Appeals/corrections follow the
> settled governance and §11.3: appended, auditable, and arbitrated on evidence.

## 9. Behavioral Reputation System

This is one of FAIR's most important long-term components.

The objective is to create an alternative source of trust information that measures behavior rather than financial capacity.

Traditional credit scoring primarily evaluates financial history and repayment risk.

FAIR aims to measure a different category:

Commitment reliability.

### 9.1 Proposed reputation dimensions

Potential dimensions include:

- Reliability.
- Punctuality.
- Commitment completion.
- Consistency.
- Participation history.
- Verified interaction outcomes.

These dimensions should remain distinguishable instead of being compressed prematurely into a single number.

### 9.2 Reputation scoring

The earlier blueprint proposed:

- Initial score: 50/100.
- Successful commitment: +10.
- Successful streak: +5.
- Annual inactivity decay: 5%.
- Low-volume adjustment: 2%.

These values are preliminary examples, not an approved scoring standard.

The final system needs to account for:

- Number of observations.
- Severity of failures.
- Recency.
- Verification confidence.
- Different commitment categories.
- New-user uncertainty.
- False or malicious reports.

A person with three successful interactions should not necessarily appear as reliable as someone with 300 successful interactions.

### 9.3 Credit-score alternative for behavioral trust

FAIR is not intended to replace financial credit bureaus.

It is intended to complement them by providing behavioral information that financial institutions do not necessarily capture.

Someone may have little financial history but demonstrate excellent commitment reliability.

FAIR could eventually make that history useful to participating platforms.

This is the foundation of its potential as a portable behavioral trust infrastructure.

## 10. Identity Continuity and Account Abuse

A reputation system becomes ineffective if users can repeatedly abandon accounts and start over.

The blueprint therefore includes identity-continuity mechanisms.

### 10.1 Phone and device anchoring

The proposed system associates reputation continuity with:

- Verified phone number.
- Device-related identifiers.

The purpose is to discourage account cycling.

However, device identifiers are not universally stable or accessible across mobile operating systems.

SIM replacement, lost devices, shared phones, and legitimate account transfers must be supported.

These identifiers should be treated as risk signals, not infallible proof of identity.

### 10.2 Social recovery

The proposed recovery mechanism requires verification from two established users with Level 5 or higher status.

Its purpose is to reduce fraudulent account recovery.

This mechanism needs additional safeguards against collusion, coercion, and exclusion of users who have few established contacts.

> **[Updated 2026-12-10 — D-5]** Social recovery is **not implemented**
> and no decision to build it has been taken. It remains a proposal with the
> collusion/coercion problems named above unresolved.

### 10.3 Pattern recognition

FAIR may identify suspicious behavioral patterns, such as:

- Repeated confusion claims.
- Repeated failed commitments.
- Unusual account switching.
- Coordinated abuse.

The system should respond proportionally through additional verification or restrictions rather than automatically assuming misconduct.

> **[Updated 2026-12-10]** Per settled governance : the Engine
> flags patterns; it does not punish. Flagged patterns go to arbitration
> arbitration over the recorded evidence.

## 11. FAIR Recorder and Tamper-Evident Records

The FAIR Recorder is responsible for preserving the history of system events.

Its proposed design is append-only.

Events may include:

- Commitment creation.
- Weight locking.
- Verification.
- Completion.
- Failure.
- Resolution.
- Reputation changes.
- Authorized data-access events.

### 11.1 Merkle trees

The proposed architecture uses Merkle trees to organize event hashes.

A batch of events is converted into a Merkle root.

Individual records can then be verified against that root without exposing every other event in the batch.

### 11.2 OpenTimestamps

FAIR proposes using OpenTimestamps to anchor periodic Merkle roots to Bitcoin.

The intended benefits:

- Independent timestamp evidence.
- Tamper detection.
- No requirement for individual users to pay blockchain gas fees.
- Independent verification.

The system would not need to place personal information or complete event records on a public blockchain.

The blockchain anchor proves that a particular hash existed by a particular time. It does not independently prove that the underlying event was truthful.

This distinction is essential.

> **[Updated 2026-12-10]** Implemented as designed , with one
> caveat: the default anchoring mode is `mock_calendar`. Live/testnet
> modes exist but live anchoring is not yet the default, so the
> pre-anchor rewrite window noted in the 2026-12-09 critique remains open
> until live anchoring is switched on.

### 11.3 Record correction

The design needs a formal distinction between:

- Deleting a record.
- Correcting an inaccurate record.
- Reversing an outcome.
- Adding an appeal result.

The intended approach is to preserve historical integrity while allowing corrections to be appended.

A tamper-evident history should not become an irreversible punishment for someone affected by an incorrect decision.

## 12. The Four FAIR APIs

FAIR is designed as a modular API suite.

Each API performs a different responsibility.

### 12.1 FAIR Resolver API — Rule Engine

Purpose: Apply and query automated commitment rules.

Capabilities:

- Create commitments.
- Lock Fairness Weights.
- Verify completion.
- Trigger resolution.
- Return or reduce points.
- Calculate applicable consequences.

Example:

A campus buy-sell application integrates the Resolver API to establish commitments between buyers and sellers.

The application handles its own listings and payments. FAIR handles the agreed commitment rules and outcomes.

Priority: Phase 1 MVP.

### 12.2 FAIR Recorder API — Event Logging

Purpose: Maintain an auditable history of commitment events.

Capabilities:

- Record commitment events.
- Store verification evidence references.
- Record outcomes.
- Record reputation changes.
- Generate audit proofs.
- Export verifiable records.

Example:

An organization uses the Recorder API to maintain a verifiable history of completed and missed project milestones.

Priority: Phase 1 MVP.

### 12.3 FAIR Router API — Interoperability

Purpose: Allow compatible external platforms to query and exchange authorized trust information.

Capabilities:

- Query a user's FAIR reputation.
- Retrieve a reputation matrix.
- Verify historical interactions.
- Request portable trust proofs.
- Apply project-specific access restrictions.

Example:

A participating job platform requests a user's authorized behavioral reliability credentials.

The platform does not need to recreate the entire FAIR reputation infrastructure.

It can consume the relevant trust signals through an API.

Priority: Phase 3 onward.

> **[Updated 2026-12-10]** A read-side Router already exists in the build
> because the first client needs score reads at launch. Full interoperability
> (portable credentials, cross-platform exchange) remains Phase 3, as
> stated. **"Login with FAIR" is retained as a supporting feature**
> (clarification): a sign-in convenience linked to the
> protocol for client applications — subordinate to it, never the identity
> root. Identity continuity rests on SIM/device anchoring and party keys
> (H-02); Login with FAIR must stay optional so it cannot become a
> centralization bottleneck. Not yet built. Design note (direction:
> as simple as possible, especially for agents):
> `docs/login-with-fair-design.md`.

### 12.4 FAIR Engine API — Dynamic Fairness

Purpose: Provide configurable and adaptive fairness calculations.

Capabilities:

- Recommend Fairness Weight requirements.
- Calibrate commitment risk.
- Configure project-specific rules.
- Calculate location-adjusted parameters.
- Support purchasing-power-parity-based pricing for eligible services.
- Provide configurable fairness policies.

Example:

A platform operating across multiple economic environments uses the Engine to calculate proportionate commitment requirements.

The purpose is to avoid applying identical burdens to users with radically different economic circumstances.

Priority: Phase 2–3 onward.

The Engine must not become an opaque system that arbitrarily determines a person's worth.

Its calculations should be explainable and auditable.

> **[Updated 2026-12-10]** The Engine's rule-config layer is built
> (versioned per-vertical configs, `rule_version` pinning). The adaptive
> calculation layer is not — see the scoring note at §5.

## 13. External Platform Integration: Trust as a Service

FAIR is intended to become useful beyond its own application.

This is the basis of its Trust-as-a-Service business model.

Consider a hypothetical integration with Daraz.

Daraz already maintains its own:

- Customer accounts.
- Seller accounts.
- Orders.
- Delivery records.
- Complaints.
- Internal penalties.

FAIR should not attempt to replace these systems.

Instead, Daraz could submit eligible, verified behavioral events to FAIR under an agreed integration.

For example:

- A verified commitment completed.
- A confirmed failure to fulfill an agreement.
- A documented milestone completed.
- An independently verified attendance event.

FAIR applies the agreed event definitions and maintains the relevant history.

Daraz can subsequently request authorized reputation information.

### 13.1 Why would a platform use FAIR?

A platform could build its own logging system.

The value of FAIR is not simply storing more data.

Its potential value is providing reusable infrastructure:

1. Standardized commitment and event models.
2. Independent reputation continuity.
3. Reusable verification mechanisms.
4. Cross-platform trust portability.
5. Tamper-evident historical evidence.
6. Shared infrastructure instead of maintaining separate systems.
7. A consistent framework for authorized third-party verification.

### 13.2 Important limitation

FAIR cannot create cross-platform trust simply by collecting arbitrary data.

Platforms must:

- Integrate with FAIR.
- Use agreed event definitions.
- Authenticate event submissions.
- Provide evidence or verification signals.
- Obtain appropriate user authorization.
- Respect correction and appeal procedures.

A user should not be assigned a negative reputation merely because a platform submits an unverified accusation.

### 13.3 Platform independence

An external platform should retain control over its own:

- Payment rules.
- Refund policies.
- Delivery systems.
- Account restrictions.
- Business operations.

FAIR provides trust and commitment infrastructure, not automatic control over another company's commercial decisions.

> **[Updated 2026-12-10]** The first real instance of this section is
> **First client**: a services marketplace that consumes FAIR only as an external API
> client (Router reads + Recorder writes). The integration contract is
> `docs/marketplace-integration.md`; the implementation layer is spec-only
> until H-02/H-11 land.

## 14. Multi-Party Commitments

The original architecture also includes group commitments.

Proposed participation: 3–10 people.

Examples:

- Shared project milestones.
- Group responsibilities.
- Coordinated activities.
- Institutional field assignments.

Each participant can have an individual responsibility and an associated outcome.

The Resolver evaluates individual and shared obligations under the declared rules.

The earlier proposal suggested averaging group outcomes, but this needs refinement.

Averaging can unfairly penalize responsible participants for another person's failure.

The preferred direction is to distinguish individual responsibility from shared responsibility.

## 15. Government and Public Accountability Applications

One of FAIR's broader ambitions is reducing everyday, client-level corruption and improving accountability in Bangladesh.

This is not the same as replacing courts, police, or anti-corruption institutions.

FAIR could provide measurable evidence of whether declared service commitments were fulfilled.

### 15.1 Citizen-facing service delivery

Potential applications:

- Land-office appointments.
- Municipal services.
- Public certificate processing.
- Licensing appointments.
- Administrative service requests.

Example:

A citizen submits a service request.

The relevant office provides an expected processing milestone.

FAIR records:

- Commitment reference.
- Responsible office or authorized role.
- Expected completion date.
- Completion evidence.
- Delay or failure outcome.

Repeated unexplained delays can become visible in departmental performance reports.

This could reduce opportunities for discretionary delays that pressure citizens into informal payments.

However, a missed deadline alone does not prove bribery.

FAIR should distinguish documented service failures from allegations of corruption.

### 15.2 Inspections and field verification

Potential applications:

- Construction inspections.
- Environmental inspections.
- Food safety visits.
- NGO field activities.
- Public project monitoring.

FAIR could record evidence that an authorized inspection event occurred.

### 15.3 Internal government operations

FAIR could record:

- Assigned tasks.
- Responsible departments.
- Handoffs.
- Deadlines.
- Completion confirmations.

This could help identify where administrative processes repeatedly fail.

### 15.4 Custom Project IDs

The blueprint proposes project-specific identifiers.

Example:

BD-GOV-TENDER-2026-001

An institution could associate specific records with a project rather than exposing an individual's entire behavioral history.

Authorized auditors would receive access to the relevant project records.

Consent, access controls, and statutory authority must govern disclosure.

### 15.5 Relationship with ProZorro

Ukraine's ProZorro procurement system demonstrates how transparent digital processes can improve public procurement accountability.

FAIR would address a different but potentially complementary problem.

- ProZorro: procurement transparency and competition.
- FAIR: commitment execution, verification, and behavioral accountability.

A possible future integration could support verifiable milestone completion, inspection records, and project execution histories.

This is a proposed application, not an established partnership or proven integration.

## 16. Privacy, Ethics and Governance

FAIR's reputation infrastructure creates significant responsibility.

A behavioral record can influence access to opportunities.

Therefore, privacy and fairness are architectural requirements, not optional additions.

### 16.1 Privacy principles

- No continuous location tracking.
- No unnecessary collection of personal content.
- No reading private messages.
- No public exposure of private records by default.
- Purpose-limited access.
- User authorization where appropriate.
- Secure storage and access logging.
- Clear retention and correction policies.

### 16.2 What FAIR must never become

FAIR must not become:

- A political loyalty score.
- A social-credit punishment system.
- A mechanism for suppressing dissent.
- A tool for profiling personal beliefs.
- A universal ranking of human worth.
- A mandatory surveillance system.

Reputation should describe relevant, verifiable behavior within defined contexts.

It should never become a judgment of someone's overall character or human value.

### 16.3 Automated decisions

Automated rules must be explainable.

Users should be able to:

- Understand the rule applied.
- See the relevant evidence.
- Challenge incorrect outcomes.
- Request correction.
- Receive appropriate human review in exceptional cases.

The original ambition was to avoid human moderators in routine resolution.

That does not mean removing all appeal or independent oversight.

> **[Updated 2026-12-10]** This section is where the settled governance
> lives : routine resolution is rule-bound; challenges are
> evidence-based and auditable; arbitration is a separate layer over FAIR evidence; and mutual
> cancellation  is the parties' own fail-safe, recorded like
> everything else.

## 17. Monetization and Business Model

FAIR follows a legacy-first philosophy.

Its core mechanisms should remain accessible, while organizations that benefit from the infrastructure can pay for additional services.

Potential revenue streams:

### 17.1 API usage

Businesses pay according to their use of FAIR's API services.

Possible pricing dimensions:

- Verified events.
- Commitment resolutions.
- Reputation queries.
- Audit exports.
- Enterprise API volume.

### 17.2 Enterprise SaaS

Organizations pay for:

- Administration dashboards.
- Custom workflows.
- Reporting.
- Integration management.
- Advanced audit tools.
- Service-level agreements.

### 17.3 Government deployments

Potential paid offerings:

- Custom institutional integrations.
- Project-specific audit systems.
- Hosting and support.
- Implementation services.
- Training and maintenance.

### 17.4 Consulting and integration

FAIR could provide specialized implementation services to institutions that want to adopt its protocol.

### 17.5 Free access

The initial ecosystem should have a free entry point.

The core trust mechanism should not become inaccessible simply because a user cannot afford premium features.

### 17.6 Monetization boundaries

The current legacy-first blueprint excludes:

- Selling better reputation.
- Purchasing Fairness Points.
- Charging users to erase negative history.
- Speculative token economics.

Earlier discussions explored cryptocurrency and global token-based expansion. Those ideas should be treated as a separate, unresolved strategic direction rather than part of the current legacy-first blueprint.


## 18. Roadmap

Phase 1 — Foundation and Proof

Initial focus:

- Second-hand textbook exchange.
- Commitment creation.
- Fairness Weight locking.
- QR verification.
- Basic dispute logic.
- Resolver API.
- Recorder API.
- Initial reputation tracking.

Goal:

Demonstrate that structured commitments and proportional consequences improve real-world completion rates.

> **[Updated 2026-12-10]** Phase-1 core is **built**  except
> Fairness Weight locking/point application (scoring stub) and the client
> app. The pilot sequence is now governed by the roadmap.

Phase 2 — Refinement

Potential developments:

- Improved verification.
- More sophisticated reputation dimensions.
- Configurable fairness rules.
- Engine API.
- More advanced audit tools.
- Additional controlled pilots.

Goal:

Prove that the mechanism works consistently beyond the initial textbook use case.

Phase 3 — Interoperability

Potential developments:

- Router API.
- Portable reputation credentials.
- External platform integrations.
- Project-scoped trust verification.
- Enterprise deployments.

Goal:

Make FAIR reusable by organizations outside its original application.

Phase 4 — Infrastructure

Long-term ambitions:

- Wider institutional adoption.
- Cross-platform interoperability.
- International deployments.
- Government and NGO integrations.
- Open protocol governance.
- Sustainable infrastructure funding.

Goal:

Establish FAIR as a reusable trust and accountability layer.

## 19. Initial Grant Strategy

The first grant application should not attempt to sell the entire global vision as an already functioning product.

It should focus on a credible, measurable initial project.

Proposed grant-funded scope:

1. Develop the Resolver API.
2. Develop the Recorder API.
3. Build a basic student-facing reference application.
4. Implement the textbook exchange commitment workflow.
5. Implement QR-based meetup verification.
6. Conduct a controlled campus pilot.
7. Evaluate the effect on no-shows and successful exchanges.

Proposed measurements

- Number of attempted commitments.
- Percentage using Fairness Weights.
- Completion rate.
- No-show rate.
- Dispute frequency.
- Repeat participation.
- User understanding and acceptance.
- False-positive and incorrect-resolution rate.

Targets should be established after collecting baseline data.

The initial project should demonstrate actual behavioral improvement rather than simply reporting registrations or downloads.

> **[Updated 2026-12-10]** Items 1–2 already exist , which changes
> the grant posture from "fund development" to "fund the reference app,
> pilot, and evaluation". Separately: the Bangladesh ICT startup grant
> (gazetted 2026-11-12) had **not opened applications** as of the
## 20. Founder and Project Context

Founder: Minhaz Uddin Majumder
Role: Founder and UI/UX Designer
Origin: Bangladesh

The founder's contribution includes:

- Concept development.
- System architecture.
- Product strategy.
- User experience design.
- Commitment mechanism design.
- API suite planning.
- Privacy and governance philosophy.
- Initial grant documentation.

The project is currently at the pre-prototype stage.

A technical development team or technical co-founder will be needed to implement and validate the architecture.

> **[Updated 2026-12-10 — D-4]** The last two lines are superseded.
> §0.2, which are product-defining.

## 21. Competitive Positioning

FAIR should not claim to replace every existing trust system.

It occupies a different intended role.

| Existing system | Main function | FAIR's proposed distinction |
|---|---|---|
| Marketplaces | Discovery and transactions | Commitment enforcement |
| Review platforms | Subjective feedback | Verified outcome history |
| Credit bureaus | Financial creditworthiness | Behavioral reliability |
| Identity providers | Identity verification | Commitment history |
| Procurement transparency systems | Public procurement transparency | Execution and commitment records |
| Project management tools | Task coordination | Reusable outcome and trust infrastructure |

FAIR's strongest potential differentiation is the combination of commitment rules, reusable verification, outcome records, and cross-platform behavioral trust.

Whether this combination is sufficiently differentiated from existing products and protocols still requires a proper global competitive and patent landscape review.

## 22. Major Technical and Strategic Risks

The project must address these challenges before claiming infrastructure readiness.

1. Reputation accuracy

Incorrect or manipulated events could damage innocent users.

2. Identity continuity

Phone and device identifiers cannot guarantee that one person has only one account.

3. Location reliability

GPS cannot always distinguish intentional absence from technical errors.

4. Platform adoption

Businesses may prefer to keep their behavioral data and reputation systems internal.

5. Network effects

Portable reputation becomes valuable only when enough independent organizations recognize and accept it.

6. Privacy and legal compliance

Behavioral records can create significant data protection obligations.

7. Automated fairness

Rigid mathematical rules can produce unfair outcomes when circumstances differ.

8. Governance

An independent, trustworthy mechanism is necessary to prevent FAIR itself from becoming an instrument of arbitrary power.

9. Sustainability

Open infrastructure still requires funding for security, maintenance, operations, and development.

10. Scope discipline

Building all four APIs, global identity infrastructure, government integrations, and advanced reputation algorithms simultaneously would create unacceptable execution risk.

> **[Updated 2026-12-10]** Risk status: #3 is mitigated by design (IP
> demoted to a non-proof signal, QR-first, dispute-only GPS) but its
> resolution path waits on H-11/H-03. #7 is mitigated structurally —
> Engine flags; arbitration decides. #8's mechanism is evidence-based arbitration
> plus the §16.2 prohibitions. #10 is being enforced by the thin-launch
> ship order . #1, #2, #4, #5, #6, #9 remain fully open.

## 23. The Long-Term Vision

FAIR begins by improving a simple interaction between two students exchanging textbooks.

But the long-term ambition is much larger.

Imagine a world where:

- People can demonstrate reliability without relying exclusively on financial history.
- Platforms can use common trust infrastructure instead of building isolated reputation systems.
- Organizations can verify that commitments were fulfilled.
- Public institutions can measure service-delivery reliability.
- Auditors can independently verify historical records.
- People with limited financial resources can build a meaningful behavioral trust history.

The long-term goal is not to control people.

It is to make accountability more accessible, measurable, and independent of personal power.

## 24. Foundational Statement

FAIR is built around a simple belief:

A promise should have a measurable meaning.

When people make commitments, there should be a fair and transparent mechanism to establish what was agreed, verify what happened, record the outcome, and learn from that history.

The purpose is not to punish people for being human.

It is to reduce the unnecessary costs created when commitments have no structure, no verification, and no reliable memory.

FAIR aims to make trust more accessible to people who cannot rely on money, influence, or personal connections.

---

## Appendix A — Current Architectural Decisions and Open Questions

The following distinctions are important. They prevent proposed features from being mistaken for validated implementation decisions.

| Component | Current position |
|---|---|
| Four-API architecture | Established design direction |
| Resolver + Recorder MVP | Established priority |
| Router + Engine | Future modules |
| Second-hand textbooks | Initial application |
| Fairness Weight | Core mechanism |
| Activity/Fairness Points | Dual-point architecture |
| QR verification | Preferred basic verification |
| Dynamic Anchor Pin | Proposed verification mechanism |
| Bluetooth | Removed from current design |
| Background GPS | Excluded |
| Dispute-only GPS | Proposed |
| IP matching | Optional signal, not proof of presence |
| Merkle trees | Proposed tamper-evidence mechanism |
| OpenTimestamps | Proposed external timestamp anchoring |
| Multi-party commitments | Future capability |
| Custom Project IDs | Proposed institutional feature |
| SIM/device continuity | Proposed anti-abuse mechanism |
| Social recovery | Proposed recovery mechanism |
| Portable reputation | Long-term objective |
| Cryptocurrency purchases | Excluded from current legacy-first blueprint |
| Public government deployment | Future possibility, not established |

> **[Updated 2026-12-10]** Corrections to this table: Merkle trees and
> OpenTimestamps are **implemented**, not merely proposed (OTS live mode
> pending, §11.2 note). Router + Engine are **partially built**, not purely
> future (§12.3/§12.4 notes). Bluetooth: see divergence D-1 — the table
> says removed; the code disagrees. Second-hand textbooks: pilot vertical,
> not the launch application .

## Appendix B — Parameters Requiring Finalization

Before development, FAIR needs definitive specifications for:

1. Initial Fairness Point allocation.
2. Standard commitment weight.
3. Point return and deduction formulas.
4. Reputation scoring and confidence.
5. Location accuracy requirements.
6. Dynamic Anchor Pin expiration.
7. Dispute evidence requirements.
8. Appeal and correction procedures.
9. Device replacement and account recovery.
10. Event submission authentication.
11. Reputation consent and portability.
12. API pricing.
13. Data retention and deletion rules.
14. Protocol governance and independent verification.

These are not minor details. They determine whether FAIR can deliver its central promise of fairness.

> **[Updated 2026-12-10]** Status against this list: #8 is settled in
> principle (§11.3, §16 note) though unimplemented; #10 is
> partially implemented (H-01 API-key auth in the hardening track);
> #1–#4 are the direct cause of the empty scoring stub and are the
> highest-value open decisions after H-11; #5–#7 wait on H-03/H-11;
> #9, #11, #13, #14 are open; #12 is deferred by design (legacy-first,

---

FAIR — Fairness Automated Integrity Register

Make commitments measurable. Make outcomes verifiable. Make trust reusable.

Founder: Minhaz Uddin Majumder
Origin: Bangladesh
Ambition: Global fairness and trust infrastructure.

