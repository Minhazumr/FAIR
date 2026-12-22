
# FAIR — How the System Works

A Practical Explanation with a Real-World Example

FAIR — Fairness Automated Integrity Register

Make commitments measurable. Make outcomes verifiable. Make trust reusable.

---

## 1. What FAIR Does

FAIR is a commitment and accountability system.

Its purpose is to help people establish trust when interacting with others, especially when they do not know each other.

Today, many everyday interactions depend on informal promises:

- A buyer promises to meet a seller.
- A seller promises to deliver a product.
- A freelancer promises to complete a task.
- An organization promises to deliver a service.
- A government office promises to process an application.

But what happens when someone does not keep their promise?

Usually, the other person has little recourse. They may lose time, money, or an opportunity. The incident might never be recorded in a way that can help establish future trust.

FAIR introduces a structured process:

1. A commitment is created.
2. Participants agree on its conditions.
3. The system records the commitment.
4. Participants provide the required verification.
5. FAIR determines whether the commitment was fulfilled according to the agreed rules.
6. The outcome updates the relevant behavioral records.
7. The resulting trust information can be reused where authorized.

The central principle is simple:

People should establish trust through verifiable actions, not merely through claims about themselves.

---

## 2. The Main Components

FAIR is designed around four APIs. Each has a different responsibility.

### 2.1 FAIR Resolver API — The Rule Engine

The Resolver manages commitments and applies their agreed rules.

It handles:

- Creating commitments.
- Defining responsibilities and deadlines.
- Locking Fairness Points when required.
- Receiving verification results.
- Determining whether conditions were fulfilled.
- Resolving successful and unsuccessful commitments.
- Applying the corresponding point and reputation changes.

Think of Resolver as the component that determines what should happen when a commitment reaches its conclusion.

### 2.2 FAIR Recorder API — The Event Record

The Recorder maintains a tamper-evident history of important events.

For example:

- Commitment created.
- Participants accepted.
- Points locked.
- Verification submitted.
- Commitment completed.
- Dispute initiated.
- Resolution applied.
- Reputation updated.

The Recorder makes it possible to reconstruct what happened and verify the integrity of the recorded history.

It does not automatically prove that every submitted claim is true. Evidence quality and verification rules still matter.

### 2.3 FAIR Router API — The Interoperability Layer

The Router allows other applications and platforms to interact with FAIR.

For example, an integrated marketplace could ask:

- Does this user have a verified history of completing commitments?
- Can the user provide a portable trust credential?
- What is the user's relevant reliability history?
- Can a particular event or record be verified?

The Router is what could eventually make trust information reusable across different platforms.

### 2.4 FAIR Engine API — The Dynamic Fairness Engine

The Engine supports configurable fairness rules.

Different environments have different risks. A textbook exchange is not the same as a construction project or a government procurement contract.

The Engine could support:

- Risk-adjusted commitment requirements.
- Configurable Fairness Weight.
- Project-specific rules.
- Context-sensitive fairness parameters.
- Future economic or purchasing-power adjustments, if adopted.

These are future capabilities, not all requirements of the initial MVP.

---

## 3. Understanding Fairness Points

Fairness Points are an important part of FAIR's commitment mechanism.

They are not money.

They are not transferred to the other participant, and they are not intended to function as a financial deposit.

Instead, they represent a participant's commitment weight within the system.

Imagine two people making an agreement. Both place some of their Fairness Points into a temporary locked state.

This creates an incentive to respect the agreement.

What happens to the points?

| Outcome | Point treatment |
|---|---|
| Commitment successfully completed | Locked points are returned |
| Verified violation under agreed rules | Applicable points may be reduced |
| Dispute or insufficient evidence | Points may remain temporarily frozen or follow the agreed dispute process |
| Resolution reversed after appeal | A correction or reversal is recorded |

The exact amounts and consequences depend on the commitment rules.

Why lock points?

Without a meaningful consequence, a commitment can become just another promise.

Locking points creates a form of accountability without requiring participants to exchange money.

A participant who repeatedly fails to honor commitments may gradually face greater friction when making future commitments.

However, FAIR must avoid becoming a pay-to-win reputation system. Fairness Points should not be purchasable to erase poor behavior or manufacture reliability.

---

## 4. A Complete Example: Two Students Exchange a Textbook

Let's understand FAIR through its initial proposed application: second-hand textbook exchanges between students.

The situation

A student named Rahim wants to sell a used university textbook.

Another student, Karim, wants to buy it.

They do not know each other. They find each other through the FAIR-powered application.

Rahim — Seller

- Has a used textbook.
- Wants to sell it for ৳500.
- Agrees to meet at a university library entrance.

Karim — Buyer

- Wants the textbook.
- Agrees to pay ৳500.
- Agrees to meet at the same location.

Their commitment

- Item: One used textbook.
- Price: ৳500.
- Location: University library entrance.
- Meeting time: 3:00 PM.
- Verification: FAIR-supported QR confirmation.
- Fairness Weight: An agreed amount of Fairness Points.

The important difference is that they are no longer relying only on a chat conversation.

They have created a structured commitment with identifiable conditions.

Step 1 — Create the commitment

Karim selects the book and sends a purchase request.

Rahim accepts.

The application sends the commitment details to FAIR Resolver.

The Resolver creates a commitment record containing:

- Commitment ID.
- Participant identifiers.
- Agreed responsibilities.
- Meeting location.
- Meeting time.
- Verification method.
- Applicable Fairness Weight.
- Resolution rules.

The Recorder logs the creation event.

Result: A formal commitment now exists in FAIR.

Step 2 — Lock Fairness Points

Suppose both participants agree to lock 50 Fairness Points each.

The Resolver checks whether they have enough eligible points.

If they do, the system temporarily locks the points.

Before commitment

| Participant | Available points |
|---|---|
| Rahim | 100 |
| Karim | 100 |

After locking 50 points

| Participant | Available points | Locked points |
|---|---|---|
| Rahim | 50 | 50 |
| Karim | 50 | 50 |

Neither participant has paid the other.

The points remain associated with their respective accounts, but they cannot use the locked portion until the commitment is resolved.

The Recorder logs both locking events.

Result: Both participants now have something at stake in honoring the agreement.

The 50-point example is illustrative, not a finalized FAIR rule.

Step 3 — The participants arrive

At 3:00 PM, Karim reaches the agreed location.

Rahim arrives shortly afterward.

They inspect the book and complete the exchange.

FAIR needs a way to establish that the agreed interaction actually happened.

For the initial application, QR verification is a practical option.

The application can generate a one-time QR code associated with the commitment. Both participants confirm the exchange through the supported verification flow.

The verification event is submitted to Resolver and recorded by Recorder.

Result: FAIR receives the required completion evidence.

Step 4 — Resolver evaluates the commitment

The Resolver checks the agreed conditions.

For example:

- Was the commitment accepted by both participants?
- Was the required verification submitted?
- Did the verification satisfy the agreed rules?
- Was there an unresolved dispute?
- Were the required completion conditions met?

If the conditions are satisfied, Resolver marks the commitment as successfully completed.

It then releases the locked points.

Step 5 — Update the behavioral record

The Recorder stores the completion and resolution events.

Resolver triggers the appropriate reputation updates.

Successful commitment

| Participant | Locked points | Returned points |
|---|---|---|
| Rahim | 50 | 50 |
| Karim | 50 | 50 |

Behavioral outcome

- Rahim: Verified successful commitment.
- Karim: Verified successful commitment.
- Both: Their relevant reliability histories are updated.

The system does not simply award reputation because someone says they behaved well.

The reputation update follows a recorded, rule-based outcome.

Result: Both participants have completed a verifiable interaction that can contribute to their future trust history.

---

## 5. What Happens When Someone Does Not Show Up?

Now consider a different scenario.

Karim arrives at the agreed location, but Rahim never appears.

Karim has lost time and the opportunity to purchase the book elsewhere.

Without FAIR, this may end as an argument in a messaging application.

With FAIR, the situation enters a structured resolution process.

Step 1 — A participant reports a failure

Karim selects the option to report a no-show.

The application sends a dispute request to Resolver.

The request references the original commitment ID.

FAIR does not immediately assume that Rahim is guilty.

A report is an allegation, not a final outcome.

Step 2 — Collect the required evidence

The system evaluates the verification requirements agreed upon when the commitment was created.

Depending on the configured protocol, relevant evidence could include:

- QR verification attempts.
- Time-stamped application events.
- Participant confirmations.
- A limited, user-initiated location check, if the commitment uses location verification.
- Other approved evidence associated with that commitment.

FAIR should not require continuous background location tracking for ordinary textbook exchanges.

Location verification, where used, should be limited, transparent, and proportionate.

Step 3 — Resolver applies the rules

The Resolver evaluates the evidence against the agreed rules.

Possible outcomes include:

A. Verified no-show

Evidence supports the conclusion that one participant failed to meet the commitment.

The Resolver applies the pre-agreed consequence.

B. Mutual confusion

Evidence suggests that both participants may have gone to different locations or misunderstood the meeting arrangement.

The system may apply a different, less severe outcome if the commitment rules allow it.

C. Insufficient evidence

The available evidence cannot establish what happened.

The system should avoid treating an unproven allegation as a confirmed violation.

The points may remain frozen temporarily or be handled through an appropriate dispute process.

Step 4 — Record the resolution

Suppose the evidence establishes that Rahim failed to attend without a valid explanation.

The Resolver applies the relevant consequence to Rahim.

For example:

- The applicable portion of his locked Fairness Points is reduced.
- Karim's eligible locked points are returned.
- Rahim's behavioral history records the verified violation.
- Karim's history records the resolution of the commitment.

The Recorder stores the evidence references, decision, and point changes.

If Rahim later appeals successfully, FAIR records a correction or reversal event rather than silently rewriting the original history.

Result: The system creates an accountable record of the outcome instead of leaving the incident as an unstructured argument.

---

## 6. How FAIR Builds Behavioral Reputation

One successful transaction should not make someone completely trustworthy.

Likewise, one disputed transaction should not automatically destroy someone's reputation.

FAIR should build a contextual behavioral profile from verified interactions over time.

Consider two students.

Student A

- 2 successful commitments.
- 0 verified violations.
- Very limited interaction history.

Student B

- 120 successful commitments.
- 2 verified violations.
- Consistent activity over a long period.

Both have positive histories, but the amount of available evidence is different.

FAIR should account for:

- Successful commitment rate.
- Number of verified interactions.
- Consistency over time.
- Punctuality, where relevant.
- Severity of verified violations.
- Recency of behavior.
- Quality of verification.
- Confidence in the available evidence.

A new participant should not be treated as dishonest simply because they have no history.

They should be treated as having limited evidence.

This distinction is essential.

Fairness Points and reputation are related, but not identical

Fairness Points are used by the commitment mechanism.

Reputation represents the participant's behavioral history.

A participant should not be able to purchase a better reputation by buying points.

FAIR should also avoid reducing a person's entire history to one universal number. Different applications may need different trust dimensions.

For example, punctuality in a marketplace may be relevant to a delivery platform, while successful completion of administrative milestones may be more relevant to a government project.

---

## 7. How FAIR Works Across Different Applications

The long-term ambition is to make FAIR's trust mechanism reusable across multiple platforms.

Consider an online marketplace such as Daraz.

Daraz already has its own:

- User accounts.
- Orders.
- Delivery records.
- Payment systems.
- Refund policies.
- Customer support.
- Internal fraud detection.

FAIR should not replace those systems.

Instead, an integrated platform could submit authenticated and appropriately verified commitment events to FAIR.

Example: Marketplace integration

A buyer places an order.

The marketplace sends a relevant, verified event to FAIR.

FAIR records the event and updates the appropriate behavioral history.

Later, another participating application could request an authorized trust signal through FAIR Router.

The second application does not need access to the buyer's entire marketplace history.

It may only need a relevant trust credential or summary.

Why would a platform use FAIR?

Because FAIR could provide a shared standard for:

1. Recording structured commitments.
2. Representing verified outcomes consistently.
3. Maintaining portable behavioral trust information.
4. Verifying the integrity of historical records.
5. Integrating trust signals across participating platforms.

The value is not merely storing another copy of a platform's database.

It is creating a reusable trust and accountability layer.

However, platforms must choose to integrate FAIR, submit reliable evidence, and recognize its outputs. FAIR cannot independently know what happens inside an application that does not participate.

---

## 8. How the Same Mechanism Could Work in Government

The textbook example demonstrates individual accountability.

The same underlying principle could eventually support organizational and public-sector accountability.

Consider a citizen applying for a government certificate.

The application process could define:

- Application ID.
- Responsible department or role.
- Required documents.
- Processing milestones.
- Expected completion period.
- Verification requirements.
- Authorized evidence.

FAIR could record when each milestone is accepted, processed, delayed, or completed.

If the application repeatedly misses its stated milestones, the system can help reveal patterns.

An authorized auditor could examine:

- How often deadlines are missed.
- Which milestones experience repeated delays.
- Whether particular offices have persistent bottlenecks.
- Whether recorded completion evidence supports the reported outcome.

This does not automatically prove bribery or corruption.

A delay may have many causes.

But reliable records can make administrative performance more transparent and make it harder to hide repeated failures behind informal explanations.

The same architecture could eventually support procurement milestones, inspections, infrastructure projects, and organizational commitments.

---

## 9. How FAIR Protects the Integrity of Its Records

FAIR's Recorder is intended to maintain a tamper-evident history.

A proposed approach uses cryptographic hashing and Merkle trees.

In simplified terms:

1. FAIR records important events.
2. Events are cryptographically hashed.
3. Multiple event hashes can be grouped into a Merkle tree.
4. The resulting root can be independently timestamped.
5. A verification proof can demonstrate that an event belongs to a recorded batch.

OpenTimestamps could be used as an external timestamping mechanism, potentially anchoring Merkle roots to Bitcoin.

This does not mean that personal records or full transactions are stored on a public blockchain.

It also does not prove that the original event was truthful.

It helps demonstrate that a particular record existed in a particular form by a particular time and that later alteration can be detected.

If a resolution changes after an appeal, FAIR should append a correction event rather than silently erase the earlier decision.

---

## 10. The Complete FAIR Workflow at a Glance

The following diagram summarizes the lifecycle of a commitment.

```mermaid
flowchart TD
    A[Participants agree on a commitment] --> B[Create commitment through Resolver]
    B --> C[Record commitment in Recorder]
    C --> D[Lock agreed Fairness Points]
    D --> E[Participants perform their responsibilities]
    E --> F[Submit required verification]
    F --> G{Do the agreed conditions pass?}
    G -->|Yes| H[Resolve as successful]
    G -->|No or disputed| I[Evaluate evidence and dispute rules]
    I --> J{Outcome established?}
    J -->|Yes| K[Apply appropriate resolution]
    J -->|No| L[Freeze or follow unresolved-dispute process]
    H --> M[Return eligible locked points]
    K --> N[Apply applicable point consequences]
    L --> O[Await further evidence or review]
    M --> P[Update behavioral record]
    N --> P
    O --> P
    P --> Q[Record final events and reputation changes]
    Q --> R[Make authorized trust information reusable]
```

---

## 11. What Makes FAIR Different?

FAIR is not designed to replace every application that already manages transactions, identity, payments, or disputes.

Its intended role is to provide a common accountability layer.

| Existing systems | FAIR's intended contribution |
|---|---|
| Social networks help people discover each other | Structured commitments between participants |
| Marketplaces manage orders and payments | Reusable commitment and behavioral records |
| Rating systems collect opinions | Evidence-based behavioral history |
| Credit bureaus measure financial creditworthiness | A complementary measure of commitment reliability |
| Internal platform logs record activity | A potentially interoperable, tamper-evident event standard |
| Government dashboards report performance | Structured, verifiable accountability records |

The distinction is important: FAIR is not a replacement for financial credit scoring, law enforcement, courts, or platform-specific dispute systems.

It is an additional trust and accountability infrastructure.

---

## 12. The Design Principles That Must Remain Intact

For FAIR to become useful and trustworthy, its implementation must respect several principles.

1. Evidence before punishment

An accusation must not automatically become a verified violation.

2. Privacy by design

Collect only the information needed for a commitment and its verification.

Avoid continuous surveillance and unnecessary personal-data collection.

3. No pay-to-win reputation

Money must not buy a better behavioral record.

4. New users deserve a fair opportunity

A lack of history is not proof of unreliability.

5. Context matters

A person's reliability should be evaluated against the type of commitment and the quality of evidence.

6. Records must be correctable

Appeals, reversals, and corrections must be represented transparently.

7. Participants must understand the rules

The consequences of a commitment should be visible before participants accept it.

8. Independent governance matters

FAIR must not become an unaccountable authority that can arbitrarily label people as trustworthy or untrustworthy.

---

## 13. What Should Be Built First?

FAIR's long-term vision is broad, but its first implementation should be focused.

The initial MVP should concentrate on:

1. Resolver API: Create commitments, lock points, verify completion, and resolve outcomes.
2. Recorder API: Maintain an auditable, tamper-evident event history.
3. Student-facing application: Allow students to list, discover, and exchange second-hand textbooks.
4. QR verification: Establish a practical way to confirm successful exchanges.
5. Basic behavioral records: Track verified commitment outcomes.
6. Controlled pilot: Test whether FAIR measurably reduces no-shows and improves trust between students.

Router and Engine capabilities can mature as the core system proves itself.

The first version does not need cryptocurrency, a universal identity system, Bluetooth verification, or global platform integrations.

Those should not distract from validating the central mechanism.

---

## 14. The Bigger Picture

Imagine a future where a person's reliability does not have to start from zero every time they join a new platform.

Imagine an organization being able to demonstrate that it consistently fulfills its commitments.

Imagine a government department having a verifiable record of its service obligations and actual performance.

Imagine trust becoming less dependent on wealth, influence, personal connections, or unverified claims.

That is the broader ambition behind FAIR.

It begins with something ordinary: two students exchanging a textbook.

But the underlying mechanism is much bigger.

FAIR turns commitments into structured records, outcomes into verifiable events, and repeated behavior into reusable trust.

System in execution today. Protocol by design. Infrastructure in ambition.
