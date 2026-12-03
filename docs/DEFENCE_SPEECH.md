# Defence speech: Baqylau UEBA

Speech for the 18-slide deck "UEBA Diploma Defence". Target length: **about 12 minutes** at a calm pace
(≈ 130 words per minute). Time marks show where you should be by the end of each slide.

The text is split into three parts (about 5, 4 and 3 minutes), so each author can present one part.
Who presents which part is your decision; the split below only follows the structure of the deck.

- **Part 1 — problem and design** (slides 1–7)
- **Part 2 — detection logic and implementation** (slides 8–12)
- **Part 3 — results and conclusions** (slides 13–18)

Text in [square brackets] is a stage direction, not to be read aloud.

---

## Part 1 — Problem and design

### Slide 1. Title · 0:30

Good afternoon, dear members of the commission. Our diploma project is "Development of a UEBA System Based on
Machine Learning Methods for Detecting Anomalies in User Behaviour and Identifying Insider Threats".

We built Baqylau UEBA — a system that learns how each user normally works, notices when that behaviour changes,
explains why, and restricts access automatically when the risk becomes high.

### Slide 2. Relevance · 1:30

Insider incidents are among the most expensive security problems. According to the Ponemon Institute, in 2023
they cost an organisation 16.2 million US dollars a year on average, and containing one incident took 86 days.
Most data breaches involve the human element, very often stolen credentials.

The core difficulty is this: an employee who copies documents before leaving, or an attacker who has guessed a
password, uses normal functions of the system. Every single action is allowed by the access policy, so
signatures and access rules see nothing wrong. The only thing that gives them away is behaviour — and analysing
behaviour is exactly what UEBA systems do.

### Slide 3. Purpose and tasks · 2:20

The purpose of the project was to develop an ML-based UEBA system that detects anomalous behaviour, identifies
insider threats and account compromise, explains every alert and restricts access when the risk is high.

To achieve it we solved seven tasks: an architecture with a message bus and a single event schema; a personal
behaviour profile; an ensemble of models trained on normal behaviour; explainable indicators mapped to MITRE
ATT&CK; a risk model with adaptive access; a working MVP; and an evaluation on simulated attacks and on the
independent CERT dataset. The rest of the talk follows these tasks in order.

### Slide 4. Intruder model · 3:05

We considered five scenarios. An external attacker can compromise an account — signing in at night from a new
device or country — or guess passwords across many accounts, which is password spraying. Inside the
organisation, a user can try to escalate privileges, download a large volume of confidential documents in one
session, or do the same slowly — small portions over many sessions, each of which stays below any per-session
threshold. This last scenario is the hardest one, and we will return to it in the results.

### Slide 5. Architecture · 3:55

The architecture separates event ingestion from detection. Event sources — the audit log of our university portal
and Windows Security events — send events to the ingest API. The API only puts them on Apache Kafka, keyed by
user, so a spike of events or a failure further down never blocks the source.

The detection service reads from Kafka, stores results in SQLite as the operational store, and a background
indexer copies events to OpenSearch for search and investigations. The SOC analyst works in the console, and
before every sensitive action the portal asks the system for an access decision: allow, restrict or deny.

### Slide 6. Detection pipeline · 4:35

Each event passes eight steps. It is queued, normalised to the Elastic Common Schema, and deduplicated by a SHA-256
fingerprint. Then we compute session features against the user's profile, score the session with the ML ensemble,
check 24 explainable indicators, update the subject's risk and, if needed, respond — open an incident and restrict
or deny access. The whole path takes one to three seconds.

[Hand over to the next speaker, or continue.]

### Slide 7. Behaviour profile · 5:20

The key design decision is how we describe a session. Instead of raw counts we use deviations from the user's own
norm: a z-score, the value minus the user's mean, divided by the user's spread. Downloading fifty documents is
normal for a registrar and abnormal for a lecturer; after normalisation both are measured in the same units, so
one shared model serves everyone.

We use 19 features in five groups: rarity of the context — hour, weekday, device, network, location; volume of
activity; scope of data accessed; privileged actions and failures; and tempo. A new employee with fewer than five
sessions is compared with the profile of their department.

---

## Part 2 — Detection logic and implementation

### Slide 8. ML ensemble · 6:15

For anomaly detection we combine three classical models. Isolation Forest, with weight 0.5, is precise and rarely
raises false alarms. Local Outlier Factor and One-Class SVM, with weight 0.25 each, catch sessions that are far from
any group of normal ones.

Important: the models are trained only on normal behaviour. They never saw an attack, so this is anomaly detection,
not classification, and it can react to scenarios nobody anticipated. Sessions with high alerts or incidents are
excluded from training, so an intruder cannot poison the profile. Each model's score is calibrated, and an ML alert
is raised above 0.7.

### Slide 9. Explainability · 7:00

A score alone does not help the analyst, so the system has 24 explainable indicators: sign-in context, credential
attacks, data collection and exfiltration, discovery, privileges and accounts, plus the ML anomaly itself. Each
alert shows the observed value, the user's norm, the deviation and the ATT&CK technique.

Here is a real alert from our testbed: over seven days, in 18 sessions, a user made 54 accesses to confidential
resources, while their usual number is two and their maximum ever was five. None of those sessions crossed a
session threshold — only the weekly total was anomalous. In addition, 15 of the rules are exported in the open
Sigma format, so an organisation can use them in its own SIEM.

### Slide 10. Risk and adaptive access · 7:45

Alerts are combined into one risk score per subject, from 0 to 100. Each alert adds points, and the points halve every
24 hours, so a single weak signal fades, while several independent signals push the risk up quickly.

The scale has four levels. Up to 30 — low, monitoring only. From 31 — medium, an alert for the analyst. From 61 —
high: an incident is opened and the portal restricts the user, for example blocks downloads. From 81 — critical: an
investigation case is opened and access is denied. This happens automatically, without waiting for an administrator.

### Slide 11. MVP · 8:20

All of this is implemented as a working MVP. UniPortal is the university portal that generates events — 24 staff
in six roles, 200 students and 52 documents. Baqylau UEBA is the detection service on FastAPI, Kafka, SQLite,
OpenSearch and scikit-learn. The SOC console shows alerts, incidents and investigation cases and contains an attack
simulator. The whole stand starts with one command through Docker Compose and is covered by 77 automated tests.

On the screen is a simulated account compromise: risk 95, critical, with its ATT&CK techniques and every alert
explained.

[If a live demo or the demo video is planned, show it here.]

### Slide 12. Model choice · 9:00

We compared five models on the same data: 28 days of normal behaviour for training and the next 14 days, with 90
attack sessions, for testing. Because attacks are rare, our main metric is PR-AUC. The ensemble has the best PR-AUC,
0.994, and the best F1, 0.936. Isolation Forest alone is very precise but found only 7 % of slow-exfiltration
sessions; the ensemble found 87 %. An autoencoder was also tested and did not justify its extra complexity.

[Hand over to the next speaker, or continue.]

---

## Part 3 — Results and conclusions

### Slide 13. Results on simulated attacks · 9:45

When indicators and ML work together, the result is: 88 of 90 attack sessions reached high risk, and all 90 reached
at least medium. Only one of 738 normal sessions reached high risk — a false-positive rate of 0.14 %. For the slow
scenario, the seven-day indicator caught 10 of 12 campaigns, in the median by the second day of five.

We should be honest: this data comes from our own generator, so these numbers show that the system works as
designed, not how it will perform in a real organisation. That is why we also tested it on independent data.

### Slide 14. CERT r4.2 · 10:35

The CERT Insider Threat dataset from Carnegie Mellon University was created without any knowledge of our system.
We used half a million events and did not tune a single threshold for it. The system detected 26 of 70 insiders,
with a precision of 76 %, while 8 of 200 regular employees, 4 %, were falsely raised to high risk.

The recall of 37 % has a clear reason. In the first scenario — night sign-ins, a USB drive and an upload to
WikiLeaks — we found 25 of 30 insiders. The second and third scenarios happen mainly in web browsing and e-mail,
which we did not connect, so the system simply could not see them. Connecting those sources is our first next step.

### Slide 15. Reliability and performance · 11:10

We also checked reliability. When OpenSearch was stopped, ingestion continued and the backlog was indexed after
restart. When Kafka was stopped, the source received an error, kept the event and retried. In total no event was
lost and none was duplicated. A single process handles about 1,050 events per second with full detection — far
more than a university portal produces.

### Slide 16. Scientific novelty · 11:40

The novelty of the work is the combination of three solutions in one open system: features normalised to the
personal profile, which let one model serve very different users; a hybrid risk score that sums ML and explainable
indicators with time decay; and cumulative daily and seven-day indicators that catch exfiltration split into many
small sessions.

### Slide 17. Conclusions · 12:10

All seven tasks have been completed within the scope of an MVP. The system works end to end, detects attacks on
simulated data with almost no false alarms, finds a third of the insiders in an independent dataset and survives
infrastructure failures without losing events.

Its limits are also clear: it needs web and e-mail logs, analyst feedback and a pilot on real university data.
These are the directions for further work.

### Slide 18. Thank you · 12:20

Thank you for your attention. We are ready to answer your questions.

---

## Notes for rehearsal

- Rehearse with a timer. If you run over 12 minutes, shorten slides 4, 12 and 15 to one sentence each.
- Say numbers slowly and point at them on the slide: 88 of 90, 1 of 738, 10 of 12, 26 of 70.
- Name the CERT limitation yourself (slide 14) before the commission asks.
- If the regulation is 10 minutes, skip slide 12 and merge slides 7 and 8 into one minute.
