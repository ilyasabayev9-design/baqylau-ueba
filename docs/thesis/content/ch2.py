from .blocks import EQ, FIG, H1, H2, H3, LI, OL, P, TABLE

D = "docs/diagrams/en/"

BLOCKS = [
    H1("2 DESIGN OF THE UEBA SYSTEM", key="ch2"),

    H2("2.1 System requirements and MVP scope", key="s2_1"),
    P("The system being developed is a minimum viable product (MVP) of the UEBA class: it builds individual "
      "behaviour profiles of users and detects deviations from them that are typical of account compromise "
      "and insider activity. The requirements follow from the analysis carried out in the first chapter."),
    P("The functional requirements are listed in Table {T:t2_1}."),
    TABLE("t2_1", "Functional requirements",
          ["No.", "Requirement", "How it is met"],
          [["FR-1", "Receiving security events from information systems", "Ingest API with a source key, event bus"],
           ["FR-2", "Mapping events from different sources to a single schema", "Normalisation to the Elastic Common Schema"],
           ["FR-3", "Storing and searching events", "Operational store and search index"],
           ["FR-4", "Building a profile of normal behaviour for every user", "Profile module: working hours, devices, "
            "networks, locations, operation volumes, sign-in frequency"],
           ["FR-5", "Detecting anomalies with machine learning", "Ensemble of Isolation Forest, Local Outlier Factor "
            "and One-Class SVM"],
           ["FR-6", "Explainable indicators of violations", "24 indicators mapped to MITRE ATT&CK techniques"],
           ["FR-7", "Dynamic user risk scoring", "Risk 0–100 with four levels and time decay"],
           ["FR-8", "Alerts, incidents and investigations", "Alert module: correlation by subject, analyst verdicts"],
           ["FR-9", "Response to a detected threat", "Adaptive access restriction, account locking, notifications"],
           ["FR-10", "Analyst workstation", "Web console and REST API"]],
          [1.6, 7.2, 8.2]),
    P("Non-functional requirements:"),
    LI("**Explainability.** Every alert contains the observed value, the typical value from the profile and the "
       "size of the deviation.",
       "**Real-time processing.** Features are recomputed on every event without waiting for the session to end.",
       "**Fault tolerance.** Unavailability of the bus or the search index does not lead to event loss.",
       "**Security of the system itself.** The implementation follows the OWASP Top 10 and OWASP API Security "
       "Top 10 recommendations [@owasp].",
       "**Reproducibility.** The testbed is deployed with one command; the quality evaluation is repeatable."),
    P("MVP scope. The system does not replace SIEM, SOAR or EDR. The testbed has one event source — a "
      "university portal; the bus and the search index run on a single node without clustering. Production "
      "operation, scaling and distributed model training are outside the scope of the work."),

    H2("2.2 System architecture", key="s2_2"),
    P("The architecture is described in the C4 notation [@c4] at three levels: context, containers and "
      "components. The system was given the working name Baqylau UEBA."),
    H3("2.2.1 Context"),
    P("At the context level (Figure {F:f2_1}) the system interacts with the organisation's information system "
      "and with the security operations centre (SOC) analyst. In the demonstration testbed the event source is "
      "the UniPortal university portal, used by lecturers and by staff of the dean's office, accounting, HR "
      "and the registrar's office."),
    P("The portal sends audit events to UEBA and requests an access decision for the user. In the opposite "
      "direction UEBA can send an account lock command. Incident notifications and detection rules in the "
      "Sigma format [@sigma] for the organisation's SIEM go to external systems."),
    FIG("f2_1", D + "01_c4_context.png", "System context (C4 model, level 1)"),
    H3("2.2.2 Containers"),
    P("The portal and UEBA are separate services connected only over HTTP (Figure {F:f2_2}). This separation "
      "reflects the real situation: a behaviour analytics system does not depend on the internals of the "
      "source and receives only its event log."),
    P("Inside UEBA there is a processing service, the analyst web console and four stores with different roles "
      "(Table {T:t2_2})."),
    TABLE("t2_2", "Data stores and their purpose",
          ["Store", "Technology", "Purpose", "Why chosen"],
          [["Event bus", "Apache Kafka", "Buffer between ingestion and processing", "Ingestion does not depend on "
            "processing speed; events are not lost when the service restarts"],
           ["Operational store", "SQLite", "Events, profiles, alerts, incidents, investigations", "The detector "
            "needs transactions and read-after-write of an event"],
           ["Search index", "OpenSearch", "Searching events during investigation", "Designed for large log "
            "volumes and ad hoc queries"],
           ["Model file", "joblib", "Trained model ensemble", "The model is loaded at start-up without "
            "retraining"]],
          [2.9, 2.6, 5.0, 6.5]),
    P("Separating the operational store from the search index is a deliberate decision. OpenSearch makes a "
      "document searchable with a delay of about one second, whereas feature computation needs to see the "
      "event immediately. The event is therefore written to SQLite first and moved to the index by a "
      "background process."),
    P("For running without additional infrastructure there is a standalone mode: the bus is replaced by an "
      "in-process queue and search runs over SQLite. The processing pipeline does not change, because it works "
      "with the bus through a common interface."),
    FIG("f2_2", D + "02_c4_containers.png", "System containers (C4 model, level 2)", landscape=True),
    H3("2.2.3 Components of the UEBA service"),
    P("The processing service is built as a pipeline of independent steps (Figure {F:f2_3}). The bus adapter "
      "passes a batch of events to the pipeline. The pipeline calls the normaliser, feature extraction, the "
      "model ensemble and the indicator checks in turn."),
    P("Indicator hits are turned into alerts. Alerts add risk points; the subject's risk determines whether an "
      "incident is opened and which access mode is reported to the portal. The indexer and the notification "
      "sender run in background threads and do not delay detection."),
    P("This decomposition allows the steps to be changed independently. Connecting a new source affects only "
      "the normaliser; replacing the model affects only the ensemble module."),
    FIG("f2_3", D + "03_c4_components.png", "Components of the UEBA service (C4 model, level 3)"),

    H2("2.3 Data flows and event normalisation", key="s2_3"),
    P("Event processing consists of eight processes and six data stores (Figure {F:f2_4}). The main flow is "
      "ingestion, normalisation, feature extraction, scoring by models and indicators, and risk calculation. "
      "Training of profiles and models forms a feedback loop influenced by analyst verdicts."),
    FIG("f2_4", D + "04_dfd_pipeline.png", "Data flow diagram of security event processing", landscape=True),
    H3("2.3.1 Event sources"),
    P("Three sources are implemented. The main one is the portal audit log: sign-ins, viewing and downloading "
      "documents, working with student records, administrative actions and access denials. The second is "
      "Windows Security events 4624, 4625, 4634 and 4672; it shows that a new source can be connected without "
      "changing the analytics. The third is the logs of the CERT Insider Threat Dataset r4.2 [@cert_dataset], "
      "used for quality evaluation."),
    H3("2.3.2 Normalisation"),
    P("Events from all sources are mapped to the Elastic Common Schema (ECS) version 8.11 [@ecs]. A single "
      "schema is needed so that features and indicators do not depend on the source format. The mapping of "
      "portal log fields to ECS fields is given in Table {T:t2_3}."),
    TABLE("t2_3", "Mapping of portal event fields to ECS fields",
          ["Source field", "ECS field", "Content"],
          [["ts", "@timestamp", "Event time"],
           ["action, outcome", "event.action, event.outcome, event.category, event.type", "Action, its result "
            "and class"],
           ["username, full_name", "user.name, user.full_name", "Account"],
           ["role, department", "user.roles, user.group.name", "Role and department"],
           ["ip", "source.ip, source.geo.*, network.name", "Address, country, city, network"],
           ["device_id, user_agent", "device.id, user_agent.original", "Device and browser"],
           ["session_id", "labels.session_id", "Session identifier"],
           ["resource", "file.*, url.path, http.response.body.bytes, labels.sensitivity", "Resource, its size "
            "and classification"],
           ["target_user", "user.target.name", "Account on which the action was performed"]],
          [4.2, 7.3, 5.5]),
    P("Fields that do not exist in ECS are placed in a custom namespace, as the specification recommends. "
      "During normalisation the event is validated against the schema: an invalid event is rejected and "
      "counted. The address is enriched with the country and city from a network table."),
    H3("2.3.3 Delivery guarantees"),
    P("Delivery follows the at-least-once principle provided by the Apache Kafka broker [@kafka]. The ingest "
      "API answers the source with code 202 only after the broker has confirmed the write; when the bus is "
      "unavailable it returns 503 and the source retries. The consumer commits its offset in the topic after "
      "the batch has been processed."),
    P("Redelivery does not distort the counters. For every raw event a fingerprint is computed — a SHA-256 hash "
      "of its canonical representation; a unique index on it in the store makes a duplicate be skipped. The "
      "message key in the bus is the user name, which preserves the order of one user's events."),
    P("Events are moved to the search index by a background process that remembers the number of the last "
      "transferred event. If the index is unavailable, detection continues and the index catches up after "
      "recovery."),

    H2("2.4 Use cases and interaction scenarios", key="s2_4"),
    P("Four actors interact with the system: the employee, the portal administrator, the SOC analyst and the "
      "portal itself as the source system (Figure {F:f2_5}). The employee and the administrator work only with "
      "the portal and are not aware of UEBA. The analyst works only with UEBA."),
    P("The analyst's use cases are viewing the risk of users and entities, triaging alerts, conducting an "
      "investigation, searching events, retraining models and exporting Sigma rules. Giving a verdict is a "
      "mandatory part of an investigation; locking the account is its optional extension."),
    FIG("f2_5", D + "05_usecase.png", "Use case diagram"),
    H3("2.4.1 Anomaly detection"),
    P("The detection sequence is shown in Figure {F:f2_6}. Before performing an action the portal requests an "
      "access decision from UEBA and then sends the audit event. Ingestion and processing are separated by the "
      "bus: the portal receives the acknowledgement immediately, and the pipeline processes the event "
      "asynchronously."),
    P("The pipeline stores the normalised event, computes features, creates alerts and recomputes the risk. On "
      "the user's next action the portal already receives a new decision: if the risk has reached a high "
      "level, the action on data is rejected. In the testbed it takes 1–3 seconds from an event to an alert."),
    FIG("f2_6", D + "06_sequence_detection.png", "Sequence diagram: anomaly detection and access restriction"),
    H3("2.4.2 Incident investigation"),
    P("The investigation sequence is shown in Figure {F:f2_7}. When an incident is opened, the system sends a "
      "notification. The analyst opens the incident in the console, studies the alerts, the event timeline and "
      "the MITRE ATT&CK techniques [@attack], creates an investigation and locks the account if necessary."),
    P("An investigation is closed with one of three verdicts: “confirmed”, “false positive” or “legitimate "
      "activity”. The verdict closes the feedback loop. A false positive removes the contribution of the "
      "alerts to the risk and extends the user's profile: the new device or network becomes habitual."),
    FIG("f2_7", D + "07_sequence_investigation.png", "Sequence diagram: incident investigation"),

    H2("2.5 Data model", key="s2_5"),
    P("The UEBA operational store contains twelve tables (Figure {F:f2_9}), the portal database seven "
      "(Figure {F:f2_10}). The relations between the tables are logical: no foreign key constraints are "
      "declared in the schemas, and integrity is maintained by the application code."),
    H3("2.5.1 UEBA store"),
    P("The purpose of the tables is given in Table {T:t2_4}."),
    TABLE("t2_4", "Tables of the UEBA operational store",
          ["Table", "Content"],
          [["events", "Normalised events: the full ECS document and separate columns for fast queries"],
           ["directory", "User directory: name, department, role"],
           ["baselines", "Behaviour profiles of users and departments"],
           ["alerts", "Indicator hits: subject, weight, status, evidence"],
           ["risk_history", "History of subject risk changes"],
           ["incidents", "Incidents: groups of alerts of one subject"],
           ["cases, case_notes", "Investigations and their notes"],
           ["notifications", "Notification queue and log"],
           ["analysts, soc_sessions", "Analyst accounts and sessions"],
           ["meta", "Service values"]],
          [5.0, 12.0]),
    P("An event is stored in two forms. The full ECS document keeps all information for investigation, while "
      "separate columns (user, session, action, address, resource) allow the events of a session to be "
      "selected quickly when features are computed. Profiles and alert evidence are stored as JSON, because "
      "their structure depends on the indicator."),
    P("The subject of an alert can be not only a user but also an entity — a network address. This is how "
      "the letter E in UEBA is implemented: password spraying across many accounts is attributed to the "
      "address it comes from."),
    FIG("f2_9", D + "09_er_ueba.png", "ER diagram of the UEBA operational store", landscape=True),
    H3("2.5.2 Portal database"),
    P("The portal stores accounts, sessions, the sign-in log, students, courses, grades and documents. Access "
      "to a document is determined by the list of permitted roles and its classification. Passwords are "
      "stored as PBKDF2-SHA256 hashes, and session tokens are also stored as hashes."),
    FIG("f2_10", D + "10_er_portal.png", "ER diagram of the portal database"),
    H3("2.5.3 Life cycle of alerts, incidents and investigations"),
    P("The states of the three main objects are shown in Figure {F:f2_8}. An alert is one indicator hit; a "
      "repetition of the same indicator in the same session does not create a new record but increments a "
      "counter. This prevents the analyst from being overloaded with identical messages."),
    P("An incident is opened when the subject's risk reaches 61 and groups the alerts of that subject. While "
      "the incident is open, new alerts are added to it. An investigation is created by the analyst or "
      "automatically when the risk reaches 81, and it can only be closed with a verdict."),
    FIG("f2_8", D + "08_states.png", "State diagrams of an alert, an incident and an investigation", landscape=True),

    H2("2.6 Anomaly detection and risk scoring algorithms", key="s2_6"),
    P("Detection is hybrid: an ensemble of machine learning models estimates the overall unusualness of a "
      "session, and explainable indicators name the specific deviation. No single hit is a verdict: the "
      "decision is made on the total risk of the subject. The overall event processing algorithm is shown in "
      "Figure {F:f2_11}."),
    FIG("f2_11", D + "11_flow_event.png", "Flowchart of the event processing algorithm"),
    H3("2.6.1 Unit of analysis and features"),
    P("The unit of analysis is the user's session “so far”. On every new event the features are recomputed "
      "over all events of the session, so an anomaly is detected before the session ends."),
    P("The vector consists of 19 features in two groups. Five contextual features show how rare the hour, the "
      "day of the week, the device, the subnet and the location are for this user. Fourteen volume features "
      "describe the session itself: the number of events, file accesses, downloads, download volume, unique "
      "and new resources, accesses to confidential data, exported records, privileged actions, access denials, "
      "failed sign-ins and removable device connections, as well as duration and pace."),
    P("The rarity of a contextual value is calculated by formula ({E:e2_1}), where p is the share of profile "
      "sessions with this value:"),
    EQ("e2_1", "r=min(1,(-lg max(p,10^(-4)))/4)"),
    P("A value of 0 corresponds to a habitual context, 1 to a context never seen before."),
    P("A volume feature is converted to a standardised deviation from the personal profile by formula "
      "({E:e2_2}), where x is the observed value and μ and σ are the mean and standard deviation of ln(1 + x) "
      "in the user's profile:"),
    EQ("e2_2", "z=(ln(1+x)-μ)/max(σ,0.35),   -3≤z≤12"),
    P("The logarithmic scale smooths the heavy tails of counters, and the lower bound on σ protects against "
      "division by a small number for rare features. Normalisation against the personal profile makes it "
      "possible to train one shared model: an accountant and a lecturer who downloaded five files each receive "
      "different scores."),
    H3("2.6.2 Behaviour profile"),
    P("The profile is built from the user's history over 30 days and contains:"),
    LI("the distribution of activity by hour and day of the week and the typical boundaries of working time;",
       "habitual devices, subnets and locations;",
       "the set of resources the user has accessed before;",
       "statistics of volume metrics per session, per day and per week;",
       "the sign-in frequency;",
       "the share of sessions started from a new device, a new network or a new location."),
    P("The last metric was added after the experiments on the CERT dataset: administrators who work on hundreds "
      "of computers caused constant false positives of the “new device” indicator. If novelty is habitual for "
      "the user (more than 10 % of sessions), it is not considered an anomaly."),
    P("If a user has fewer than five sessions, the personal profile is considered immature and the profile of "
      "their department is used."),
    H3("2.6.3 Model ensemble"),
    P("The feature vector is scored by three anomaly detection models trained only on normal behaviour "
      "(Table {T:t2_5}). No labelled attack examples are required for training."),
    TABLE("t2_5", "Ensemble models",
          ["Model", "Parameters", "Weight in the ensemble", "What it captures"],
          [["Isolation Forest", "200 trees", "0.5", "Points that are easy to separate from the rest"],
           ["Local Outlier Factor", "35 neighbours", "0.25", "Points in regions of low local density"],
           ["One-Class SVM", "ν = 0.01", "0.25", "Points outside the boundary of the normal data region"]],
          [4.0, 3.2, 3.2, 6.6]),
    P("The models are implemented with the scikit-learn library [@sklearn]. Isolation Forest is trained on the "
      "whole sample, while Local Outlier Factor and One-Class SVM, whose training complexity is quadratic, are "
      "trained on a subsample of up to 6,000 unique standardised vectors: duplicates are removed because zero "
      "distances to neighbours distort the LOF score."),
    P("The model scores have different scales, so each one is calibrated on the training sample: the median "
      "maps to 0, the 99.5 % quantile to 0.5, and then linearly up to 1. The calibrated score is calculated by "
      "formula ({E:e2_cal}), where a_{m} is the raw anomaly score of model m, and q_{m}^{50} and q_{m}^{99.5} are "
      "its median and 99.5 % quantile on the training sample:"),
    EQ("e2_cal", "s_m=min(1,max(0,(a_m-q_m^50)/(2(q_m^99.5-q_m^50))))"),
    P("The final ensemble score is the weighted sum of the calibrated scores with the weights v_{m} from Table "
      "{T:t2_5}, calculated by formula ({E:e2_ens}):"),
    EQ("e2_ens", "A=∑_m▒〖v_m s_m〗,   ∑_m▒v_m =1"),
    P("An alert is created when A is at least 0.7; the threshold was chosen from the experiment described in "
      "the third chapter. The alert text lists the features with the largest deviation, so even an ensemble "
      "alert remains explainable."),
    H3("2.6.4 Indicators"),
    P("An indicator is an explainable rule on top of the profile. Each one has a weight in risk points and a "
      "mapping to MITRE ATT&CK techniques. In total, 24 indicators in six groups are implemented "
      "(Table {T:t2_6})."),
    TABLE("t2_6", "Indicator groups",
          ["Group", "Number", "Examples", "ATT&CK techniques"],
          [["Sign-in context", "5", "New device, new country, unusual time", "T1078"],
           ["Credentials", "4", "Burst of failed sign-ins, password spraying across many accounts", "T1110, T1110.003"],
           ["Data exfiltration", "9", "Mass download, cumulative exfiltration, removable media",
            "T1020, T1030, T1213, T1005, T1052.001"],
           ["Discovery", "1", "Series of access denials", "T1087, T1083"],
           ["Privileges", "4", "Granting administrator rights, creating an account", "T1098, T1136"],
           ["Model score", "1", "Anomalous behaviour in a session", "—"]],
          [3.4, 2.0, 6.8, 4.8]),
    P("A volume indicator fires when two conditions hold at once: the metric is not below an absolute minimum "
      "and deviates from the profile by at least 3.5 σ. The absolute minimum cuts off cases such as “five times "
      "more than zero”. Fifteen indicators are exported to the Sigma format for transfer to a SIEM: six fully "
      "and nine in terms of the absolute threshold, since comparison with the personal profile cannot be "
      "expressed in Sigma."),
    H3("2.6.5 Cumulative metrics"),
    P("An intruder who splits exfiltration into many short sessions is invisible at the level of a single "
      "session. Downloads, volume, accesses to confidential data, exported records and removable device "
      "connections are therefore additionally summed over the calendar day and over a sliding 7-day window. "
      "Sessions that already have an alert of medium level or higher are excluded from the sums."),
    P("The sum X is compared with the history of the same periods of the user. A metric is considered exceeded "
      "if X is not below the absolute minimum, z is at least 3 and X is at least 1.25 times the personal "
      "historical maximum. The indicator fires if two metrics are exceeded, or one is exceeded strongly: z is "
      "at least 4 and X is at least twice the maximum."),
    P("The weight of the weekly indicator grows with the deviation by formula ({E:e2_3}), where z is the largest "
      "deviation among the exceeded metrics. One alert is created for the whole period and is updated as the "
      "volume grows."),
    EQ("e2_3", "w=min(60,30+10(z-3))"),
    H3("2.6.6 Risk scoring"),
    P("Each active alert contributes its weight to the subject's risk, and the contribution decays over time. "
      "The sum is mapped to the 0–100 scale by a saturating function (formulas ({E:e2_4}) and ({E:e2_5})), "
      "where w is the alert weight and t is its age in hours:"),
    EQ("e2_4", "S=∑_i▒〖w_i·0.5^(t_i/24)〗"),
    EQ("e2_5", "R=100·(1-e^(-S/60))"),
    P("A single weak indicator gives a low risk, while a coincidence of several independent ones raises it "
      "quickly. If there are no new deviations, the risk decreases by itself: the contribution of an alert "
      "halves every 24 hours. The risk levels are given in Table {T:t2_7}."),
    TABLE("t2_7", "Risk levels and system response",
          ["Risk", "Level", "System response"],
          [["0–30", "Low", "Alerts are visible in the console"],
           ["31–60", "Medium", "Alerts are visible in the console"],
           ["61–80", "High", "An incident is opened, access in the portal is restricted, a notification is sent"],
           ["81–100", "Critical", "An investigation is created automatically, sessions are terminated, sign-in "
            "is denied"]],
          [2.2, 2.6, 12.2]),
    H3("2.6.7 Training and feedback"),
    P("Profiles and models are retrained on the history of the last 30 days. Sessions with high- and "
      "critical-level alerts and sessions included in an incident are excluded from training: otherwise the "
      "intruder's actions would become part of the “norm”. A single low- or medium-level alert does not "
      "exclude a session, so that the profile can adapt to legitimate changes such as a new work computer."),
    P("Sessions marked by the analyst as false positives take part in training."),

    H2("2.7 Adaptive access and response", key="s2_7"),
    P("Response includes three mechanisms: automatic access restriction by the current risk, manual account "
      "locking by the analyst and incident notifications."),
    H3("2.7.1 Adaptive access"),
    P("Adaptive access implements the principle of continuous trust evaluation from the Zero Trust concept "
      "(NIST SP 800-207) [@nist800207]: trust in the user is not granted once at sign-in but is re-evaluated "
      "on every request. UEBA acts as the decision point and the portal enforces the decision. The algorithm "
      "is shown in Figure {F:f2_12}, the modes in Table {T:t2_8}."),
    TABLE("t2_8", "Adaptive access modes",
          ["User risk", "Mode", "Portal action"],
          [["Up to 60", "allow", "Work without restrictions"],
           ["61–80", "restrict", "The session is kept; downloads, exports, confidential documents and changes are "
            "unavailable"],
           ["81 and above", "deny", "All sessions are terminated, sign-in is denied"]],
          [3.2, 2.4, 11.4]),
    P("Access is restored without an administrator when the risk decreases: after the analyst's verdict or as "
      "the risk decays. The decision is cached for two seconds so as not to query UEBA on every page request."),
    P("If UEBA is unavailable, the portal works without restrictions. For a university portal availability is "
      "more important; critical systems choose the opposite behaviour. The portal's decisions are sent back to "
      "UEBA as separate events and are not counted as access denials or failed sign-ins."),
    FIG("f2_12", D + "12_flow_access.png", "Flowchart of the adaptive access algorithm"),
    H3("2.7.2 Locking and notifications"),
    P("The analyst can lock an account from an investigation regardless of the risk: UEBA calls the internal "
      "interface of the portal, and the user's sessions are terminated."),
    P("A notification is generated when an incident is opened and when it reaches the critical level. The "
      "notification record is created in the same transaction as the incident and is delivered by a "
      "background thread with three attempts. An unavailable channel does not delay detection and does not "
      "lead to the loss of a notification. Two channels are supported: webhook and Telegram."),

    H2("2.8 Deployment and implementation security", key="s2_8"),
    P("The testbed is deployed on one computer with Docker Compose (Figure {F:f2_13}). Three start-up modes "
      "are provided: standalone without Docker, mixed (Kafka and OpenSearch in containers, services on the "
      "host) and fully containerised."),
    P("In the containerised mode four permanent containers run: the portal, the UEBA service, Kafka and "
      "OpenSearch. A one-off seeding container creates keys, generates a 30-day history and trains the models. "
      "Data are kept in two volumes and survive re-creation of the containers."),
    FIG("f2_13", D + "13_deployment.png", "Deployment diagram of the testbed"),
    P("The security measures of the system itself are listed in Table {T:t2_9}."),
    TABLE("t2_9", "Implementation security measures",
          ["Threat", "Measure"],
          [["Password compromise if the database leaks", "PBKDF2-SHA256 hashes, 210,000 iterations, individual salt"],
           ["Session theft", "Server-side sessions, only the token hash is stored; HttpOnly and SameSite cookies"],
           ["Cross-site request forgery (CSRF)", "Tokens in portal forms; mandatory header in the console API"],
           ["SQL injection", "Parameterised queries only"],
           ["Cross-site scripting (XSS)", "Data output only through text nodes; Content-Security-Policy header"],
           ["Spoofing of the event source", "Source API key, constant-time comparison"],
           ["Malformed and malicious events", "Schema validation, batch size limit (1,000 events), indexing of "
            "declared fields only"],
           ["Guessing the analyst's password", "At most five failed console sign-ins per minute from one address"],
           ["Secret leakage through logs", "Notification channel tokens never reach the log or error messages"]],
          [6.0, 11.0]),
    P("Locking portal accounts after a series of failed sign-ins is intentionally not implemented: password "
      "guessing must remain visible in UEBA as a detection scenario."),
    P("Testbed limitation: Kafka runs without encryption or authentication, and the security plugin of "
      "OpenSearch is disabled. All ports are therefore published only on the local address 127.0.0.1. A "
      "production installation requires TLS, service accounts and a multi-node cluster."),

    H2("2.9 Description of the MVP", key="s2_9"),
    P("The MVP consists of two services: the UniPortal university portal, which generates events, and the "
      "Baqylau UEBA system with the analyst console. The technologies used are listed in Table {T:t2_10}."),
    TABLE("t2_10", "Technology stack",
          ["Purpose", "Technology"],
          [["Language and web framework", "Python 3.12, FastAPI, Pydantic, Uvicorn"],
           ["Machine learning", "scikit-learn [@sklearn], NumPy; PyTorch [@pytorch] for the autoencoder in the "
            "model comparison"],
           ["Event bus", "Apache Kafka 3.9 (single node, KRaft mode)"],
           ["Storage and search", "SQLite, OpenSearch 2.19"],
           ["Event schema", "Elastic Common Schema 8.11"],
           ["Analyst console", "Plain JavaScript without third-party libraries, SVG charts"],
           ["Containerisation", "Docker, Docker Compose"],
           ["Testing", "Pytest"]],
          [5.5, 11.5]),
    P("The portal contains 24 employee accounts in six roles, 200 students and 52 documents with different "
      "classification levels. All personal data are randomly generated. An employee signs in to the portal and "
      "works with the grade book, student records and documents; every action is written to the audit log and "
      "sent to UEBA."),
    P("The analyst console has eight sections: overview, users, entities, alerts, incidents, investigations, "
      "events, and model and simulator. The simulator reproduces six attack scenarios: account compromise, "
      "mass exfiltration by an insider, stealthy exfiltration, low-and-slow exfiltration, privilege escalation "
      "and password spraying."),
    P("Since the testbed runs on one computer, in demonstration mode the device, address and time of sign-in "
      "are set on the portal sign-in page. This makes it possible to show, for example, a night-time sign-in "
      "from an unfamiliar device in another country."),
    P("Limitations of the MVP:"),
    LI("the testbed has one event source; for Windows Security only four event types are parsed;",
       "cumulative metrics work as statistical indicators and are not part of the model feature vector;",
       "the windows are fixed: exfiltration stretched over a month does not fit into them;",
       "location is determined from a built-in table of demonstration networks;",
       "adaptive access restricts and denies but does not request a second factor: the portal has no "
       "multi-factor authentication;",
       "the OCSF schema and an autoencoder for action sequences are not implemented."),
    P("Functional testing and the evaluation of detection quality are described in the third chapter."),

    H2("Conclusions to the chapter", key="s2_out"),
    P("In the second chapter the UEBA system and its minimum viable version were designed."),
    OL("Ten functional and five non-functional requirements and the MVP scope were defined.",
       "The architecture separates event ingestion from processing with a bus, and the detector's operational "
       "store from the search index; both decisions are justified by the requirements for fault tolerance and "
       "real-time processing.",
       "Events from all sources are mapped to ECS, so the analytics does not depend on the source format.",
       "Detection is a hybrid of an ensemble of three models and 24 explainable indicators; features are "
       "normalised against the user's personal profile.",
       "The subject's risk is calculated on a 0–100 scale with decay and determines the opening of an "
       "incident, the creation of an investigation and the access mode in the information system.",
       "Feedback from the analyst affects both the risk and profile training, which reduces repeated false "
       "positives."),
]
