from .blocks import FIG, H1, H2, H3, LI, OL, P, TABLE
from .ch3_eval import BLOCKS as EVALUATION

IMPLEMENTATION = [
    H1("3 SOFTWARE IMPLEMENTATION AND QUALITY EVALUATION", key="ch3"),

    H2("3.1 Software implementation", key="s3_1"),
    P("The system is implemented in Python 3.12; the web interfaces are built on the FastAPI framework, the "
      "analyst console in plain JavaScript without third-party libraries. The source code consists of four "
      "packages: ueba (the detection service), portal (the university portal — the event source), shared "
      "(common settings and cryptographic functions) and demo (the generator of employee behaviour and attack "
      "scenarios). The evaluation scripts and automated tests are kept separately. The project structure is "
      "given in Appendix {A:app_struct}."),
    P("The modules of the detection service are listed in Table {T:t3_modules}. They correspond to the "
      "components described in Subsection 2.2.3: every pipeline step is in its own module and is called from "
      "pipeline.py."),
    TABLE("t3_modules", "Modules of the detection service",
          ["Module", "Lines", "Purpose"],
          [["api.py", "753", "REST API: event ingestion, access decisions, console data, analyst authentication"],
           ["bus.py", "321", "Bus adapter: Kafka consumer and producer, in-memory queue for standalone mode"],
           ["pipeline.py", "216", "Batch processing pipeline, training of profiles and models"],
           ["normalizer.py, geo.py", "352", "Schema validation and mapping to ECS, country and city lookup"],
           ["baseline.py", "273", "Profiles of users and departments"],
           ["features.py", "217", "Session features, context rarity, z-scores, cumulative windows"],
           ["ml.py", "107", "Model ensemble, score calibration, saving and loading"],
           ["detectors.py", "293", "24 indicators and their mapping to MITRE ATT&CK"],
           ["risk.py, alerts.py", "352", "Risk with decay, alerts, incidents, investigations, verdicts"],
           ["db.py, store.py", "328", "Operational store schema, writes and queries"],
           ["indexer.py", "367", "Transfer of events to OpenSearch, search with fallback to SQLite"],
           ["notify.py", "152", "Notification queue and delivery to webhook and Telegram"],
           ["sigma.py, sigma_eval.py", "467", "Sigma rule export and reference evaluation of rule hits"],
           ["cert.py", "132", "Reading the logs of the CERT r4.2 dataset"],
           ["static/app.js, charts.js", "872", "Analyst console and SVG charts"]],
          [4.2, 1.6, 11.2]),
    P("In total the project contains about 8.5 thousand lines of Python code, of which 4.3 thousand belong to "
      "the detection service and 1.3 thousand to the automated tests, plus about 1.1 thousand lines of console "
      "JavaScript. Dependencies are limited to widely used libraries: FastAPI, Pydantic, scikit-learn, NumPy, "
      "and the Kafka and OpenSearch clients; PyTorch is needed only for the comparison with the autoencoder."),
    P("The testbed is started with the command python run.py: it creates keys and accounts, generates a 30-day "
      "history of employee work, trains the profiles and models and starts both services. The credentials of "
      "the demonstration users are kept in the .env file, which is excluded from version control."),

    H3("3.1.1 Analyst console"),
    P("The analyst console has eight sections. The overview page (Figure {F:f3_overview}) shows counters of "
      "events, alerts, incidents and investigations, the subjects with the highest risk and the latest alerts. "
      "For each subject the current risk, level and leading indicators are shown, so the analyst on duty "
      "immediately sees where to start. The console interface is in Russian, the working language of the "
      "university staff."),
    FIG("f3_overview", "docs/thesis/img/console_overview.png", "Overview page of the analyst console",
        crop=(450, 0, 2880, 1800)),
    P("The user card (Figure {F:f3_user}) shows the current risk and the adaptive access mode, the risk history "
      "and the behaviour profile: the distribution of activity by hour compared with the last 24 hours, and "
      "the habitual devices, subnets and locations. From the card the analyst can lock the account in the "
      "portal or unlock it."),
    FIG("f3_user", "docs/thesis/img/console_user.png", "User card with the behaviour profile",
        crop=(450, 0, 2880, 1570)),
    P("The events section (Figure {F:f3_events}) is intended for searching normalised events (threat hunting) "
      "with filters by period, user, action, address and text. Search is performed in OpenSearch and, when it "
      "is unavailable, in the operational store; the source of the result is shown above the table. Clicking "
      "a row opens the full ECS document."),
    FIG("f3_events", "docs/thesis/img/console_events.png", "Event search in the analyst console",
        crop=(450, 0, 2880, 1380)),
    P("The remaining sections — entities, alerts, incidents, investigations, model and simulator — are "
      "described in the analysis of the scenarios in Section 3.4. The console supports light and dark themes; "
      "every chart is duplicated by a data table."),

    H3("3.1.2 The portal as the event source"),
    P("The UniPortal university portal implements a role model with six roles: lecturer, dean's office "
      "employee, accounting, HR, registrar's office and administrator. Every action is written to the audit "
      "log and sent to UEBA through the ingest API. Before actions on data the portal requests an access "
      "decision and rejects the request in the restrict or deny mode."),
    P("Since the testbed runs on one computer, the sign-in page contains a demonstration block (Figure "
      "{F:f3_portal}) in which the device, network and sign-in time are selected. UEBA receives these values as "
      "real ones, which makes it possible to reproduce, for example, a night-time sign-in from an unfamiliar "
      "device in another country."),
    FIG("f3_portal", "docs/thesis/img/portal_login.png", "Portal sign-in page with the demonstration block",
        width=8.5, crop=(330, 80, 1210, 1330)),
]

FALSE_POSITIVES = [
    H2("3.8 Analysis of false positives", key="s3_8"),
    P("False positives are the main operational problem of anomaly detection systems: with a low share of "
      "attacks even a small share of false alarms produces more of them than real ones [@axelsson]. False "
      "positives were therefore analysed separately on both datasets."),
    P("On synthetic data, alerts in normal sessions of the test period were raised by four indicators "
      "(Table {T:t3_fp})."),
    TABLE("t3_fp", "Alerts in normal sessions of the synthetic experiment",
          ["Indicator", "Alerts", "Cause"],
          [["Ensemble score", "10", "A rare but legitimate combination of features: a long session at an unusual hour"],
           ["Sign-in at an unusual time", "7", "Working in the evening or early in the morning"],
           ["Sign-in from a new device", "6", "First sign-in from a laptop that was not in the history"],
           ["Sign-in from an unusual network", "6", "Working from home or from another network of the organisation"]],
          [5.0, 2.0, 10.0]),
    P("All these alerts are single and have a low or medium weight. Only one normal session out of 738 reached "
      "the incident level: the risk exceeds 61 only when several independent deviations coincide. The main "
      "mechanism for suppressing false positives is thus summing deviations into the risk, not raising the "
      "thresholds of individual indicators."),
    P("On the CERT r4.2 dataset regular employees receive on average 0.29 alerts of Medium level or higher per "
      "month, and High risk occurs 1.58 times per 1,000 working days of an employee (Table {T:t3_10}). For an "
      "organisation of 1,000 employees this means about 14 medium-level alerts and 1–2 incidents per working "
      "day. Such a load is manageable for one analyst on duty, whereas before the change described in "
      "Subsection 3.7.4 22 % of normal sessions were flagged."),
    P("To further reduce the load, the system provides four mechanisms:"),
    OL("a repetition of an indicator in the same session increments the counter of the existing alert instead "
       "of creating a new one;",
       "the contribution of an alert to the risk halves every 24 hours, so single deviations do not accumulate "
       "for weeks;",
       "the “false positive” verdict removes the contribution of the alerts to the risk and includes the session "
       "in training, so a new device or network becomes habitual;",
       "novelty is not considered an anomaly if it is habitual for the user: more than 10 % of their sessions "
       "start from a new device, network or location."),
    P("In the experiment on the CERT dataset there were no analyst verdicts, so the third mechanism did not "
      "work. In operation, repeated false positives should decrease as verdicts accumulate."),
]

CHECKS = [
    H2("3.9 Sigma rules, fault tolerance and performance", key="s3_9"),
    H3("3.9.1 Sigma rules"),
    P("Of the 24 indicators, 15 are exported to the Sigma format [@sigma]: six fully (bursts of failed sign-ins, "
      "password guessing and spraying, permission discovery, granting administrator rights) and nine in terms "
      "of the absolute threshold. The validity of the rules is checked with the official pySigma library, and "
      "their consistency with the indicators by a self-check: the pipeline is trained on 21 days, then 7 days "
      "of ordinary work are replayed together with six attack scenarios, and the Sigma rules are applied to "
      "these events. Results for the rules of volume indicators are given in Table {T:t3_sigma}."),
    TABLE("t3_sigma", "Self-check of Sigma rules for volume indicators",
          ["Indicator", "UEBA alerts", "Sigma hits", "Sigma only"],
          [["Mass file download", "2", "3", "1"],
           ["Anomalous volume of exported data", "1", "4", "3"],
           ["Spike in access to confidential data", "5", "16", "11"],
           ["Bulk record export", "0", "8", "8"],
           ["Daily export volume above normal", "0", "11", "11"],
           ["Cumulative low-and-slow exfiltration (7 days)", "1", "16", "15"]],
          [8.0, 2.8, 3.2, 3.0]),
    P("Every UEBA alert is covered by a rule hit on the same subject, that is, the rules do not miss what the "
      "system finds. The reverse is not true: in one week the static thresholds produced 49 extra signals for "
      "these six rules alone. This quantifies the value of the personal profile: a rule with one threshold for "
      "everybody fires on employees for whom such a volume of work is normal."),

    H3("3.9.2 Fault tolerance"),
    P("Fault tolerance was tested on the testbed in Docker Compose: with the services running, the OpenSearch "
      "and Kafka containers were stopped in turn, events were sent to UEBA and the state of the system was "
      "recorded (Table {T:t3_resilience})."),
    TABLE("t3_resilience", "Fault tolerance test",
          ["Situation", "System behaviour", "Result"],
          [["All components running", "The event is accepted with code 202 and indexed", "Indexed in 16 s"],
           ["OpenSearch stopped", "Ingestion continues (202), status “degraded”, search falls back to SQLite",
            "Degradation detected in 2 s"],
           ["OpenSearch restarted", "The indexer transfers the accumulated events", "Recovered in 19 s, the "
            "event is in the index"],
           ["Kafka stopped", "Ingestion returns 503, the event is not lost: the source retries",
            "Bus failure detected immediately"],
           ["Kafka restarted", "The retried event is accepted (503, 503, 202)", "Accepted after 8 s, indexed "
            "after 45 s"],
           ["Total", "3 unique events sent, 3 in the index", "No loss, no duplicates"]],
          [4.4, 7.6, 5.0]),
    P("The test confirms the guarantees laid down in the design: a failure of the search index does not affect "
      "detection, a failure of the bus does not lead to event loss, and redelivery does not create duplicates "
      "thanks to the event fingerprint."),

    H3("3.9.3 Performance"),
    P("Pipeline performance was measured with the scripts/benchmark.py script on a computer with an Intel Core "
      "i5-11300H processor and 16 GB of RAM in standalone mode. The pipeline was trained on 28 days of synthetic "
      "history, after which the events of the 14 test days were fed in batches of 100, as the Kafka consumer "
      "delivers them (Table {T:t3_perf})."),
    TABLE("t3_perf", "Performance of the detection pipeline",
          ["Metric", "Value"],
          [["Loading 19,424 history events without detection", "3.2 s (about 6,000 events per second)"],
           ["Training of profiles and the model ensemble", "3.8 s"],
           ["Processing 9,611 events with detection", "9.1 s (about 1,050 events per second)"],
           ["Processing time per event: median", "0.88 ms"],
           ["Processing time per event: 95th percentile", "1.42 ms"],
           ["Processing time per event: maximum over batches", "2.62 ms"],
           ["From the portal sending an event to an alert on the testbed", "1–3 s"]],
          [10.0, 7.0]),
    P("In the synthetic organisation one employee produces about 30 events per day. Even if at peak hour the "
      "whole organisation of 1,000 employees produced a fifth of the daily volume, that would be about two "
      "events per second — three orders of magnitude below the throughput of a single process. The scaling "
      "limit of the MVP is the SQLite operational store with a single writer; under higher load it should be "
      "replaced by a server DBMS, and processing should be partitioned by the Kafka topic partitions, whose "
      "key is already the user name."),
]

DISCUSSION = [
    H2("3.10 Discussion of results and limitations", key="s3_10"),
    P("The results on the two datasets differ markedly, and this is expected. On synthetic data the system "
      "detects 88 of 90 attack sessions at the incident level, on the CERT dataset 37 % of insiders. The "
      "synthetic scenarios were created together with the system and verify that each mechanism works; the "
      "CERT dataset was created independently, and the thresholds were not tuned to it. Transferring "
      "laboratory results to a real environment is a known problem of anomaly detection systems [@sommer], so "
      "the result on CERT is considered the main quality estimate of the work."),
    P("The analysis of the CERT scenarios shows that misses are explained primarily by the composition of the "
      "data rather than by the model. The features of scenarios 2 and 3 are in the web log and e-mail, which "
      "were not part of the experiment. Studies on this dataset with supervised learning report higher recall "
      "[@le], [@yuan], but they use the insider labels, which a real organisation does not have, so their "
      "results are not directly comparable with training on normal behaviour only."),
    P("Limitations of the developed system:"),
    LI("there are two event sources: the portal log and Windows Security events; web proxy, e-mail and DLP are "
       "not connected, so scenarios that appear only there are not detected;",
       "cumulative metrics work as statistical indicators and are not part of the model feature vector; the "
       "windows are fixed — exfiltration stretched over a month does not fit into them;",
       "comparison is made with the personal and departmental profiles but not with a peer group of "
       "colleagues with a similar role, which reduces sensitivity to gradual behaviour drift;",
       "the models do not take the order of actions within a session into account; the autoencoder and "
       "recurrent models were studied only as candidates;",
       "adaptive access restricts and denies actions but does not request a second authentication factor, "
       "since the portal does not have one;",
       "the testbed runs on a single node: Kafka without encryption or authentication, OpenSearch without the "
       "security plugin; portal passwords are stored as PBKDF2-SHA256 with 210,000 iterations, whereas the "
       "current OWASP recommendation for this algorithm is 600,000 iterations [@owasp_pw]."),
    P("Directions for further work: connecting the web proxy and e-mail, peer group analysis, models of action "
      "sequences, support for the OCSF schema alongside ECS, requesting a second factor at medium risk instead "
      "of restriction, and a production configuration of the stores with TLS and clustering."),

    H2("Conclusions to the chapter", key="s3_out"),
    P("The third chapter described the software implementation and the quality evaluation of the developed "
      "system."),
    OL("An MVP was implemented: the detection service (about 4.3 thousand lines of code), the analyst console "
       "and the university portal as the event source; 77 automated tests pass without Docker.",
       "All six simulated attack scenarios are detected on the running testbed with an incident opened "
       "automatically.",
       "On synthetic data the model ensemble outperforms each individual model in F1 and PR-AUC and finds "
       "stealthy exfiltration in 87 % of cases versus 7 % for Isolation Forest; the hybrid risk score detects "
       "88 of 90 attack sessions with one false positive per 738 normal ones.",
       "Cumulative metrics detect 10 of 12 low-and-slow exfiltration campaigns without false positives for "
       "users without a campaign.",
       "On the independent CERT r4.2 dataset, without threshold tuning, 26 of 70 insiders were detected while "
       "the risk of 4 % of regular employees was falsely raised; the experiments revealed and made it possible "
       "to eliminate mass false positives for administrators.",
       "The validity of the Sigma rules, the absence of event loss when the bus or the index fails, and a "
       "throughput of about 1,000 events per second in a single process were confirmed."),
]

BLOCKS = IMPLEMENTATION + EVALUATION + FALSE_POSITIVES + CHECKS + DISCUSSION
