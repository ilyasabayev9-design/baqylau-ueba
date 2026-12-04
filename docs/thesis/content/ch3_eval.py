from .blocks import EQ, FIG, H2, H3, LI, P, TABLE

BLOCKS = [
    H2("3.2 Testing methodology", key="s3e_2"),
    P("The system was tested at five levels, from the correctness of individual modules to detection quality "
      "on an independent dataset (Table {T:t3_1})."),
    TABLE("t3_1", "Testing levels",
          ["Level", "What is tested", "Data", "Section"],
          [["Automated tests", "Correctness of modules and end-to-end scenarios", "Synthetic, stubs of external "
            "systems", "3.3"],
           ["Attack scenarios", "Detection of simulated attacks on the running testbed", "Six scenarios", "3.4"],
           ["Synthetic experiment", "Quality metrics, model comparison, threshold choice", "42 days of activity "
            "of 24 users", "3.5, 3.6"],
           ["CERT r4.2 evaluation", "Quality on data created independently of the system", "270 users, 17 months",
            "3.7"],
           ["Special checks", "Sigma rules, fault tolerance, performance", "Testbed in Docker Compose", "3.9"]],
          [3.6, 5.6, 5.4, 2.4]),
    P("Detection quality is evaluated with standard binary classification metrics [@saito]. In formulas "
      "({E:e3_1})–({E:e3_4}) TP is the number of correctly detected attacks, FP false positives, FN missed "
      "attacks and TN correctly ignored normal activity."),
    EQ("e3_1", "\"Precision\"=TP/(TP+FP)"),
    EQ("e3_2", "\"Recall\"=TP/(TP+FN)"),
    EQ("e3_3", "F_1=(2·\"Precision\"·\"Recall\")/(\"Precision\"+\"Recall\")"),
    EQ("e3_4", "\"FPR\"=FP/(FP+TN)"),
    P("In addition, the areas under the ROC curve and under the precision-recall curve (ROC-AUC and PR-AUC) "
      "are used, which do not depend on the threshold. Attacks are much rarer than normal activity, so PR-AUC "
      "is more informative."),
    P("The unit of evaluation depends on the experiment. On synthetic data it is a session: a session is "
      "detected if the score of at least one of its events exceeded the threshold. For low-and-slow "
      "exfiltration the unit is a campaign of several sessions. On the CERT dataset the main unit is a user: "
      "an insider is detected if their risk reached the high level during the labelled period."),

    H2("3.3 Automated tests", key="s3e_3"),
    P("The suite consists of 77 automated Pytest tests, and all of them pass "
      "(the pySigma validation test is skipped if the optional pysigma package is not installed). The tests do not require Docker: "
      "the Kafka and OpenSearch clients are replaced by stubs and databases are created in a temporary "
      "directory. The composition of the suite is given in Table {T:t3_2}."),
    TABLE("t3_2", "Composition of the automated tests",
          ["File", "Tests", "What is tested"],
          [["test_core.py", "26", "ECS normalisation, risk scale, features, end-to-end detection of scenarios, "
            "verdict feedback, cumulative metrics"],
           ["test_infra.py", "17", "Kafka adapter, OpenSearch indexer, duplicate protection, migration of an "
            "older database"],
           ["test_api.py", "12", "Ingest key, analyst authentication, CSRF protection, role-based access in the "
            "portal, account locking, search when the index fails"],
           ["test_response.py", "10", "Adaptive access modes, notification queue and delivery, hiding the "
            "channel token"],
           ["test_sigma.py", "8", "Validity of Sigma rules, their consistency with detector thresholds and "
            "indicator hits"],
           ["test_cert.py", "4", "Reading files in the CERT r4.2 format and a full evaluation run on a small "
            "sample"]],
          [3.6, 1.6, 11.8]),
    P("Some tests check security properties rather than functions: a request without a key is rejected, a "
      "state-changing request without the protective header is refused, and a string with an SQL injection "
      "attempt in search is treated as ordinary text. Sigma rules are additionally validated with the official "
      "pySigma library."),

    H2("3.4 Attack scenarios", key="s3e_4"),
    P("Six scenarios covering account compromise, insider exfiltration and privilege abuse were simulated to "
      "test detection (Table {T:t3_3}). Each scenario is mapped to MITRE ATT&CK techniques [@attack]."),
    TABLE("t3_3", "Simulated attack scenarios",
          ["Scenario", "Intruder actions", "ATT&CK techniques"],
          [["Account compromise", "At night, from an unknown device abroad: five failed sign-ins, then a "
            "successful one, permission discovery and document download", "T1110, T1078, T1087, T1213"],
           ["Mass exfiltration by an insider", "From the usual workstation during office hours a script downloads "
            "all available documents and the full student register", "T1213, T1020"],
           ["Stealthy exfiltration", "14 confidential documents in about 35 minutes disguised as ordinary work",
            "T1213"],
           ["Low-and-slow exfiltration", "Five working days, three short sessions per day, 3–4 confidential "
            "documents in each", "T1030, T1213"],
           ["Privilege escalation", "Late in the evening, from a new network, an administrator grants "
            "administrator rights to a dean's office employee, who resets passwords and downloads financial "
            "documents", "T1078, T1098, T1136"],
           ["Password spraying", "One external address tries a password against ten accounts and signs in to "
            "one of them", "T1110.003, T1078"]],
          [4.0, 9.0, 4.0]),
    P("The scenarios were chosen to exercise different detection mechanisms. In the first one contextual "
      "indicators fire: new device, new country, unusual time. In the second the context is completely "
      "habitual, and the attack is visible only from the volume of actions. The third and fourth test "
      "behaviour below simple thresholds."),
    P("The scenarios are reproduced in two ways: with the simulator in the console and manually through the "
      "portal. When account compromise was run on the live testbed, the user's risk reached 95 and an incident "
      "and an investigation were opened automatically; for mass exfiltration the risk was 90."),
    P("The course of the attack is visible in the analyst console (Figure {F:f3_incident}). The incident groups "
      "the alerts of one subject in chronological order: a burst of failed sign-ins, a sign-in from a new "
      "device and a new country at an unusual time, a successful sign-in after guessing, the ensemble score "
      "and permission discovery. On the right the MITRE ATT&CK techniques covered by the incident alerts and "
      "the log of sent notifications are shown."),
    FIG("f3_incident", "docs/thesis/img/console_incident.png",
        "Incident “Account compromise with data exfiltration” in the analyst console", crop=(450, 0, 2880, 1800)),

    H2("3.5 Experiment on synthetic data", key="s3e_5"),
    P("On synthetic data the hybrid risk score detects 88 of 90 attack sessions at the incident level with one "
      "false positive per 738 normal sessions. These data are produced by the same generator on which the "
      "system was debugged, so the result demonstrates that the pipeline works rather than its quality under "
      "real conditions."),
    H3("3.5.1 Setup"),
    P("42 days of normal activity of 24 users were generated. The first 28 days (19,424 events, 13,816 training "
      "samples) were used for training and the last 14 days (11,680 events) for testing. 15 attacks of each of "
      "five scenarios were injected into the test period; low-and-slow exfiltration is evaluated separately "
      "(Section 3.6)."),
    P("The test sample contains 828 sessions: 90 attack sessions and 738 normal ones. The date and the random "
      "seed are fixed, so the experiment is reproducible."),
    H3("3.5.2 Model comparison"),
    P("The three ensemble models, the ensemble itself and a PyTorch autoencoder were compared (Table "
      "{T:t3_4}). The alert threshold is 0.7."),
    TABLE("t3_4", "Comparison of models at the session level",
          ["Model", "ROC-AUC", "PR-AUC", "Precision", "Recall", "F1", "FPR, %", "FP", "FN"],
          [["Isolation Forest", "0.998", "0.986", "0.987", "0.844", "0.910", "0.14", "1", "14"],
           ["Local Outlier Factor", "0.993", "0.898", "0.874", "1.000", "0.933", "1.76", "13", "0"],
           ["One-Class SVM", "0.990", "0.863", "0.750", "1.000", "0.857", "4.07", "30", "0"],
           ["Ensemble", "0.999", "0.994", "0.898", "0.978", "0.936", "1.36", "10", "2"],
           ["Autoencoder", "0.991", "0.901", "0.916", "0.844", "0.879", "0.95", "7", "14"]],
          [3.8, 1.75, 1.6, 1.85, 1.6, 1.5, 1.6, 1.1, 1.2]),
    P("Isolation Forest is precise but misses 14 attacks, all of which belong to stealthy exfiltration. Local "
      "Outlier Factor and One-Class SVM find all attacks but produce more false positives. The ensemble "
      "combines their strengths and has the best F1 and PR-AUC."),
    P("The autoencoder is slightly more precise than the ensemble (0.916 versus 0.898) but misses 14 attacks "
      "versus two and is inferior in F1 and PR-AUC. It is therefore not included in the production pipeline "
      "and is used only for comparison."),
    H3("3.5.3 Threshold selection"),
    P("The dependence of the ensemble metrics on the threshold is given in Table {T:t3_5}."),
    TABLE("t3_5", "Ensemble metrics at different thresholds",
          ["Threshold", "Precision", "Recall", "F1", "FPR, %", "FP", "FN"],
          [["0.3", "0.409", "1.000", "0.581", "17.62", "130", "0"],
           ["0.4", "0.612", "1.000", "0.759", "7.72", "57", "0"],
           ["0.5", "0.769", "1.000", "0.870", "3.66", "27", "0"],
           ["0.6", "0.849", "1.000", "0.918", "2.17", "16", "0"],
           ["0.7 (working)", "0.898", "0.978", "0.936", "1.36", "10", "2"],
           ["0.8", "0.977", "0.933", "0.955", "0.27", "2", "6"],
           ["0.9", "1.000", "0.767", "0.868", "0.00", "0", "21"]],
          [3.4, 2.4, 2.2, 2.2, 2.4, 2.2, 2.2]),
    P("The working threshold is 0.7. At 0.6 recall equals one, but there are 1.6 times more false positives; at "
      "0.8 F1 is maximal, but there are three times more misses. The two attacks missed by the ensemble at 0.7 "
      "receive a Medium risk thanks to the indicators (Subsection 3.5.4), so the threshold was chosen in favour "
      "of fewer false positives."),
    H3("3.5.4 Hybrid risk score"),
    P("The risk of a session is the sum of the points of all its alerts, both from indicators and from the "
      "ensemble (Table {T:t3_6})."),
    TABLE("t3_6", "Quality of the hybrid risk score",
          ["Session risk threshold", "Precision", "Recall", "F1", "FPR, %", "TP", "FP", "FN"],
          [["Medium (31+)", "0.900", "1.000", "0.947", "1.36", "90", "10", "0"],
           ["High (61+), incident threshold", "0.989", "0.978", "0.983", "0.14", "88", "1", "2"]],
          [5.0, 2.0, 1.8, 1.7, 1.8, 1.5, 1.5, 1.7]),
    P("At the Medium level all 90 attacks are detected. At the incident level 88 are detected with one false "
      "positive: summing independent indicators filters out single deviations of ordinary users. Results by "
      "scenario are given in Table {T:t3_7}."),
    TABLE("t3_7", "Share of detected sessions by scenario, %",
          ["Scenario", "Sessions", "Isolation Forest", "Ensemble", "Risk Medium+", "Risk High+", "Median risk"],
          [["Account compromise", "15", "100", "100", "100", "100", "90.6"],
           ["Mass exfiltration by an insider", "15", "100", "100", "100", "100", "90.2"],
           ["Stealthy exfiltration", "15", "7", "87", "100", "87", "74.7"],
           ["Privilege escalation", "30", "100", "100", "100", "100", "83.0"],
           ["Password spraying", "15", "100", "100", "100", "100", "86.9"]],
          [4.6, 1.9, 2.2, 2.1, 2.1, 2.0, 2.1]),
    P("The hardest scenario is stealthy exfiltration: Isolation Forest alone notices it in 7 % of cases, the "
      "ensemble in 87 %. This is the main argument for the ensemble. The privilege escalation scenario has "
      "twice as many sessions because two accounts take part in it."),

    H2("3.6 Detection of low-and-slow exfiltration", key="s3e_6"),
    P("Cumulative metrics detect 10 of 12 campaigns of split exfiltration, whereas session-level tools notice "
      "only 4. The experiment was carried out on the same data as in Section 3.5."),
    P("Half of the users (12 of 24) run a campaign: five working days, 15 short sessions, 52 confidential "
      "documents on average. The other 12 work as usual; false positives are counted for them. The unit of "
      "evaluation is a campaign (Table {T:t3_8})."),
    TABLE("t3_8", "Detection of low-and-slow exfiltration",
          ["Metric", "Value"],
          [["Campaign sessions with an alert of Medium level or higher", "15 %"],
           ["Campaigns with such an alert in at least one session", "33 % (4 of 12)"],
           ["Campaigns with an ensemble alert in at least one session", "25 % (3 of 12)"],
           ["Campaigns detected by the 7-day cumulative indicator", "83 % (10 of 12)"],
           ["Campaigns for which an incident was opened", "92 % (11 of 12)"],
           ["Campaign day on which the cumulative indicator fired (median)", "2nd of 5"],
           ["Share of documents exfiltrated by that moment (median)", "35 %"],
           ["Peak user risk during the campaign (median)", "76.6"],
           ["False cumulative alerts for the 12 users without a campaign", "0"]],
          [12.0, 5.0]),
    P("Detection is not instantaneous: by the time of the alert the intruder manages to exfiltrate about a "
      "third of the documents. The cumulative indicator missed two campaigns: the larger an employee's regular "
      "volume of document work, the smaller the relative excess. For one of them an incident was still opened "
      "thanks to other alerts."),
    P("The cumulative alert on the testbed is shown in Figure {F:f3_slow}. It contains the observed 7-day "
      "volume, the typical value for such a period, the user's historical maximum, the deviation in standard "
      "deviations and all exceeded metrics. Below are the events that make up the sum, so the analyst does not "
      "need to look for them."),
    FIG("f3_slow", "docs/thesis/img/console_alert_slow.png",
        "Alert “Cumulative low-and-slow exfiltration (7 days)”", crop=(450, 0, 2880, 1660)),
    P("In the user card the dynamics of exfiltration is shown as a chart of downloads per day (Figure "
      "{F:f3_daily}). The dashed line marks the 95th percentile of an ordinary day: several days in a row above "
      "the line without session alerts are the typical picture of low-and-slow exfiltration."),
    FIG("f3_daily", "docs/thesis/img/console_user_daily.png", "Chart of downloads per day in the user card",
        crop=(475, 0, 2850, 760)),

    H2("3.7 Evaluation on the CERT r4.2 dataset", key="s3e_7"),
    P("On the CERT r4.2 dataset the system detected 26 of 70 labelled insiders (37 %) while falsely raising the "
      "risk of 8 of 200 regular employees (4 %). The dataset was created independently of the system "
      "[@cert_dataset], so this is the main quality evaluation of the work."),
    H3("3.7.1 Setup"),
    P("The dataset describes an organisation of 1,000 employees over 17 months and contains 70 labelled "
      "insiders in three scenarios. The experiment uses the logon, removable device and file copy logs. The "
      "web log and e-mail were not used."),
    LI("**Users.** All 70 insiders and a random sample of 200 regular employees; 520,034 events.",
       "**Training.** The first 60 days; insiders in the dataset start acting later.",
       "**Testing.** The history is replayed in order in 30-day steps. Detection is performed by a model "
       "trained only on the past; after each step profiles and models are retrained on the last 60 days "
       "(15 retrainings).",
       "**No tuning.** Thresholds and weights are the same as on synthetic data. There are no analyst verdicts: "
       "nobody removes false positives."),
    P("An insider is considered detected if their risk reached 61 during the labelled period, that is, an "
      "incident would have been opened."),
    H3("3.7.2 Results"),
    P("Results by scenario are given in Table {T:t3_9}, summary metrics in Table {T:t3_10}."),
    TABLE("t3_9", "Detection of CERT r4.2 insiders by scenario",
          ["Scenario", "Insiders", "Risk reached High", "Alert Medium or higher", "Peak risk (median)"],
          [["1. Out-of-hours logon and removable media", "30", "25", "30", "76.5"],
           ["2. Data theft before leaving", "30", "1", "11", "0.0"],
           ["3. Administrator: keylogger and another user's account", "10", "0", "6", "37.3"]],
          [6.6, 2.2, 2.6, 2.8, 2.8]),
    TABLE("t3_10", "Summary metrics on CERT r4.2",
          ["Metric", "Value"],
          [["Insiders detected", "26 of 70 (37 %)"],
           ["Regular employees whose risk reached High at least once", "8 of 200 (4 %)"],
           ["Precision at the user level", "76 % (26 of 34)"],
           ["Days with High risk per 1,000 working days of a regular employee", "1.58"],
           ["Alerts of Medium or higher per regular employee per month", "0.29"],
           ["Malicious sessions with an alert of Medium or higher", "89 of 385 (23 %)"],
           ["Normal sessions with an alert of Medium or higher", "809 of 101,094 (0.8 %)"],
           ["From the start of the labelled period to High risk (median)", "less than a day"]],
          [12.0, 5.0]),
    H3("3.7.3 Analysis by scenario"),
    P("Scenario 1 is detected well: 25 of 30, and all 30 have a Medium alert. The intruder signs in at night "
      "and connects a removable device they have never used before; the indicators “Sign-in at an unusual "
      "time”, “First use of removable media” and the ensemble score fire."),
    P("Scenario 2 is almost not detected: 1 of 30. All 30 insiders connected devices about 10 times a week "
      "before, and 16–37 times during the labelled period with a personal maximum of 13–19 (31 for one of "
      "them). An excess of 1.3–2 times is below the system thresholds, which were not tuned to the dataset "
      "labels. The main feature of the scenario — visits to job search sites — is in the web log."),
    P("Scenario 3 is not detected: 0 of 10. In the logs used, the administrator has only a few events. "
      "Downloading the keylogger is visible in the web log, the mass mailing in e-mail, and the sign-in under "
      "the manager's account belongs to another user."),
    H3("3.7.4 Changes to the system after the experiments"),
    P("The first run on the dataset revealed a weakness that synthetic data did not show. On a trial sample "
      "22 % of normal sessions received a Medium alert. The reason: 13 administrators work on 300–400 "
      "different computers, and the “Sign-in from a new device” indicator fired on every sign-in."),
    P("Two changes were made as a result. The share of sessions started from a new device was added to the "
      "profile: if it exceeds 10 %, a new device is not considered an anomaly. The rule for excluding sessions "
      "from training was relaxed: a single low- or medium-level alert no longer prevents the profile from "
      "adapting to changes. After that the share of flagged normal sessions in the full run was 0.8 %."),
    P("Both changes were made based on the behaviour of regular employees, not on the insider labels. They "
      "have a price: before the changes the insiders of scenario 3 were formally “detected”, but only because "
      "the administrators' risk was permanently inflated."),
]
