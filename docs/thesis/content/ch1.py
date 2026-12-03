from .blocks import EQ, H1, H2, LI, OL, P, TABLE

BLOCKS = [
    H1("1 ANALYTICAL PART", key="ch1"),

    H2("1.1 Insider threats and account compromise", key="s1_1"),
    P("An insider threat is a threat posed by a person who has or had authorised access to an organisation's "
      "resources and uses that access, intentionally or unintentionally, to harm the organisation "
      "[@cert_guide]. Insiders include current and former employees, contractors and business partners. The "
      "key feature of the threat is that the intruder is already inside the perimeter: they do not need to "
      "bypass authentication and access control, and their actions are performed with the regular functions "
      "of the information system."),
    P("The literature distinguishes three types of insiders (Table {T:t1_insiders}) [@homoliak], [@salem]. From "
      "the detection point of view they are joined by an external attacker who has taken over an employee's "
      "account: in the logs this attacker looks like a legitimate user but behaves differently from the "
      "account owner. Behaviour analytics systems therefore treat account compromise together with insider "
      "threats."),
    TABLE("t1_insiders", "Types of insiders and how they appear in event logs",
          ["Type", "Motive and actions", "Indicators in the logs"],
          [["Malicious insider", "Profit, revenge, preparing to join a competitor: data theft, sabotage, fraud",
            "Growing download volume, access to other people's and confidential data, out-of-hours work, "
            "removable media"],
           ["Negligent employee", "Unintentional policy violations: forwarding data to personal e-mail, "
            "using unprotected media", "Unusual data transfer channels, one-off download spikes"],
           ["Compromised account", "An external attacker acts on behalf of an employee after phishing, "
            "password guessing or credential theft", "New device, country, network, sign-in time; bursts of "
            "failed sign-ins; permission discovery"]],
          [4.0, 6.5, 6.5]),
    P("The damage caused by insider incidents is large and growing. In 2023 the average annual cost per "
      "organisation was 16.2 million US dollars, and the average time to contain an incident was 86 days "
      "[@ponemon]. According to IBM, breaches initiated by a malicious insider cost more than most other "
      "breach types [@ibm]. Verizon's annual report records the human element in the majority of investigated "
      "breaches and a consistently high share of attacks using stolen credentials [@dbir]."),
    P("The threat is especially relevant for an educational organisation. University information systems "
      "store personal data of students and staff, academic records, financial and HR documents, and hundreds "
      "of lecturers and administrative staff with different roles have access to them. Typical scenarios are "
      "exporting the student register, changing grades, using the account of a dismissed employee and signing "
      "in under someone else's account after a phishing campaign."),
    P("The indicators of insider activity are weak and ambiguous. An employee may really work at night before "
      "a reporting deadline or download many documents while preparing for accreditation. Detection is "
      "therefore based not on prohibitions but on comparison with the habitual behaviour of a specific person "
      "and their colleagues, and the decision is made from a combination of deviations."),

    H2("1.2 User and entity behaviour analytics", key="s1_2"),
    P("The term UBA (User Behavior Analytics) was introduced by Gartner for systems that identify threats from "
      "deviations of a user's behaviour from their profile. In 2015 entities — computers, applications, "
      "network addresses — were added to the definition, and the class was renamed UEBA [@gartner]. Entities "
      "matter because some attacks are not tied to a single user: password spraying across many accounts, "
      "for example, is only visible as the behaviour of one network address."),
    P("A typical UEBA system performs five tasks:"),
    OL("collecting and normalising events from different sources: authentication logs, application audit "
       "logs, endpoints, network devices;",
       "building profiles of normal behaviour for users, user groups and entities;",
       "detecting deviations with statistical methods, rules and machine learning models;",
       "aggregating deviations into a subject risk score and prioritising what to show the analyst;",
       "supporting investigation: event timeline, explanation of alerts, feedback from the analyst."),
    P("UEBA does not replace other security controls but complements them (Table {T:t1_classes}). A SIEM "
      "collects and correlates events by rules, but rules describe known attacks and are the same for all "
      "users. DLP inspects the content of transferred data but does not notice that an employee has suddenly "
      "started working with someone else's area. EDR analyses processes on an endpoint. UEBA fills the gap "
      "between them by answering the question whether this behaviour is normal for this particular user."),
    TABLE("t1_classes", "The place of UEBA among security monitoring tools",
          ["Class", "Basis of detection", "Strength", "Limitation"],
          [["SIEM", "Correlation rules over events", "Broad source coverage, known attacks",
            "Same thresholds for everyone, many false positives"],
           ["DLP", "Content and channel inspection", "Control of confidential data",
            "Does not see behaviour changes, bypassed by encryption"],
           ["EDR", "Process behaviour on the endpoint", "Malware, attacker actions on a host",
            "Does not see actions in web applications"],
           ["UEBA", "Deviation from the user and entity profile", "Intruder with a legitimate account",
            "Needs history; false positives on legitimate changes"]],
          [2.2, 4.6, 5.0, 5.2]),
    P("The key requirements for UEBA follow from its purpose. First, explainability: the analyst must see what "
      "exactly deviated and by how much, otherwise they cannot make a decision and will stop trusting the "
      "system. Second, working without labelled data: there are almost no attack examples in a particular "
      "organisation, so the models are trained on normal behaviour. Third, robustness to legitimate changes: "
      "a new workstation or a change of position must not produce a flood of alarms. Fourth, a link to "
      "response: detection is valuable only if the intruder is stopped in time."),

    H2("1.3 Review of existing solutions", key="s1_3"),
    P("The review covers solutions that are used in practice and have public documentation: the built-in UEBA "
      "of Microsoft Sentinel, Splunk User Behavior Analytics, the machine learning module of Elastic Security, "
      "the OpenSearch anomaly detection plugin and the open Wazuh platform. Specialised commercial products "
      "(Exabeam, Securonix and others) are also on the market, but their internals are described only in "
      "marketing materials."),
    P("Microsoft Sentinel is a cloud SIEM. Its UEBA module builds profiles of users, hosts and addresses from "
      "Microsoft Entra ID sign-in logs, audit logs and Windows security events, enriches events with entity "
      "information and writes anomalous activities to a behaviour analytics table with an investigation "
      "priority [@sentinel]. The solution works only in the Azure cloud, is billed by data volume, and its "
      "algorithms and thresholds are closed."),
    P("Splunk User Behavior Analytics is a separate product working together with Splunk Enterprise Security. "
      "Unsupervised machine learning models detect anomalies, and chains of related anomalies are combined "
      "into threats with a risk score [@splunk]. The product requires its own infrastructure and licence."),
    P("Elastic Security contains prebuilt anomaly detection jobs: rare processes, unusual sign-in times, rare "
      "addresses and others. A job models the time series of a metric and produces an anomaly score from 0 to "
      "100 [@elastic_ml]. The feature is available only in paid subscriptions; profiles are built for "
      "individual metrics, and an overall user risk score from many deviations is produced by a separate "
      "module."),
    P("OpenSearch is an open fork of Elasticsearch with an Anomaly Detection plugin. The plugin applies the "
      "Random Cut Forest algorithm [@rcf] to time series of index aggregates and detects outliers in a stream "
      "[@opensearch_ad]. It is free, but it works with aggregates over time intervals rather than with user "
      "profiles and contains no risk model or investigation tools."),
    P("Wazuh is an open SIEM/XDR platform with endpoint agents. Detection is based on decoders and rules, file "
      "integrity monitoring and mapping to MITRE ATT&CK [@wazuh]. The platform has no built-in machine "
      "learning behaviour analytics."),
    P("A comparison of the solutions against criteria that matter for this work is given in Table "
      "{T:t1_products}."),
    TABLE("t1_products", "Comparison of behaviour analytics solutions",
          ["Criterion", "Microsoft Sentinel UEBA", "Splunk UBA", "Elastic Security ML", "OpenSearch AD",
           "Wazuh", "System developed"],
          [["Distribution", "Cloud subscription", "Commercial licence", "Paid subscription",
            "Open source", "Open source", "Open source"],
           ["Per-user profile", "Yes", "Yes", "Per metric", "No", "No", "Yes"],
           ["Machine learning", "Yes", "Yes", "Yes", "Random Cut Forest", "No", "Ensemble of three models"],
           ["Alert explanation", "Partial", "Partial", "Score and typical value", "Feature contribution",
            "Rule text", "Value, norm, deviation"],
           ["Subject risk score", "Priority 0–10", "Yes", "Separate module", "No", "Rule level",
            "0–100 with decay"],
           ["Slow exfiltration over many sessions", "Not documented", "Not documented", "No", "No", "No",
            "Day and 7-day windows"],
           ["Access restriction by risk", "Via other products", "Via SOAR", "Via SOAR", "No",
            "Active response", "Built-in adaptive access"],
           ["Open algorithms", "No", "No", "Partly", "Yes", "Yes", "Yes"]],
          [3.0, 2.4, 2.1, 2.3, 2.1, 2.0, 3.1], font=10),
    P("The review shows that full behaviour analytics with user profiles, risk scoring and response is "
      "available only in closed commercial products, while open solutions are limited to rules or analysis of "
      "aggregates. None of the reviewed solutions explicitly documents the detection of exfiltration split "
      "into many small sessions. This justifies the development of an open system in which all algorithms "
      "are described and verifiable."),

    H2("1.4 Methods for detecting anomalies in behaviour", key="s1_4"),
    P("An anomaly is an observation that differs markedly from most others and may have been generated by a "
      "different mechanism [@chandola], [@aggarwal]. In UEBA an observation is a user action or session "
      "described by a feature vector. Since labelled attacks are scarce, unsupervised methods or methods "
      "trained only on normal data (novelty detection) are used."),
    P("Statistical methods and rules compare a metric with a threshold: an absolute one (more than 100 "
      "downloads) or a relative one (more than three standard deviations above the user's mean). They are "
      "simple and easy to explain, but each rule sees a single metric and misses an unusual combination of "
      "moderate deviations."),
    P("Isolation Forest [@iforest] is based on the idea that an anomalous point is easier to separate from the "
      "rest. An ensemble of trees is built: at each node a random feature and a random split value are "
      "chosen. Anomalous points are isolated in fewer splits, that is, they end up closer to the root. The "
      "anomaly score of a point x is calculated by formula ({E:e1_if}):"),
    EQ("e1_if", "s(x,n)=2^(-E(h(x))/c(n))"),
    P("where h(x) is the path length to the leaf containing the point, E(h(x)) is its average over the trees "
      "of the ensemble, n is the subsample size used to build a tree, and c(n) is the average path length of "
      "an unsuccessful search in a binary tree, which normalises the score (formula ({E:e1_cn})):"),
    EQ("e1_cn", "c(n)=2H(n-1)-2(n-1)/n"),
    P("where H(i) is the harmonic number, approximately ln i + 0.5772. Values of s close to 1 indicate an "
      "anomaly, values below 0.5 indicate a normal point. The method has linear complexity, does not require "
      "feature scaling and is robust to irrelevant features."),
    P("Local Outlier Factor (LOF) [@lof] compares the local density of a point with the density of its "
      "neighbours. For a point p, its k nearest neighbours N_{k}(p) are found and the local reachability "
      "density lrd_{k} is computed as the inverse of the mean reachability distance to the neighbours. The "
      "outlier factor is calculated by formula ({E:e1_lof}):"),
    EQ("e1_lof", "LOF_k (p)=(∑_(o∈N_k (p))▒〖lrd_k (o)〗)/(|N_k (p)|·lrd_k (p))"),
    P("A value close to 1 means that the point lies in a region of the same density as its neighbours; values "
      "well above 1 mean that it lies in a sparse region. LOF detects local outliers well in data with "
      "clusters of different density, but its training complexity is quadratic and it is sensitive to "
      "duplicates."),
    P("One-Class SVM [@ocsvm] builds a boundary in the kernel-induced feature space that separates the bulk of "
      "the training points from the origin. The decision function is given by formula ({E:e1_ocsvm}):"),
    EQ("e1_ocsvm", "f(x)=sgn(∑_(i=1)^n▒〖α_i K(x_i,x)〗-ρ)"),
    P("where K is the kernel function (a radial basis function in this work), α_{i} are the support vector "
      "coefficients and ρ is the offset. The parameter ν sets an upper bound on the fraction of training "
      "points that may fall outside the boundary. The method gives a smooth boundary of the normal region, "
      "but its training is also quadratic in the number of points."),
    P("Neural methods include autoencoders [@autoencoder], which learn to reconstruct normal vectors and give "
      "a large reconstruction error on anomalous ones, and recurrent networks that model sequences of actions. "
      "In [@tuor] deep and recurrent networks are applied to event streams of the CERT dataset; [@le] "
      "compares detection quality at different data granularities: session, user-day and user-week. The "
      "review [@yuan] notes that deep models require large amounts of data, are hard to explain and in most "
      "studies are evaluated on the same synthetic datasets."),
    P("A summary of the methods is given in Table {T:t1_methods}."),
    TABLE("t1_methods", "Anomaly detection methods for UEBA",
          ["Method", "Principle", "Advantages", "Disadvantages"],
          [["Threshold rules", "Comparing a metric with a threshold or z-score", "Simplicity, explainability",
            "See one metric; thresholds need tuning"],
           ["Isolation Forest", "Isolation path length in random trees", "Linear complexity, robustness, "
            "no scaling requirements", "Weaker on local outliers"],
           ["Local Outlier Factor", "Comparing local density with neighbours", "Outliers in regions of "
            "different density", "Quadratic complexity, sensitive to duplicates"],
           ["One-Class SVM", "Boundary of the normal region in kernel space", "Smooth boundary, "
            "a single parameter ν", "Quadratic complexity, kernel choice"],
           ["Autoencoder", "Vector reconstruction error", "Non-linear feature dependencies",
            "Needs data and architecture tuning, weak explainability"],
           ["Recurrent networks", "Predicting the next action", "Take the order of actions into account",
            "Large data volumes, operational complexity"]],
          [3.2, 4.6, 4.4, 4.8]),
    P("No single method outperforms the others on all types of anomalies, so an ensemble of models with "
      "different principles is a common technique. A separate problem is the false positive rate. Since attack "
      "sessions are thousands of times rarer than normal ones, even a false positive rate of 1 % produces more "
      "alarms than real attacks [@axelsson]. Moreover, models that perform well in the laboratory often "
      "degrade in a real environment because of its diversity [@sommer]. In this work the machine learning "
      "models are therefore complemented by explainable indicators, and the decision is made on the total "
      "risk rather than on a single alert."),

    H2("1.5 Datasets for evaluation", key="s1_5"),
    P("Real organisational logs with labelled insider incidents are practically never published: they contain "
      "personal data and trade secrets. Research therefore relies on a small number of open datasets "
      "(Table {T:t1_datasets})."),
    TABLE("t1_datasets", "Open datasets for evaluating insider detection",
          ["Dataset", "Content", "Labels", "Use"],
          [["CERT Insider Threat r4.2", "Synthetic organisation: 1,000 employees, 17 months; logons, removable "
            "devices, files, e-mail, web, LDAP", "70 insiders in three scenarios", "Main evaluation dataset of "
            "this work"],
           ["CERT Insider Threat r6.2", "4,000 employees, the same log types", "Single insiders in five "
            "scenarios", "Testing on very rare attacks"],
           ["LANL Cyber-Security Events", "Authentication, processes and network flows of a real network over "
            "58 days", "Red team events", "Account compromise, no exfiltration"],
           ["Own synthetic data", "Behaviour generator of university portal employees", "Complete, by scenario",
            "Debugging the pipeline and testing all indicators"]],
          [3.6, 6.2, 3.4, 3.8]),
    P("The CERT datasets were created by the Software Engineering Institute of Carnegie Mellon University from "
      "models of employee behaviour and scenarios based on real cases [@glasser], [@cert_dataset]. Release "
      "r4.2 has a relatively large number of insiders, which makes statistically meaningful estimates "
      "possible. The LANL dataset [@lanl] contains real but anonymised events from a national laboratory "
      "network and is suitable for testing account compromise detection."),
    P("Synthetic datasets have a known limitation: the behaviour model built into the generator is simpler than "
      "reality. This work therefore uses two kinds of data: its own generator for testing every mechanism of "
      "the system, and the CERT r4.2 dataset, created independently of the system, for the main quality "
      "evaluation without threshold tuning."),
    P("Detection quality is evaluated with binary classification metrics: precision, recall, F1 score and "
      "false positive rate (FPR), as well as the areas under the ROC curve and under the precision-recall "
      "curve. With a strong class imbalance the latter is more informative [@saito]."),

    H2("1.6 Regulatory framework and standards", key="s1_6"),
    P("Requirements for monitoring user activity and detecting insider threats are contained in international "
      "standards and national legislation (Table {T:t1_standards})."),
    TABLE("t1_standards", "Regulatory documents and their requirements for the system",
          ["Document", "Provisions", "How they are addressed"],
          [["ISO/IEC 27001:2022, ISO/IEC 27002:2022 [@iso27001], [@iso27002]", "Controls 8.15 Logging, "
            "8.16 Monitoring activities, 5.18 Access rights, 6.5 Responsibilities after termination or change "
            "of employment", "Central log collection, behaviour monitoring, control of leaving employees"],
           ["NIST SP 800-53 Rev. 5 [@nist80053]", "AC-2(12) account monitoring for atypical usage; AU-6 audit "
            "record review; SI-4 system monitoring; PM-12 insider threat program", "Sign-in context "
            "indicators, profiles, analyst console"],
           ["NIST SP 800-207 [@nist800207]", "Continuous evaluation of trust in the subject on every request",
            "Adaptive access by current risk"],
           ["NIST SP 800-61 Rev. 2 [@nist80061]", "Incident handling life cycle", "Alerts, incidents, "
            "investigations with a verdict"],
           ["NIST SP 800-92 [@nist80092]", "Security log management", "Normalisation, storage and search of "
            "events"],
           ["MITRE ATT&CK [@attack]", "Knowledge base of adversary tactics and techniques", "Mapping of "
            "indicators and scenarios to techniques"],
           ["Law of the Republic of Kazakhstan “On Personal Data and Their Protection” [@law_pd]", "Protection "
            "of personal data, proportionality of processing", "Only service logs are processed; synthetic "
            "data in the testbed"],
           ["Law of the Republic of Kazakhstan “On Informatization” [@law_inf]", "Security of informatization "
            "objects", "Monitoring and incident response"]],
          [4.8, 6.4, 5.8]),
    P("The ethical aspect deserves a separate note. Monitoring employee behaviour affects their privacy, so the "
      "system must process only service events of information systems, must not analyse the content of "
      "correspondence and must be used under an approved security policy of which employees are informed. "
      "All personal data in the demonstration testbed are randomly generated."),

    H2("1.7 Intruder model", key="s1_7"),
    P("The intruder model defines whom the system protects against and which actions it must detect. Five "
      "types of intruders are considered (Table {T:t1_intruders}). All of them act through the regular web "
      "interface of the information system or the regular tools of a workstation."),
    TABLE("t1_intruders", "Intruder model",
          ["Type", "Goal", "Capabilities", "Expected indicators", "ATT&CK techniques"],
          [["I1. Malicious insider", "Data theft", "Legitimate access to the data of their role",
            "Bulk or time-stretched downloading, growth of access to confidential data", "T1213, T1020, T1030"],
           ["I2. Leaving employee", "Taking data before departure", "Legitimate access, removable media",
            "Removable device connections, file copying, out-of-schedule work", "T1052.001, T1005"],
           ["I3. Abusive administrator", "Privilege expansion, hidden access", "Management of accounts and "
            "roles", "Granting privileges, creating accounts in an unusual context", "T1098, T1136"],
           ["I4. External attacker with a stolen account", "Access to data on behalf of an employee",
            "Employee's password", "New device, country, time; permission discovery; exfiltration",
            "T1078, T1087, T1083"],
           ["I5. External attacker guessing passwords", "Obtaining an account", "Network access to the sign-in "
            "page", "Bursts of failed sign-ins, many accounts tried from one address", "T1110, T1110.003"]],
          [3.3, 2.7, 3.2, 5.0, 2.8], font=11),
    P("It is assumed that the intruder has no access to the UEBA system itself or its logs and cannot delete "
      "events from the source audit log. The intruder may know about the monitoring and try to act "
      "inconspicuously: work during office hours from their usual computer and split the exfiltration into "
      "small portions. The latter scenario is especially important: each individual session of such an "
      "intruder looks normal."),
    P("Out of scope are intruders who bypass the monitored system (photographing the screen, passing data "
      "verbally), attacks on UEBA itself, and abuses that do not differ in behaviour from ordinary work, for "
      "example a one-off viewing of a single document without subsequent download."),

    H2("1.8 Statement of the problem", key="s1_8"),
    P("The analysis shows that detecting an intruder with a legitimate account requires a system that "
      "compares each user's behaviour with their own norm, explains the deviations found, accumulates weak "
      "signals into a risk score and links it to response. No open solution combining these properties was "
      "found."),
    P("The purpose of the diploma project is to develop a UEBA system based on machine learning methods for "
      "detecting anomalies in user behaviour and identifying insider threats."),
    P("To achieve this purpose, the following tasks must be solved:"),
    OL("design a system architecture in which event ingestion is separated from processing and events from "
       "different sources are mapped to a single schema;",
       "design a user behaviour profile and a set of session features normalised against the profile;",
       "implement an ensemble of anomaly detection models trained only on normal behaviour;",
       "design explainable indicators, including cumulative metrics for low-and-slow exfiltration, and map "
       "them to MITRE ATT&CK techniques;",
       "design a subject risk model and an adaptive access mechanism in the protected system;",
       "implement an MVP with an event source and an analyst console;",
       "evaluate detection quality on simulated attacks and on an independent dataset."),
    P("Requirements for the result: real-time processing (features are recomputed on every event), "
      "explainability of every alert, no event loss when the bus or the search index fails, and reproducible "
      "experiments."),

    H2("1.9 Object, subject, novelty and practical significance", key="s1_9"),
    P("The object of study is the process of detecting insider threats and account compromise in an "
      "organisation's information systems. The subject of study is the methods of building user behaviour "
      "profiles, detecting anomalies with unsupervised machine learning and scoring risk."),
    P("Scientific novelty of the work:"),
    LI("normalisation of volume features of a session against the user's personal profile on a logarithmic "
       "scale is proposed, which allows a single model to be trained for users with different workloads;",
       "a hybrid risk model is proposed in which the calibrated ensemble score and the weights of explainable "
       "indicators are summed with exponential decay and saturation;",
       "cumulative daily and seven-day indicators with a double exceedance condition (deviation from history "
       "and exceeding the personal maximum) are proposed for detecting split exfiltration;",
       "it is shown that taking the share of “new” sessions into account in the profile eliminates mass "
       "false positives of contextual indicators for administrators."),
    P("Practical significance: the system is applicable to the audit logs of any information system mapped to "
      "ECS, is deployed with Docker Compose, restricts the intruder's access without an administrator and "
      "exports detection rules in the Sigma format."),
    P("Scope limits: the system does not replace SIEM, DLP or EDR; production operation, clustering of "
      "storage and distributed model training are outside the scope of the work."),

    H2("Conclusions to the chapter", key="s1_out"),
    P("The first chapter analysed insider threats and the UEBA class of systems. It was shown that an intruder "
      "with a legitimate account can only be detected by deviations of behaviour from the norm, and that the "
      "indicators are weak and must be accumulated. The review of solutions showed that behaviour analytics "
      "with user profiles, risk scoring and response is available in closed commercial products, while open "
      "tools are limited to rules and analysis of aggregates. Anomaly detection methods were reviewed, and an "
      "ensemble of Isolation Forest, Local Outlier Factor and One-Class SVM combined with explainable "
      "indicators was chosen. Evaluation datasets were selected, the requirements of standards were taken "
      "into account, an intruder model was built and the problem was stated."),
]
