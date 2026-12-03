from .blocks import APPENDIX, CODE, P, TABLE, TITLE

CONCLUSION = [
    TITLE("CONCLUSION", key="conclusion"),
    P("In this diploma project the Baqylau UEBA system was developed. It builds profiles of the normal "
      "behaviour of users, detects deviations with machine learning methods and explainable indicators, scores "
      "the risk of each subject and, depending on it, restricts access in the protected information system. "
      "The purpose of the work has been achieved and all tasks have been solved."),
    P("The analytical part showed that an intruder with a legitimate account — a malicious insider or an "
      "external attacker who has obtained an employee's password — can only be detected by deviations of "
      "behaviour from the norm. The review of solutions showed that behaviour analytics with user profiles, "
      "risk scoring and response is available in closed commercial products. An intruder model of five types "
      "mapped to MITRE ATT&CK techniques was built."),
    P("In the design, ten functional and five non-functional requirements were defined. The architecture "
      "separates event ingestion from processing with an Apache Kafka bus, and the detector's operational "
      "store from the OpenSearch search index; events from all sources are mapped to the Elastic Common "
      "Schema. Detection is a hybrid of an ensemble of Isolation Forest, Local Outlier Factor and One-Class "
      "SVM over 19 session features normalised against the personal profile and 24 explainable indicators, "
      "including cumulative daily and seven-day metrics. The subject's risk is calculated on a 0–100 scale "
      "with decay and determines the opening of an incident, the creation of an investigation and the "
      "adaptive access mode."),
    P("A minimum viable product was implemented: the detection service, the SOC analyst console and the "
      "university portal as the event source; the testbed is deployed with Docker Compose. The following "
      "results were obtained:"),
    P("— on simulated attack scenarios the hybrid risk score detected 88 of 90 attack sessions at the incident "
      "level with one false positive per 738 normal sessions; the model ensemble detected stealthy "
      "exfiltration in 87 % of cases versus 7 % for Isolation Forest alone;"),
    P("— cumulative metrics detected 10 of 12 low-and-slow exfiltration campaigns, which session-level tools "
      "noticed in only 4 cases out of 12, without false positives for users without a campaign;"),
    P("— on the independent CERT r4.2 dataset, without threshold tuning, 26 of 70 insiders were detected "
      "(25 of 30 in the scenario of out-of-hours logon with removable media) while the risk of 4 % of regular "
      "employees was falsely raised, which for an organisation of 1,000 employees corresponds to 1–2 "
      "incidents per working day;"),
    P("— the absence of event loss and duplicates when the bus or the search index fails, the consistency of "
      "the 15 exported Sigma rules with the system's indicators and a throughput of about 1,000 events per "
      "second in a single process were confirmed."),
    P("The experiments on the CERT dataset revealed a weakness that was invisible on synthetic data: mass "
      "false positives of contextual indicators for administrators who work on hundreds of computers. It was "
      "eliminated by taking the user's habitual novelty into account, after which the share of flagged normal "
      "sessions fell from 22 % to 0.8 %."),
    P("The main limitations of the work are related to the composition of the sources: scenarios that appear "
      "only in the web log and e-mail are not detected by the system. Further development includes connecting "
      "new sources, peer group analysis, models of action sequences and requesting a second authentication "
      "factor at medium risk."),
]

APPENDICES = [
    APPENDIX("app_struct", "A", "Project structure"),
    P("The directory structure of the project with the purpose of the main files is given below."),
    CODE([
        "Fable Ilyas/",
        "├── run.py                 start the testbed with one command",
        "├── docker-compose.yml     portal, UEBA, Kafka, OpenSearch, seeding",
        "├── Dockerfile, requirements.txt",
        "├── shared/                common settings and cryptography",
        "│   ├── settings.py        thresholds, paths, risk parameters",
        "│   └── security.py        PBKDF2, constant-time comparison",
        "├── portal/                UniPortal university portal — event source",
        "│   ├── app.py             routes, role-based access, adaptive access",
        "│   ├── audit.py, events.py  audit log and delivery to UEBA",
        "│   ├── trust.py           access decision request with a cache",
        "│   └── templates/, static/",
        "├── ueba/                  Baqylau UEBA detection service",
        "│   ├── api.py             REST API and console",
        "│   ├── bus.py             Kafka and the in-memory queue",
        "│   ├── pipeline.py        processing pipeline and training",
        "│   ├── normalizer.py      mapping to ECS",
        "│   ├── baseline.py        behaviour profiles",
        "│   ├── features.py        session features and windows",
        "│   ├── ml.py              model ensemble",
        "│   ├── detectors.py       24 indicators",
        "│   ├── risk.py, alerts.py risk, alerts, incidents",
        "│   ├── db.py, store.py    SQLite operational store",
        "│   ├── indexer.py         OpenSearch",
        "│   ├── notify.py          notifications",
        "│   ├── sigma.py           Sigma rule export",
        "│   ├── cert.py            reading the CERT r4.2 dataset",
        "│   └── static/            analyst console (JS, CSS)",
        "├── demo/                  behaviour and attack scenario generator",
        "├── scripts/               seed, evaluate, evaluate_cert, export_sigma, benchmark",
        "├── sigma/                 15 Sigma rules",
        "├── reports/               quality evaluation reports",
        "├── tests/                 77 automated Pytest tests",
        "└── docs/                  diagrams and explanatory note materials",
    ]),

    APPENDIX("app_indicators", "B", "List of indicators"),
    P("Table {T:tb_indicators} lists all indicators of the system with their weights in risk points and MITRE "
      "ATT&CK techniques."),
    TABLE("tb_indicators", "Indicators of anomalous behaviour",
          ["No.", "Indicator", "Group", "Points", "ATT&CK techniques"],
          [["1", "Sign-in from a new device", "Sign-in context", "15", "T1078"],
           ["2", "Sign-in from a new country", "Sign-in context", "25", "T1078"],
           ["3", "Sign-in from a new city", "Sign-in context", "12", "T1078"],
           ["4", "Sign-in from an unusual network", "Sign-in context", "8", "T1078"],
           ["5", "Sign-in at an unusual time", "Sign-in context", "12", "T1078"],
           ["6", "Burst of failed sign-ins", "Credentials", "15", "T1110"],
           ["7", "Successful sign-in after a burst of failures", "Credentials", "25", "T1110, T1078"],
           ["8", "Password spraying across many accounts", "Credentials", "30", "T1110.003"],
           ["9", "Successful sign-in from an address involved in spraying", "Credentials", "35", "T1110.003, T1078"],
           ["10", "Mass file download", "Data exfiltration", "30", "T1020"],
           ["11", "Anomalous volume of exported data", "Data exfiltration", "20", "T1020"],
           ["12", "Spike in access to confidential data", "Data exfiltration", "25", "T1213, T1005"],
           ["13", "Bulk record export", "Data exfiltration", "20", "T1213"],
           ["14", "Signs of automated activity", "Data exfiltration", "15", "T1020"],
           ["15", "First use of removable media", "Data exfiltration", "15", "T1052.001"],
           ["16", "Spike in removable media connections", "Data exfiltration", "20", "T1052.001"],
           ["17", "Daily export volume above normal", "Data exfiltration", "20", "T1213"],
           ["18", "Cumulative low-and-slow exfiltration (7 days)", "Data exfiltration", "30–60", "T1030, T1213"],
           ["19", "Series of access denials (permission discovery)", "Discovery", "15", "T1087, T1083"],
           ["20", "Unusual privileged actions", "Privileges", "30", "T1098"],
           ["21", "Granting administrator rights", "Privileges", "20", "T1098"],
           ["22", "Account received administrator rights", "Privileges", "20", "T1098, T1078"],
           ["23", "Account creation in an unusual context", "Privileges", "15", "T1136"],
           ["24", "Anomalous behaviour in a session (ensemble score)", "Model score", "up to 35", "—"]],
          [1.0, 7.2, 3.3, 1.6, 3.9]),
    P("The weight of indicator 24 equals 35 multiplied by the ensemble score; the weight of indicator 18 is "
      "calculated by formula ({E:e2_3})."),

    APPENDIX("app_code", "C", "Selected source code"),
    P("Listing C.1 – Calibration of ensemble model scores (ueba/ml.py)"),
    CODE([
        "def fit(self, X, seed=42):",
        "    self.scaler = StandardScaler().fit(X)",
        "    self.iforest = IsolationForest(n_estimators=200, max_samples=min(512, len(X)),",
        "                                   random_state=seed).fit(X)",
        "    unique = np.unique(np.round(self.scaler.transform(X), 3), axis=0)",
        "    if len(unique) > MAX_DISTANCE_SAMPLES:",
        "        idx = np.random.default_rng(seed).choice(len(unique), MAX_DISTANCE_SAMPLES,",
        "                                                 replace=False)",
        "        unique = unique[idx]",
        "    self.lof = LocalOutlierFactor(n_neighbors=min(35, len(unique) - 1),",
        "                                  novelty=True).fit(unique)",
        "    self.ocsvm = OneClassSVM(nu=0.01, gamma=\"scale\").fit(unique)",
        "    for name, scores in self.raw_scores(X).items():",
        "        q50, q_hi = np.percentile(scores, [50, CALIBRATION_QUANTILE])",
        "        self.calibration[name] = (float(q50), float(max(q_hi - q50, 1e-9)))",
        "    return self",
        "",
        "def score(self, X):",
        "    out = {}",
        "    for name, raw in self.raw_scores(X).items():",
        "        q50, spread = self.calibration[name]",
        "        out[name] = np.clip((raw - q50) / (2 * spread), 0.0, 1.0)",
        "    out[\"ensemble\"] = sum(WEIGHTS[name] * out[name] for name in WEIGHTS)",
        "    return out",
    ]),
    P("Listing C.2 – Risk decay and saturation (ueba/risk.py)"),
    CODE([
        "def aggregate(weighted_points: float) -> float:",
        "    return 100.0 * (1.0 - math.exp(-weighted_points / settings.RISK_SATURATION))",
        "",
        "def decay(age_seconds: float) -> float:",
        "    return 0.5 ** (max(age_seconds, 0.0) / (settings.RISK_HALF_LIFE_HOURS * 3600))",
    ]),
    P("Listing C.3 – Cumulative daily and 7-day indicator (ueba/detectors.py)"),
    CODE([
        "for period, rule in PERIOD_RULES.items():",
        "    totals, z_period = ctx.window[period], ctx.window[\"z_\" + period]",
        "    stats = ctx.window[\"periods\"][period]",
        "    if totals[\"sessions\"] < rule[\"min_sessions\"]:",
        "        continue",
        "    exceeded = [m for m in features.WINDOW_METRICS",
        "                if totals[m] >= rule[\"minimum\"][m] and z_period[m] >= Z_PERIOD",
        "                and totals[m] >= PERIOD_OVER_MAX * stats[m][4]]",
        "    z_strong, over_strong = rule[\"strong\"]",
        "    strong = [m for m in exceeded",
        "              if z_period[m] >= z_strong and totals[m] >= over_strong * stats[m][4]]",
        "    if len(exceeded) < 2 and not strong:",
        "        continue",
        "    lead = max(exceeded, key=lambda m: z_period[m])",
        "    points = None",
        "    if period == \"week\":",
        "        points = round(min(SLOW_POINTS_MAX, INDICATORS[\"slow_exfiltration\"][1]",
        "                           + 10 * (z_period[lead] - Z_PERIOD)), 1)",
    ]),
]
