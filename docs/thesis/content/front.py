"""Title pages, assignment, schedule and abstracts (English edition, as in the sample).

Text in ⟪…⟫ is data you fill in yourself (names, programme code, positions); it is highlighted in
yellow in the document. Markers §…§ are replaced with numbers by the builder and the Word macro.
"""

YEAR = "2026"
CITY = "Almaty"
TOPIC = ("Development of a UEBA System Based on Machine Learning Methods for Detecting Anomalies "
         "in User Behaviour and Identifying Insider Threats")

# Authors (Latin spelling as in the sample; check it against the spelling in your documents)
STUDENTS = [
    ("Makhanov Arystanbek", "Makhanov A.S."),      # Маханов Арыстанбек Сұлтанбекұлы
    ("Yuldashov Atabek", "Yuldashov A.Sh."),       # Юлдашов Атабек Шавкатович
    ("Abayev Iliyas", "Abayev I.K."),              # Абаев Ілияс Құралбекұлы
]
ADVISOR_SHORT = "⟪Surname N.⟫"
HEAD_TITLE = "⟪academic degree, position⟫"
HEAD_NAME = "⟪N. Surname⟫"
PROGRAM = "⟪6B06___ – name of the educational programme⟫"
COMPLIANCE = "⟪N. Surname, position⟫"

MINISTRY = "MINISTRY OF SCIENCE AND HIGHER EDUCATION OF THE REPUBLIC OF KAZAKHSTAN"
UNIVERSITY = "INTERNATIONAL INFORMATION TECHNOLOGY UNIVERSITY"
FACULTY = "FACULTY OF COMPUTER TECHNOLOGIES AND CYBERSECURITY"
DEPARTMENT = "DEPARTMENT OF CYBERSECURITY"

INITIAL_DATA = (
    "Audit log of the UniPortal university portal (24 employees in six roles, 200 students, 52 documents "
    "with different classification levels); Windows Security events 4624, 4625, 4634 and 4672; CERT Insider "
    "Threat Test Dataset r4.2 (logon, removable-device and file-copy logs). Software stack: Python 3.12, "
    "FastAPI, scikit-learn, PyTorch, Apache Kafka 3.9, OpenSearch 2.19, SQLite, Docker Compose. Event schema: "
    "Elastic Common Schema 8.11; attack technique taxonomy: MITRE ATT&CK. Hardware: a single workstation "
    "(Intel Core i5-11300H, 16 GB RAM)."
)

ISSUES = [
    "Analyse insider threats, existing UEBA solutions and methods for detecting anomalies in user behaviour; "
    "build an intruder model.",
    "Design the architecture of the UEBA system: event ingestion through a message bus, normalisation to the "
    "Elastic Common Schema, an operational store and a search index.",
    "Design the behaviour profile, the session features and an ensemble of Isolation Forest, Local Outlier "
    "Factor and One-Class SVM models.",
    "Design explainable indicators mapped to MITRE ATT&CK, a time-decaying risk model and an adaptive access "
    "mechanism.",
    "Implement an MVP: a university portal as the event source, the detection service and a SOC analyst console.",
    "Evaluate detection quality on simulated attack scenarios and on the independent CERT r4.2 dataset; verify "
    "fault tolerance and performance.",
]

ATTACHMENTS = [
    "1. The source code and explanatory note;",
    "2. Project presentation;",
    "3. Electronic version of the diploma project.",
]

# Winter final attestation for students with an extended period of study (2026–2027 academic year)
CALENDAR = [
    ("Determination and approval of the diploma project topic", "01.09.2026 – 19.09.2026"),
    ("Pre-diploma internship (in parallel with theoretical study): collection and analysis of materials, "
     "design of the system", "21.09.2026 – 24.10.2026"),
    ("Submission of internship reports", "26.10.2026 – 07.11.2026"),
    ("Preparation of the diploma project: implementation of the MVP, experiments, writing the explanatory note",
     "09.11.2026 – 30.11.2026"),
    ("Plagiarism check of the diploma project", "09.11.2026 – 30.11.2026"),
    ("Diploma project defence", "18.12.2026"),
]

ANNOTATION_KZ = [
    "Дипломдық жоба ақпараттық жүйе пайдаланушыларының қалыпты мінез-құлық профильдерін құратын және "
    "машиналық оқыту әдістерінің көмегімен есептік жазбаның бұзылуына және инсайдерлік қауіптерге тән "
    "ауытқуларды анықтайтын UEBA-жүйесін (User and Entity Behavior Analytics) әзірлеуге арналған. Жүйе "
    "оқиғаларды Apache Kafka шинасы арқылы қабылдайды, оларды Elastic Common Schema сызбасына келтіреді, "
    "әрбір сессияны Isolation Forest, Local Outlier Factor және One-Class SVM модельдерінің ансамблімен "
    "және MITRE ATT&CK техникаларымен байланыстырылған 24 түсіндірмелі индикатормен бағалайды, "
    "субъектінің динамикалық тәуекелін есептейді және соған сәйкес қорғалатын жүйеге қолжетімділікті "
    "шектейді.",
    "Ең аз өміршең өнім іске асырылды: оқиғалар көзі болып табылатын оқу порталы, анықтау сервисі және "
    "SOC талдаушысының консолі. Синтетикалық шабуыл сценарийлерінде гибридті тәуекел бағалауы 90 шабуыл "
    "сессиясының 88-ін 738 қалыпты сессияға бір жалған іске қосылумен анықтады; жинақтаушы көрсеткіштер "
    "деректерді шағын бөліктермен шығарудың 12 науқанының 10-ын анықтады. Тәуелсіз CERT r4.2 деректер "
    "жинағында жүйе 70 инсайдердің 26-сын анықтады, ал қалыпты қызметкерлердің 4 %-ында тәуекел жалған "
    "түрде жоғарылады.",
    "Дипломдық жобада §PAGES§ бет, §TABLES§ кесте, §FIGURES§ сурет, §REFS§ сілтеме және §APPS§ қосымша берілген.",
    "",
    "Кілттік сөздер: UEBA, ИНСАЙДЕРЛІК ҚАУІПТЕР, МІНЕЗ-ҚҰЛЫҚ ТАЛДАУЫ, АУЫТҚУЛАРДЫ АНЫҚТАУ, "
    "МАШИНАЛЫҚ ОҚЫТУ, ISOLATION FOREST, ТӘУЕКЕЛДІ БАҒАЛАУ, MITRE ATT&CK, CERT R4.2.",
]

ANNOTATION_RU = [
    "Дипломный проект посвящён разработке UEBA-системы (User and Entity Behavior Analytics), которая "
    "строит профили нормального поведения пользователей информационной системы и с помощью методов "
    "машинного обучения выявляет отклонения, характерные для компрометации учётных записей и инсайдерских "
    "угроз. Система принимает события через шину Apache Kafka, приводит их к схеме Elastic Common Schema, "
    "оценивает каждую сессию ансамблем моделей Isolation Forest, Local Outlier Factor и One-Class SVM и "
    "24 объяснимыми индикаторами с привязкой к техникам MITRE ATT&CK, вычисляет динамический риск "
    "субъекта и в зависимости от него ограничивает доступ в защищаемой системе.",
    "Реализован минимально жизнеспособный продукт: учебный портал — источник событий, сервис обнаружения "
    "и консоль аналитика SOC. На моделируемых сценариях атак гибридная оценка риска обнаружила 88 из 90 "
    "атакующих сессий при одном ложном срабатывании на 738 обычных сессий; накопительные показатели "
    "выявили 10 из 12 кампаний выгрузки данных малыми порциями. На независимом наборе данных CERT r4.2 "
    "система обнаружила 26 из 70 инсайдеров при ложном повышении риска у 4 % обычных сотрудников.",
    "Дипломный проект содержит §PAGES_RU§, §TABLES_RU§, §FIGURES_RU§, §REFS_RU§, §APPS_RU§.",
    "",
    "Ключевые слова: UEBA, ИНСАЙДЕРСКИЕ УГРОЗЫ, ПОВЕДЕНЧЕСКАЯ АНАЛИТИКА, ОБНАРУЖЕНИЕ АНОМАЛИЙ, "
    "МАШИННОЕ ОБУЧЕНИЕ, ISOLATION FOREST, ОЦЕНКА РИСКА, MITRE ATT&CK, CERT R4.2.",
]

ANNOTATION_EN = [
    "This diploma project develops a UEBA (User and Entity Behavior Analytics) system that builds "
    "profiles of the normal behaviour of information-system users and applies machine learning to detect "
    "deviations typical of account compromise and insider threats. The system ingests events through an "
    "Apache Kafka bus, normalises them to the Elastic Common Schema, scores every session with an ensemble "
    "of Isolation Forest, Local Outlier Factor and One-Class SVM models and with 24 explainable indicators "
    "mapped to MITRE ATT&CK techniques, computes a time-decaying risk score per subject and uses it to "
    "restrict access in the protected system.",
    "A minimum viable product was implemented: a university portal acting as the event source, the "
    "detection service and a SOC analyst console. On simulated attack scenarios the hybrid risk score "
    "detected 88 of 90 attack sessions with one false positive per 738 normal sessions, and cumulative "
    "indicators detected 10 of 12 low-and-slow exfiltration campaigns. On the independent CERT r4.2 "
    "dataset the system detected 26 of 70 insiders while raising the risk of 4 % of regular employees.",
    "The diploma project contains §PAGES§ pages, §TABLES§ tables, §FIGURES§ figures, §REFS§ references, "
    "and §APPS§ appendices.",
    "",
    "Keywords: UEBA, INSIDER THREATS, BEHAVIOR ANALYTICS, ANOMALY DETECTION, MACHINE LEARNING, "
    "ISOLATION FOREST, RISK SCORING, MITRE ATT&CK, CERT R4.2.",
]
