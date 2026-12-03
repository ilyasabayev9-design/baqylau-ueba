from .blocks import P, TITLE

BLOCKS = [
    TITLE("INTRODUCTION", key="intro"),
    P("Most information security controls are designed against an external attacker: firewalls, intrusion "
      "detection systems and antivirus software look for malicious traffic and malicious code. Against an "
      "attacker who already holds a legitimate account they are of little use. An employee downloading "
      "documents before leaving the company, or an intruder who has guessed an employee's password, works "
      "through the regular functions of the information system, and every single action is permitted by the "
      "access policy. According to the Ponemon Institute, the average annual cost of insider-related "
      "incidents reached 16.2 million US dollars per organisation in 2023, and containing an incident took "
      "86 days on average [@ponemon]. The human element is present in the majority of data breaches [@dbir], "
      "and breaches initiated by malicious insiders are among the most expensive types of incidents [@ibm]."),
    P("An intruder with a valid account can only be distinguished by behaviour: they sign in at an unusual "
      "time or from an unfamiliar device, access data they have never worked with, or download it in volumes "
      "that are atypical of their position. This is the basis of UEBA systems (User and Entity Behavior "
      "Analytics) [@gartner]. Such systems build a profile of normal behaviour for every user and every "
      "entity (a computer, a network address) and evaluate deviations from it with statistical and machine "
      "learning methods. Industrial UEBA solutions are part of expensive closed SIEM platforms, so their "
      "algorithms are hard to study and verify, and they are often unaffordable for small organisations, "
      "including universities. This determines the relevance of the work."),
    P("The purpose of the diploma project is to develop a UEBA system that detects anomalies in user "
      "behaviour with machine learning methods, identifies insider threats and account compromise, explains "
      "the reason for every alert to the analyst and automatically restricts the user's access when the risk "
      "is high."),
    P("To achieve this purpose, the following tasks were solved: insider threats, existing UEBA solutions and "
      "anomaly detection methods were analysed and an intruder model was built; the system architecture was "
      "designed with an Apache Kafka event bus, normalisation to the Elastic Common Schema, an operational "
      "store and an OpenSearch search index; the behaviour profile, the session features and an ensemble of "
      "Isolation Forest, Local Outlier Factor and One-Class SVM models were developed; 24 explainable "
      "indicators mapped to MITRE ATT&CK techniques, a time-decaying risk model and an adaptive access "
      "mechanism were developed; a minimum viable product (MVP) was implemented, comprising a university "
      "portal as the event source, the detection service and a console for the security operations centre "
      "(SOC) analyst; detection quality was evaluated on simulated attack scenarios and on the independent "
      "CERT Insider Threat r4.2 dataset."),
    P("The object of study is the process of detecting insider threats and account compromise in an "
      "organisation's information systems. The subject of study is the methods of building user behaviour "
      "profiles, detecting anomalies with unsupervised machine learning and scoring risk from a combination of "
      "deviations."),
    P("The scientific novelty of the work lies in combining three solutions in one open system: normalising "
      "session features against the user's personal profile, which allows a single shared model to be "
      "trained for employees with very different workloads; a hybrid risk score in which the ensemble score "
      "and explainable indicators are summed with time decay; and cumulative daily and seven-day indicators "
      "that detect data exfiltration split into many small sessions. In addition, the work shows how "
      "administrators who use hundreds of workstations distort contextual indicators and how this is fixed by "
      "taking the user's habitual novelty into account."),
    P("The practical significance of the work is that the system processes the audit log of any information "
      "system mapped to ECS, is deployed with a single command using Docker Compose, restricts the intruder's "
      "access without an administrator and exports 15 detection rules in the open Sigma format for the "
      "organisation's SIEM. All evaluation results are reproducible: the experiments are run by scripts with "
      "fixed random seeds."),
    P("The explanatory note consists of an introduction, three chapters, a conclusion, a list of references "
      "and appendices. The first chapter analyses the problem domain, existing solutions and methods and "
      "states the problem. The second chapter describes the system design: requirements, architecture, data "
      "flows, data model, detection and risk-scoring algorithms, response and deployment. The third chapter "
      "describes the software implementation and the evaluation of detection quality. The appendices contain "
      "the project structure, the list of indicators and selected source code."),
]
