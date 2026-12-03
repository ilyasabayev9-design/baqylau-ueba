"""Список использованных источников (оформление IEEE).

Номер источника определяется порядком первого упоминания в тексте ([@ключ]).
Источники, на которые нет ссылок, в список не попадают.
"""

REFS = {
    "cert_guide": "M. Theis, R. Trzeciak, D. Costa, A. Moore, S. Miller, T. Cassidy, and W. Claycomb, "
                  "“Common Sense Guide to Mitigating Insider Threats, Sixth Edition,” Software Engineering "
                  "Institute, Carnegie Mellon University, Pittsburgh, PA, USA, Tech. Rep. CMU/SEI-2018-TR-010, 2019.",
    "ponemon": "Ponemon Institute, “2023 Cost of Insider Risks Global Report,” Ponemon Institute and DTEX "
               "Systems, Traverse City, MI, USA, 2023.",
    "dbir": "Verizon, “2024 Data Breach Investigations Report,” Verizon Business, New York, NY, USA, 2024.",
    "ibm": "IBM Security, “Cost of a Data Breach Report 2024,” IBM Corporation, Armonk, NY, USA, 2024.",
    "homoliak": "I. Homoliak, F. Toffalini, J. Guarnizo, Y. Elovici, and M. Ochoa, “Insight into insiders "
                "and IT: A survey of insider threat taxonomies, analysis, modeling, and countermeasures,” "
                "ACM Comput. Surv., vol. 52, no. 2, pp. 30:1–30:40, 2019.",
    "salem": "M. B. Salem, S. Hershkop, and S. J. Stolfo, “A survey of insider attack detection research,” "
             "in Insider Attack and Cyber Security, S. J. Stolfo et al., Eds. Boston, MA, USA: Springer, "
             "2008, pp. 69–90.",
    "gartner": "A. Litan, “Market Guide for User and Entity Behavior Analytics,” Gartner, Inc., Stamford, "
               "CT, USA, 2015.",
    "nist80092": "K. Kent and M. Souppaya, “Guide to Computer Security Log Management,” National Institute "
                 "of Standards and Technology, Gaithersburg, MD, USA, NIST SP 800-92, 2006.",
    "sentinel": "Microsoft, “Advanced threat detection with User and Entity Behavior Analytics (UEBA) in "
                "Microsoft Sentinel,” Microsoft Learn. [Online]. Available: "
                "https://learn.microsoft.com/azure/sentinel/identify-threats-with-entity-behavior-analytics",
    "splunk": "Splunk Inc., “About Splunk User Behavior Analytics,” Splunk Documentation. [Online]. "
              "Available: https://docs.splunk.com/Documentation/UBA",
    "elastic_ml": "Elastic N.V., “Anomaly detection with machine learning,” Elastic Security Documentation. "
                  "[Online]. Available: https://www.elastic.co/guide/en/security/current/machine-learning.html",
    "opensearch_ad": "OpenSearch Project, “Anomaly detection,” OpenSearch Documentation. [Online]. "
                     "Available: https://opensearch.org/docs/latest/observing-your-data/ad/index/",
    "rcf": "S. Guha, N. Mishra, G. Roy, and O. Schrijvers, “Robust random cut forest based anomaly "
           "detection on streams,” in Proc. 33rd Int. Conf. Machine Learning (ICML), New York, NY, USA, "
           "2016, pp. 2712–2721.",
    "wazuh": "Wazuh Inc., “Wazuh documentation.” [Online]. Available: https://documentation.wazuh.com",
    "chandola": "V. Chandola, A. Banerjee, and V. Kumar, “Anomaly detection: A survey,” ACM Comput. Surv., "
                "vol. 41, no. 3, pp. 15:1–15:58, 2009.",
    "aggarwal": "C. C. Aggarwal, Outlier Analysis, 2nd ed. Cham, Switzerland: Springer, 2017.",
    "iforest": "F. T. Liu, K. M. Ting, and Z.-H. Zhou, “Isolation forest,” in Proc. 8th IEEE Int. Conf. "
               "Data Mining (ICDM), Pisa, Italy, 2008, pp. 413–422.",
    "lof": "M. M. Breunig, H.-P. Kriegel, R. T. Ng, and J. Sander, “LOF: Identifying density-based local "
           "outliers,” in Proc. ACM SIGMOD Int. Conf. Management of Data, Dallas, TX, USA, 2000, pp. 93–104.",
    "ocsvm": "B. Schölkopf, J. C. Platt, J. Shawe-Taylor, A. J. Smola, and R. C. Williamson, “Estimating "
             "the support of a high-dimensional distribution,” Neural Comput., vol. 13, no. 7, "
             "pp. 1443–1471, 2001.",
    "autoencoder": "G. E. Hinton and R. R. Salakhutdinov, “Reducing the dimensionality of data with neural "
                   "networks,” Science, vol. 313, no. 5786, pp. 504–507, 2006.",
    "tuor": "A. Tuor, S. Kaplan, B. Hutchinson, N. Nichols, and S. Robinson, “Deep learning for unsupervised "
            "insider threat detection in structured cybersecurity data streams,” in Proc. AAAI Workshop on "
            "Artificial Intelligence for Cyber Security, San Francisco, CA, USA, 2017.",
    "le": "D. C. Le, N. Zincir-Heywood, and M. I. Heywood, “Analyzing data granularity levels for insider "
          "threat detection using machine learning,” IEEE Trans. Netw. Service Manag., vol. 17, no. 1, "
          "pp. 30–44, 2020.",
    "yuan": "S. Yuan and X. Wu, “Deep learning for insider threat detection: Review, challenges and "
            "opportunities,” Comput. Secur., vol. 104, Art. no. 102221, 2021.",
    "sommer": "R. Sommer and V. Paxson, “Outside the closed world: On using machine learning for network "
              "intrusion detection,” in Proc. IEEE Symp. Security and Privacy, Oakland, CA, USA, 2010, "
              "pp. 305–316.",
    "axelsson": "S. Axelsson, “The base-rate fallacy and the difficulty of intrusion detection,” ACM Trans. "
                "Inf. Syst. Secur., vol. 3, no. 3, pp. 186–205, 2000.",
    "glasser": "J. Glasser and B. Lindauer, “Bridging the gap: A pragmatic approach to generating insider "
               "threat data,” in Proc. IEEE Security and Privacy Workshops, San Francisco, CA, USA, 2013, "
               "pp. 98–104.",
    "cert_dataset": "B. Lindauer, “Insider Threat Test Dataset,” Software Engineering Institute, Carnegie "
                    "Mellon University, 2020. doi: 10.1184/R1/12841247.v1.",
    "lanl": "A. D. Kent, “Comprehensive, Multi-Source Cyber-Security Events,” Los Alamos National "
            "Laboratory, 2015. doi: 10.17021/1179829.",
    "attack": "B. E. Strom, A. Applebaum, D. P. Miller, K. C. Nickels, A. G. Pennington, and C. B. Thomas, "
              "“MITRE ATT&CK: Design and Philosophy,” The MITRE Corporation, McLean, VA, USA, "
              "Tech. Rep. MP180360R1, 2020.",
    "nist800207": "S. Rose, O. Borchert, S. Mitchell, and S. Connelly, “Zero Trust Architecture,” National "
                  "Institute of Standards and Technology, Gaithersburg, MD, USA, NIST SP 800-207, 2020.",
    "nist80053": "Joint Task Force, “Security and Privacy Controls for Information Systems and "
                 "Organizations,” National Institute of Standards and Technology, Gaithersburg, MD, USA, "
                 "NIST SP 800-53 Rev. 5, 2020.",
    "nist80061": "P. Cichonski, T. Millar, T. Grance, and K. Scarfone, “Computer Security Incident Handling "
                 "Guide,” National Institute of Standards and Technology, Gaithersburg, MD, USA, "
                 "NIST SP 800-61 Rev. 2, 2012.",
    "iso27001": "Information security, cybersecurity and privacy protection — Information security "
                "management systems — Requirements, ISO/IEC 27001:2022, 2022.",
    "iso27002": "Information security, cybersecurity and privacy protection — Information security "
                "controls, ISO/IEC 27002:2022, 2022.",
    "law_pd": "Law of the Republic of Kazakhstan No. 94-V “On Personal Data and Their Protection,” May 21, 2013.",
    "law_inf": "Law of the Republic of Kazakhstan No. 418-V “On Informatization,” Nov. 24, 2015.",
    "ecs": "Elastic N.V., “Elastic Common Schema (ECS) Reference, version 8.11.” [Online]. Available: "
           "https://www.elastic.co/guide/en/ecs/8.11/index.html",
    "sigma": "SigmaHQ, “Sigma — Generic Signature Format for SIEM Systems” and “Sigma Specification.” "
             "[Online]. Available: https://github.com/SigmaHQ/sigma-specification",
    "c4": "S. Brown, “The C4 model for visualising software architecture.” [Online]. Available: "
          "https://c4model.com",
    "owasp": "OWASP Foundation, “OWASP Top 10:2021” and “OWASP API Security Top 10:2023.” [Online]. "
             "Available: https://owasp.org",
    "owasp_pw": "OWASP Foundation, “Password Storage Cheat Sheet,” OWASP Cheat Sheet Series. [Online]. "
                "Available: https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html",
    "kafka": "J. Kreps, N. Narkhede, and J. Rao, “Kafka: A distributed messaging system for log "
             "processing,” in Proc. 6th Int. Workshop on Networking Meets Databases (NetDB), Athens, "
             "Greece, 2011.",
    "sklearn": "F. Pedregosa et al., “Scikit-learn: Machine learning in Python,” J. Mach. Learn. Res., "
               "vol. 12, pp. 2825–2830, 2011.",
    "pytorch": "A. Paszke et al., “PyTorch: An imperative style, high-performance deep learning library,” "
               "in Advances in Neural Information Processing Systems 32 (NeurIPS), Vancouver, Canada, 2019, "
               "pp. 8024–8035.",
    "saito": "T. Saito and M. Rehmsmeier, “The precision-recall plot is more informative than the ROC plot "
             "when evaluating binary classifiers on imbalanced datasets,” PLoS ONE, vol. 10, no. 3, "
             "Art. no. e0118432, 2015.",
}
