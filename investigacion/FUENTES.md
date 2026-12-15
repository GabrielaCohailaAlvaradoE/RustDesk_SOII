# Fuentes bibliográficas

**Proyecto:** Tracking and Analyzing Remote Desktop Connection Logs using RustDesk · Sistemas Operativos II · UPT

Fuentes citadas en los informes del proyecto, en formato **APA 7.ª edición**. Se reproducen tal como aparecen en cada informe:

- **Informe Científico N.º 01 (Unidad I)**, investigación y estado del arte: 57 referencias. Fuente: [`INFORME_CIENTIFICO_01_RUSTDESK.md`](INFORME_CIENTIFICO_01_RUSTDESK.md) ([versión PDF](informe.pdf)), sección 5.
- **Informe de Proyecto N.º 02 (Unidad II)**, diseño: 77 referencias. Fuente: [`Informe_U2_Diseno_RustDesk.pdf`](../diseno/Informe_U2_Diseno_RustDesk.pdf), sección 14.

Algunas obras aparecen en ambos informes; en la Unidad II se actualizaron datos de publicación de varias de ellas. La matriz de análisis de los 40 artículos de la revisión está en [`matriz_revision.xlsx`](matriz_revision.xlsx), en [`articulos/CATALOGO_40_ARTICULOS.md`](articulos/CATALOGO_40_ARTICULOS.md) y en [`SECCION_3_METODOLOGIA.md`](SECCION_3_METODOLOGIA.md), sección 3.4.

## Fuentes por tipo (resumen)

| Tipo | Ejemplos |
| --- | --- |
| Forense de escritorio remoto | Manson (2022); Pañeda et al. (2024); Thantilage et al. (2026); Soni et al. (2024) |
| Telemetría de host, Sysmon y movimiento lateral | Bai et al. (2019, 2021); Bian et al. (2021); Smiliotopoulos et al. (2023) |
| Procesamiento y análisis de logs | He et al. (2018); Le y Zhang (2021); Zhu et al. (2023) |
| Seguridad y estándares | RFC 6238 (TOTP); RFC 9106 (Argon2); ISO/IEC 27001 y 27005; NIST SP 800-30 y CSF 2.0 |
| Normativa peruana | Ley N.° 29733 y D. S. 016-2024-JUS (datos personales); Ley N.° 31572 y D. S. 002-2023-TR (teletrabajo) |

## 1. Referencias del Informe Científico N.º 01 (Unidad I)

AnyDesk. (2025). *On-Premises deployment and session history management documentation*. AnyDesk Software GmbH. https://anydesk.com

AnyDesk. (2026). *User guide: my.anydesk II session management and connection logs*. AnyDesk Software GmbH. https://anydesk.com

Aung, Y. L., Khoo, Y. L., Zheng, D. Y., Duo, B. S., Chattopadhyay, S., Zhou, J., Lu, L., & Goh, W. (2024). HoneyWin: High-interaction Windows honeypot in enterprise environment. In *Proceedings of the 2024 ACM SIGSAC Conference on Computer and Communications Security (CCS '24)* (pp. 412–426). Association for Computing Machinery. https://doi.org/10.1145/3658644.3670390

Bai, T., Bian, H., Abou Daya, A., Salahuddin, M. A., Limam, N., & Boutaba, R. (2019). A machine learning approach for RDP-based lateral movement detection. In *2019 IEEE 44th Conference on Local Computer Networks (LCN)* (pp. 242–245). IEEE. https://doi.org/10.1109/LCN44214.2019.8990722

Bai, T., Bian, H., Salahuddin, M. A., Abou Daya, A., Limam, N., & Boutaba, R. (2021a). RDP-based lateral movement detection using machine learning. *Computer Communications, 165*, 9–19. https://doi.org/10.1016/j.comcom.2020.10.013

Bai, T., Wang, L., & Chen, Y. (2021b). Remote work security: A survey of security challenges and solutions. *arXiv preprint arXiv:2105.09175*. https://doi.org/10.48550/arXiv.2105.09175

Bhardwaj, A., & Rahman, S. (2026). Beyond the surface: Unmasking advanced malicious threats. *International Journal of Computer Networks & Communications (IJCNC), 18*(3), 107–126. https://doi.org/10.5121/ijcnc.2026.18306

Bian, H., Bai, T., Salahuddin, M. A., Limam, N., Abou Daya, A., & Boutaba, R. (2021). Uncovering lateral movement using authentication logs. *IEEE Transactions on Network and Service Management, 18*(1), 1049–1063. https://doi.org/10.1109/TNSM.2021.3054356

Calvo, A., Escuder, S., Ortiz, N., Escrig, J., & Compastié, M. (2025). RBD24: A labelled dataset with risk activities using log application data. *Computers & Security, 150*, Article 104290. https://doi.org/10.1016/j.cose.2024.104290

Coppolino, L., D'Antonio, S., Formicola, V., & Romano, L. (2016). A framework for mastering heterogeneity in multi-layer security information and event correlation. *Journal of Systems Architecture, 62*, 78–88. https://doi.org/10.1016/j.sysarc.2015.11.010

Davis, F. D. (1989). Perceived usefulness, perceived ease of use, and user acceptance of information technology. *MIS Quarterly, 13*(3), 319–340. https://doi.org/10.2307/249008

Decreto Supremo N° 002-2023-TR. (2023). *Decreto Supremo que aprueba el Reglamento de la Ley N° 31572, Ley del Teletrabajo*. Diario Oficial El Peruano, 26 de febrero de 2023.

Du, M., Li, F., Zheng, G., & Srikumar, V. (2017). DeepLog: Anomaly detection and diagnosis from system logs through deep learning. In *Proceedings of the 2017 ACM SIGSAC Conference on Computer and Communications Security (CCS '17)* (pp. 1285–1298). Association for Computing Machinery. https://doi.org/10.1145/3133956.3134015

Gonzalez Granadillo, G., El-Barbori, M., & Debar, H. (2016). New types of alert correlation for security information and event management systems. In *2016 8th IFIP International Conference on New Technologies, Mobility and Security (NTMS)* (pp. 1–7). IEEE. https://doi.org/10.1109/NTMS.2016.7792462

Grigaliūnas, Š., Brūzgienė, R., & Venčkauskas, A. (2023). The method for identifying the scope of cyberattack stages in relation to their impact on cyber-sustainability control over a system. *Electronics, 12*(3), Article 591. https://doi.org/10.3390/electronics12030591

Gundu, S. R., Panem, C., & Satheesh, S. (2022). High-performance computing-based scalable “Cloud Forensics-as-a-Service” readiness framework factors—A review. In S. Pramanik, D. Samanta, M. Vinay, & A. Guha (Eds.), *Cyber Security and Network Security* (pp. 27–46). Scrivener Publishing LLC / Wiley. https://doi.org/10.1002/9781119812494.ch2

Guo, H., Yuan, S., & Wu, X. (2021). LogBERT: Log anomaly detection via BERT. In *2021 International Joint Conference on Neural Networks (IJCNN)* (pp. 1–8). IEEE. https://doi.org/10.1109/IJCNN52111.2021.9533983

He, P., Zhu, J., Zheng, Z., & Lyu, M. R. (2018). Towards automated log parsing for large-scale log data analysis. *IEEE Transactions on Dependable and Secure Computing, 15*(6), 931–944. https://doi.org/10.1109/TDSC.2017.2762302

He, S., He, P., Chen, Z., Yang, T., Su, Y., & Lyu, M. R. (2021). A survey on automated log analysis for reliability engineering. *ACM Computing Surveys, 54*(6), Article 130, 1–37. https://doi.org/10.1145/3460345

He, S., Zhu, J., He, P., & Lyu, M. R. (2016). Experience report: System log analysis for anomaly detection. In *2016 IEEE 27th International Symposium on Software Reliability Engineering (ISSRE)* (pp. 207–218). IEEE. https://doi.org/10.1109/ISSRE.2016.21

Huang, Y., Zhang, M., Chen, L., Liu, Y., Wu, B., & Wang, X. (2025). HADES: Detecting and investigating Active Directory attacks via whole network provenance analytics. *IEEE Transactions on Dependable and Secure Computing*, Advance online publication. https://doi.org/10.1109/TDSC.2025.11175589

Isaacson, W. (2011). *Steve Jobs*. Simon & Schuster.

Jeske, D. (2022). Remote workers’ experiences with electronic monitoring during Covid-19: Implications and recommendations. *International Journal of Workplace Health Management, 15*(3), 393–409. https://doi.org/10.1108/IJWHM-02-2021-0042

Kamatchi, K., & Uma, E. (2025). Insights into user behavioral-based insider threat detection: Systematic review. *International Journal of Information Security, 24*(2), Article 88. https://doi.org/10.1007/s10207-025-01002-6

Kent, K., & Souppaya, M. (2006). *Guide to computer security log management* (NIST Special Publication 800-92). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-92

Khan, S., & Parkinson, S. (2018). Eliciting and utilising knowledge for security event log analysis: An association rule mining and automated planning approach. *Expert Systems with Applications, 113*, 116–127. https://doi.org/10.1016/j.eswa.2018.07.006

Khutail, P. S., Singh, A., Nirban, H. S., Bhatia, A., & Bhatia, R. (2024). Detecting RDP-based lateral movement with explainable and adversarially robust ML. In *2024 IEEE 49th Conference on Local Computer Networks (LCN)* (pp. 1–9). IEEE. https://doi.org/10.1109/LCN60385.2024.10639722

Kurniawan, K., Ekelhart, A., Kiesling, E., Winkler, D., Quirchmayr, G., & Tjoa, A. M. (2022). VloGraph: A virtual knowledge graph framework for distributed security log analysis. *Machine Learning and Knowledge Extraction, 4*(2), 371–396. https://doi.org/10.3390/make4020016

Kwon, H., Kim, J., & Kim, Y. (2022). Endpoint detection and response: A survey. *arXiv preprint arXiv:2208.06208*. https://doi.org/10.48550/arXiv.2208.06208

Landauer, M., Skopik, F., Wurzenberger, M., & Rauber, A. (2020). System log clustering approaches for cyber security applications: A survey. *Computers & Security, 92*, Article 101739. https://doi.org/10.1016/j.cose.2020.101739

Le, V.-H., & Zhang, H. (2021). Log-based anomaly detection without log parsing. In *2021 IEEE 32nd International Symposium on Software Reliability Engineering (ISSRE)* (pp. 496–507). IEEE. https://doi.org/10.1109/ISSRE52982.2021.00059

Ley N° 31572. (2022). *Ley del Teletrabajo*. Diario Oficial El Peruano, 11 de setiembre de 2022.

Lone, A. H., & Mir, R. N. (2019). Forensic-chain: Blockchain based digital forensics chain of custody with PoC in Hyperledger Composer. *Digital Investigation, 28*, 44–55. https://doi.org/10.1016/j.diin.2019.01.002

Manson, J. (2022). Remote desktop software as a forensic resource. *Journal of Cyber Security Technology, 6*(1–2), 1–26. https://doi.org/10.1080/23742917.2022.2049560

Martín, A. G., Beltrán, M., Fernández-Isabel, A., & Martín de Diego, I. (2021). An approach to detect user behaviour anomalies within identity federations. *Computers & Security, 108*, Article 102356. https://doi.org/10.1016/j.cose.2021.102356

Meng, W., Liu, Y., Zhu, Y., Zhang, S., Pei, D., Liu, Y., Chen, Y., Zhang, R., Tao, S., Sun, P., & Zhou, R. (2019). LogAnomaly: Unsupervised detection of sequential and quantitative anomalies in unstructured logs. In *Proceedings of the 28th International Joint Conference on Artificial Intelligence (IJCAI-19)* (pp. 4739–4745). IJCAI Organization. https://doi.org/10.24963/ijcai.2019/658

Meng, W., Liu, Y., Zhu, Y., Zhang, S., Pei, D., Liu, Y., ... & Zhang, D. (2020). Log-based anomaly detection methods: A survey. *IEEE Transactions on Dependable and Secure Computing, 18*(6), 2910–2928. https://doi.org/10.1109/TDSC.2020.3005874

Microsoft. (2021). *Audit object access*. Microsoft Learn Documentation. https://learn.microsoft.com

Mühlhoff, R., & Michael, K. (2023). Employee monitoring and surveillance: A systematic literature review. *arXiv preprint arXiv:2308.07147*. https://doi.org/10.48550/arXiv.2308.07147

Pañeda, X. G., Melendi, D., Corcoba, V., Pañeda, A. G., García, R., & García, D. (2024). Forensic analysis of file exfiltrations using AnyDesk, TeamViewer and Chrome Remote Desktop. *Electronics, 13*(8), Article 1429. https://doi.org/10.3390/electronics13081429

Rajesh, P., Ismail B., M., Alam, M., Tahernezhadi, M., & Monika, A. (2021). Network forensics investigation in virtual data centers using ELK. In *2021 International Symposium on Electrical, Electronics and Information Engineering (ISEEIE 2021)* (pp. 1–5). ACM. https://doi.org/10.1145/3459104.3459135

Rashid, M., Kamal, A., & Al-Shaikh, R. (2022). User and entity behavior analytics (UEBA): A comprehensive survey. *arXiv preprint arXiv:2208.04120*. https://doi.org/10.48550/arXiv.2208.04120

Ruambo, F. A., Masanga, E. E., Lufyagila, B., Ateya, A. A., Abd-El-Latif, A. A., Almousa, M., et al. (2025). Brute-force attack mitigation on remote access services via software-defined perimeter. *Scientific Reports, 15*, Article 18599. https://doi.org/10.1038/s41598-025-01080-5

Russinovich, M., & Garnier, T. (2026). *Sysmon v15.15*. Windows Sysinternals Documentation. Microsoft Learn. https://learn.microsoft.com/sysinternals

RustDesk. (s. f.-a). *Audit logs and connection tracking in Server Pro*. RustDesk Documentation. https://rustdesk.com/docs

RustDesk. (s. f.-b). *RustDesk Server OSS vs Pro differences and self-hosting guide*. RustDesk Documentation. https://rustdesk.com/docs

Sheeraz, M., Durad, M. H., Paracha, M. A., Mohsin, S. M., Kazmi, S. N., & Maple, C. (2024). Revolutionizing SIEM security: An innovative correlation engine design for multi-layered attack detection. *Sensors, 24*(15), Article 4901. https://doi.org/10.3390/s24154901

Smiliotopoulos, C., Kambourakis, G., & Barbatsalou, K. (2023). On the detection of lateral movement through supervised machine learning and an open-source tool to create turnkey datasets from Sysmon logs. *International Journal of Information Security, 22*, 1893–1919. https://doi.org/10.1007/s10207-023-00725-8

Soni, N., Kaur, M., & Aziz, K. (2024). Decoding digital interactions: An extensive study of TeamViewer’s forensic artifacts across Windows and Android platforms. *Forensic Science International: Digital Investigation, 51*, Article 301838. https://doi.org/10.1016/j.fsidi.2024.301838

Soni, N., Kaur, M., & Bhardwaj, V. (2024). A forensic analysis of AnyDesk Remote Access application by using various forensic tools and techniques. *Forensic Science International: Digital Investigation, 48*, Article 301695. https://doi.org/10.1016/j.fsidi.2024.301695

Souppaya, M., & Scarfone, K. (2016). *User's guide to telework and bring your own device (BYOD) security* (NIST Special Publication 800-114 Rev. 1). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-114r1

TeamViewer. (2026). *Connection reporting and administrative access policies*. TeamViewer Knowledge Base. https://www.teamviewer.com

Thantilage, R. D., Luu, C. D., Le-Khac, N.-A., & Genoe, R. (2026). Investigating remote access abuse: A forensic framework for analysing AnyDesk artefacts on Windows OS. *Forensic Science International: Digital Investigation, 58*, Article 302174. https://doi.org/10.1016/j.fsidi.2026.302174

Thompson, D. E., & Molnar, A. (2023). Workplace surveillance in Canada: A survey on the adoption and use of employee monitoring applications. *Canadian Review of Sociology/Revue canadienne de sociologie, 60*(4), 801–819. https://doi.org/10.1111/cars.12448

Vianello, V., Gulisano, V., Jiménez-Peris, R., Patiño-Martínez, M., Torres, R., Díaz, R., & Prieto, E. (2013). A scalable SIEM correlation engine and its application to the Olympic Games IT infrastructure. In *2013 International Conference on Availability, Reliability and Security (ARES)* (pp. 625–629). IEEE. https://doi.org/10.1109/ARES.2013.84

Wang, Z., Wu, X., Liu, C.-G., Liu, Q.-X., & Zhang, J.-L. (2018). Automatically traceback RDP-based targeted ransomware attacks. *Wireless Communications and Mobile Computing, 2018*, Article ID 7943586. https://doi.org/10.1155/2018/7943586

Zhu, J., He, S., He, P., Liu, J., & Lyu, M. R. (2023). LogHub: A large collection of system log datasets for AI-driven log analytics. In *2023 IEEE 34th International Symposium on Software Reliability Engineering (ISSRE)* (pp. 557–567). IEEE. https://doi.org/10.1109/ISSRE59848.2023.00071

## 2. Referencias del Informe de Proyecto N.º 02 (Unidad II)

AnyDesk Software GmbH. (2026). AnyDesk pricing [Página web]. Recuperado el 12 de noviembre de 2026 de https://anydesk.com/en/pricing

Arfeen, A., Ahmed, S., Khan, M. A., y Jafri, S. F. A. (2021). Endpoint detection & response: A malware identification solution. En 2021 International Conference on Cyber Warfare and Security (ICCWS) (pp. 1–8). IEEE. https://doi.org/10.1109/ICCWS53234.2021.9703010

Arkko, J., Cotton, M., y Vegoda, L. (2010). IPv4 address blocks reserved for documentation (RFC 5737). RFC Editor. https://doi.org/10.17487/RFC5737

Aung, Y. L., Khoo, Y. L., Zheng, D. Y., Duo, B. S., Chattopadhyay, S., Zhou, J., Lu, L., y Goh, W. (2025). HoneyWin: High-interaction Windows honeypot in enterprise environment. En 2025 IEEE Conference on Dependable and Secure Computing (DSC) (pp. 1–6). IEEE. https://doi.org/10.1109/DSC65356.2025.11260862

Bai, T., Bian, H., Abou Daya, A., Salahuddin, M. A., Limam, N., y Boutaba, R. (2019). A machine learning approach for RDP-based lateral movement detection. En 2019 IEEE 44th Conference on Local Computer Networks (LCN) (pp. 242–245). IEEE. https://doi.org/10.1109/LCN44214.2019.8990853

Bai, T., Bian, H., Salahuddin, M. A., Abou Daya, A., Limam, N., y Boutaba, R. (2021). RDP-based lateral movement detection using machine learning. Computer Communications, 165, 9–19. https://doi.org/10.1016/j.comcom.2020.10.013

Bhardwaj, A., y Rahman, S. (2026). Beyond the surface: Unmasking advanced malicious threats. International Journal of Computer Networks & Communications, 18(3), 107–127. https://doi.org/10.5121/ijcnc.2026.18306

Bian, H., Bai, T., Salahuddin, M. A., Limam, N., Abou Daya, A., y Boutaba, R. (2021). Uncovering lateral movement using authentication logs. IEEE Transactions on Network and Service Management, 18(1), 1049–1063. https://doi.org/10.1109/TNSM.2021.3054356

Biryukov, A., Dinu, D., Khovratovich, D., y Josefsson, S. (2021). Argon2 memory-hard function for password hashing and proof-of-work applications (RFC 9106). RFC Editor. https://doi.org/10.17487/RFC9106

Calvo, A., Escuder, S., Ortiz, N., Escrig, J., y Compastié, M. (2025). RBD24: A labelled dataset with risk activities using log application data. Computers & Security, 150, Artículo 104290. https://doi.org/10.1016/j.cose.2024.104290

Coppolino, L., D'Antonio, S., Formicola, V., y Romano, L. (2016). A framework for mastering heterogeneity in multi-layer security information and event correlation. Journal of Systems Architecture, 62, 78–88. https://doi.org/10.1016/j.sysarc.2015.11.010

Davis, F. D. (1989). Perceived usefulness, perceived ease of use, and user acceptance of information technology. MIS Quarterly, 13(3), 319–340. https://doi.org/10.2307/249008

Debian Project. (2026a, 12 de julio). Security support for Bookworm handed over to the LTS team. https://www.debian.org/News/2026/20260712

Debian Project. (2026b, 11 de julio). Updated Debian 12: 12.15 released. https://www.debian.org/News/2026/2026071102

Decreto Supremo N.° 002-2023-TR, que aprueba el Reglamento de la Ley N.° 31572, Ley del Teletrabajo. (2023, 26 de febrero). Diario Oficial El Peruano. https://www.gob.pe/institucion/mtpe/normas-legales/3980720-002-2023-tr

Decreto Supremo N.° 015-2026-TR, que incrementa la remuneración mínima vital de los trabajadores sujetos al régimen laboral de la actividad privada. (2026, 28 de setiembre). Diario Oficial El Peruano. https://img.lpderecho.pe/wp-content/uploads/2026/09/DS-015-2026-TR-LPDerecho.pdf

Decreto Supremo N.° 016-2024-JUS, que aprueba el Reglamento de la Ley N.° 29733, Ley de Protección de Datos Personales. (2024, 30 de noviembre). Diario Oficial El Peruano. https://busquedas.elperuano.pe/dispositivo/SE/2349653-1

DigitalOcean. (2026). Droplet pricing [Página web]. Recuperado el 12 de noviembre de 2026 de https://www.digitalocean.com/pricing/droplets

Donenfeld, J. A. (2017). WireGuard: Next generation kernel network tunnel. En Proceedings 2017 Network and Distributed System Security Symposium (NDSS). Internet Society. https://doi.org/10.14722/ndss.2017.23160

Du, M., Li, F., Zheng, G., y Srikumar, V. (2017). DeepLog: Anomaly detection and diagnosis from system logs through deep learning. En Proceedings of the 2017 ACM SIGSAC Conference on Computer and Communications Security (pp. 1285–1298). Association for Computing Machinery. https://doi.org/10.1145/3133956.3134015

García Pañeda, X., Melendi, D., Corcoba, V., García Pañeda, A., García, R., y García, D. (2024). Forensic analysis of file exfiltrations using AnyDesk, TeamViewer and Chrome Remote Desktop. Electronics, 13(8), Artículo 1429. https://doi.org/10.3390/electronics13081429

Gonzalez Granadillo, G., El-Barbori, M., y Debar, H. (2016). New types of alert correlation for security information and event management systems. En 2016 8th IFIP International Conference on New Technologies, Mobility and Security (NTMS) (pp. 1–7). IEEE. https://doi.org/10.1109/NTMS.2016.7792462

Grigaliūnas, Š., Brūzgienė, R., y Venčkauskas, A. (2023). The method for identifying the scope of cyberattack stages in relation to their impact on cyber-sustainability control over a system. Electronics, 12(3), Artículo 591. https://doi.org/10.3390/electronics12030591

Gundu, S. R., Panem, C., y Satheesh, S. (2022). High-performance computing-based scalable “cloud forensics-as-a-service” readiness framework factors: A review. En S. Pramanik, D. Samanta, M. Vinay y A. Guha (Eds.), Cyber security and network security (pp. 27–45). Wiley. https://doi.org/10.1002/9781119812555.ch2

Guo, H., Yuan, S., y Wu, X. (2021). LogBERT: Log anomaly detection via BERT. En 2021 International Joint Conference on Neural Networks (IJCNN) (pp. 1–8). IEEE. https://doi.org/10.1109/IJCNN52387.2021.9534113

He, P., Zhu, J., He, S., Li, J., y Lyu, M. R. (2018). Towards automated log parsing for large-scale log data analysis. IEEE Transactions on Dependable and Secure Computing, 15(6), 931–944. https://doi.org/10.1109/TDSC.2017.2762673

He, S., Zhu, J., He, P., y Lyu, M. R. (2016). Experience report: System log analysis for anomaly detection. En 2016 IEEE 27th International Symposium on Software Reliability Engineering (ISSRE) (pp. 207–218). IEEE. https://doi.org/10.1109/ISSRE.2016.21

He, S., He, P., Chen, Z., Yang, T., Su, Y., y Lyu, M. R. (2022). A survey on automated log analysis for reliability engineering. ACM Computing Surveys, 54(6), 1–37. https://doi.org/10.1145/3460345

International Organization for Standardization. (2022a). Information security, cybersecurity and privacy protection — Guidance on managing information security risks (ISO/IEC 27005:2022). https://www.iso.org/standard/80585.html

International Organization for Standardization. (2022b). Information security, cybersecurity and privacy protection — Information security management systems — Requirements (ISO/IEC 27001:2022). https://www.iso.org/standard/27001

Jeske, D. (2022). Remote workers’ experiences with electronic monitoring during Covid-19: Implications and recommendations. International Journal of Workplace Health Management, 15(3), 393–409. https://doi.org/10.1108/IJWHM-02-2021-0042

Joint Task Force Transformation Initiative. (2012). Guide for conducting risk assessments (NIST Special Publication 800-30 Rev. 1). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-30r1

Josefsson, S., y Liusvaara, I. (2017). Edwards-curve digital signature algorithm (EdDSA) (RFC 8032). RFC Editor. https://doi.org/10.17487/RFC8032

Kamatchi, K., y Uma, E. (2025). Insights into user behavioral-based insider threat detection: Systematic review. International Journal of Information Security, 24(2), Artículo 88. https://doi.org/10.1007/s10207-025-01002-6

Kent, K., y Souppaya, M. (2006). Guide to computer security log management (NIST Special Publication 800-92). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-92

Khan, S., y Parkinson, S. (2018). Eliciting and utilising knowledge for security event log analysis: An association rule mining and automated planning approach. Expert Systems with Applications, 113, 116–127. https://doi.org/10.1016/j.eswa.2018.07.006

Khutail, P. S., Singh, A., Nirban, H. S., Bhatia, A., y Bhatia, R. (2026). Detecting RDP-based lateral movement with explainable and adversarially robust ML. En 2026 40th International Conference on Information Networking (ICOIN) (pp. 700–705). IEEE. https://doi.org/10.1109/ICOIN68469.2026.11480600

Kurniawan, K., Ekelhart, A., Kiesling, E., Winkler, D., Quirchmayr, G., y Tjoa, A. M. (2022). VloGraph: A virtual knowledge graph framework for distributed security log analysis. Machine Learning and Knowledge Extraction, 4(2), 371–396. https://doi.org/10.3390/make4020016

Landauer, M., Skopik, F., Wurzenberger, M., y Rauber, A. (2020). System log clustering approaches for cyber security applications: A survey. Computers & Security, 92, Artículo 101739. https://doi.org/10.1016/j.cose.2020.101739

Le, V.-H., y Zhang, H. (2021). Log-based anomaly detection without log parsing. En 2021 36th IEEE/ACM International Conference on Automated Software Engineering (ASE) (pp. 492–504). IEEE. https://doi.org/10.1109/ASE51524.2021.9678773

Ley N.° 29733, Ley de Protección de Datos Personales. (2011, 3 de julio). Diario Oficial El Peruano. https://diariooficial.elperuano.pe/Normas/obtenerDocumento?idNorma=23

Ley N.° 31572, Ley del Teletrabajo. (2022, 11 de setiembre). Diario Oficial El Peruano. https://busquedas.elperuano.pe/dispositivo/NL/2104305-1

Liu, Q., Bao, K., Hassan, W. U., y Hagenmeyer, V. (2026). HADES: Detecting and investigating Active Directory attacks via whole network provenance analytics. IEEE Transactions on Dependable and Secure Computing, 23(1), 936–953. https://doi.org/10.1109/TDSC.2025.3611866

Lone, A. H., y Mir, R. N. (2019). Forensic-chain: Blockchain based digital forensics chain of custody with PoC in Hyperledger Composer. Digital Investigation, 28, 44–55. https://doi.org/10.1016/j.diin.2019.01.002

Manson, J. (2022). Remote desktop software as a forensic resource. Journal of Cyber Security Technology, 6(1–2), 1–26. https://doi.org/10.1080/23742917.2022.2049560

Martín, A. G., Beltrán, M., Fernández-Isabel, A., y Martín de Diego, I. (2021). An approach to detect user behaviour anomalies within identity federations. Computers & Security, 108, Artículo 102356. https://doi.org/10.1016/j.cose.2021.102356

Meng, W., Liu, Y., Zhu, Y., Zhang, S., Pei, D., Liu, Y., Chen, Y., Zhang, R., Tao, S., Sun, P., y Zhou, R. (2019). LogAnomaly: Unsupervised detection of sequential and quantitative anomalies in unstructured logs. En Proceedings of the Twenty-Eighth International Joint Conference on Artificial Intelligence (IJCAI-19) (pp. 4739–4745). International Joint Conferences on Artificial Intelligence Organization. https://doi.org/10.24963/ijcai.2019/658

Mills, D., Martin, J., Burbank, J., y Kasch, W. (2010). Network time protocol version 4: Protocol and algorithms specification (RFC 5905). RFC Editor. https://doi.org/10.17487/RFC5905

Ministerio de Economía y Finanzas. (2019). Anexo N.° 11: Parámetros de evaluación social (Directiva N.° 001-2019-EF/63.01). https://www.mef.gob.pe/contenidos/inv_publica/anexos/anexo11_directiva001_2019EF6301.pdf

M’Raihi, D., Machani, S., Pei, M., y Rydell, J. (2011). TOTP: Time-based one-time password algorithm (RFC 6238). RFC Editor. https://doi.org/10.17487/RFC6238

National Institute of Standards and Technology. (2024). The NIST Cybersecurity Framework (CSF) 2.0 (NIST Cybersecurity White Paper 29). https://doi.org/10.6028/NIST.CSWP.29

Nelson, A., Rekhi, S., Souppaya, M., y Scarfone, K. (2025). Incident response recommendations and considerations for cybersecurity risk management: A CSF 2.0 community profile (NIST Special Publication 800-61 Rev. 3). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-61r3

PostgreSQL Global Development Group. (2026). Versioning policy [Página web]. Recuperado el 12 de noviembre de 2026 de https://www.postgresql.org/support/versioning/

Pranggono, B., y Arabo, A. (2021). COVID-19 pandemic cybersecurity issues. Internet Technology Letters, 4(2), Artículo e247. https://doi.org/10.1002/itl2.247

Qollakaj, K., Larsson, L. E., y Memeti, S. (2025). Cybersecurity of remote work migration: A study on the VPN security landscape post Covid-19 outbreak. Array, 27, Artículo 100437. https://doi.org/10.1016/j.array.2025.100437

Rajesh, P., Ismail B., M., Alam, M., Tahernezhadi, M., y Monika, A. (2021). Network forensics investigation in virtual data centers using ELK. En 2021 International Symposium on Electrical, Electronics and Information Engineering (pp. 175–179). Association for Computing Machinery. https://doi.org/10.1145/3459104.3459135

Ravid, D. M., Tomczak, D. L., White, J. C., y Behrend, T. S. (2020). EPM 20/20: A review, framework, and research agenda for electronic performance monitoring. Journal of Management, 46(1), 100–126. https://doi.org/10.1177/0149206319869435

Rekhter, Y., Moskowitz, B., Karrenberg, D., de Groot, G. J., y Lear, E. (1996). Address allocation for private internets (RFC 1918). RFC Editor. https://doi.org/10.17487/RFC1918

Rescorla, E. (2018). The transport layer security (TLS) protocol version 1.3 (RFC 8446). RFC Editor. https://doi.org/10.17487/RFC8446

Rose, S., Borchert, O., Mitchell, S., y Connelly, S. (2020). Zero trust architecture (NIST Special Publication 800-207). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-207

Ruambo, F. A., Masanga, E. E., Lufyagila, B., Ateya, A. A., Abd El-Latif, A. A., Almousa, M., y Abd-El-Atty, B. (2025). Brute-force attack mitigation on remote access services via software-defined perimeter. Scientific Reports, 15(1), Artículo 18599. https://doi.org/10.1038/s41598-025-01080-5

Russinovich, M., y Garnier, T. (2026). Sysmon v15.22 [Software y documentación]. Microsoft Sysinternals. https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon

RustDesk. (2026). RustDesk Server OSS: Docker [Documentación técnica]. Recuperado el 12 de noviembre de 2026 de https://rustdesk.com/docs/en/self-host/rustdesk-server-oss/docker/

Scarfone, K., Jansen, W., y Tracy, M. (2008). Guide to general server security (NIST Special Publication 800-123). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-123

Sheeraz, M., Durad, M. H., Paracha, M. A., Mohsin, S. M., Kazmi, S. N., y Maple, C. (2024). Revolutionizing SIEM security: An innovative correlation engine design for multi-layered attack detection. Sensors, 24(15), Artículo 4901. https://doi.org/10.3390/s24154901

Smiliotopoulos, C., Kambourakis, G., y Barbatsalou, K. (2023). On the detection of lateral movement through supervised machine learning and an open-source tool to create turnkey datasets from Sysmon logs. International Journal of Information Security, 22(6), 1893–1919. https://doi.org/10.1007/s10207-023-00725-8

Soni, N., Kaur, M., y Aziz, K. (2024). Decoding digital interactions: An extensive study of TeamViewer’s forensic artifacts across Windows and Android platforms. Forensic Science International: Digital Investigation, 51, Artículo 301838. https://doi.org/10.1016/j.fsidi.2024.301838

Soni, N., Kaur, M., y Bhardwaj, V. (2024). A forensic analysis of AnyDesk remote access application by using various forensic tools and techniques. Forensic Science International: Digital Investigation, 48, Artículo 301695. https://doi.org/10.1016/j.fsidi.2024.301695

Souppaya, M., y Scarfone, K. (2016). User's guide to telework and bring your own device (BYOD) security (NIST Special Publication 800-114 Rev. 1). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-114r1

Superintendencia Nacional de Aduanas y de Administración Tributaria. (2026). Tipo de cambio oficial [Base de datos]. Recuperado el 12 de noviembre de 2026 de https://e-consulta.sunat.gob.pe/cl-at-ittipcam/tcS01Alias

Temoshok, D., Fenton, J. L., Choong, Y.-Y., Lefkovitz, N., Regenscheid, A., Galluzzo, R., y Richer, J. P. (2025). Digital identity guidelines: Authentication and authenticator management (NIST Special Publication 800-63B-4). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-63B-4

Thantilage, R. D., Luu, C. D., Le-Khac, N.-A., y Genoe, R. (2026). Investigating remote access abuse: A forensic framework for analysing AnyDesk artefacts on Windows OS. Forensic Science International: Digital Investigation, 58, Artículo 302174. https://doi.org/10.1016/j.fsidi.2026.302174

Thompson, D. E., y Molnar, A. (2023). Workplace surveillance in Canada: A survey on the adoption and use of employee monitoring applications. Canadian Review of Sociology/Revue canadienne de sociologie, 60(4), 801–819. https://doi.org/10.1111/cars.12448

Vianello, V., Gulisano, V., Jimenez-Peris, R., Patino-Martinez, M., Torres, R., Diaz, R., y Prieto, E. (2013). A scalable SIEM correlation engine and its application to the Olympic Games IT infrastructure. En 2013 International Conference on Availability, Reliability and Security (pp. 625–629). IEEE. https://doi.org/10.1109/ARES.2013.82

Wang, Z., Liu, C., Qiu, J., Tian, Z., Cui, X., y Su, S. (2018). Automatically traceback RDP-based targeted ransomware attacks. Wireless Communications and Mobile Computing, 2018, Artículo 7943586. https://doi.org/10.1155/2018/7943586

Yuan, S., y Wu, X. (2021). Deep learning for insider threat detection: Review, challenges and opportunities. Computers & Security, 104, Artículo 102221. https://doi.org/10.1016/j.cose.2021.102221

Zhu, J., He, S., He, P., Liu, J., y Lyu, M. R. (2023). Loghub: A large collection of system log datasets for AI-driven log analytics. En 2023 IEEE 34th International Symposium on Software Reliability Engineering (ISSRE) (pp. 355–366). IEEE. https://doi.org/10.1109/ISSRE59848.2023.00071
