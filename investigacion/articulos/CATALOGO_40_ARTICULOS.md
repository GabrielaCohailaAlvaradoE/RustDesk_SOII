# Catálogo de los 40 Artículos Científicos de la Revisión Sistemática (PRISMA)

**Proyecto:** Tracking and Analyzing Remote Desktop Connection Logs using RustDesk  
**Curso:** Sistemas Operativos II · Ciclo 2026-II · Universidad Privada de Tacna  
**Matriz completa en Excel:** [`../matriz_revision.xlsx`](../matriz_revision.xlsx) · **Metodología PRISMA:** [`../SECCION_3_METODOLOGIA.md`](../SECCION_3_METODOLOGIA.md) · **Referencias APA 7:** [`../FUENTES.md`](../FUENTES.md)

La revisión sistemática partió de **142 registros identificados** (Scopus, IEEE Xplore, ACM Digital Library, ScienceDirect y SpringerLink), cribó **65 textos completos** y consolidó **40 artículos científicos arbitrados** agrupados en cuatro ejes temáticos:

---

## Eje I — Informática Forense y Artefactos en Escritorio Remoto (10 estudios)

| N.º | Autor(es) y Año | Título / Publicación | Enlace / DOI | Aporte directo al proyecto |
| :---: | :--- | :--- | :--- | :--- |
| 01 | Manson (2022) | *Remote desktop software as a forensic resource* (*J. Cyber Security Technology*) | https://doi.org/10.1080/23742917.2022.2049560 | Centralizar metadatos antes de que los artefactos locales puedan borrarse |
| 02 | García Pañeda et al. (2024) | *Forensic analysis of file exfiltrations using AnyDesk, TeamViewer and Chrome Remote Desktop* (*Electronics*) | https://doi.org/10.3390/electronics13081429 | Complementar los logs nativos de escritorio remoto con Sysmon EID 11 |
| 03 | Thantilage et al. (2026) | *Investigating remote access abuse: A forensic framework for analysing AnyDesk artefacts on Windows OS* (*FSI: Digital Investigation*) | https://doi.org/10.1016/j.fsidi.2026.302174 | Sincronización temporal (UTC/NTP) entre sesión remota y eventos de Windows |
| 04 | Soni, Kaur y Bhardwaj (2024) | *A forensic analysis of AnyDesk remote access application* (*FSI: Digital Investigation*) | https://doi.org/10.1016/j.fsidi.2024.301695 | Catálogo de campos forenses extraídos en tiempo real (ID par, inicio, fin) |
| 05 | Soni, Kaur y Aziz (2024) | *Decoding digital interactions: TeamViewer’s forensic artifacts* (*FSI: Digital Investigation*) | https://doi.org/10.1016/j.fsidi.2024.301838 | Autenticación con token Bearer y firma hash contra alteración de logs en texto plano |
| 06 | Aung et al. (2024/2025) | *HoneyWin: High-interaction Windows honeypot in enterprise environment* (*ACM CCS / IEEE DSC*) | https://doi.org/10.1145/3658644.3670390 | Riesgo crítico de exponer puertos remotos a Internet; justifica WireGuard + Ed25519 |
| 07 | Wang et al. (2018) | *Automatically traceback RDP-based targeted ransomware attacks* (*Wireless Comm. & Mobile Computing*) | https://doi.org/10.1155/2018/7943586 | Valor forense del contexto de ventana e interacción durante sesiones remotas |
| 08 | Lone y Mir (2019) | *Forensic-chain: Blockchain based digital forensics chain of custody* (*Digital Investigation*) | https://doi.org/10.1016/j.diin.2019.01.002 | Diseño de la bitácora encadenada SHA-256 (`audit_log`) y hash por captura |
| 09 | Gundu, Panem y Satheesh (2022) | *Scalable Cloud Forensics-as-a-Service readiness framework factors* (*Wiley*) | https://doi.org/10.1002/9781119812555.ch2 | Dimensionamiento ligero en VPS Debian 12 para ingesta continua |
| 10 | Ruambo et al. (2025) | *Brute-force attack mitigation on remote access services via software-defined perimeter* (*Scientific Reports*) | https://doi.org/10.1038/s41598-025-01080-5 | Ocultamiento de `hbbs`/`hbbr` y API detrás de `UDP 51820` (WireGuard) + bloqueo 429 |

---

## Eje II — Telemetría de Host, Sysmon y Movimiento Lateral (10 estudios)

| N.º | Autor(es) y Año | Título / Publicación | Enlace / DOI | Aporte directo al proyecto |
| :---: | :--- | :--- | :--- | :--- |
| 11 | Bai et al. (2021a) | *RDP-based lateral movement detection using machine learning* (*Computer Communications*) | https://doi.org/10.1016/j.comcom.2020.10.013 | RustDesk no genera `LogonType 10`; el agente debe emitir eventos propios de sesión |
| 12 | Bian et al. (2021) | *Uncovering lateral movement using authentication logs* (*IEEE TNSM*) | https://doi.org/10.1109/TNSM.2021.3054356 | Variables temporales de frecuencia y duración de sesiones en el Dashboard |
| 13 | Smiliotopoulos et al. (2023) | *Detection of lateral movement through supervised ML and Sysmon logs* (*Int. J. Info. Security*) | https://doi.org/10.1007/s10207-023-00725-8 | Recolección filtrada de Sysmon EID 1 (procesos) y EID 11 (archivos) por `RecordId` |
| 14 | Bai et al. (2019) | *A machine learning approach for RDP-based lateral movement detection* (*IEEE LCN*) | https://doi.org/10.1109/LCN44214.2019.8990722 | No depender solo de la duración de conexión; medir actividad física real |
| 15 | Khutail et al. (2024/2026) | *Detecting RDP-based lateral movement with explainable and adversarially robust ML* (*IEEE LCN / ICOIN*) | https://doi.org/10.1109/LCN60385.2024.10639722 | Incorporación de `idle_seconds` (`GetLastInputInfo` + `GetTickCount64`) |
| 16 | Bhardwaj y Rahman (2026) | *Beyond the surface: Unmasking advanced malicious threats* (*IJCNC*) | https://doi.org/10.5121/ijcnc.2026.18306 | Clasificación de alertas operativas (sesión activa, inactividad, pérdida de señal) |
| 17 | Liu et al. / Huang et al. (2025/2026) | *HADES: Detecting Active Directory attacks via whole network provenance analytics* (*IEEE TDSC*) | https://doi.org/10.1109/TDSC.2025.3611866 | Regla de correlación $E_i \in S_k \iff t_{\text{inicio}} \le t_e \le t_{\text{fin}}$ |
| 18 | Kwon, Kim y Kim (2022) | *Endpoint detection and response: A survey* (*arXiv*) | https://doi.org/10.48550/arXiv.2208.06208 | Arquitectura de agente ligero (< 35 MB RAM, < 1.5 % CPU) con envío HTTPS JSON |
| 19 | Bai, Wang y Chen (2021b) | *Remote work security: A survey of security challenges and solutions* (*arXiv*) | https://doi.org/10.48550/arXiv.2105.09175 | Superficie de ataque en redes domésticas tras NAT y necesidad de split-tunnel VPN |
| 20 | Grigaliūnas et al. (2023) | *Identifying the scope of cyberattack stages and cyber-sustainability* (*Electronics*) | https://doi.org/10.3390/electronics12030591 | Visibilidad temprana de ejecución de procesos remotos (`cmd.exe`, `powershell.exe`) |

---

## Eje III — Procesamiento, Parsing y Correlación de Logs (12 estudios)

| N.º | Autor(es) y Año | Título / Publicación | Enlace / DOI | Aporte directo al proyecto |
| :---: | :--- | :--- | :--- | :--- |
| 21 | Du et al. (2017) | *DeepLog: Anomaly detection and diagnosis from system logs through deep learning* (*ACM CCS*) | https://doi.org/10.1145/3133956.3134015 | Orden secuencial estricto de eventos (preservado por búfer FIFO del agente) |
| 22 | Le y Zhang (2021) | *Log-based anomaly detection without log parsing* (*IEEE/ACM ASE / ISSRE*) | https://doi.org/10.1109/ASE51524.2021.9678773 | Serialización JSON estructurada en origen para evitar parsing frágil en el servidor |
| 23 | He et al. (2018) | *Towards automated log parsing for large-scale log data analysis (Drain)* (*IEEE TDSC*) | https://doi.org/10.1109/TDSC.2017.2762673 | Extracción incremental de marcadores de sesión e ID de par en logs de RustDesk |
| 24 | Meng et al. (2019) | *LogAnomaly: Unsupervised detection of sequential and quantitative anomalies* (*IJCAI*) | https://doi.org/10.24963/ijcai.2019/658 | Distinción entre anomalías secuenciales y cuantitativas (`max_idle_seconds >= 600`) |
| 25 | He et al. (2021/2022) | *A survey on automated log analysis for reliability engineering* (*ACM Computing Surveys*) | https://doi.org/10.1145/3460345 | Desacoplamiento de tablas: `telemetry_logs`, `remote_sessions`, `screenshots`, `audit_log` |
| 26 | Zhu et al. (2023) | *LogHub: A large collection of system log datasets for AI-driven log analytics* (*IEEE ISSRE*) | https://doi.org/10.1109/ISSRE59848.2023.00071 | Exportación estructurada CSV/JSON para auditoría reproducible |
| 27 | Landauer et al. (2020) | *System log clustering approaches for cyber security applications* (*Computers & Security*) | https://doi.org/10.1016/j.cose.2020.101739 | Agrupamiento visual de cambios de ventana y eventos Sysmon por sesión `#id` |
| 28 | Coppolino et al. (2016) | *Mastering heterogeneity in multi-layer security information and event correlation* (*J. Systems Architecture*) | https://doi.org/10.1016/j.sysarc.2015.11.010 | Correlación multicapa: aplicación (RustDesk) + sistema operativo (Win32/Sysmon) |
| 29 | Vianello et al. (2013) | *A scalable SIEM correlation engine* (*IEEE ARES*) | https://doi.org/10.1109/ARES.2013.84 | Cola asíncrona en memoria para notificaciones sin bloquear la ingesta HTTP |
| 30 | Sheeraz et al. (2024) | *Revolutionizing SIEM security: An innovative correlation engine design* (*Sensors*) | https://doi.org/10.3390/s24154901 | Validación de baja latencia con esquemas tipados Pydantic en FastAPI |
| 31 | Guo, Yuan y Wu (2021) | *LogBERT: Log anomaly detection via BERT* (*IEEE IJCNN*) | https://doi.org/10.1109/IJCNN52387.2021.9534113 | Cierre automático de sesiones huérfanas con motivo `pérdida de señal` (> 60 s) |
| 32 | Kurniawan et al. (2022) | *VloGraph: Virtual knowledge graph framework for distributed security log analysis* (*MAKE*) | https://doi.org/10.3390/make4020016 | Normalización semántica de eventos para consulta rápida del supervisor |

---

## Eje IV — Supervisión del Teletrabajo, UEBA, Ética y Privacidad (8 estudios)

| N.º | Autor(es) y Año | Título / Publicación | Enlace / DOI | Aporte directo al proyecto |
| :---: | :--- | :--- | :--- | :--- |
| 33 | Jeske (2022) | *Remote workers’ experiences with electronic monitoring during Covid-19* (*IJWHM*) | https://doi.org/10.1108/IJWHM-02-2021-0042 | **Pilar ético:** cero keyloggers, cero webcam, aviso visible y motivo obligatorio |
| 34 | Thompson y Molnar (2023) | *Workplace surveillance in Canada: Adoption and use of employee monitoring* (*Canadian Review of Sociology*) | https://doi.org/10.1111/cars.12448 | Separación de roles RBAC: el rol técnico `admin` tiene bloqueado ver/pedir capturas |
| 35 | Mühlhoff y Michael (2023) | *Employee monitoring and surveillance: A systematic literature review* (*arXiv*) | https://doi.org/10.48550/arXiv.2308.07147 | Soberanía de datos mediante autohospedaje Open Source frente a nubes opacas |
| 36 | Rashid, Kamal y Al-Shaikh (2022) | *User and entity behavior analytics (UEBA): A comprehensive survey* (*arXiv*) | https://doi.org/10.48550/arXiv.2208.04120 | Indicadores de comportamiento por estación y detección de desviaciones |
| 37 | Kamatchi y Uma (2025) | *Insights into user behavioral-based insider threat detection* (*Int. J. Info. Security*) | https://doi.org/10.1007/s10207-025-01002-6 | Control de horario laboral (`08:00–18:00`) conforme a la Ley N.° 31572 |
| 38 | Calvo et al. (2025) | *RBD24: A labelled dataset with risk activities using log application data* (*Computers & Security*) | https://doi.org/10.1016/j.cose.2024.104290 | Viabilidad de evaluación piloto con estaciones reales de estudiantes universitarios |
| 39 | Martín et al. (2021) | *Detecting user behaviour anomalies within identity federations* (*Computers & Security*) | https://doi.org/10.1016/j.cose.2021.102356 | Uso determinista de `GetLastInputInfo` en lugar de biometría invasiva de tecleo |
| 40 | Kent y Souppaya (2006) | *Guide to computer security log management (NIST SP 800-92)* (*NIST*) | https://doi.org/10.6028/NIST.SP.800-92 | **Estándar rector:** transporte cifrado TLS 1.3, marcas UTC e integridad SHA-256 |
