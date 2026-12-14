# SecureVisionSOC

**A Lightweight Centralized Security Operations Center (SOC) Platform**

## Project Overview

SecureVisionSOC is a centralized Security Operations Center platform developed using Python and FastAPI. It collects and analyzes security events from multiple monitoring tools, assigns risk scores, correlates suspicious activities, and displays security information through a centralized dashboard.

The platform aims to help security analysts identify suspicious activities and monitor potential threats from a single interface.

## Architecture

```mermaid
flowchart TD
    A[Windows - Sysmon] --> B[Wazuh Manager]
    C[Ubuntu - Linux Logs] --> B
    D[Suricata - Network Alerts] --> E[Event Collection]
    F[Zeek - Network Metadata] --> E
    B --> E
    E --> G[Python FastAPI Risk Engine]
    G --> H[Event Normalization]
    H --> I[Risk Scoring and Correlation]
    I --> J[Threat Intelligence]
    J --> K[MITRE ATT&CK Mapping]
    K --> L[SQLite Database]
    L --> M[SecureVisionSOC Dashboard]
```

## Technologies Used

| Component | Technology |
|---|---|
| Backend | Python, FastAPI |
| Frontend | HTML, CSS, JavaScript |
| Database | SQLite |
| Endpoint Monitoring | Wazuh, Sysmon |
| Network Monitoring | Suricata, Zeek |
| Threat Intelligence | VirusTotal, ThreatFox |
| Threat Framework | MITRE ATT&CK |
| Environment | Kali Linux, Ubuntu, Windows, VirtualBox |

## Key Features

- Centralized security event monitoring.
- Event normalization from multiple sources.
- Automated risk scoring.
- Low, Medium and High severity classification.
- Multi-event correlation.
- Threat intelligence integration.
- MITRE ATT&CK technique mapping.
- Event timeline and investigation details.
- Alert tuning and noise reduction.
- Case status management.

## Risk Scoring

The custom Python risk scoring engine evaluates events using:

1. Source-based initial risk scores.
2. Suspicious activity detection.
3. Event correlation.
4. Threat intelligence results.
5. Trusted-event tuning.

Events are classified into three severity levels:

| Severity | Risk Score |
|---|---|
| Low | Below 40 |
| Medium | 40–69 |
| High | 70–100 |

## Installation and Execution

### 1. Clone the repository

```bash
git clone https://github.com/devika-CyberSec/SecureVision-SOC.git
cd SecureVision-SOC
```

### 2. Create a Python virtual environment

```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure environment variables

Create a `soc.env` file and configure your own API keys:

```text
ABUSECH_KEY=your_threatfox_api_key
VT_KEY=your_virustotal_api_key
```

Do not upload this file to GitHub.

### 5. Configure monitoring log paths

Configure the Wazuh, Suricata and Zeek log paths according to your environment.

### 6. Run the application

```bash
uvicorn main:app --host 0.0.0.0 --port 8000
```

### 7. Open the dashboard

Visit:

http://127.0.0.1:8000

## Project Structure

```text
SecureVision-SOC/
├── main.py
├── requirements.txt
├── README.md
├── .gitignore
├── ioc_list.txt
└── screenshots/
```

## Future Enhancements

- Advanced incident investigation.
- Additional threat intelligence integrations.
- Improved event correlation.
- Enhanced reporting and analytics.

## Disclaimer

This project is developed for educational and cybersecurity monitoring purposes in an isolated lab environment.

## Author

**Devika**

GitHub: https://github.com/devika-CyberSec
