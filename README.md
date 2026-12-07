# Immaculate
IMMACULATE is a Python-based blockchain and web application security assessment framework featuring Slither-powered Solidity static analysis, blockchain website configuration checks, RPC exposure indicators, API assessment, local secret detection, dependency auditing and JSON, HTML and SARIF reporting. Built for Kali Linux and other OS

# IMMACULATE

### Blockchain & Web Application Security Assessment Toolkit

**IMMACULATE V3.2.0** is a Python-based security assessment framework designed for authorized web application and blockchain security reviews.

## Features

| Module | Purpose |
|---|---|
| Web Scanner | Checks web security configuration and response headers |
| Blockchain Website Scanner | Identifies wallet-library indicators and public endpoint references |
| RPC Scanner | Reviews configured blockchain RPC endpoints |
| API Scanner | Performs passive API surface checks |
| Secret Scanner | Searches source files for possible exposed secrets |
| Dependency Scanner | Reviews project dependencies |
| Slither Integration | Analyzes supported Solidity projects |
| Report Generator | Generates JSON, HTML, and SARIF reports |

**Important:** Only assess websites, applications, APIs, and source code that you own or have explicit permission to test.

---

## 1. Download IMMACULATE

Open your Kali Linux terminal.

Install Git:

```bash
sudo apt update
sudo apt install -y git
```

Download the project:

```bash
git clone https://github.com/drickkamande-tech/IMMACULATE.git
```

Enter the project directory:

```bash
cd IMMACULATE
```
## 2. Install Requirements

Install Python and the required tools:

```bash
sudo apt install -y python3 python3-pip python3-venv
```

Create a virtual environment:

```bash
python3 -m venv .venv
```

Activate it:

```bash
source .venv/bin/activate
```

Upgrade pip:

```bash
python -m pip install --upgrade pip
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Install IMMACULATE:

```bash
pip install -e .
```

---

## 3. Verify Installation

Check the version:

```bash
immaculate --version
```

Run the test suite:

```bash
python -m pytest -v
```

---

## 4. How to Use IMMACULATE

### Website assessment

```bash
immaculate --target https://example.com
```

### Blockchain website assessment

The blockchain website checks run as part of the target assessment:

```bash
immaculate --target https://example.com
```

### Source-code assessment

```bash
immaculate --source ./my-project
```

### Solidity smart-contract assessment

```bash
immaculate --contracts ./contracts
```

### Combined assessment

```bash
immaculate --target https://example.com --source ./my-project --contracts ./contracts
```

Use only authorized targets and projects.

---

## 5. Assessment Reports

Reports are saved inside the `reports/` directory.

| Report | Purpose |
|---|---|
| `report.json` | Machine-readable findings |
| `report.html` | Browser-readable security report |
| `report.sarif` | Compatible static-analysis format |

Open the HTML report:

```bash
xdg-open reports/report.html
```

---

## 6. Troubleshooting

### `immaculate: command not found`

Activate the virtual environment:

```bash
source .venv/bin/activate
```

Then reinstall:

```bash
pip install -e .
```

### Dependencies fail to install

Try:

```bash
python -m pip install --upgrade pip setuptools wheel
pip install -r requirements.txt
```

### Slither is unavailable

Install Slither in the active Python environment and ensure the Solidity compiler and project dependencies are configured.

### Permission errors

Check your directory permissions. Avoid running the tool with root privileges unless necessary.

### Reports are not generated

Make sure the `reports/` directory exists and is writable:

```bash
mkdir -p reports
```

---

## Responsible Use

IMMACULATE is intended for:

- Authorized security assessments
- Defensive blockchain research
- Smart-contract code review
- Web application security education
- Personal testing laboratories

The tool is designed for passive assessment and reporting. It does not collect wallet seed phrases, sign transactions, harvest credentials, or exploit targets.

**IMMACULATE — Security through disciplined assessment.**
