# SENTINEL – SSH Brute Force Detection System

SENTINEL is a Python-based security monitoring tool that analyzes SSH authentication logs to identify suspicious login activity and potential brute-force attacks.

It helps security analysts investigate failed login attempts by tracking source IP addresses, targeted usernames, and login frequency within a configurable time window.

## Features

- SSH failed login detection
- Source IP address tracking
- Targeted username identification
- Sliding window-based brute-force detection
- Configurable detection threshold and time window
- Interactive GUI dashboard
- Investigation details for individual IP addresses
- Automatic security report generation
- Exportable investigation reports

## Tech Stack

- **Language:** Python
- **GUI:** Tkinter
- **Log Processing:** Regular Expressions (Regex)
- **Detection Algorithm:** Sliding Window
- **Libraries:** datetime, collections, pathlib, ipaddress

## How It Works

1. Load an SSH authentication log file.
2. Extract timestamps, usernames, and source IP addresses.
3. Group failed login attempts by IP address.
4. Analyze login frequency using a sliding window algorithm.
5. Flag IP addresses exceeding the configured threshold.
6. Display findings through the GUI dashboard.
7. Generate a security investigation report.

## Getting Started

### Requirements

- Python 3.10 or later
- Tkinter

### Installation

Clone the repository:

```bash
git clone https://github.com/Zartab-Abdullah/SENTINEL.git
```

Navigate into the project:

```bash
cd SENTINEL
```

Run the application:

```bash
python sentinel.py
```

## Configuration

Default detection settings:

- Attempt Threshold: 5
- Time Window: 5 minutes

Both settings can be modified through the GUI.

## Project Structure

```text
SENTINEL/
├── sentinel.py
├── sample_logs.txt
├── README.md
├── .gitignore
└── screenshots/
```

## Current Limitations

- Analyzes existing log files rather than monitoring them in real time.
- Currently supports the configured SSH failed-password log format.
- Does not automatically block suspicious IP addresses.
- Detection results require further investigation by a security analyst.

## Disclaimer

This project is developed for educational purposes and cybersecurity learning. Use authorized log files and test environments only.

## Author

Developed as a cybersecurity learning project while exploring security monitoring, log analysis, and SOC Analyst workflows.

## Screenshots

![SENTINEL Dashboard](Screenshot.PNG)
