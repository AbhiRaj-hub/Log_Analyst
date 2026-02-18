LOG ANALYSIS TOOL (LAT)

LOG ANALYSIS TOOL is a high-performance terminal utility designed to parse, analyze, and detect threats within server logs. It specializes in identifying brute-force attempts and system anomalies by scanning log entries and calculating attack velocities.


🚀 Features

Multi-Format Parsing: Supports simple and combined log formats using advanced Regex patterns.

Threat Detection: Automatically identifies suspicious IP addresses based on configurable failure thresholds.

Attack Metrics: Calculates attack duration, attempts per minute, and categorizes threat levels from [LOW] to [CRITICAL].

Time-Series Analysis: Tracks the first and last seen timestamps for every flagged entity.

Actionable Insights: Provides recommended security steps based on the analysis results.


🛠️ Installation
Ensure you have Python 3.x installed. No external dependencies are required.

git clone https://github.com/AbhiRaj-hub/log-analysis-tool.git
cd log-analysis-tool


📖 Usage
Run the tool by passing the log file path and an optional threshold for failed attempts.

python main.py <log_file> [threshold]
Example
python log_analyzer.py access.log 10


📊 Sample Output
The tool generates a detailed ASCII-enhanced report directly in your terminal:

"""  
  _      ____   _____         _      _   _     _     _  __     _______   _____  ____ 
 | |    / __ \ / ____|       / \    | \ | |   / \   | | \ \   / /  ___| _   _|/ ___|
 | |   | |  | | |  __       / _ \   |  \| |  / _ \  | |  \ \_/ /| (___   | | | (___  
 | |   | |  | | | |_ |     / ___ \  | . ` | / ___ \ | |   \   /  \___ \  | |  \___ \ 
 | |___| |__| | |__| |    / /   \ \ | |\  |/ /   \ \  |____| |    ___) |_| |_ ____) |
 |______\____/ \_____|   /_/     \_\|_| \_/_/     \_\______|_|  |_____/ _____|_____/ 
"""
     >_ SYSTEM_SCAN: [COMPLETE]                                     VER: 1.0.1
Report Section

Total Lines Processed: Total lines found in the file.

Parsed Lines: Successfully matched log entries.

Threat Level: Categorization based on frequency (e.g., >50 attempts = CRITICAL).

Recommended Actions: Security steps like firewall blocking or rate limiting.


⚙️ Configuration
The tool uses a PATTERNS dictionary to handle different log structures:

Simple: IP TIMESTAMP ENDPOINT STATUS.

Combined: Standard Nginx/Apache combined format including User-Agent and referer.


🛡️ Security Recommendations
Based on the analysis, the tool suggests:

Blocking identified IPs in the firewall.

Enabling rate limiting on login endpoints.

Implementing CAPTCHA for repeated failures.
