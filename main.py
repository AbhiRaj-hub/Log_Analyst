import re
import sys
from datetime import datetime
from collections import defaultdict
from pathlib import Path


PATTERNS = {
    "simple":re.compile(r'^(?P<ip>[\d.]+)'
                        r'\s+(?P<timestamp>[\d\-T:Z]+)'
                        r'\s+(?P<endpoint>\S+)'
                        r'\s+(?P<status>\d{3})'
                        ),
    "combined":re.compile(r'^(?P<ip>[\d.]+)'
                          r'\s+-\s+-\s+'
                          r'\[(?P<timestamp>[^\]]+)\]'
                          r'\s+"[A-Z]+\s+(?P<endpoint>[^\s]+)[^"]*"'
                          r'\s+(?P<status>\d{3})'
                          r'\s+(?P<size>\d+|-)'
                          )
}


def parse_timestamp(timestamp_str: str)->datetime:
    if '/' in timestamp_str and ':' in timestamp_str:
        ts_clean = timestamp_str.split()[0]
        try:
            return datetime.strptime(ts_clean, "%d/%b/%Y:%H:%M:%S")
        except ValueError:
            pass

    for fmt in ["%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S"]:
        try:
            return datetime.strptime(timestamp_str.replace('+0000', '').strip(), fmt)
        except ValueError:
            continue

    return datetime.now()


def parse_log_line(line:str)->dict | None:
    line = line.strip()
    if not line or line.startswith('#'):
        return None

    for pattern_name, pattern in PATTERNS.items():
        match = pattern.match(line)
        if match:
            return match.groupdict()
            data['timestamp'] = parse_timestamp(data['timestamp'])
            return data

    return None


def analyze_logs(log_file_path:str, threshold:int = 5)->dict:
    failed_attempts = defaultdict(list)
    total_lines = 0
    parsed_lines = 0
    total_anomalies = 0

    try:
        with open(log_file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                total_lines += 1
                parsed = parse_log_line(line)

                if parsed:
                    parsed_lines += 1

                    if parsed['status'] == '401':
                        total_anomalies += 1
                        ip = parsed['ip']
                        timestamp = parsed['timestamp']
                        failed_attempts[ip].append(timestamp)

    except FileNotFoundError:
        print(f'\n[!]Error! Log file {log_file_path} not found')
        sys.exit(1)
    except PermissionError:
        print(f'\n[!]Error! Permission denied for log file {log_file_path}')
        sys.exit(1)

    threats = {
        ip: timestamps
        for ip, timestamps in failed_attempts.items()
        if len(timestamps)>threshold
    }

    return {
        'threats': threats,
        'total_lines': total_lines,
        'parsed_lines': parsed_lines,
        'total_anomalies': total_anomalies,
        'threshold': threshold
    }


def print_banner():
    print(rf"""
  _      ____   _____         _      _   _     _     _  __     _______   _____  ____ 
 | |    / __ \ / ____|       / \    | \ | |   / \   | | \ \   / /  ___| _   _|/ ___|
 | |   | |  | | |  __       / _ \   |  \| |  / _ \  | |  \ \_/ /| (___   | | | (___  
 | |   | |  | | | |_ |     / ___ \  | . ` | / ___ \ | |   \   /  \___ \  | |  \___ \ 
 | |___| |__| | |__| |    / /   \ \ | |\  |/ /   \ \  |____| |    ___) |_| |_ ____) |
 |______\____/ \_____|   /_/     \_\|_| \_/_/     \_\______|_|  |_____/ _____|_____/ 
 
             _______  ____   ____  _      
            |__   __|/ __ \ / __ \| |     
               | |  | |  | | |  | | |     
               | |  | |  | | |  | | |     
               | |  | |__| | |__| | |____ 
               |_|   \____/ \____/|______|
                                                                                    
     >_ SYSTEM_SCAN: [COMPLETE]                                     VER: 1.0.1
     
        _____________________
       |  [ LOG_FILE.JSON ]  |
       |---------------------|
       | > 12:00:01 ERROR... |      _
       | > 12:00:05 WARN.... |    /   \
       | > 12:00:10 CRIT!!.. |---|     |
       |_____________________|    \ _ /
                                    |
                                    |
                                 ANALYZING...
    """)


def print_report(results:dict, log_file: str):
    threats = results['threats']
    total_lines = results['total_lines']
    parsed_lines = results['parsed_lines']
    total_anomalies = results['total_anomalies']
    threshold = results['threshold']

    print(f"\n Log File: {log_file}")
    print(f"Total Lines: {total_lines}")
    print(f"Parsed Lines: {parsed_lines}")
    print(f"Total Anomalies: {total_anomalies}")
    print(f"Threshold: >{threshold} attempts")

    print("\n" + "-"*80)
    if not threats:
        print("[+]No threats found")
        print("-"*80)
        return

    if len(threats)>1:
        print(f"[!]Threats Detected: Found {len(threats)} suspicious IPs")
    elif len(threats)==1:
        print(f"][!]Threat Detected: Found suspicious IP")
    print("\n" + "-"*80)

    sorted_threats = sorted(
        threats.items(),
        key=lambda x: len(x[1]),
        reverse=True
    )

    for rank, (ip, timestamps) in enumerate(sorted_threats, 1):
        count = len(timestamps)
        first_attempt = min(timestamps)
        last_attempt = max(timestamps)
        duration = (last_attempt - first_attempt).total_seconds()

        if duration > 0:
            rate = (count / duration) * 60
            rate_str = f"{rate:.2f} attempts/min"
        else:
            rate_str = "All attempts in <1 second"

        if count > 50:
            threat_level = "[CRITICAl]"
        elif count > 20:
            threat_level = "[HIGH]"
        elif count > 10:
            threat_level = "[MEDIUM]"
        else:
            threat_level = "[LOW]"

        print(f"\n  [{rank}] {threat_level}")
        print(f"      IP Address    : {ip}")
        print(f"      Failed Attempts: {count}")
        print(f"      Attack Rate   : {rate_str}")
        print(f"      First Attempt : {first_attempt.strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"      Last Attempt  : {last_attempt.strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"      Duration      : {duration:.1f} seconds")

        if count <= 7:
            print(f"      Timestamps    :")
            for ts in sorted(timestamps):
                print(f"                      • {ts.strftime('%Y-%m-%d %H:%M:%S')}")
        else:
            print(f"      Timestamps    : (showing first 5 and last 2)")
            for ts in sorted(timestamps)[:5]:
                print(f"                      • {ts.strftime('%Y-%m-%d %H:%M:%S')}")
            print(f"                      ... ({count - 7} more) ...")
            for ts in sorted(timestamps)[-2:]:
                print(f"                      • {ts.strftime('%Y-%m-%d %H:%M:%S')}")

    print("\n" + "=" * 70)
    print("\n  💡  RECOMMENDED ACTIONS:")
    print("      • Block these IPs in your firewall")
    print("      • Review authentication logs for patterns")
    print("      • Enable rate limiting on login endpoints")
    print("      • Consider implementing CAPTCHA after N failed attempts")
    print("\n" + "=" * 70 + "\n")


def main():
    print_banner()
    if len(sys.argv) < 2:
        print("\n  Usage:")
        print(f"      python {Path(__file__).name} <log_file> [threshold]")
        print("\n  Example:")
        print(f"      python {Path(__file__).name} server.log 5")
        threshold = 5
    else:
        log_file = sys.argv[1]
        threshold = int(sys.argv[2]) if len(sys.argv) > 2 else 5

    if threshold < 1:
        print("\n   Error: Threshold must be at least 1\n")
        sys.exit(1)

    results = analyze_logs(log_file, threshold)
    print_report(results, log_file)


if __name__ == '__main__':
    main()
