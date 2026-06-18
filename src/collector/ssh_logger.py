# SSH Connection Log Parser for SSH Guardian India

import os
import re
import time
from datetime import datetime

# Regex patterns for parsing standard OpenSSH log lines
SSH_PATTERNS = {
    'failed_password': re.compile(
        r'(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*sshd\[\d+\]: Failed password for (invalid user )?(?P<username>\S+) from (?P<src_ip>\S+) port (?P<src_port>\d+) ssh2'
    ),
    'accepted_auth': re.compile(
        r'(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*sshd\[\d+\]: Accepted (?P<auth_method>\S+) for (?P<username>\S+) from (?P<src_ip>\S+) port (?P<src_port>\d+) ssh2'
    ),
    'disconnected': re.compile(
        r'(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*sshd\[\d+\]: Disconnected from (authenticating user )?(?P<username>\S+) (?P<src_ip>\S+) port (?P<src_port>\d+)'
    ),
    'connection_closed': re.compile(
        r'(?P<timestamp>\w{3}\s+\d+\s+\d{2}:\d{2}:\d{2}).*sshd\[\d+\]: Connection closed by (authenticating user )?(?P<username>\S+ )?(?P<src_ip>\S+) port (?P<src_port>\d+)'
    )
}

def parse_log_line(line):
    """
    Parses a single OpenSSH log line.
    Returns a dictionary of event data or None if the line does not match SSH connection events.
    """
    # Failed Password Attempt
    match = SSH_PATTERNS['failed_password'].search(line)
    if match:
        data = match.groupdict()
        return {
            'timestamp': parse_syslog_timestamp(data['timestamp']),
            'event_type': 'auth_attempt',
            'auth_success': False,
            'username': data['username'],
            'src_ip': data['src_ip'],
            'src_port': int(data['src_port']),
            'raw_line': line.strip()
        }
        
    # Accepted Authentication (Key or Password)
    match = SSH_PATTERNS['accepted_auth'].search(line)
    if match:
        data = match.groupdict()
        return {
            'timestamp': parse_syslog_timestamp(data['timestamp']),
            'event_type': 'auth_attempt',
            'auth_success': True,
            'username': data['username'],
            'src_ip': data['src_ip'],
            'src_port': int(data['src_port']),
            'raw_line': line.strip()
        }
        
    # Disconnection
    match = SSH_PATTERNS['disconnected'].search(line)
    if match:
        data = match.groupdict()
        return {
            'timestamp': parse_syslog_timestamp(data['timestamp']),
            'event_type': 'disconnect',
            'username': data['username'],
            'src_ip': data['src_ip'],
            'src_port': int(data['src_port']),
            'raw_line': line.strip()
        }
        
    # Connection Closed
    match = SSH_PATTERNS['connection_closed'].search(line)
    if match:
        data = match.groupdict()
        return {
            'timestamp': parse_syslog_timestamp(data['timestamp']),
            'event_type': 'disconnect',
            'username': data.get('username') or 'unknown',
            'src_ip': data['src_ip'],
            'src_port': int(data['src_port']),
            'raw_line': line.strip()
        }
        
    return None

def parse_syslog_timestamp(ts_str):
    """
    Converts syslog timestamp format (e.g. "Jun 18 22:30:15") into an ISO string.
    Assumes current year.
    """
    try:
        current_year = datetime.now().year
        # Parse month day hour:min:sec
        dt = datetime.strptime(f"{current_year} {ts_str}", "%Y %b %d %H:%M:%S")
        return dt.isoformat()
    except Exception:
        return datetime.now().isoformat()

def tail_log_file(filepath, stop_event=None):
    """
    Generator that tails a file and yields parsed events.
    Checks file modifications continuously.
    """
    # Create the directory if it doesn't exist
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    
    if not os.path.exists(filepath):
        with open(filepath, 'w') as f:
            f.write("")
            
    print(f"👁️ Starting to monitor SSH log file: {filepath}")
    
    # Open file and go to the end
    with open(filepath, 'r') as f:
        # Seek to end of file
        f.seek(0, os.SEEK_END)
        
        while True:
            if stop_event and stop_event.is_set():
                break
                
            line = f.readline()
            if not line:
                # Sleep briefly to reduce CPU overhead
                time.sleep(0.5)
                continue
                
            event = parse_log_line(line)
            if event:
                yield event
