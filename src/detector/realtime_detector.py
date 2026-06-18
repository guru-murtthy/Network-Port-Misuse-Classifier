# Real-Time Intrusion Detector for SSH Guardian India

import time
import os
import yaml
from collections import defaultdict
from datetime import datetime, timedelta
import pandas as pd

from src.classifier.feature_engineering import get_country_by_ip, engineer_features, get_ist_hour
from src.classifier.decision_tree import classify_connection
from src.collector.packet_capture import get_ip_bandwidth
from src.responder.auto_blocker import block_ip
from src.responder.alert_sender import send_alert
from src.responder.incident_logger import log_incident

class RealTimeDetector:
    def __init__(self, settings_path=None, model_type='rf'):
        self.model_type = model_type
        self.settings = self.load_settings(settings_path)
        
        # Window size for feature aggregation (default: 60 seconds)
        self.window_seconds = self.settings.get('detection', {}).get('window_seconds', 60)
        self.min_confidence = self.settings.get('detection', {}).get('min_confidence_to_block', 80.0)
        
        # In-memory sliding window cache per IP
        # Structure: { ip: [ { 'timestamp': datetime, 'auth_success': bool, 'username': str, 'event_type': str } ] }
        self.history = defaultdict(list)
        
    def load_settings(self, path):
        if not path:
            path = os.path.join(
                os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                'config', 'settings.yaml'
            )
        try:
            with open(path, 'r') as f:
                return yaml.safe_load(f) or {}
        except Exception:
            return {}

    def process_event(self, event):
        """
        Processes a single parsed log event.
        Adds it to the IP's history, cleans up old entries, computes window features,
        and triggers ML classification.
        
        Returns the classification result dict if an attack is detected, or None.
        """
        ip = event.get('src_ip')
        if not ip:
            return None
            
        current_time = datetime.fromisoformat(event['timestamp'])
        
        # Add current event to history
        self.history[ip].append(event)
        
        # Clean up events outside sliding window
        cutoff_time = current_time - timedelta(seconds=self.window_seconds)
        self.history[ip] = [
            ev for ev in self.history[ip] 
            if datetime.fromisoformat(ev['timestamp']) > cutoff_time
        ]
        
        # Re-evaluate features and run classifier
        return self.evaluate_ip(ip, current_time)

    def evaluate_ip(self, ip, current_time):
        """
        Computes window statistics for the given IP and runs ML classification.
        """
        events = self.history[ip]
        if not events:
            return None
            
        # Extract features within the sliding window
        auth_attempts = sum(1 for ev in events if ev['event_type'] == 'auth_attempt')
        auth_successes = sum(1 for ev in events if ev.get('auth_success') is True)
        unique_usernames = len(set(ev.get('username') for ev in events if ev.get('username')))
        
        # Session duration estimation in window (seconds)
        event_times = [datetime.fromisoformat(ev['timestamp']) for ev in events]
        if len(event_times) > 1:
            session_duration = (max(event_times) - min(event_times)).total_seconds()
        else:
            session_duration = 0.0
            
        # Get traffic statistics
        bytes_sent, bytes_received = get_ip_bandwidth(ip)
        
        # Country code
        country_code = get_country_by_ip(ip)
        
        # Hour of day (IST)
        hour_of_day = get_ist_hour(current_time)
        
        # Build dictionary for feature engineering
        conn_dict = {
            'src_ip': ip,
            'src_port': events[-1].get('src_port', 22),
            'dst_port': 22,
            'auth_attempts': auth_attempts,
            'auth_success': auth_successes > 0, # true if at least one success
            'session_duration': session_duration,
            'bytes_sent': bytes_sent,
            'bytes_received': bytes_received,
            'hour_of_day': hour_of_day,
            'country_code': country_code,
            'unique_usernames': unique_usernames
        }
        
        # Convert to single-row DataFrame and engineer features
        df_raw = pd.DataFrame([conn_dict])
        df_engineered = engineer_features(df_raw)
        
        # Run model inference
        try:
            prediction, confidence = classify_connection(df_engineered, self.model_type)
        except Exception as e:
            # Fallback to static heuristics if ML model is not yet trained/available
            prediction, confidence = self.fallback_heuristic(conn_dict)
            
        # If prediction is an attack, execute response pipeline
        if prediction != 'normal':
            alert_details = {
                'timestamp': current_time.isoformat(),
                'src_ip': ip,
                'country_code': country_code,
                'attack_type': prediction,
                'confidence': confidence,
                'auth_attempts': auth_attempts,
                'unique_usernames': unique_usernames,
                'session_duration': session_duration,
                'bytes_sent': bytes_sent,
                'bytes_received': bytes_received,
                'hour_of_day': hour_of_day
            }
            
            # 1. Log incident (JSON format for SIEM/Wazuh)
            log_incident(alert_details)
            
            # 2. Fire alerts (multi-language and webhooks)
            send_alert(alert_details, language=self.settings.get('system', {}).get('language', 'en'))
            
            # 3. Auto Block if confidence threshold is met
            if self.settings.get('response', {}).get('auto_block', True) and confidence >= self.min_confidence:
                block_ip(ip, duration_hours=self.settings.get('response', {}).get('block_duration_hours', 24), reason=prediction)
                
            return alert_details
            
        return None

    def fallback_heuristic(self, conn_dict):
        """
        Static rule heuristic if ML is loading or not trained yet.
        """
        attempts = conn_dict['auth_attempts']
        usernames = conn_dict['unique_usernames']
        duration = conn_dict['session_duration']
        bytes_sent = conn_dict['bytes_sent']
        
        # Simple Brute Force Heuristic
        if attempts > 5 and not conn_dict['auth_success']:
            return 'brute_force', 95.0
        # Simple Credential Stuffing
        if usernames > 10 and attempts > 20:
            return 'credential_stuffing', 92.0
        # Simple Data Exfiltration
        if bytes_sent > 100000000 and conn_dict['auth_success']:
            return 'data_exfiltration', 87.0
            
        return 'normal', 99.0
