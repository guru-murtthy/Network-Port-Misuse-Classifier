# Unsupervised Anomaly Detector for SSH Guardian India

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

class AnomalyDetector:
    """
    Detects zero-day anomalies and policy violations using statistical thresholds
    and an optional Isolation Forest model.
    """
    def __init__(self, contamination=0.02):
        self.contamination = contamination
        self.clf = IsolationForest(contamination=contamination, random_state=42)
        self.is_trained = False
        
        # Statistical baselines for normal domestic traffic
        self.baselines = {
            'max_auth_attempts': 3,
            'max_bytes_sent_normal': 10000000.0,  # 10MB
            'max_session_duration': 7200.0        # 2 hours
        }

    def train(self, df_normal_features):
        """
        Trains the IsolationForest on normal traffic features to establish a baseline.
        """
        # Select numeric features for training
        numeric_cols = [
            'auth_attempts', 'session_duration', 'bytes_sent', 'bytes_received',
            'unique_usernames', 'is_suspicious_country', 'is_off_hours', 'attack_rate'
        ]
        
        X = df_normal_features[numeric_cols].fillna(0)
        
        if len(X) < 10:
            return False
            
        self.clf.fit(X)
        self.is_trained = True
        
        # Update statistical baselines dynamically based on 99th percentiles
        self.baselines['max_bytes_sent_normal'] = float(np.percentile(X['bytes_sent'], 99))
        self.baselines['max_session_duration'] = float(np.percentile(X['session_duration'], 99))
        return True

    def detect_anomaly(self, feature_row):
        """
        Checks a single feature row for anomalies.
        Returns: (is_anomaly: bool, reason: str, score: float)
        """
        # Extract features
        auth_attempts = feature_row.get('auth_attempts', 1)
        session_duration = feature_row.get('session_duration', 0)
        bytes_sent = feature_row.get('bytes_sent', 0)
        is_off_hours = feature_row.get('is_off_hours', 0)
        country_code = feature_row.get('country_code', 'IN')
        
        reasons = []
        
        # Heuristic 1: Out-of-hours high transfer volume (insider threat/data leakage)
        if is_off_hours == 1 and bytes_sent > self.baselines['max_bytes_sent_normal']:
            reasons.append("High traffic volume transferred during off-hours")
            
        # Heuristic 2: Long session duration combined with high bandwidth
        if session_duration > self.baselines['max_session_duration'] and bytes_sent > 50000000:
            reasons.append("Abnormally long high-bandwidth session (possible tunnel/exfiltration)")
            
        # Heuristic 3: Connection from unexpected region during maintenance hours
        if is_off_hours == 1 and country_code not in ['IN', 'US', 'GB']:
            reasons.append(f"Off-hours access from foreign location: {country_code}")
            
        if reasons:
            return True, "; ".join(reasons), 0.85
            
        # Fallback to Isolation Forest if trained
        if self.is_trained:
            numeric_cols = [
                'auth_attempts', 'session_duration', 'bytes_sent', 'bytes_received',
                'unique_usernames', 'is_suspicious_country', 'is_off_hours', 'attack_rate'
            ]
            # Convert dictionary row to dataframe
            df_row = pd.DataFrame([feature_row])[numeric_cols].fillna(0)
            pred = self.clf.predict(df_row)[0]
            # IsolationForest returns -1 for anomalies, 1 for normal
            if pred == -1:
                # Calculate anomaly score (lower is more anomalous)
                score = -self.clf.score_samples(df_row)[0]
                return True, "Isolation Forest flagged anomalous pattern", float(score)
                
        return False, "Normal traffic profile", 0.0
