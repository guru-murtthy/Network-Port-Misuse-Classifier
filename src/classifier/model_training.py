# Machine Learning Model Training for SSH Guardian India

import os
import pickle
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline
from sklearn.tree import DecisionTreeClassifier, export_text
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from feature_engineering import engineer_features

def generate_synthetic_data(n_samples=6000):
    """
    Generates a realistic synthetic SSH log dataset for India.
    Includes labels: normal, brute_force, credential_stuffing, ssh_tunnel_abuse, lateral_movement, data_exfiltration.
    """
    np.random.seed(42)
    data = []
    
    # 1. Normal Traffic (70% - ~4200 samples)
    # Domestic, mostly within working hours, 1-2 auth attempts, successful
    for _ in range(int(n_samples * 0.70)):
        hour = np.random.choice(
            [9, 10, 11, 12, 13, 14, 15, 16, 17, 8, 18, 19, 20, 21, 22, 23, 0, 1, 2, 7, 3, 4, 5, 6],
            p=[0.09, 0.09, 0.09, 0.09, 0.09, 0.09, 0.09, 0.09, 0.09, 0.03, 0.03, 0.03, 0.03, 0.008, 0.008, 0.008, 0.008, 0.008, 0.008, 0.008, 0.0035, 0.0035, 0.0035, 0.0035]
        )
        data.append({
            'src_ip': f"192.168.{np.random.randint(1, 254)}.{np.random.randint(1, 254)}",
            'src_port': np.random.randint(49152, 65535),
            'dst_port': 22,
            'auth_attempts': np.random.choice([1, 2], p=[0.92, 0.08]),
            'auth_success': True,
            'session_duration': float(np.random.exponential(1800) + 10), # avg 30 min
            'bytes_sent': float(np.random.exponential(50000) + 1000),
            'bytes_received': float(np.random.exponential(100000) + 2000),
            'hour_of_day': hour,
            'country_code': 'IN',
            'unique_usernames': 1,
            'label': 'normal'
        })
        
    # 2. Brute Force Attacks (12% - ~720 samples)
    # External IP, many auth attempts, short sessions, mostly auth failures
    for _ in range(int(n_samples * 0.12)):
        country = np.random.choice(['CN', 'RU', 'KP', 'IR', 'US'], p=[0.35, 0.35, 0.15, 0.10, 0.05])
        duration = np.random.uniform(5, 45) # rapid fails
        attempts = np.random.randint(6, 150)
        data.append({
            'src_ip': f"{np.random.randint(40, 220)}.{np.random.randint(10, 250)}.{np.random.randint(10, 250)}.{np.random.randint(1, 254)}",
            'src_port': np.random.randint(1024, 65535),
            'dst_port': 22,
            'auth_attempts': attempts,
            'auth_success': np.random.choice([False, True], p=[0.98, 0.02]),
            'session_duration': float(duration),
            'bytes_sent': float(attempts * np.random.uniform(300, 600)),
            'bytes_received': float(attempts * np.random.uniform(400, 800)),
            'hour_of_day': np.random.randint(0, 24),
            'country_code': country,
            'unique_usernames': np.random.randint(1, 3),
            'label': 'brute_force'
        })
        
    # 3. Credential Stuffing (8% - ~480 samples)
    # Attempting many usernames (root, admin, guest, test, user, oracle, etc.) from same IP
    for _ in range(int(n_samples * 0.08)):
        country = np.random.choice(['CN', 'RU', 'BR', 'ID', 'IN'], p=[0.3, 0.3, 0.2, 0.1, 0.1])
        unique_users = np.random.randint(11, 80)
        attempts = unique_users * np.random.randint(1, 3)
        data.append({
            'src_ip': f"{np.random.randint(40, 220)}.{np.random.randint(10, 250)}.{np.random.randint(10, 250)}.{np.random.randint(1, 254)}",
            'src_port': np.random.randint(1024, 65535),
            'dst_port': 22,
            'auth_attempts': attempts,
            'auth_success': False,
            'session_duration': float(np.random.uniform(30, 240)),
            'bytes_sent': float(attempts * np.random.uniform(500, 1000)),
            'bytes_received': float(attempts * np.random.uniform(800, 1500)),
            'hour_of_day': np.random.randint(0, 24),
            'country_code': country,
            'unique_usernames': unique_users,
            'label': 'credential_stuffing'
        })
        
    # 4. SSH Tunnel Abuse (4% - ~240 samples)
    # Long session duration, high bytes sent/received, typical internal IP or key authentication
    for _ in range(int(n_samples * 0.04)):
        data.append({
            'src_ip': f"192.168.{np.random.randint(1, 254)}.{np.random.randint(1, 254)}",
            'src_port': np.random.randint(49152, 65535),
            'dst_port': 22,
            'auth_attempts': 1,
            'auth_success': True,
            'session_duration': float(np.random.uniform(14400, 86400)), # 4 to 24 hours
            'bytes_sent': float(np.random.exponential(500000000)), # high bandwidth
            'bytes_received': float(np.random.exponential(500000000)),
            'hour_of_day': np.random.randint(0, 24),
            'country_code': 'IN',
            'unique_usernames': 1,
            'label': 'ssh_tunnel_abuse'
        })
        
    # 5. Data Exfiltration (4% - ~240 samples)
    # Success, long session, massive bytes sent, typically off hours
    for _ in range(int(n_samples * 0.04)):
        hour = np.random.choice([1, 2, 3, 4, 5, 23, 0], p=[0.2, 0.2, 0.2, 0.1, 0.1, 0.1, 0.1])
        data.append({
            'src_ip': f"192.168.{np.random.randint(1, 254)}.{np.random.randint(1, 254)}",
            'src_port': np.random.randint(49152, 65535),
            'dst_port': 22,
            'auth_attempts': 1,
            'auth_success': True,
            'session_duration': float(np.random.uniform(3600, 18000)), # 1-5 hours
            'bytes_sent': float(np.random.uniform(100000000, 2000000000)), # 100MB - 2GB sent
            'bytes_received': float(np.random.uniform(500000, 20000000)),
            'hour_of_day': hour,
            'country_code': 'IN',
            'unique_usernames': 1,
            'label': 'data_exfiltration'
        })
        
    # 6. Lateral Movement (2% - ~120 samples)
    # Success, connection from another internal server (192.168.x.x -> 192.168.y.y)
    # Unusual login time or session behavior
    for _ in range(int(n_samples * 0.02)):
        hour = np.random.choice([0, 1, 2, 3, 4, 5, 22, 23])
        data.append({
            'src_ip': f"192.168.{np.random.randint(1, 254)}.{np.random.randint(1, 254)}",
            'src_port': np.random.randint(49152, 65535),
            'dst_port': 22,
            'auth_attempts': np.random.choice([1, 2], p=[0.9, 0.1]),
            'auth_success': True,
            'session_duration': float(np.random.uniform(60, 1800)),
            'bytes_sent': float(np.random.exponential(100000)),
            'bytes_received': float(np.random.exponential(100000)),
            'hour_of_day': hour,
            'country_code': 'IN',
            'unique_usernames': 1,
            'label': 'lateral_movement'
        })
        
    return pd.DataFrame(data)

def extract_rules_from_tree(clf, feature_names):
    """
    Parses a trained DecisionTree model and prints structured security rules.
    """
    rules_text = export_text(clf, feature_names=feature_names)
    return rules_text

def train_models():
    print("Generating synthetic SSH security dataset...")
    df = generate_synthetic_data(8000)
    
    # Create directory for datasets
    os.makedirs('data', exist_ok=True)
    df.to_csv('data/sample_dataset.csv', index=False)
    print("Saved sample dataset to data/sample_dataset.csv")
    
    # Create Threat Intelligence IP list
    threat_ips = pd.DataFrame({
        'ip': [
            '45.227.253.102', '198.51.100.4', '203.0.113.15', '185.220.101.5',
            '91.198.118.2', '185.156.177.10', '193.189.100.55', '80.82.77.33'
        ],
        'reason': ['Known SSH Brute Force Botnet', 'Tor Exit Node', 'Compromised VPN Server', 'Tor Exit Node',
                   'Active Port Scanning Host', 'Known Credential Stuffing Origin', 'China Cyber Espionage IP', 'Active Scanning']
    })
    threat_ips.to_csv('data/threat_intelligence.csv', index=False)
    print("Saved threat intelligence feed to data/threat_intelligence.csv")
    
    print("\nEngineering features...")
    df_feat = engineer_features(df)
    
    # Features & Labels
    feature_cols = [
        'auth_attempts', 'session_duration', 'bytes_sent', 'bytes_received',
        'unique_usernames', 'is_suspicious_country', 'is_off_hours',
        'high_auth_attempts', 'many_usernames', 'large_transfer',
        'auth_failed', 'attack_rate'
    ]
    
    X = df_feat[feature_cols]
    y = df_feat['label']
    
    # Train/Test Split (Before fitting scaler/encoders, per ML Best Practices)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    
    print(f"\nTraining set size: {X_train.shape[0]} | Test set size: {X_test.shape[0]}")
    print("\nTraining Decision Tree Pipeline...")
    
    # Pipeline: StandardScaler + DecisionTree
    dt_pipeline = Pipeline([
        ('scaler', StandardScaler()),
        ('clf', DecisionTreeClassifier(
            max_depth=6,
            min_samples_split=20,
            min_samples_leaf=10,
            class_weight='balanced',
            random_state=42
        ))
    ])
    dt_pipeline.fit(X_train, y_train)
    
    # Evaluate DT
    dt_preds = dt_pipeline.predict(X_test)
    print("\nDecision Tree Evaluation:")
    print(classification_report(y_test, dt_preds))
    
    print("\nTraining Random Forest Pipeline...")
    # Pipeline: StandardScaler + RandomForest
    rf_pipeline = Pipeline([
        ('scaler', StandardScaler()),
        ('clf', RandomForestClassifier(
            n_estimators=100,
            max_depth=10,
            class_weight='balanced',
            random_state=42
        ))
    ])
    rf_pipeline.fit(X_train, y_train)
    
    # Evaluate RF
    rf_preds = rf_pipeline.predict(X_test)
    print("\nRandom Forest Evaluation:")
    print(classification_report(y_test, rf_preds))
    
    # Extract Human-Readable Rules from Decision Tree
    # Note: DecisionTree is within the first pipeline (index 1 in steps)
    dt_clf = dt_pipeline.named_steps['clf']
    dt_rules = extract_rules_from_tree(dt_clf, feature_cols)
    
    # Save the pipelines and feature lists
    os.makedirs('models', exist_ok=True)
    model_data = {
        'dt_pipeline': dt_pipeline,
        'rf_pipeline': rf_pipeline,
        'feature_cols': feature_cols,
        'dt_rules': dt_rules,
        'accuracy_dt': float(np.mean(dt_preds == y_test)),
        'accuracy_rf': float(np.mean(rf_preds == y_test)),
        'confusion_dt': confusion_matrix(y_test, dt_preds).tolist(),
        'confusion_rf': confusion_matrix(y_test, rf_preds).tolist()
    }
    
    with open('models/trained_model.pkl', 'wb') as f:
        pickle.dump(model_data, f)
        
    print("\nModel training complete! Serialized pipelines to models/trained_model.pkl")
    print("=" * 60)
    print("DECISION TREE RULES GENERATED:")
    print("=" * 60)
    print(dt_rules)

if __name__ == "__main__":
    train_models()
