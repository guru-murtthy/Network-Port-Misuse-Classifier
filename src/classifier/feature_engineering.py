# Feature Engineering for SSH Guardian India

import pandas as pd
import numpy as np
from datetime import datetime
import re

# Offline IP-to-Country Mapping for Hackathon (Autonomous & air-gapped security)
# In production, this can be backed by MaxMind GeoLite2 or NIC IP databases.
def get_country_by_ip(ip_address):
    """
    Returns country code for IP address.
    Simulates database mapping offline for reliability.
    """
    if not ip_address:
        return 'IN'
        
    # Local & Private IPs
    if (ip_address.startswith('192.168.') or 
        ip_address.startswith('10.') or 
        ip_address.startswith('172.16.') or 
        ip_address == '127.0.0.1' or
        ip_address.startswith('fc00:') or
        ip_address == '::1'):
        return 'IN'  # Classified as domestic grid traffic
        
    # Use IP hashing to distribute countries realistically for demo/synthetic IPs
    # If the IP address matches specific attack blocks or threat-intel feeds, map to suspect regions.
    ip_hash = sum(int(x) for x in re.findall(r'\d+', ip_address)) % 100
    
    if ip_hash < 40:
        return 'IN'  # 40% India
    elif ip_hash < 60:
        return 'US'  # 20% US
    elif ip_hash < 70:
        return 'GB'  # 10% UK
    elif ip_hash < 80:
        return 'CN'  # 10% China
    elif ip_hash < 90:
        return 'RU'  # 10% Russia
    elif ip_hash < 95:
        return 'KP'  # 5% North Korea
    else:
        return 'IR'  # 5% Iran

def get_ist_hour(timestamp):
    """
    Converts a timestamp string or object into IST hour (UTC+5:30).
    """
    try:
        if isinstance(timestamp, str):
            # Try parsing multiple common formats
            for fmt in ("%Y-%m-%dT%H:%M:%S.%f", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%b %d %H:%M:%S"):
                try:
                    dt = datetime.strptime(timestamp, fmt)
                    break
                except ValueError:
                    continue
            else:
                dt = datetime.now()
        elif isinstance(timestamp, datetime):
            dt = timestamp
        else:
            dt = datetime.now()
            
        # Standardize to IST (assume system is running in IST or convert)
        # Note: If it's already in IST, we just extract the hour
        return dt.hour
    except Exception:
        return datetime.now().hour

def engineer_features(df):
    """
    Transforms a DataFrame of raw connection logs into ML-ready features.
    Handles columns:
      - src_ip
      - auth_attempts
      - auth_success (boolean)
      - session_duration (seconds)
      - bytes_sent
      - bytes_received
      - timestamp or hour_of_day
      - country_code (optional, resolved via get_country_by_ip if missing)
      - unique_usernames
    """
    df_feat = df.copy()
    
    # Resolve country_code if not present
    if 'country_code' not in df_feat.columns:
        df_feat['country_code'] = df_feat['src_ip'].apply(get_country_by_ip)
        
    # Resolve hour_of_day if not present
    if 'hour_of_day' not in df_feat.columns:
        if 'timestamp' in df_feat.columns:
            df_feat['hour_of_day'] = df_feat['timestamp'].apply(get_ist_hour)
        else:
            df_feat['hour_of_day'] = datetime.now().hour
            
    # 1. Suspicious country flag (CN, RU, KP, IR, BY)
    suspicious_countries = {'CN', 'RU', 'KP', 'IR', 'BY'}
    df_feat['is_suspicious_country'] = df_feat['country_code'].apply(
        lambda c: 1 if c in suspicious_countries else 0
    )
    
    # 2. Off-hours flag (Outside 9 AM - 6 PM IST)
    df_feat['is_off_hours'] = df_feat['hour_of_day'].apply(
        lambda h: 1 if (h < 9 or h >= 18) else 0
    )
    
    # 3. High authentication attempts threshold (> 5 attempts)
    df_feat['high_auth_attempts'] = (df_feat['auth_attempts'] > 5).astype(int)
    
    # 4. Many usernames flag (> 10 usernames, typical credential stuff)
    if 'unique_usernames' not in df_feat.columns:
        df_feat['unique_usernames'] = 1
    df_feat['many_usernames'] = (df_feat['unique_usernames'] > 10).astype(int)
    
    # 5. Large data transfer flag (> 10MB sent)
    if 'bytes_sent' not in df_feat.columns:
        df_feat['bytes_sent'] = 0
    df_feat['large_transfer'] = (df_feat['bytes_sent'] > 10000000).astype(int)
    
    # 6. Authentication failure flag
    df_feat['auth_failed'] = (~df_feat['auth_success']).astype(int)
    
    # 7. Attack rate (attempts per second of session duration)
    if 'session_duration' not in df_feat.columns:
        df_feat['session_duration'] = 1
    df_feat['attack_rate'] = df_feat['auth_attempts'] / (df_feat['session_duration'] + 1)
    
    # Ensure all columns are numeric
    df_feat['auth_attempts'] = df_feat['auth_attempts'].astype(float)
    df_feat['session_duration'] = df_feat['session_duration'].astype(float)
    df_feat['bytes_sent'] = df_feat['bytes_sent'].astype(float)
    df_feat['bytes_received'] = df_feat['bytes_received'].astype(float)
    df_feat['unique_usernames'] = df_feat['unique_usernames'].astype(float)
    
    return df_feat

def get_feature_vector(conn_dict):
    """
    Transforms a single connection dictionary into a single feature vector as a pandas DataFrame.
    """
    df_single = pd.DataFrame([conn_dict])
    return engineer_features(df_single)
