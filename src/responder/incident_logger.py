# Incident Logging Subsystem for SSH Guardian India

import os
import json
from datetime import datetime

def log_incident(alert_details):
    """
    Appends a new security alert/incident record to a structured JSON file.
    Ideal for Wazuh, ELK or local auditing.
    """
    incidents_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        'data', 'incidents.json'
    )
    
    os.makedirs(os.path.dirname(incidents_path), exist_ok=True)
    
    incidents = []
    if os.path.exists(incidents_path):
        try:
            with open(incidents_path, 'r') as f:
                incidents = json.load(f)
        except Exception:
            incidents = []
            
    # Add unique identifier and system source details
    enriched_incident = {
        'incident_id': f"INC-{int(datetime.now().timestamp())}-{len(incidents) + 1}",
        'logged_at': datetime.now().isoformat(),
        'sensor': 'ssh_guardian_node_1',
        'details': alert_details
    }
    
    incidents.append(enriched_incident)
    
    try:
        with open(incidents_path, 'w') as f:
            json.dump(incidents, f, indent=4)
        return True
    except Exception as e:
        print(f"⚠️ Error writing incident log: {e}")
        return False

def get_incidents():
    """
    Reads and returns the list of logged incidents.
    """
    incidents_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        'data', 'incidents.json'
    )
    
    if not os.path.exists(incidents_path):
        return []
        
    try:
        with open(incidents_path, 'r') as f:
            return json.load(f)
    except Exception:
        return []
