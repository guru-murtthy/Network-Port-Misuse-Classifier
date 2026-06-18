# Automated Blocker Subsystem for SSH Guardian India

import os
import json
import subprocess
import yaml
from datetime import datetime, timedelta

def load_settings():
    path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        'config', 'settings.yaml'
    )
    try:
        with open(path, 'r') as f:
            return yaml.safe_load(f) or {}
    except Exception:
        return {}

def block_ip(ip_address, duration_hours=24, reason="SSH Attack"):
    """
    Blocks an attacking IP address using iptables (if permitted) and
    updates the blocked IPs registry.
    """
    settings = load_settings()
    simulation_mode = settings.get('response', {}).get('simulation_mode', True)
    
    # Calculate expiry
    blocked_at = datetime.now()
    expires_at = blocked_at + timedelta(hours=duration_hours)
    
    # Format the block command
    block_cmd = f"sudo iptables -A INPUT -s {ip_address} -j DROP"
    
    print(f"\n🚫 [BLOCK RESPONSE] Initiating block for IP: {ip_address}")
    print(f"   Reason: {reason} | Duration: {duration_hours} hours")
    print(f"   Command: {block_cmd}")
    
    success = False
    error_msg = ""
    
    if not simulation_mode:
        try:
            # Run the iptables command
            result = subprocess.run(
                ["sudo", "iptables", "-A", "INPUT", "-s", ip_address, "-j", "DROP"],
                capture_output=True, text=True, check=True
            )
            success = True
            print(f"   Firewall rule added successfully for {ip_address}")
        except (subprocess.CalledProcessError, PermissionError, FileNotFoundError) as e:
            error_msg = str(e)
            print(f"   ⚠️ Failed to apply iptables rule (lacking root/sudo). Falling back to simulation mode.")
            success = False
    else:
        print("   (Simulation Mode: Firewall command logged but not executed on host)")
        success = True
        
    # Log to local registry
    register_block_locally(ip_address, blocked_at, expires_at, duration_hours, reason, success, error_msg)

def register_block_locally(ip, blocked_at, expires_at, duration, reason, applied, error_msg):
    """
    Registers the blocked IP into a local JSON registry for status queries.
    """
    registry_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        'data', 'blocked_ips.json'
    )
    
    os.makedirs(os.path.dirname(registry_path), exist_ok=True)
    
    blocks = []
    if os.path.exists(registry_path):
        try:
            with open(registry_path, 'r') as f:
                blocks = json.load(f)
        except Exception:
            blocks = []
            
    # Check if IP is already in active blocks, remove old ones to update
    blocks = [b for b in blocks if b['ip'] != ip]
    
    new_block = {
        'ip': ip,
        'blocked_at': blocked_at.isoformat(),
        'expires_at': expires_at.isoformat(),
        'duration_hours': duration,
        'reason': reason,
        'active': True,
        'applied_to_firewall': applied,
        'error_message': error_msg
    }
    blocks.append(new_block)
    
    with open(registry_path, 'w') as f:
        json.dump(blocks, f, indent=4)

def unblock_ip(ip_address):
    """
    Unblocks an IP address by removing the rule and disabling it in the registry.
    """
    settings = load_settings()
    simulation_mode = settings.get('response', {}).get('simulation_mode', True)
    
    unblock_cmd = f"sudo iptables -D INPUT -s {ip_address} -j DROP"
    print(f"\n✅ [UNBLOCK RESPONSE] Whitelisting/Unblocking IP: {ip_address}")
    print(f"   Command: {unblock_cmd}")
    
    if not simulation_mode:
        try:
            subprocess.run(
                ["sudo", "iptables", "-D", "INPUT", "-s", ip_address, "-j", "DROP"],
                capture_output=True, text=True
            )
            print(f"   Firewall rule removed successfully for {ip_address}")
        except Exception as e:
            print(f"   ⚠️ Could not remove rule from firewall: {e}")
            
    # Update local registry
    registry_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        'data', 'blocked_ips.json'
    )
    
    if os.path.exists(registry_path):
        try:
            with open(registry_path, 'r') as f:
                blocks = json.load(f)
        except Exception:
            return
            
        for b in blocks:
            if b['ip'] == ip_address:
                b['active'] = False
                
        with open(registry_path, 'w') as f:
            json.dump(blocks, f, indent=4)

def get_blocked_ips():
    """
    Reads registry and returns all active blocked IPs.
    """
    registry_path = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        'data', 'blocked_ips.json'
    )
    
    if not os.path.exists(registry_path):
        return []
        
    try:
        with open(registry_path, 'r') as f:
            blocks = json.load(f)
            # Filter for active and non-expired
            now = datetime.now()
            active_blocks = []
            for b in blocks:
                # auto-expire check
                expiry = datetime.fromisoformat(b['expires_at'])
                if b['active'] and expiry > now:
                    active_blocks.append(b)
                elif b['active'] and expiry <= now:
                    # Mark expired in database
                    b['active'] = False
            
            # Save updates back to registry if any expired
            with open(registry_path, 'w') as f:
                json.dump(blocks, f, indent=4)
                
            return active_blocks
    except Exception:
        return []
