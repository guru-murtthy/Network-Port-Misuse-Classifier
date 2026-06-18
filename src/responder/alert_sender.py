# Bilingual Alert Notification Subsystem for SSH Guardian India

import requests
import logging

# Hindi translation mapping for attack types
ATTACK_TRANSLATIONS = {
    'brute_force': 'ब्रूट फ़ोर्स (Brute Force - जबरन लॉगिन प्रयास)',
    'credential_stuffing': 'क्रेडेंशियल स्टफिंग (Credential Stuffing - पासवर्ड छिड़काव)',
    'ssh_tunnel_abuse': 'एसएसएच टनल दुरुपयोग (SSH Tunnel Abuse - छिपी टनलिंग)',
    'lateral_movement': 'लेटरल मूवमेंट (Lateral Movement - आंतरिक घुसपैठ)',
    'data_exfiltration': 'डेटा एक्सफिल्ट्रेशन (Data Exfiltration - डेटा चोरी)',
    'normal': 'सामान्य यातायात (Normal Traffic)'
}

def format_alert_message(details, language='en'):
    """
    Formats connection logs and attack details into readable security alerts.
    Supports English ('en') and Hindi ('hi').
    """
    ip = details['src_ip']
    country = details['country_code']
    attack = details['attack_type']
    confidence = details['confidence']
    attempts = details['auth_attempts']
    usernames = details['unique_usernames']
    
    if language == 'hi':
        # Hindi Alert format
        attack_hi = ATTACK_TRANSLATIONS.get(attack, attack)
        msg = (
            f"🚨 *[सुरक्षा चेतावनी]* \n"
            f"━━━━━━━━━━━━━━━━━━━━━\n"
            f"🛡️ *सिस्टम*: SSH Guardian India\n"
            f"🎯 *हमले का प्रकार*: {attack_hi}\n"
            f"🌐 *स्रोत आईपी (IP)*: `{ip}`\n"
            f"📍 *देश कोड*: `{country}`\n"
            f"📊 *आत्मविश्वास स्तर*: `{confidence:.2f}%`\n"
            f"🔑 *लॉगिन प्रयास*: `{attempts}` (यूनीक नाम: `{usernames}`)\n"
            f"⚙️ *कार्रवाई*: आईपी (IP) को सुरक्षा चक्रव्यूह द्वारा ब्लॉक कर दिया गया है।\n"
            f"⏰ *समय (IST)*: `{details['timestamp']}`\n"
            f"━━━━━━━━━━━━━━━━━━━━━"
        )
    else:
        # Default English Alert format
        msg = (
            f"🚨 *[SSH GUARDIAN SECURITY ALERT]* \n"
            f"━━━━━━━━━━━━━━━━━━━━━\n"
            f"🛡️ *System*: SSH Guardian India\n"
            f"🎯 *Attack Profile*: `{attack.upper()}`\n"
            f"🌐 *Source IP*: `{ip}`\n"
            f"📍 *Geo Origin*: `{country}`\n"
            f"📊 *ML Confidence*: `{confidence:.2f}%`\n"
            f"🔑 *Metrics*: `{attempts}` attempts | `{usernames}` unique usernames\n"
            f"⚙️ *Mitigation*: IP auto-blocked via firewall\n"
            f"⏰ *Timestamp*: `{details['timestamp']}`\n"
            f"━━━━━━━━━━━━━━━━━━━━━"
        )
    return msg

def send_alert(details, language='en', telegram_config=None, slack_config=None):
    """
    Dispatches security alerts to console, Telegram, and Slack.
    """
    msg = format_alert_message(details, language)
    
    # 1. Console logging
    print("\n" + msg)
    
    # 2. Telegram Webhook (if enabled)
    if telegram_config and telegram_config.get('enabled'):
        token = telegram_config.get('token')
        chat_id = telegram_config.get('chat_id')
        if token and chat_id and token != "PLACEHOLDER_BOT_TOKEN":
            url = f"https://api.telegram.org/bot{token}/sendMessage"
            try:
                # Remove markdown formatting characters for telegram HTML compatibility if necessary
                requests.post(url, json={
                    'chat_id': chat_id,
                    'text': msg,
                    'parse_mode': 'Markdown'
                }, timeout=5)
            except Exception as e:
                logging.warning(f"Failed to deliver Telegram notification: {e}")
                
    # 3. Slack Webhook (if enabled)
    if slack_config and slack_config.get('enabled'):
        webhook_url = slack_config.get('webhook_url')
        if webhook_url and webhook_url != "PLACEHOLDER_WEBHOOK_URL":
            try:
                requests.post(webhook_url, json={
                    'text': msg.replace('*', '')  # Slack uses different styling, simplify
                }, timeout=5)
            except Exception as e:
                logging.warning(f"Failed to deliver Slack notification: {e}")
