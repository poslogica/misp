# MISP DDoS IP Upload Tools

This directory contains Python scripts to help you upload DDoS incident IP addresses to your MISP instance using the API.

## Files

- `ddos_ip_uploader.py` - Main class with full functionality
- `quick_ddos_upload.py` - Simple script for quick uploads
- `requirements.txt` - Python dependencies
- `example_ddos_ips.txt` - Example IP list format
- `README.md` - This file

## Setup

1. **Install Python dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```

2. **Configure your MISP connection:**
   
   Create a `.env` file in the scripts directory with your MISP configuration:
   ```bash
   # Copy the template and edit it
   copy .env.template .env
   ```
   
   Edit `.env` file with your values:
   ```bash
   MISP_URL=https://localhost:8443
   MISP_API_KEY=your_api_key_here
   MISP_VERIFY_SSL=false
   ```

   Available API keys from your `.secrets` file:
   - Admin: `AJfH60uu9ULxfhJJo57hLRQdgZqMMzk7J4HNBThZ`
   - User1: `gJtL838iFOBORYmaxuuOOkiyv0BMoCQzooKWpDoh`
   - API User: `8nMJEv3cecVrzAS1sZgiszkhOAT0r7Ds5Xj0Lut6`

## Usage

### Method 1: Interactive Upload
```powershell
python quick_ddos_upload.py
```
This will prompt you for:
- Event title
- Description (optional)
- IP addresses (enter one by one)

### Method 2: Upload from File
```powershell
python quick_ddos_upload.py ddos_ips.txt
```

Create a text file with IP addresses (one per line):
```
192.168.1.100
10.0.0.50
203.0.113.25
# Comments start with #
198.51.100.75
```

### Method 3: Programmatic Usage
```python
from ddos_ip_uploader import MISPDDoSUploader

uploader = MISPDDoSUploader("https://localhost:8443", "YOUR_API_KEY")

# Test connection
if uploader.test_connection():
    # Upload IPs
    result = uploader.create_ddos_incident_complete(
        event_title="DDoS Attack - Web Services",
        ip_addresses=["192.168.1.100", "10.0.0.50"],
        description="DDoS attack from multiple sources"
    )
    
    if result:
        print(f"Event created: {result['url']}")
```

## Features

- **Automatic Event Creation**: Creates a new MISP event for each DDoS incident
- **IP Attribute Addition**: Adds IP addresses as `ip-src` attributes with IDS flags
- **Automatic Tagging**: Applies relevant tags (ddos, malicious-activity, etc.)
- **Error Handling**: Comprehensive error handling and status reporting
- **Flexible Input**: Support for interactive input or file-based input
- **SSL Support**: Configurable SSL verification for self-signed certificates

## Event Details

The script creates events with:
- **Category**: Network activity
- **Type**: ip-src (source IP addresses)
- **Distribution**: This community (adjustable)
- **Tags**: tlp:white, ddos, malicious-activity, ddos-source
- **IDS Flag**: Enabled for detection rules

## Troubleshooting

1. **Connection Issues**: 
   - Verify MISP URL and API key
   - Check if MISP instance is running
   - Verify network connectivity

2. **SSL Errors**:
   - For self-signed certificates, the script disables SSL verification
   - For production, set `verify_ssl=True` and configure proper certificates

3. **Permission Issues**:
   - Ensure your API key has sufficient permissions
   - Check user role permissions in MISP

## Examples

### Quick single incident:
```powershell
python quick_ddos_upload.py
# Enter event details interactively
```

### Bulk upload from log analysis:
```powershell
# Extract IPs from logs first
grep "DDoS" /var/log/nginx/access.log | awk '{print $1}' | sort -u > ddos_ips.txt

# Upload to MISP
python quick_ddos_upload.py ddos_ips.txt
```

### Automated integration:
```python
# In your incident response script
from ddos_ip_uploader import MISPDDoSUploader

def report_ddos_to_misp(incident_data):
    uploader = MISPDDoSUploader(MISP_URL, API_KEY)
    
    return uploader.create_ddos_incident_complete(
        event_title=f"DDoS - {incident_data['service']} - {incident_data['timestamp']}",
        ip_addresses=incident_data['source_ips'],
        description=f"DDoS attack detected against {incident_data['service']}"
    )
```