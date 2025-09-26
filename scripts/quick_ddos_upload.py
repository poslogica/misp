#!/usr/bin/env python3
"""
Quick DDoS IP Upload Script
Simple script to quickly upload IP addresses from DDoS incidents to MISP
"""

import os
import sys
from datetime import datetime
from dotenv import load_dotenv
from ddos_ip_uploader import MISPDDoSUploader

# Load environment variables from .env file
load_dotenv()


def quick_upload():
    """Quick upload function with interactive prompts"""

    # MISP Configuration from environment variables
    misp_url = os.getenv("MISP_URL", "https://localhost:8443")
    api_key = os.getenv("MISP_API_KEY")

    if not api_key:
        print("❌ MISP_API_KEY not found in environment variables.")
        print(
            "Please create a .env file with your MISP_API_KEY or set the environment variable."
        )
        return

    print("🚨 MISP DDoS IP Quick Upload Tool")
    print("=" * 40)

    # Initialize uploader
    uploader = MISPDDoSUploader(misp_url, api_key, verify_ssl=False)

    # Test connection
    if not uploader.test_connection():
        print("❌ Cannot connect to MISP. Please check your configuration.")
        return

    # Get event information
    print("\n📝 Event Information:")
    event_title = input("Event title (e.g., 'DDoS Attack - Web Services'): ").strip()
    if not event_title:
        event_title = f"DDoS Incident - {datetime.now().strftime('%Y-%m-%d %H:%M')}"

    description = input("Description (optional): ").strip()

    # Get IP addresses
    print("\n📍 IP Addresses:")
    print("Enter IP addresses (one per line, empty line to finish):")

    ip_addresses = []
    while True:
        ip = input("IP: ").strip()
        if not ip:
            break
        ip_addresses.append(ip)

    if not ip_addresses:
        print("❌ No IP addresses provided. Exiting.")
        return

    print(f"\n📊 Ready to upload {len(ip_addresses)} IP addresses")
    confirm = input("Proceed? (y/N): ").strip().lower()

    if confirm != "y":
        print("❌ Upload cancelled.")
        return

    # Create the incident
    result = uploader.create_ddos_incident_complete(
        event_title=event_title,
        ip_addresses=ip_addresses,
        description=description if description else None,
    )

    if result:
        print("\n🎉 Upload completed successfully!")
        print(f"Event URL: {result['url']}")


def upload_from_file(filename):
    """Upload IP addresses from a file to MISP"""

    # MISP Configuration from environment variables
    misp_url = os.getenv("MISP_URL")
    api_key = os.getenv("MISP_API_KEY")

    if not api_key:
        print("❌ MISP_API_KEY not found in environment variables.")
        print(
            "Please create a .env file with your MISP_API_KEY or set the environment variable."
        )
        return

    # Load IPs from file
    try:
        with open(filename, "r", encoding="utf-8") as f:
            ip_addresses = [
                line.strip() for line in f if line.strip() and not line.startswith("#")
            ]
    except FileNotFoundError:
        print(f"❌ File not found: {filename}")
        return
    except (IOError, OSError, UnicodeDecodeError) as e:
        print(f"❌ Error reading file {filename}: {str(e)}")
        return

    if not ip_addresses:
        print(f"❌ No IP addresses found in {filename}")
        return

    print(f"📁 Loaded {len(ip_addresses)} IP addresses from {filename}")

    # Initialize uploader
    uploader = MISPDDoSUploader(misp_url, api_key, verify_ssl=False)

    if not uploader.test_connection():
        print("❌ Cannot connect to MISP. Please check your configuration.")
        return

    # Get event title
    event_title = input(f"Event title for {filename}: ").strip()
    if not event_title:
        event_title = (
            f"DDoS Incident - {filename} - {datetime.now().strftime('%Y-%m-%d')}"
        )

    # Upload
    result = uploader.create_ddos_incident_complete(
        event_title=event_title,
        ip_addresses=ip_addresses,
        description=f"DDoS source IPs from file: {filename}",
    )

    if result:
        print("\n🎉 Upload completed successfully!")
        print(f"Event URL: {result['url']}")


def main():
    """Main function to handle command line arguments"""
    if len(sys.argv) > 1:
        # File mode
        filename = sys.argv[1]
        upload_from_file(filename)
    else:
        # Interactive mode
        quick_upload()


if __name__ == "__main__":
    main()
