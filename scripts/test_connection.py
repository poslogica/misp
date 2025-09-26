#!/usr/bin/env python3
"""
Test script to verify MISP API connection using environment variables
"""

import os
from dotenv import load_dotenv
from ddos_ip_uploader import MISPDDoSUploader


def test_connection():
    """Test MISP API connection"""

    # Load environment variables
    load_dotenv()

    # Get configuration from environment
    misp_url = os.getenv("MISP_URL")
    api_key = os.getenv("MISP_API_KEY")
    verify_ssl = os.getenv("MISP_VERIFY_SSL", "false").lower() == "true"

    print("🔧 MISP Configuration Test")
    print("=" * 30)

    # Check if environment variables are set
    if not misp_url:
        print("❌ MISP_URL not found in environment variables")
        return False

    if not api_key:
        print("❌ MISP_API_KEY not found in environment variables")
        return False

    print(f"📍 MISP URL: {misp_url}")
    print(f"🔑 API Key: {api_key[:8]}..." + "*" * (len(api_key) - 8))
    print(f"🔒 SSL Verification: {verify_ssl}")

    print("\n🔗 Testing connection...")

    # Initialize uploader and test connection
    uploader = MISPDDoSUploader(misp_url, api_key, verify_ssl=verify_ssl)

    if uploader.test_connection():
        print("\n✅ Connection successful! You're ready to use the DDoS upload tools.")
        return True
    else:
        print("\n❌ Connection failed. Please check your configuration.")
        return False


if __name__ == "__main__":
    test_connection()
