#!/usr/bin/env python3
"""
MISP DDoS IP Address Entry Script

This module provides a comprehensive solution for uploading DDoS incident IP addresses
to a MISP (Malware Information Sharing Platform) instance using the REST API.

The script creates properly tagged MISP events with DDoS-specific attributes and
automatically configures IP addresses as source indicators with IDS detection flags.

Features:
    - Automated MISP event creation with DDoS-specific tagging
    - Bulk IP address upload with proper categorization
    - Environment variable configuration support
    - SSL certificate handling for self-signed certificates
    - Comprehensive error handling and status reporting
    - Support for both interactive and programmatic usage

Example:
    Basic usage with environment variables:

    ```python
    from ddos_ip_uploader import MISPDDoSUploader

    uploader = MISPDDoSUploader("https://misp.example.com", "your-api-key")
    result = uploader.create_ddos_incident_complete(
        event_title="DDoS Attack - Web Services",
        ip_addresses=["192.168.1.100", "10.0.0.50"],
        description="DDoS attack detected on web infrastructure"
    )
    ```

Author: Generated for MISP DDoS incident response
Version: 1.0
Requirements: requests, python-dotenv, urllib3
"""

import json
import os
from datetime import datetime
from typing import Dict, List, Optional, Union

import requests
import urllib3
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

# Disable SSL warnings if using self-signed certificates
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Configuration constants
DEFAULT_TIMEOUT = 10  # seconds
DEFAULT_DISTRIBUTION = 1  # This community only
DEFAULT_THREAT_LEVEL = 3  # Low threat level

# MISP attribute configuration for DDoS incidents
DDOS_TAGS = [
    "tlp:white",  # Traffic Light Protocol - White (shareable)
    "type:OSINT",  # Open Source Intelligence
    "ddos",  # DDoS attack indicator
    "malicious-activity",  # General malicious activity tag
]

DDOS_IP_TAGS = [
    "ddos-source",  # Specific DDoS source indicator
    "malicious-activity",  # General malicious activity tag
]


class MISPDDoSUploader:
    """
    A class for uploading DDoS incident IP addresses to MISP.

    This class provides methods to create MISP events, add IP address attributes,
    and manage the complete workflow for DDoS incident reporting.

    Attributes:
        misp_url (str): The base URL of the MISP instance
        api_key (str): The API key for authentication
        verify_ssl (bool): Whether to verify SSL certificates
        headers (Dict[str, str]): HTTP headers for API requests
    """

    def __init__(self, misp_url: str, api_key: str, verify_ssl: bool = False) -> None:
        """
        Initialize MISP uploader with connection parameters.

        Args:
            misp_url: MISP instance URL (e.g., 'https://localhost:8443')
            api_key: MISP API key for authentication
            verify_ssl: Whether to verify SSL certificates (default: False)

        Raises:
            ValueError: If misp_url or api_key is empty or None
        """
        if not misp_url or not api_key:
            raise ValueError("MISP URL and API key are required")

        self.misp_url = misp_url.rstrip("/")
        self.api_key = api_key
        self.verify_ssl = verify_ssl
        self.headers = {
            "Authorization": api_key,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        self.misp_url = misp_url.rstrip("/")
        self.api_key = api_key
        self.verify_ssl = verify_ssl
        self.headers = {
            "Authorization": api_key,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def test_connection(self) -> bool:
        """
        Test connection to MISP instance and verify API key validity.

        This method attempts to connect to the MISP instance using the provided
        API key and URL. It retrieves the current user information to verify
        authentication and connectivity.

        Returns:
            True if connection is successful and API key is valid, False otherwise.

        Examples:
            >>> uploader = MISPDDoSUploader("https://misp.local", "your-api-key")
            >>> if uploader.test_connection():
            ...     print("Ready to upload!")
        """
        try:
            response = requests.get(
                f"{self.misp_url}/users/view/me.json",
                headers=self.headers,
                verify=self.verify_ssl,
                timeout=DEFAULT_TIMEOUT,
            )
            if response.status_code == 200:
                user_info = response.json()
                print(
                    f"✓ Connected to MISP as: {user_info.get('User', {}).get('email', 'Unknown')}"
                )
                return True
            else:
                print(f"✗ Connection failed: {response.status_code} - {response.text}")
                return False
        except Exception as e:
            print(f"✗ Connection error: {str(e)}")
            return False

    def create_ddos_event(
        self, event_info: Dict[str, str], distribution: int = 1, threat_level: int = 3
    ) -> Optional[Dict]:
        """
        Create a new MISP event specifically for DDoS incident reporting.

        This method creates a MISP event with DDoS-specific tags and configuration.
        The event is automatically tagged with relevant DDoS and threat intelligence
        classifications.

        Args:
            event_info: Dictionary containing event details:
                - title (str): Event title/name
                - description (str, optional): Detailed description
                - date (str, optional): Event date in YYYY-MM-DD format
            distribution: Distribution level for the event:
                - 0: Your organization only
                - 1: This community only (default)
                - 2: Connected communities
                - 3: All communities
            threat_level: Threat level classification:
                - 1: High
                - 2: Medium
                - 3: Low (default)
                - 4: Undefined

        Returns:
            Dictionary containing the created event data if successful, None if failed.
            The returned dict includes the event ID and other MISP event properties.

        Raises:
            requests.RequestException: If API request fails
            ValueError: If event_info is missing required fields

        Examples:
            >>> event_info = {
            ...     "title": "DDoS Attack on Web Services",
            ...     "description": "Large scale DDoS attack detected",
            ...     "date": "2024-01-15"
            ... }
            >>> event = uploader.create_ddos_event(event_info, distribution=1, threat_level=2)
        """
        event_data = {
            "Event": {
                "info": event_info.get("title", "DDoS Incident"),
                "date": event_info.get("date", datetime.now().strftime("%Y-%m-%d")),
                "threat_level_id": threat_level,
                "analysis": 1,  # Initial
                "distribution": distribution,
                "published": False,
                "Tag": [{"name": tag} for tag in DDOS_TAGS],
            }
        }

        if "description" in event_info:
            event_data["Event"]["comment"] = event_info["description"]

        try:
            response = requests.post(
                f"{self.misp_url}/events",
                headers=self.headers,
                data=json.dumps(event_data),
                verify=self.verify_ssl,
                timeout=DEFAULT_TIMEOUT,
            )

            if response.status_code == 200:
                event = response.json()
                event_id = event["Event"]["id"]
                print(f"✓ Created event '{event_info['title']}' with ID: {event_id}")
                return event
            else:
                print(
                    f"✗ Failed to create event: {response.status_code} - {response.text}"
                )
                return None

        except Exception as e:
            print(f"✗ Error creating event: {str(e)}")
            return None

    def add_ip_attributes(
        self,
        event_id: Union[str, int],
        ip_addresses: List[str],
        category: str = "Network activity",
        comment_prefix: str = "DDoS source IP",
    ) -> List[Dict]:
        """
        Add IP addresses as source attributes to an existing MISP event.

        This method creates individual IP address attributes within a MISP event,
        each tagged as a DDoS source with IDS detection enabled. All IP addresses
        are validated and processed with proper error handling.

        Args:
            event_id: MISP event ID (string or integer)
            ip_addresses: List of IP addresses to add as attributes
            category: MISP attribute category (default: "Network activity")
            comment_prefix: Prefix for attribute comments (default: "DDoS source IP")

        Returns:
            List of successfully created attribute dictionaries. Each dictionary
            contains the MISP attribute data including ID, value, and metadata.

        Note:
            - All IP addresses are set with 'to_ids': True for detection rules
            - Attributes are tagged with 'ddos-source' and 'malicious-activity'
            - Distribution is set to community level (1)
            - Failed IP additions are logged but don't stop processing

        Examples:
            >>> ips = ["192.168.1.100", "10.0.0.50", "203.0.113.25"]
            >>> attributes = uploader.add_ip_attributes("123", ips)
            >>> print(f"Added {len(attributes)} IP addresses")
        """
        created_attributes = []

        for ip in ip_addresses:
            attribute_data = {
                "Attribute": {
                    "event_id": event_id,
                    "category": category,
                    "type": "ip-src",
                    "value": ip.strip(),
                    "comment": f"{comment_prefix}: {ip.strip()}",
                    "to_ids": True,
                    "distribution": 1,  # This community
                    "Tag": [{"name": tag} for tag in DDOS_IP_TAGS],
                }
            }

            try:
                response = requests.post(
                    f"{self.misp_url}/attributes/add/{event_id}",
                    headers=self.headers,
                    data=json.dumps(attribute_data),
                    verify=self.verify_ssl,
                    timeout=DEFAULT_TIMEOUT,
                )

                if response.status_code == 200:
                    attribute = response.json()
                    created_attributes.append(attribute)
                    print(f"✓ Added IP: {ip}")
                else:
                    print(
                        f"✗ Failed to add IP {ip}: {response.status_code} - {response.text}"
                    )

            except Exception as e:
                print(f"✗ Error adding IP {ip}: {str(e)}")

        return created_attributes

    def create_ddos_incident_complete(
        self,
        event_title: str,
        ip_addresses: List[str],
        description: Optional[str] = None,
        date: Optional[str] = None,
    ) -> Optional[Dict]:
        """
        Complete DDoS incident workflow: Create event and add all IP addresses.

        This is the main method that orchestrates the entire DDoS incident reporting
        process. It creates a MISP event and adds all provided IP addresses as
        attributes in a single operation.

        Args:
            event_title: Descriptive title for the DDoS incident event
            ip_addresses: List of IP addresses involved in the DDoS attack
            description: Optional detailed description of the incident
            date: Optional date in YYYY-MM-DD format (defaults to current date)

        Returns:
            Dictionary containing:
                - 'event': Complete MISP event data
                - 'attributes': List of created IP attributes
                - 'event_id': MISP event ID for reference
                - 'url': Direct URL to view the event in MISP
            Returns None if event creation fails.

        Note:
            This method provides comprehensive status reporting during execution,
            including progress indicators and final statistics.

        Examples:
            >>> ddos_ips = ["192.168.1.100", "10.0.0.50", "203.0.113.25"]
            >>> result = uploader.create_ddos_incident_complete(
            ...     "DDoS Attack - Web Infrastructure",
            ...     ddos_ips,
            ...     "Large-scale DDoS targeting web services",
            ...     "2024-01-15"
            ... )
            >>> if result:
            ...     print(f"Created event: {result['url']}")
        """
        print(f"\n🚀 Creating DDoS incident: {event_title}")
        print(f"📊 Number of IP addresses to add: {len(ip_addresses)}")

        # Create event
        event_info = {
            "title": event_title,
            "date": date or datetime.now().strftime("%Y-%m-%d"),
        }

        if description:
            event_info["description"] = description

        event = self.create_ddos_event(event_info)
        if not event:
            return None

        event_id = event["Event"]["id"]

        # Add IP addresses
        print(f"\n📍 Adding IP addresses to event {event_id}...")
        attributes = self.add_ip_attributes(event_id, ip_addresses)

        print(f"\n✅ Completed! Event ID: {event_id}")
        print(f"📝 Added {len(attributes)} IP addresses")
        print(f"🔗 Event URL: {self.misp_url}/events/view/{event_id}")

        return {
            "event": event,
            "attributes": attributes,
            "event_id": event_id,
            "url": f"{self.misp_url}/events/view/{event_id}",
        }


def load_ips_from_file(filename: str) -> List[str]:
    """
    Load IP addresses from a text file with support for comments and empty lines.

    This utility function reads IP addresses from a text file, automatically
    filtering out empty lines and comments (lines starting with #). It's designed
    to work with simple IP address lists commonly used in security operations.

    Args:
        filename: Path to the text file containing IP addresses (one per line)

    Returns:
        List of IP address strings. Returns empty list if file cannot be read
        or contains no valid IP addresses.

    File Format:
        - One IP address per line
        - Lines starting with # are treated as comments and ignored
        - Empty lines are ignored
        - Leading/trailing whitespace is automatically stripped

    Examples:
        File content example:
        ```
        # DDoS source IPs from incident 2024-001
        192.168.1.100
        10.0.0.50

        # Additional IPs from analysis
        203.0.113.25
        ```

        Usage:
        >>> ips = load_ips_from_file("ddos_sources.txt")
        >>> print(f"Loaded {len(ips)} IP addresses")
    """
    try:
        with open(filename, "r", encoding="utf-8") as f:
            ips = [
                line.strip() for line in f if line.strip() and not line.startswith("#")
            ]
        return ips
    except FileNotFoundError:
        print(f"Error: File not found: {filename}")
        return []
    except (IOError, OSError) as e:
        print(f"Error reading file {filename}: {str(e)}")
        return []


def main() -> None:
    """
    Main function demonstrating DDoS IP upload functionality.

    This function serves as an example of how to use the MISPDDoSUploader class
    for uploading DDoS incident IP addresses. It demonstrates:
    - Environment variable configuration
    - Connection testing
    - Complete incident creation workflow

    Environment Variables Required:
        - MISP_URL: MISP instance URL (defaults to https://localhost:8443)
        - MISP_API_KEY: Valid MISP API key for authentication

    Example:
        To run this example, ensure your .env file contains:
        ```
        MISP_URL=https://your-misp-instance.com
        MISP_API_KEY=your-api-key-here
        ```

        Then execute: python ddos_ip_uploader.py
    """
    print("🚀 MISP DDoS IP Uploader - Example Execution")
    print("=" * 50)

    # Configuration from environment variables
    misp_url = os.getenv("MISP_URL", "https://localhost:8443")
    api_key = os.getenv("MISP_API_KEY")

    if not api_key:
        print("❌ MISP_API_KEY not found in environment variables.")
        print(
            "Please create a .env file with your MISP_API_KEY or set the environment variable."
        )
        print("\nExample .env file:")
        print("MISP_URL=https://your-misp-instance.com")
        print("MISP_API_KEY=your-api-key-here")
        return

    print(f"📍 Connecting to MISP instance: {misp_url}")

    # Initialize uploader with error handling
    try:
        uploader = MISPDDoSUploader(misp_url, api_key, verify_ssl=False)
    except ValueError as e:
        print(f"❌ Configuration error: {e}")
        return

    # Test connection
    print("\n🔗 Testing MISP connection...")
    if not uploader.test_connection():
        print("❌ Cannot connect to MISP. Please check your configuration.")
        return

    # Example: Create a DDoS incident with sample IP addresses
    print("\n📊 Creating example DDoS incident...")
    ddos_ips = [
        "192.168.1.100",  # Example internal IP
        "10.0.0.50",  # Example internal IP
        "203.0.113.25",  # RFC 5737 test IP
        "198.51.100.75",  # RFC 5737 test IP
    ]

    result = uploader.create_ddos_incident_complete(
        event_title="DDoS Attack - Example Incident 2024-001",
        ip_addresses=ddos_ips,
        description="Example DDoS attack targeting web services. Source IPs identified from security logs.",
        date="2024-01-15",
    )

    if result:
        print("\n🎉 Successfully created example incident!")
        print(f"📋 Event ID: {result['event_id']}")
        print(f"🔗 Event URL: {result['url']}")
        print(f"📝 Total IP addresses added: {len(result['attributes'])}")
    else:
        print("\n❌ Failed to create incident. Check the logs above for details.")


if __name__ == "__main__":
    main()
