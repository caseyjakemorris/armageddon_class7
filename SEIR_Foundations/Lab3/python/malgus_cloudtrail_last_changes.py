#!/usr/bin/env python3
"""
malgus_cloudtrail_last_changes.py

Queries CloudTrail Event History for recent security-relevant management events across regions.
Shows "who changed what when" for audit trails (APPI compliance requirement).

# Reason why Darth Malgus would be pleased with this script:
# The Empire doesn't trust "I didn't change anything." It demands proof. CloudTrail is the Empire's witness.
#
# Reason why this script is relevant to your career:
# Audit trails = compliance, incident response, and forensics. Every regulator wants to see "who touched what."
#
# How you would talk about this script at an interview:
# "I wrote a CloudTrail analyzer that queries management events across multiple regions,
#  filters for security-relevant changes (SG, TGW, WAF, CloudFront), and generates
#  audit-ready evidence showing identity, action, timestamp, and affected resources."
"""

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

try:
    import boto3
    from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
except ImportError:
    print("ERROR: boto3 not installed. Run: pip3 install boto3", file=sys.stderr)
    sys.exit(1)

# Security-relevant event names we care about for Lab 3B audit
SECURITY_EVENT_FILTERS = {
    # Security Groups
    "AuthorizeSecurityGroupIngress",
    "AuthorizeSecurityGroupEgress",
    "RevokeSecurityGroupIngress",
    "RevokeSecurityGroupEgress",
    "CreateSecurityGroup",
    "DeleteSecurityGroup",
    "ModifySecurityGroupRules",

    # Transit Gateway (TGW corridor proof)
    "CreateTransitGateway",
    "DeleteTransitGateway",
    "ModifyTransitGateway",
    "CreateTransitGatewayVpcAttachment",
    "DeleteTransitGatewayVpcAttachment",
    "ModifyTransitGatewayVpcAttachment",
    "CreateTransitGatewayRoute",
    "DeleteTransitGatewayRoute",

    # WAF
    "CreateWebACL",
    "UpdateWebACL",
    "DeleteWebACL",
    "AssociateWebACL",
    "DisassociateWebACL",
    "PutLoggingConfiguration",

    # CloudFront
    "CreateDistribution",
    "UpdateDistribution",
    "DeleteDistribution",
    "CreateDistributionWithTags",
    "UpdateDistributionWithStagingConfig",

    # RDS (data residency proof)
    "CreateDBInstance",
    "DeleteDBInstance",
    "ModifyDBInstance",
    "CreateDBSnapshot",
    "CreateDBInstanceReadReplica",

    # CloudTrail (meta: who's watching the watchers)
    "CreateTrail",
    "DeleteTrail",
    "UpdateTrail",
    "StopLogging",
    "StartLogging",
}


def lookup_events(
    client: Any,
    region: str,
    start_time: datetime,
    end_time: datetime,
    max_results: int = 50,
) -> List[Dict[str, Any]]:
    """
    Query CloudTrail event history using LookupEvents API.
    Returns list of filtered events.
    """
    events = []
    next_token = None
    fetched = 0

    try:
        while fetched < max_results:
            kwargs = {
                "StartTime": start_time,
                "EndTime": end_time,
                "MaxResults": min(50, max_results - fetched),  # API limit is 50 per call
            }
            if next_token:
                kwargs["NextToken"] = next_token

            response = client.lookup_events(**kwargs)
            batch = response.get("Events", [])
            events.extend(batch)
            fetched += len(batch)

            next_token = response.get("NextToken")
            if not next_token or fetched >= max_results:
                break

    except (BotoCoreError, ClientError) as e:
        print(f"WARNING: Failed to query CloudTrail in {region}: {e}", file=sys.stderr)
        return []

    return events


def parse_event(event: Dict[str, Any], region: str) -> Optional[Dict[str, Any]]:
    """
    Parse CloudTrail event into simplified audit record.
    Returns None if event should be filtered out.
    """
    event_name = event.get("EventName", "")

    # Filter: only security-relevant events
    if event_name not in SECURITY_EVENT_FILTERS:
        return None

    username = event.get("Username", "(unknown)")
    event_time = event.get("EventTime")
    event_id = event.get("EventId", "")

    # Parse CloudTrail event (JSON string in CloudTrailEvent field)
    ct_event_str = event.get("CloudTrailEvent", "{}")
    try:
        ct_event = json.loads(ct_event_str)
    except json.JSONDecodeError:
        ct_event = {}

    # Extract key fields
    source_ip = ct_event.get("sourceIPAddress", "N/A")
    user_agent = ct_event.get("userAgent", "N/A")
    request_params = ct_event.get("requestParameters", {})
    response_elements = ct_event.get("responseElements", {})
    error_code = ct_event.get("errorCode")
    error_message = ct_event.get("errorMessage")

    # Extract resource identifiers if available
    resources = []
    for res in event.get("Resources", []):
        resources.append({
            "type": res.get("ResourceType", "Unknown"),
            "name": res.get("ResourceName", "N/A"),
        })

    return {
        "region": region,
        "event_time": event_time.isoformat() if event_time else "N/A",
        "event_id": event_id,
        "event_name": event_name,
        "username": username,
        "source_ip": source_ip,
        "user_agent": user_agent,
        "resources": resources,
        "request_parameters": request_params,
        "response_elements": response_elements,
        "error_code": error_code,
        "error_message": error_message,
        "success": error_code is None,
    }


def print_human_report(events: List[Dict[str, Any]]) -> None:
    """
    Print human-readable audit report.
    """
    if not events:
        print("\n=== CloudTrail Security Change Audit Report ===")
        print("No security-relevant events found in the specified time range.")
        print("===============================================\n")
        return

    print("\n=== CloudTrail Security Change Audit Report ===")
    print(f"Total security-relevant events: {len(events)}")
    print(f"Time range: {events[-1]['event_time']} to {events[0]['event_time']}")
    print("===============================================\n")

    for i, evt in enumerate(events, 1):
        status = "✓ SUCCESS" if evt["success"] else "✗ FAILED"

        print(f"[{i}] {evt['event_name']} — {status}")
        print(f"    Region:     {evt['region']}")
        print(f"    Time:       {evt['event_time']}")
        print(f"    Identity:   {evt['username']}")
        print(f"    Source IP:  {evt['source_ip']}")

        if evt["resources"]:
            print(f"    Resources:  {len(evt['resources'])} affected")
            for res in evt["resources"][:3]:  # Show first 3
                print(f"                - {res['type']}: {res['name']}")

        if not evt["success"]:
            print(f"    Error:      {evt['error_code']} - {evt['error_message']}")

        print(f"    Event ID:   {evt['event_id']}")
        print()

    print("=== Audit Interpretation ===")
    print("• This report shows WHO (username) made WHAT changes (event_name)")
    print("  to WHICH resources (resources) at WHAT time (event_time).")
    print("• For APPI compliance: verify RDS operations only in Tokyo (ap-northeast-1).")
    print("• For network corridor proof: look for TGW attachment/route changes.")
    print("• For edge security: verify CloudFront/WAF changes are authorized.")
    print("=============================\n")


def print_json_report(events: List[Dict[str, Any]]) -> None:
    """
    Print JSON format for programmatic consumption.
    """
    output = {
        "audit_report": {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "total_events": len(events),
            "events": events,
        }
    }
    print(json.dumps(output, indent=2, default=str))


def main() -> int:
    ap = argparse.ArgumentParser(
        description="Query CloudTrail for recent security-relevant management events."
    )
    ap.add_argument(
        "--regions",
        default="ap-northeast-1,sa-east-1",
        help="Comma-separated list of AWS regions (default: ap-northeast-1,sa-east-1)",
    )
    ap.add_argument(
        "--days",
        type=int,
        default=7,
        help="Look back N days (default: 7, max: 90 for Event History)",
    )
    ap.add_argument(
        "--max-results",
        type=int,
        default=50,
        help="Max events to retrieve per region (default: 50)",
    )
    ap.add_argument(
        "--format",
        choices=["human", "json"],
        default="human",
        help="Output format (default: human)",
    )
    args = ap.parse_args()

    if args.days < 1 or args.days > 90:
        print("ERROR: --days must be between 1 and 90 (CloudTrail Event History limit)", file=sys.stderr)
        return 1

    regions = [r.strip() for r in args.regions.split(",") if r.strip()]
    if not regions:
        print("ERROR: No regions specified", file=sys.stderr)
        return 1

    # Calculate time range
    end_time = datetime.now(timezone.utc)
    start_time = end_time - timedelta(days=args.days)

    all_events = []

    for region in regions:
        try:
            client = boto3.client("cloudtrail", region_name=region)
        except NoCredentialsError:
            print("ERROR: AWS credentials not found. Configure with 'aws configure'", file=sys.stderr)
            return 1
        except Exception as e:
            print(f"ERROR: Failed to create CloudTrail client for {region}: {e}", file=sys.stderr)
            continue

        if args.format == "human":
            print(f"Querying CloudTrail in {region}...", file=sys.stderr)

        raw_events = lookup_events(client, region, start_time, end_time, args.max_results)

        for raw_evt in raw_events:
            parsed = parse_event(raw_evt, region)
            if parsed:
                all_events.append(parsed)

    # Sort by time (newest first)
    all_events.sort(key=lambda e: e["event_time"], reverse=True)

    # Output
    if args.format == "json":
        print_json_report(all_events)
    else:
        print_human_report(all_events)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
