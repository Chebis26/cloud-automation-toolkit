#!/usr/bin/env python3
"""
Security Group Audit — finds SGs with dangerous inbound rules (0.0.0.0/0 on sensitive ports).
Optionally revokes dangerous rules in dry-run or live mode.
"""
import argparse
import boto3
import json
from dataclasses import dataclass, field

DANGEROUS_PORTS = {
    22: "SSH", 3389: "RDP", 5432: "PostgreSQL", 3306: "MySQL",
    27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch",
    8080: "HTTP-Alt", 9090: "Prometheus", 2181: "ZooKeeper",
}


@dataclass
class SGFinding:
    region: str
    account_id: str
    sg_id: str
    sg_name: str
    vpc_id: str
    protocol: str
    from_port: int
    to_port: int
    cidr: str
    description: str = ""
    risk: str = "HIGH"


def get_regions(session: boto3.Session) -> list[str]:
    ec2 = session.client("ec2", region_name="us-east-1")
    return [r["RegionName"] for r in ec2.describe_regions()["Regions"]]


def audit_region(session: boto3.Session, region: str, account_id: str) -> list[SGFinding]:
    ec2 = session.client("ec2", region_name=region)
    findings = []

    try:
        paginator = ec2.get_paginator("describe_security_groups")
        for page in paginator.paginate():
            for sg in page["SecurityGroups"]:
                for perm in sg.get("IpPermissions", []):
                    from_port = perm.get("FromPort", 0)
                    to_port = perm.get("ToPort", 65535)
                    protocol = perm.get("IpProtocol", "-1")

                    for ip_range in perm.get("IpRanges", []):
                        cidr = ip_range.get("CidrIp", "")
                        if cidr not in ("0.0.0.0/0",):
                            continue

                        is_all_traffic = protocol == "-1"
                        is_dangerous_port = any(
                            from_port <= p <= to_port for p in DANGEROUS_PORTS
                        )

                        if is_all_traffic or is_dangerous_port:
                            port_desc = "ALL" if is_all_traffic else f"{from_port}-{to_port}"
                            findings.append(SGFinding(
                                region=region,
                                account_id=account_id,
                                sg_id=sg["GroupId"],
                                sg_name=sg.get("GroupName", ""),
                                vpc_id=sg.get("VpcId", ""),
                                protocol=protocol,
                                from_port=from_port,
                                to_port=to_port,
                                cidr=cidr,
                                description=ip_range.get("Description", ""),
                                risk="CRITICAL" if is_all_traffic else "HIGH"
                            ))
    except Exception as e:
        print(f"  [{region}] Error: {e}")
    return findings


def revoke_rule(ec2, finding: SGFinding, dry_run: bool) -> None:
    permission = {
        "IpProtocol": finding.protocol,
        "FromPort": finding.from_port,
        "ToPort": finding.to_port,
        "IpRanges": [{"CidrIp": finding.cidr}]
    }
    if dry_run:
        print(f"  [DRY-RUN] Would revoke {finding.sg_id} {finding.from_port}-{finding.to_port} {finding.cidr}")
    else:
        ec2.revoke_security_group_ingress(
            GroupId=finding.sg_id,
            IpPermissions=[permission]
        )
        print(f"  [REVOKED] {finding.sg_id} {finding.from_port}-{finding.to_port} {finding.cidr}")


def main():
    parser = argparse.ArgumentParser(description="Security Group Audit")
    parser.add_argument("--fix-dry-run", action="store_true", help="Show rules that would be revoked")
    parser.add_argument("--fix", action="store_true", help="Revoke dangerous rules (use with caution)")
    parser.add_argument("--region", help="Audit single region only")
    args = parser.parse_args()

    session = boto3.Session()
    account_id = session.client("sts").get_caller_identity()["Account"]
    regions = [args.region] if args.region else get_regions(session)

    all_findings: list[SGFinding] = []
    print(f"Auditing {len(regions)} regions in account {account_id}...")

    for region in regions:
        findings = audit_region(session, region, account_id)
        all_findings.extend(findings)
        if findings:
            print(f"  [{region}] {len(findings)} dangerous rules found")

    print(f"\n{'='*60}")
    print(f"SECURITY GROUP AUDIT RESULTS")
    print(f"{'='*60}")
    print(f"Total dangerous rules: {len(all_findings)}")
    critical = [f for f in all_findings if f.risk == "CRITICAL"]
    print(f"  CRITICAL (all traffic): {len(critical)}")
    print(f"  HIGH (dangerous port):  {len(all_findings) - len(critical)}")

    if all_findings:
        print("\nFindings:")
        for f in all_findings:
            port_label = DANGEROUS_PORTS.get(f.from_port, f"{f.from_port}-{f.to_port}")
            print(f"  [{f.risk}] {f.sg_id} ({f.sg_name}) | {f.region} | {port_label} | {f.cidr}")

    if args.fix or args.fix_dry_run:
        print(f"\n{'Revoking' if args.fix else 'Dry-run revoke'} dangerous rules...")
        for f in all_findings:
            ec2 = session.client("ec2", region_name=f.region)
            revoke_rule(ec2, f, dry_run=not args.fix)

    # Export to JSON
    with open("sg_audit_findings.json", "w") as out:
        json.dump([vars(f) for f in all_findings], out, indent=2)
    print("\nFindings exported to sg_audit_findings.json")


if __name__ == "__main__":
    main()
