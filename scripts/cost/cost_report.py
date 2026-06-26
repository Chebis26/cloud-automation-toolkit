#!/usr/bin/env python3
"""
AWS Cost Report — monthly breakdown by service, account, and tag.
Outputs to console table and CSV.
"""
import argparse
import boto3
import csv
import json
from datetime import date, timedelta
from dateutil.relativedelta import relativedelta
from typing import Any


def get_date_range(months: int) -> tuple[str, str]:
    end = date.today().replace(day=1)
    start = end - relativedelta(months=months)
    return start.strftime("%Y-%m-%d"), end.strftime("%Y-%m-%d")


def get_cost_by_service(ce, start: str, end: str) -> list[dict]:
    response = ce.get_cost_and_usage(
        TimePeriod={"Start": start, "End": end},
        Granularity="MONTHLY",
        Metrics=["UnblendedCost", "UsageQuantity"],
        GroupBy=[
            {"Type": "DIMENSION", "Key": "SERVICE"},
            {"Type": "DIMENSION", "Key": "LINKED_ACCOUNT"},
        ]
    )
    rows = []
    for period in response["ResultsByTime"]:
        period_start = period["TimePeriod"]["Start"]
        for group in period["Groups"]:
            service = group["Keys"][0]
            account = group["Keys"][1]
            cost = float(group["Metrics"]["UnblendedCost"]["Amount"])
            if cost < 0.01:
                continue
            rows.append({
                "Period": period_start[:7],
                "Account": account,
                "Service": service,
                "Cost_USD": round(cost, 4),
            })
    return rows


def get_cost_by_tag(ce, start: str, end: str, tag_key: str = "Environment") -> list[dict]:
    try:
        response = ce.get_cost_and_usage(
            TimePeriod={"Start": start, "End": end},
            Granularity="MONTHLY",
            Metrics=["UnblendedCost"],
            GroupBy=[{"Type": "TAG", "Key": tag_key}]
        )
        rows = []
        for period in response["ResultsByTime"]:
            for group in period["Groups"]:
                tag_value = group["Keys"][0].replace(f"{tag_key}$", "")
                cost = float(group["Metrics"]["UnblendedCost"]["Amount"])
                rows.append({
                    "Period": period["TimePeriod"]["Start"][:7],
                    f"Tag_{tag_key}": tag_value or "Untagged",
                    "Cost_USD": round(cost, 4),
                })
        return rows
    except Exception:
        return []


def get_savings_recommendations(ce) -> list[dict]:
    try:
        response = ce.get_recommendations(
            Service="EC2",
            PageSize=10
        )
        return response.get("Recommendations", [])
    except Exception:
        return []


def print_summary(rows: list[dict]) -> None:
    by_service: dict[str, float] = {}
    by_account: dict[str, float] = {}
    total = 0.0

    for row in rows:
        svc = row["Service"]
        acct = row["Account"]
        cost = row["Cost_USD"]
        by_service[svc] = by_service.get(svc, 0) + cost
        by_account[acct] = by_account.get(acct, 0) + cost
        total += cost

    print(f"\n{'='*60}")
    print("AWS COST REPORT SUMMARY")
    print(f"{'='*60}")
    print(f"Total Cost: ${total:,.2f}\n")

    print("Top 10 Services by Cost:")
    for svc, cost in sorted(by_service.items(), key=lambda x: -x[1])[:10]:
        pct = (cost / total * 100) if total > 0 else 0
        bar = "█" * int(pct / 2)
        print(f"  {svc:<40} ${cost:>10,.2f}  {pct:5.1f}% {bar}")

    print(f"\nCost by Account:")
    for acct, cost in sorted(by_account.items(), key=lambda x: -x[1]):
        print(f"  {acct:<20} ${cost:>10,.2f}")
    print(f"{'='*60}\n")


def main():
    parser = argparse.ArgumentParser(description="AWS Cost Report")
    parser.add_argument("--months", type=int, default=3, help="Number of months to report")
    parser.add_argument("--tag", type=str, default="Environment", help="Tag key for cost allocation")
    parser.add_argument("--output", type=str, default="cost_report.csv", help="Output CSV file")
    args = parser.parse_args()

    ce = boto3.client("ce", region_name="us-east-1")
    start, end = get_date_range(args.months)
    print(f"Fetching costs from {start} to {end}...")

    rows = get_cost_by_service(ce, start, end)
    tag_rows = get_cost_by_tag(ce, start, end, args.tag)

    print_summary(rows)

    if rows:
        with open(args.output, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=rows[0].keys())
            writer.writeheader()
            writer.writerows(rows)
        print(f"Detailed report saved to {args.output}")

    if tag_rows:
        tag_file = f"cost_by_tag_{args.tag}.csv"
        with open(tag_file, "w", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=tag_rows[0].keys())
            writer.writeheader()
            writer.writerows(tag_rows)
        print(f"Tag cost breakdown saved to {tag_file}")


if __name__ == "__main__":
    main()
