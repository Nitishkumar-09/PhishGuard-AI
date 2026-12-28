
import json
from datetime import datetime, timezone


def build_report(email_text, ai_result, security_result):

    return {
        "project": "PhishGuard AI",

        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "email_content": email_text,

        "ai_analysis": ai_result,

        "python_security_analysis": security_result,

        "disclaimer": (
            "This report is an AI-assisted and heuristic assessment. "
            "It is not a confirmed threat intelligence verdict."
        )
    }


def generate_json_report(report):

    return json.dumps(
        report,
        indent=4,
        ensure_ascii=False
    )


def generate_text_report(report):

    ai = report["ai_analysis"]

    security = report["python_security_analysis"]

    lines = [
        "PHISHGUARD AI SECURITY REPORT",
        "=" * 40,
        "",
        f'Generated: {report["generated_at"]}',
        "",
        "AI ANALYSIS",
        "-" * 40,
        f'Classification: {ai["classification"]}',
        f'Risk Level: {ai["risk_level"]}',
        f'AI Confidence Estimate: {ai["confidence"]}%',
        "",
        "AI Explanation:",
        ai["explanation"],
        "",
        "Recommended Action:",
        ai["recommended_action"],
        "",
        "PYTHON SECURITY ANALYSIS",
        "-" * 40,
        f'Heuristic Score: {security["heuristic_score"]}/100',
        f'Heuristic Risk: {security["heuristic_risk"]}',
        "",
        "Indicators:"
    ]

    for indicator in security["indicators"]:
        lines.append(f"- {indicator}")

    lines.extend([
        "",
        "DISCLAIMER",
        report["disclaimer"]
    ])

    return "\n".join(lines)
