
import json

from pydantic import BaseModel, Field, ValidationError

from groq_client import analyze_with_groq


class EmailAnalysis(BaseModel):

    classification: str

    risk_level: str

    confidence: int = Field(ge=0, le=100)

    indicators: list[str]

    explanation: str

    recommended_action: str


def analyze_email(email_text):

    if not email_text or not email_text.strip():
        raise ValueError("Email content cannot be empty.")

    raw_response = analyze_with_groq(email_text)

    try:
        data = json.loads(raw_response)

        analysis = EmailAnalysis.model_validate(data)

    except (json.JSONDecodeError, ValidationError) as error:

        raise ValueError(
            f"Could not validate the AI response: {error}"
        )

    allowed_classifications = [
        "Phishing",
        "Suspicious",
        "Legitimate"
    ]

    allowed_risks = [
        "Low",
        "Medium",
        "High"
    ]

    if analysis.classification not in allowed_classifications:
        raise ValueError("AI returned an invalid classification.")

    if analysis.risk_level not in allowed_risks:
        raise ValueError("AI returned an invalid risk level.")

    return analysis.model_dump()
