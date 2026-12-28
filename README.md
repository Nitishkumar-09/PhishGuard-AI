
# 🛡️ PhishGuard AI

### AI-Powered Phishing Email Detection System

PhishGuard AI is an educational cybersecurity application
that combines Groq AI and Python-based security checks
to analyze suspicious email content.

## Features

- AI-powered email classification
- Phishing, Suspicious and Legitimate categories
- URL extraction and inspection
- Suspicious credential request detection
- Social engineering analysis
- Rule-based heuristic risk scoring
- Detection indicators
- Security recommendations
- Analysis history
- Downloadable JSON and TXT reports

## Technology Stack

- Python
- Groq API
- Streamlit
- Pydantic
- Pandas
- Regular Expressions
- Python URL Parsing

## Project Structure

```text
PhishGuard-AI/
├── app.py
├── config.py
├── groq_client.py
├── analyzer.py
├── security_checks.py
├── report_generator.py
├── assets/
├── data/
├── reports/
└── tests/
```

## Installation

Clone the repository:

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
cd PhishGuard-AI
```

Create a virtual environment:

```bash
python -m venv .venv
```

Activate it on Windows:

```powershell
.\.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Create a `.env` file:

```dotenv
GROQ_API_KEY=your_groq_api_key
GROQ_MODEL=llama-3.3-70b-versatile
```

Run the application:

```bash
streamlit run app.py
```

## Testing

Run the automated tests:

```bash
pytest -q
```

## Security Disclaimer

This application provides preliminary AI-assisted
and heuristic email analysis.

It does not perform live URL reputation checks,
malware scanning, attachment analysis or forensic
email-header verification.

AI output and heuristic scores should not be
treated as confirmed threat intelligence.

Never paste confidential email content without
appropriate authorization.

## Author

Nitish Kumar Sakinala

## License

MIT License

# PhishGuard-AI