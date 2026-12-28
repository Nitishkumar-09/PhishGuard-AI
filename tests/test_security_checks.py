
from security_checks import (
    extract_urls,
    inspect_url,
    run_security_checks
)


def test_extract_urls():

    email = """
    Please visit https://example.com
    and http://192.0.2.10/login
    """

    urls = extract_urls(email)

    assert len(urls) == 2


def test_ip_address_detection():

    result = inspect_url(
        "http://192.0.2.10/login"
    )

    assert any(
        "IP address" in flag
        for flag in result["flags"]
    )


def test_credential_request_detection():

    email = """
    Enter your password immediately to restore your account.
    """

    result = run_security_checks(email)

    assert result["heuristic_score"] > 0


def test_empty_email():

    try:

        run_security_checks("")

    except ValueError:
        return

    assert False, "Expected ValueError for empty email"


def test_legitimate_email():

    email = """
    Subject: Meeting Reminder

    Hello Team,

    Our project meeting is scheduled for Monday.

    Regards,
    Manager
    """

    result = run_security_checks(email)

    assert result["heuristic_score"] == 0
