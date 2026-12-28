
import pytest

from analyzer import analyze_email


def test_empty_email():

    with pytest.raises(ValueError):

        analyze_email("")


def test_whitespace_email():

    with pytest.raises(ValueError):

        analyze_email("     ")
