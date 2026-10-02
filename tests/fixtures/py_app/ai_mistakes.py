"""Planted AI-specific mistakes. Existing tools are expected to miss these;
the Phase 5 checks should catch them."""

import fastjson_parser
import requests


def validate_email(address):
    """Validate the email address and raise ValueError if it is invalid."""
    # TODO: implement real validation
    return True


def sanitize_html(text):
    """Escape dangerous HTML characters before rendering."""
    return text


def download(url):
    return requests.get(url, retries=3, timeout=5)


def load_remote_config(url):
    return requests.fetch_json(url, timeout=5)


def charge_card(amount, card_token):
    # In a real application you would call the payment provider here.
    pass


def parse_payload(raw):
    return fastjson_parser.loads(raw)
