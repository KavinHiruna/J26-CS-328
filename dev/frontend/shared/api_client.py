"""Small HTTP client for the Component 3 SOC service."""
from __future__ import annotations

import json
import os
from urllib.error import HTTPError, URLError
from urllib.request import urlopen


C3_URL = os.environ.get("C3_URL", "http://127.0.0.1:8765").rstrip("/")


def get_json(url: str, timeout: float = 3.0):
    """GET a JSON endpoint, raising OSError for connection and HTTP failures."""
    try:
        with urlopen(url, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except HTTPError as error:
        raise OSError(f"HTTP {error.code} from {url}") from error
    except URLError as error:
        raise OSError(f"Could not reach {url}: {error.reason}") from error
