# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import json
from urllib.parse import parse_qsl

import httpx2
from soar_sdk.action_results import MakeRequestOutput
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import MakeRequestParams, Param

from .tor_client import CHECK_URL, DEFAULT_TIMEOUT, ONIONOO_URL


ENDPOINTS = {
    "api/ip": f"{CHECK_URL}/api/ip",
    "exit-addresses": f"{CHECK_URL}/exit-addresses",
    "torbulkexitlist": f"{CHECK_URL}/torbulkexitlist",
    **{resource: f"{ONIONOO_URL}/{resource}" for resource in ("summary", "details", "bandwidth", "weights", "clients", "uptime")},
}
SUPPORTED_HEADERS = {"accept", "accept-encoding", "if-modified-since", "user-agent"}


class TorRequestParams(MakeRequestParams):
    http_method: str = Param(description="Send a GET request.", required=True, value_list=["GET"])
    endpoint: str = Param(
        description="Tor Check or Onionoo endpoint path, for example details or api/ip.",
        required=True,
        value_list=list(ENDPOINTS),
    )
    headers: str = Param(
        description="Optional JSON object with Accept, Accept-Encoding, If-Modified-Since, or User-Agent headers.",
        required=False,
    )
    body: str = Param(description="Leave empty. Tor GET requests do not accept a body.", required=False)
    verify_ssl: bool = Param(
        description="Keep enabled. Tor Project requests require certificate verification.",
        required=False,
        default=True,
    )


def _request_headers(value: str | None) -> dict[str, str]:
    if not value:
        return {}
    try:
        headers = json.loads(value)
    except json.JSONDecodeError as exc:
        raise ActionFailure("Headers must be a JSON object with string values") from exc
    if not isinstance(headers, dict) or any(
        name.lower() not in SUPPORTED_HEADERS or not isinstance(header, str) for name, header in headers.items()
    ):
        raise ActionFailure("Only Accept, Accept-Encoding, If-Modified-Since, and User-Agent string headers are supported")
    return headers


def _query_parameters(value: str | None) -> dict | list[tuple[str, str]]:
    if not value:
        return {}
    try:
        parameters = json.loads(value)
    except json.JSONDecodeError:
        return parse_qsl(value.removeprefix("?"), keep_blank_values=True)
    if not isinstance(parameters, dict):
        raise ActionFailure("Query parameters must be a JSON object or query string")
    return parameters


def make_request(params: TorRequestParams) -> MakeRequestOutput:
    """Query a public Tor Check or Tor Metrics Onionoo endpoint."""
    if params.http_method.strip().upper() != "GET":
        raise ActionFailure("Only GET requests are supported")
    if params.body or not params.verify_ssl:
        raise ActionFailure("Tor requests require certificate verification and an empty request body")
    url = ENDPOINTS.get(params.endpoint.strip().removeprefix("/"))
    if url is None:
        raise ActionFailure("Select a supported Tor Check or Onionoo endpoint")
    timeout = DEFAULT_TIMEOUT if params.timeout is None else params.timeout
    if timeout <= 0:
        raise ActionFailure("Timeout must be a positive number of seconds")

    try:
        with httpx2.Client(timeout=timeout, follow_redirects=False) as client:
            response = client.get(
                url,
                params=_query_parameters(params.query_parameters),
                headers=_request_headers(params.headers),
            )
    except (httpx2.RequestError, ValueError) as exc:
        raise ActionFailure(f"Error requesting Tor Project endpoint: {exc}") from exc
    return MakeRequestOutput(status_code=response.status_code, response_body=response.text)
