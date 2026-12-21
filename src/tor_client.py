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

import ipaddress
import time
from contextlib import suppress

import httpx2
from soar_sdk.asset_state import AssetState
from soar_sdk.exceptions import ActionFailure
from soar_sdk.logging import getLogger


CHECK_URL = "https://check.torproject.org"
ONIONOO_URL = "https://onionoo.torproject.org"
DEFAULT_TIMEOUT = 30
CACHE_TTL = 30 * 60

logger = getLogger()


def get_exit_snapshot(client: httpx2.Client, cache: AssetState, *, refresh: bool = False) -> set[str]:
    snapshot = cache.get_all()
    now = int(time.time())
    last_updated = snapshot.get("last_updated", 0)
    if not refresh and snapshot.get("ip_list") and 0 <= now - last_updated <= CACHE_TTL:
        return set(snapshot["ip_list"])

    logger.progress("Updating exit node list")
    try:
        response = client.get(f"{CHECK_URL}/exit-addresses")
    except httpx2.RequestError as exc:
        raise ActionFailure(f"Error retrieving exit node list: {exc}") from exc
    if response.status_code != 200:
        raise ActionFailure(f"Error from exit node list server: HTTP {response.status_code}")

    addresses = set()
    for line in response.text.splitlines():
        if line.startswith("ExitAddress"):
            with suppress(IndexError, ValueError):
                addresses.add(str(ipaddress.ip_address(line.split()[1])))

    if not addresses or "ExitNode" not in response.text:
        raise ActionFailure("Exit node list did not contain usable data")

    cache.put_all({"ip_list": sorted(addresses), "last_updated": now})
    return addresses


def get_recent_exits(client: httpx2.Client) -> set[str]:
    try:
        response = client.get(f"{CHECK_URL}/torbulkexitlist")
    except httpx2.RequestError as exc:
        raise ActionFailure(f"Error retrieving recent exit node list: {exc}") from exc
    if response.status_code != 200:
        raise ActionFailure(f"Error from recent exit node list server: HTTP {response.status_code}")

    lines = response.text.splitlines()
    addresses = set()
    for line in lines:
        with suppress(ValueError):
            addresses.add(str(ipaddress.ip_address(line)))
    if not addresses and not any(line.startswith("#") for line in lines):
        raise ActionFailure("Recent exit node list did not contain usable data")
    return addresses
