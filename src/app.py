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

import httpx2
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput, ActionResult, OutputField
from soar_sdk.app import App
from soar_sdk.asset import BaseAsset
from soar_sdk.exceptions import ActionFailure
from soar_sdk.logging import getLogger
from soar_sdk.params import Param, Params

from .query_api import make_request
from .tor_client import DEFAULT_TIMEOUT, get_exit_snapshot, get_recent_exits


app = App(
    name="Tor",
    app_type="information",
    logo="logo_tor.svg",
    logo_dark="logo_tor_dark.svg",
    product_vendor="Tor",
    product_name="Tor",
    publisher="Splunk",
    appid="2595f157-1e11-4287-b13a-655e553e9a8d",
    fips_compliant=True,
)


class LookupIpParams(Params):
    ip: str = Param(
        description="IP or list of IPs",
        required=True,
        primary=True,
        cef_types=["ip"],
        allow_list=True,
    )


class LookupIpOutput(ActionOutput):
    ip: str = OutputField(
        cef_types=["ip"],
        example_values=["84.105.18.164", "195.154.251.25"],
        column_name="IP",
    )
    is_exit_node: bool = OutputField(
        example_values=[True, False],
        column_name="Is Exit Node",
    )


class LookupIpSummary(ActionOutput):
    num_exit_nodes: int = OutputField(example_values=[2, 1])


@app.test_connectivity()
def test_connectivity(asset: BaseAsset) -> None:
    """Validates the connection to the Tor Project website."""
    with httpx2.Client(timeout=DEFAULT_TIMEOUT) as client:
        get_exit_snapshot(client, asset.cache_state, refresh=True)
    getLogger().progress("Test Connectivity Passed")


@app.action(
    description="Check if IP is a Tor exit node",
    verbose="Download a list of current exit nodes to determine if an IP is an exit node. "
    "The cached exit-address snapshot is refreshed after 30 minutes, and the current bulk list is fetched for each lookup.",
    action_type="investigate",
    read_only=True,
    render_as="table",
    output_class=LookupIpOutput,
    summary_type=LookupIpSummary,
)
def lookup_ip(params: LookupIpParams, soar: SOARClient[LookupIpSummary], asset: BaseAsset):
    ips = [ip for raw_ip in params.ip.split(",") if (ip := raw_ip.strip())]
    try:
        with httpx2.Client(timeout=DEFAULT_TIMEOUT) as client:
            exits = get_exit_snapshot(client, asset.cache_state)
            if ips:
                # Tor Check redirects the legacy CGI endpoint to the same bulk list for every IP.
                exits |= get_recent_exits(client)
    except ActionFailure as exc:
        # The SDK's generic failure adapter omits parameters needed by failure-path playbooks.
        exc.set_action_name("lookup ip")
        return ActionResult(status=False, message=str(exc), param=params.model_dump())

    rows = [LookupIpOutput(ip=ip, is_exit_node=ip in exits) for ip in ips]
    soar.set_summary(LookupIpSummary(num_exit_nodes=sum(row.is_exit_node for row in rows)))
    soar.set_message("Successfully investigated IPs")
    return rows


request_action = app.make_request()(make_request)
request_action.meta.read_only = True
request_action.meta.verbose = (
    "Send a GET request to Tor Check or Onionoo. Select an endpoint and pass any query parameters separately. "
    "A completed HTTP request returns the status code and response body, including HTTP error responses."
)


if __name__ == "__main__":
    app.cli()
