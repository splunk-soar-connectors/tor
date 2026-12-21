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

from inspect import unwrap
from unittest.mock import Mock, patch

import httpx2
import pytest
from soar_sdk.exceptions import ActionFailure

from src.app import LookupIpParams, app, lookup_ip
from src.query_api import TorRequestParams, make_request
from src.tor_client import get_exit_snapshot, get_recent_exits


SNAPSHOT = "ExitNode relay\nExitAddress 192.0.2.1 2026-07-17 00:00:00\n"


def test_cached_snapshot_reused_without_request():
    cache = Mock()
    cache.get_all.return_value = {"ip_list": ["192.0.2.1"], "last_updated": 100}
    client = Mock()
    with patch("src.tor_client.time.time", return_value=1900):
        assert get_exit_snapshot(client, cache) == {"192.0.2.1"}
    client.get.assert_not_called()
    cache.put_all.assert_not_called()


def test_invalid_exit_address_response_does_not_replace_cached_snapshot():
    cache = Mock()
    cache.get_all.return_value = {"ip_list": ["192.0.2.1"], "last_updated": 1}
    client = Mock()
    client.get.return_value = httpx2.Response(200, text="<html><body>blocked</body></html>")
    with pytest.raises(ActionFailure, match="Exit node list did not contain usable data"):
        get_exit_snapshot(client, cache, refresh=True)
    cache.put_all.assert_not_called()


def test_recent_exit_http_failure_fails_the_action():
    client = Mock()
    client.get.return_value = httpx2.Response(500)
    with pytest.raises(ActionFailure, match="Error from recent exit node list server: HTTP 500"):
        get_recent_exits(client)


def test_lookup_combines_lists_without_caching_recent_exits():
    asset = Mock()
    asset.cache_state.get_all.return_value = {}
    soar = Mock()
    with (
        patch("src.app.httpx2.Client") as factory,
        patch("src.tor_client.time.time", return_value=123),
    ):
        client = factory.return_value.__enter__.return_value
        client.get.side_effect = [
            httpx2.Response(200, text=SNAPSHOT),
            httpx2.Response(200, text="# recent exits\n198.51.100.2\n<html>blocked</html>\n"),
        ]
        rows = unwrap(lookup_ip)(LookupIpParams(ip="198.51.100.2, 192.0.2.1, 203.0.113.3"), soar, asset)

    assert [row.model_dump() for row in rows] == [
        {"ip": "198.51.100.2", "is_exit_node": True},
        {"ip": "192.0.2.1", "is_exit_node": True},
        {"ip": "203.0.113.3", "is_exit_node": False},
    ]
    assert client.get.call_count == 2
    assert client.get.call_args.args == ("https://check.torproject.org/torbulkexitlist",)
    asset.cache_state.put_all.assert_called_once_with({"ip_list": ["192.0.2.1"], "last_updated": 123})
    assert soar.set_summary.call_args.args[0].model_dump() == {"num_exit_nodes": 2}
    soar.set_message.assert_called_once_with("Successfully investigated IPs")


@pytest.mark.parametrize(
    "responses, error",
    [
        ([httpx2.Response(503)], "Error from exit node list server"),
        ([httpx2.Response(200, text=SNAPSHOT), httpx2.Response(503)], "Error from recent exit node list server"),
    ],
)
def test_lookup_failure_keeps_the_input_parameter(responses, error):
    params = LookupIpParams(ip="198.51.100.2, 192.0.2.1")
    asset = Mock()
    asset.cache_state.get_all.return_value = {}
    with patch("src.app.httpx2.Client") as factory, patch.object(app.actions_manager, "add_result") as add_result:
        factory.return_value.__enter__.return_value.get.side_effect = responses
        assert not app.get_actions()["lookup_ip"](params, soar=Mock(), asset=asset)

    result = add_result.call_args.args[0]
    assert not result.get_status()
    assert result.get_param() == {"ip": params.ip}
    assert result.get_data() == []
    assert error in result.get_message()


def test_make_request_routes_to_onionoo_and_preserves_http_response():
    params = TorRequestParams(
        http_method="GET",
        endpoint="details",
        query_parameters="?limit=1",
        headers='{"If-Modified-Since": "Wed, 01 Jul 2026 12:00:00 GMT"}',
    )
    with patch("src.query_api.httpx2.Client") as factory:
        client = factory.return_value.__enter__.return_value
        client.get.return_value = httpx2.Response(304)
        result = make_request(params)

    client.get.assert_called_once_with(
        "https://onionoo.torproject.org/details",
        params=[("limit", "1")],
        headers={"If-Modified-Since": "Wed, 01 Jul 2026 12:00:00 GMT"},
    )
    assert result.status_code == 304
    assert result.response_body == ""


@pytest.mark.parametrize(
    "overrides, message",
    [
        ({"endpoint": "https://example.com"}, "Select a supported"),
        ({"endpoint": "//example.com/api/ip"}, "Select a supported"),
        ({"http_method": "POST"}, "Only GET"),
        ({"verify_ssl": False}, "require certificate verification"),
        ({"body": "{}"}, "an empty request body"),
        ({"headers": '{"Host": "example.com"}'}, "headers are supported"),
        ({"timeout": 0}, "positive number"),
    ],
)
def test_make_request_rejects_unsupported_inputs(overrides, message):
    params = TorRequestParams(**({"http_method": "GET", "endpoint": "api/ip"} | overrides))
    with patch("src.query_api.httpx2.Client") as factory, pytest.raises(ActionFailure, match=message):
        make_request(params)
    factory.return_value.__enter__.return_value.get.assert_not_called()
