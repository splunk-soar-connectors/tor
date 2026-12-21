# Tor

Publisher: Splunk <br>
Connector Version: 2.0.7 <br>
Product Vendor: Tor <br>
Product Name: Tor <br>
Minimum Product Version: 7.0.0

This app implements investigative actions to query info about the Tor network

### Supported Actions

[test connectivity](#action-test-connectivity) - Validates the connection to the Tor Project website. <br>
[lookup ip](#action-lookup-ip) - Check if IP is a Tor exit node <br>
[make request](#action-make-request) - Query a public Tor Check or Tor Metrics Onionoo endpoint.

## action: 'test connectivity'

Validates the connection to the Tor Project website.

Type: **test** <br>
Read only: **True**

Basic test for app.

#### Action Parameters

No parameters are required for this action

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

## action: 'lookup ip'

Check if IP is a Tor exit node

Type: **investigate** <br>
Read only: **True**

Download a list of current exit nodes to determine if an IP is an exit node. The cached exit-address snapshot is refreshed after 30 minutes, and the current bulk list is fetched for each lookup.

#### Action Parameters

PARAMETER | REQUIRED | DESCRIPTION | TYPE | CONTAINS
--------- | -------- | ----------- | ---- | --------
**ip** | required | IP or list of IPs | string | `ip` |

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
action_result.parameter.ip | string | `ip` | |
action_result.data.\*.ip | string | `ip` | 84.105.18.164 195.154.251.25 |
action_result.data.\*.is_exit_node | boolean | | True False |
action_result.summary.num_exit_nodes | numeric | | 2 1 |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

## action: 'make request'

Query a public Tor Check or Tor Metrics Onionoo endpoint.

Type: **generic** <br>
Read only: **True**

Send a GET request to Tor Check or Onionoo. Select an endpoint and pass any query parameters separately. A completed HTTP request returns the status code and response body, including HTTP error responses.

#### Action Parameters

PARAMETER | REQUIRED | DESCRIPTION | TYPE | CONTAINS
--------- | -------- | ----------- | ---- | --------
**http_method** | required | Send a GET request. | string | |
**endpoint** | required | Tor Check or Onionoo endpoint path, for example details or api/ip. | string | |
**headers** | optional | Optional JSON object with Accept, Accept-Encoding, If-Modified-Since, or User-Agent headers. | string | |
**query_parameters** | optional | Parameters to append to the URL (JSON object or query string). An example is ?key=value&key2=value2 | string | |
**body** | optional | Leave empty. Tor GET requests do not accept a body. | string | |
**timeout** | optional | The timeout for the request in seconds. | numeric | |
**verify_ssl** | optional | Keep enabled. Tor Project requests require certificate verification. | boolean | |

#### Action Output

DATA PATH | TYPE | CONTAINS | EXAMPLE VALUES
--------- | ---- | -------- | --------------
action_result.status | string | | success failure |
action_result.message | string | | |
action_result.parameter.http_method | string | | |
action_result.parameter.endpoint | string | | |
action_result.parameter.headers | string | | |
action_result.parameter.query_parameters | string | | |
action_result.parameter.body | string | | |
action_result.parameter.timeout | numeric | | |
action_result.parameter.verify_ssl | boolean | | |
action_result.data.\*.status_code | numeric | | 200 404 500 |
action_result.data.\*.response_body | string | | {"key": "value"} |
summary.total_objects | numeric | | 1 |
summary.total_objects_successful | numeric | | 1 |

______________________________________________________________________

Auto-generated Splunk SOAR Connector documentation.

Copyright 2026 Splunk Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing,
software distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and limitations under the License.
