**Unreleased**

* Migrated Tor to Splunk SOAR SDK 10. Existing playbooks keep the `lookup_ip` action, its comma-separated `ip` input, and its output and summary data paths. The app now requires SOAR 7.0.0 or later and Python 3.13 or 3.15.
* Updated `lookup ip` to fetch the current Tor bulk exit list once per run. Existing assets rebuild their 30-minute cache on their first SDK run.
* Added the read-only `make request` action for Tor Check and Tor Metrics Onionoo endpoints.
* The SDK-generated manifest adds standard result and summary metadata to `test connectivity`. For `lookup ip`, the SDK adds the parameter name, omits examples for the input and message, and uses `failure` as the documented status example. The lookup result and summary field types are unchanged.
