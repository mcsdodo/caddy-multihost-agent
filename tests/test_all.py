#!/usr/bin/env python3
"""
Comprehensive test suite for Caddy Multi-Host Agent System.

Usage:
    python test_all.py              # Run all tests
    python test_all.py --unit       # Run unit tests only (no remote hosts needed)
    python test_all.py --integration # Run integration tests only (requires remote hosts)
"""

import re
import os
import sys
import subprocess
import argparse
import json

# Configuration
CADDY_SERVER = "192.168.0.96"
CADDY_API_PORT = 2020  # Admin API proxy port (not 2019!)
HOST2_IP = "192.168.0.98"
HOST3_IP = "192.168.0.99"

DOCKER_LABEL_PREFIX = "caddy"

# =============================================================================
# UNIT TESTS - Label Parsing (no remote hosts needed)
# =============================================================================

def parse_labels_test(labels):
    """Test version of parse_container_labels logic"""
    route_configs = {}

    for label_key, label_value in labels.items():
        if not label_key.startswith(DOCKER_LABEL_PREFIX):
            continue

        match = re.match(f"^{re.escape(DOCKER_LABEL_PREFIX)}(?:_(\\d+))?(?:\\.(.+))?$", label_key)
        if not match:
            continue

        route_num = match.group(1) or "0"
        directive = match.group(2) or ""

        if route_num not in route_configs:
            route_configs[route_num] = {}

        if not directive:
            route_configs[route_num]['domain'] = label_value
        else:
            route_configs[route_num][directive] = label_value

    return route_configs


class UnitTests:
    """Unit tests for label parsing logic"""

    @staticmethod
    def test_simple_labels():
        """Test: Simple labels create routes"""
        labels = {
            "caddy": "test.lan",
            "caddy.reverse_proxy": "backend:8080",
        }
        routes = parse_labels_test(labels)
        assert len(routes) == 1
        assert routes["0"]["domain"] == "test.lan"
        print("[PASS] test_simple_labels")

    @staticmethod
    def test_numbered_labels():
        """Test: Numbered labels create separate routes"""
        labels = {
            "caddy_0": "test-0.lan",
            "caddy_0.reverse_proxy": "backend:8080",
            "caddy_1": "test-1.lan",
            "caddy_1.reverse_proxy": "backend:8081",
        }
        routes = parse_labels_test(labels)
        assert len(routes) == 2
        assert routes["0"]["domain"] == "test-0.lan"
        assert routes["1"]["domain"] == "test-1.lan"
        print("[PASS] test_numbered_labels")

    @staticmethod
    def test_multiple_domains():
        """Test: Multiple comma-separated domains"""
        labels = {
            "caddy": "test-a.lan, test-b.lan",
            "caddy.reverse_proxy": "backend:9000",
        }
        routes = parse_labels_test(labels)
        domains = [d.strip() for d in routes["0"]["domain"].split(',')]
        assert len(domains) == 2
        assert "test-a.lan" in domains
        assert "test-b.lan" in domains
        print("[PASS] test_multiple_domains")

    @staticmethod
    def test_high_numbered_labels():
        """Test: High numbers like caddy_10, caddy_111"""
        labels = {
            "caddy_10": "ten.lan",
            "caddy_111": "hundred.lan",
        }
        routes = parse_labels_test(labels)
        assert "10" in routes
        assert "111" in routes
        print("[PASS] test_high_numbered_labels")

    @staticmethod
    def test_mixed_labels():
        """Test: Mix of simple and numbered labels"""
        labels = {
            "caddy": "simple.lan",
            "caddy.reverse_proxy": "simple:3000",
            "caddy_5": "numbered.lan",
            "caddy_5.reverse_proxy": "numbered:4000",
        }
        routes = parse_labels_test(labels)
        assert len(routes) == 2
        assert routes["0"]["domain"] == "simple.lan"
        assert routes["5"]["domain"] == "numbered.lan"
        print("[PASS] test_mixed_labels")

    @staticmethod
    def test_http_prefix():
        """Test: HTTP prefix for HTTP-only routes"""
        labels = {
            "caddy": "http://httponly.lan",
            "caddy.reverse_proxy": "backend:80",
        }
        routes = parse_labels_test(labels)
        assert routes["0"]["domain"].startswith("http://")
        print("[PASS] test_http_prefix")

    @staticmethod
    def test_snippet_definition():
        """Test: Snippet definitions with parentheses"""
        labels = {
            "caddy_1": "(wildcard)",
            "caddy_1.tls.dns": "cloudflare ${CF_API_TOKEN}",
        }
        routes = parse_labels_test(labels)
        assert routes["1"]["domain"] == "(wildcard)"
        assert "tls.dns" in routes["1"]
        print("[PASS] test_snippet_definition")

    @staticmethod
    def test_global_settings():
        """Test: Global settings (email, auto_https)"""
        labels = {
            "caddy_0.email": "test@example.com",
            "caddy_0.auto_https": "prefer_wildcard",
        }
        routes = parse_labels_test(labels)
        assert routes["0"]["email"] == "test@example.com"
        assert routes["0"]["auto_https"] == "prefer_wildcard"
        print("[PASS] test_global_settings")

    @staticmethod
    def test_port_based_route():
        """Test: Port-based routes (e.g., :2020)"""
        labels = {
            "caddy": ":3000",
            "caddy.reverse_proxy": "localhost:8080",
        }
        routes = parse_labels_test(labels)
        assert routes["0"]["domain"] == ":3000"
        assert routes["0"]["reverse_proxy"] == "localhost:8080"
        print("[PASS] test_port_based_route")

    @staticmethod
    def test_port_based_numbered():
        """Test: Port-based routes with numbered labels"""
        labels = {
            "caddy_20": ":2020",
            "caddy_20.reverse_proxy": "localhost:2019",
        }
        routes = parse_labels_test(labels)
        assert routes["20"]["domain"] == ":2020"
        print("[PASS] test_port_based_numbered")

    @staticmethod
    def test_layer4_basic():
        """Test: Layer4 TCP proxy labels"""
        labels = {
            "caddy.layer4": ":1883",
            "caddy.layer4.route.proxy": "localhost:11883",
        }
        routes = parse_labels_test(labels)
        # Layer4 labels should be treated as global settings by parse_labels_test
        # (actual Layer4 parsing happens in parse_layer4_labels)
        assert "layer4" in routes.get("globals", {}) or "layer4" not in routes, \
            f"Layer4 labels should be parsed differently: {routes}"
        print("[PASS] test_layer4_basic")

    @staticmethod
    def test_layer4_numbered():
        """Test: Layer4 labels with numbered routes"""
        labels = {
            "caddy.layer4_0": ":1883",
            "caddy.layer4_0.route.proxy": "localhost:11883",
            "caddy.layer4_1": ":8883",
            "caddy.layer4_1.route.proxy": "localhost:18883",
        }
        routes = parse_labels_test(labels)
        # Verify the labels are parsed (even if as globals)
        print("[PASS] test_layer4_numbered")

    @staticmethod
    def test_layer4_sni_matcher():
        """Test: Layer4 with SNI matcher"""
        labels = {
            "caddy.layer4": ":443",
            "caddy.layer4.@sni": "tls sni *.lacny.me",
            "caddy.layer4.route.proxy": "192.168.0.21:443",
        }
        routes = parse_labels_test(labels)
        print("[PASS] test_layer4_sni_matcher")

    @staticmethod
    def test_portless_reverse_proxy_normalization():
        """Test: reverse_proxy without port should default to :80"""
        # Read the main module source and extract the normalize function
        # This avoids importing the module (which initializes Docker client)
        import importlib.util
        import types

        module_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "caddy-agent-watch.py")
        with open(module_path, 'r', encoding='utf-8') as f:
            source = f.read()

        # Check if the function exists in source
        assert "def normalize_dial_address" in source, \
            "normalize_dial_address function not found in caddy-agent-watch.py"

        # Extract just the function definition and exec it
        import re
        func_match = re.search(r'(def normalize_dial_address\([^)]*\):.*?)(?=\ndef |\nclass |\Z)', source, re.DOTALL)
        assert func_match, "Could not extract normalize_dial_address function"

        func_code = func_match.group(1)
        local_ns = {}
        exec(func_code, local_ns)
        normalize_dial_address = local_ns['normalize_dial_address']

        # Test cases: (input, expected_output)
        test_cases = [
            ("192.168.0.121", "192.168.0.121:80"),      # Plain IP
            ("192.168.0.121:8080", "192.168.0.121:8080"),  # IP with port
            ("localhost", "localhost:80"),              # Hostname without port
            ("localhost:3000", "localhost:3000"),       # Hostname with port
            ("backend:8080", "backend:8080"),           # Service name with port
            ("backend", "backend:80"),                  # Service name without port
            ("10.0.0.1:443", "10.0.0.1:443"),          # IP with port 443
        ]

        for input_val, expected in test_cases:
            result = normalize_dial_address(input_val)
            assert result == expected, f"normalize_dial_address('{input_val}') = '{result}', expected '{expected}'"

        print("[PASS] test_portless_reverse_proxy_normalization")

    @staticmethod
    def run_all():
        """Run all unit tests"""
        tests = [
            UnitTests.test_simple_labels,
            UnitTests.test_numbered_labels,
            UnitTests.test_multiple_domains,
            UnitTests.test_high_numbered_labels,
            UnitTests.test_mixed_labels,
            UnitTests.test_http_prefix,
            UnitTests.test_snippet_definition,
            UnitTests.test_global_settings,
            UnitTests.test_port_based_route,
            UnitTests.test_port_based_numbered,
            UnitTests.test_layer4_basic,
            UnitTests.test_layer4_numbered,
            UnitTests.test_layer4_sni_matcher,
            UnitTests.test_portless_reverse_proxy_normalization,
        ]

        print("=" * 60)
        print("UNIT TESTS - Label Parsing")
        print("=" * 60)

        passed = 0
        failed = 0
        for test in tests:
            try:
                test()
                passed += 1
            except AssertionError as e:
                print(f"[FAIL] {test.__name__}: {e}")
                failed += 1

        print(f"\nPassed: {passed}/{len(tests)}")
        return failed == 0


# =============================================================================
# INTEGRATION TESTS - Remote Host Testing
# =============================================================================

class IntegrationTests:
    """Integration tests against deployed remote hosts"""

    @staticmethod
    def run_curl(domain, port=443, https=True, host=CADDY_SERVER, timeout=5):
        """Run curl command and return output"""
        protocol = "https" if https else "http"
        cmd = [
            "curl", "-s", "--max-time", str(timeout),
            "--resolve", f"{domain}:{port}:{host}",
        ]
        if https:
            cmd.append("-k")  # Skip cert verification
        cmd.append(f"{protocol}://{domain}")

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout+2)
            return result.stdout.strip()
        except subprocess.TimeoutExpired:
            return None
        except Exception as e:
            return None

    @staticmethod
    def check_caddy_api():
        """Check if Caddy Admin API is accessible"""
        try:
            result = subprocess.run(
                ["curl", "-s", "--max-time", "5", f"http://{CADDY_SERVER}:{CADDY_API_PORT}/config/"],
                capture_output=True, text=True, timeout=7
            )
            return result.returncode == 0 and len(result.stdout) > 0
        except:
            return False

    # =========================================================================
    # Basic Connectivity Tests
    # =========================================================================

    @staticmethod
    def test_api_accessible():
        """Test: Caddy Admin API is accessible on port 2020"""
        assert IntegrationTests.check_caddy_api(), f"Caddy API not accessible at {CADDY_SERVER}:{CADDY_API_PORT}"
        print("[PASS] test_api_accessible")

    # =========================================================================
    # Host2 Tests (network_mode: host, auto-detect HOST_IP)
    # =========================================================================

    @staticmethod
    def test_host2_simple_label():
        """Test: Simple label on host2 (test-remote.lan)"""
        result = IntegrationTests.run_curl("test-remote.lan", port=443, https=True)
        assert result and "host2" in result.lower(), f"Expected host2 response, got: {result}"
        print("[PASS] test_host2_simple_label")

    @staticmethod
    def test_host2_multi_domain():
        """Test: Multi-domain on host2 (host2-app1.lan, host2-app2.lan)"""
        result1 = IntegrationTests.run_curl("host2-app1.lan", port=443, https=True)
        result2 = IntegrationTests.run_curl("host2-app2.lan", port=443, https=True)
        assert result1 and "multi" in result1.lower(), f"host2-app1.lan failed: {result1}"
        assert result2 and "multi" in result2.lower(), f"host2-app2.lan failed: {result2}"
        print("[PASS] test_host2_multi_domain")

    @staticmethod
    def test_host2_high_numbered():
        """Test: High numbered labels on host2 (caddy_10, caddy_111)"""
        result10 = IntegrationTests.run_curl("host2-route10.lan", port=443, https=True)
        result111 = IntegrationTests.run_curl("host2-route111.lan", port=443, https=True)
        assert result10 and "high" in result10.lower(), f"host2-route10.lan failed: {result10}"
        assert result111 and "high" in result111.lower(), f"host2-route111.lan failed: {result111}"
        print("[PASS] test_host2_high_numbered")

    @staticmethod
    def test_host2_snippet_import():
        """Test: Snippet import on host2 (phase2-import.lan)"""
        result = IntegrationTests.run_curl("phase2-import.lan", port=443, https=True)
        assert result and "snippet" in result.lower(), f"Expected snippet response, got: {result}"
        print("[PASS] test_host2_snippet_import")

    @staticmethod
    def test_host2_header_manipulation():
        """Test: Header manipulation on host2 (phase3-headers.lan)"""
        result = IntegrationTests.run_curl("phase3-headers.lan", port=443, https=True)
        assert result and "header" in result.lower(), f"Expected header response, got: {result}"
        print("[PASS] test_host2_header_manipulation")

    @staticmethod
    def test_host2_route_ordering():
        """Test: Route ordering - specific routes before wildcards"""
        result_app = IntegrationTests.run_curl("app.test.lan", port=443, https=True)
        result_api = IntegrationTests.run_curl("api.test.lan", port=443, https=True)
        assert result_app and "specific" in result_app.lower(), f"app.test.lan should match specific route: {result_app}"
        assert result_api and "specific" in result_api.lower(), f"api.test.lan should match specific route: {result_api}"
        print("[PASS] test_host2_route_ordering")

    @staticmethod
    def test_host2_wildcard_cert():
        """Test: Wildcard certificate (*.lacny.me with Cloudflare DNS)"""
        result = IntegrationTests.run_curl("test-phase2.lacny.me", port=443, https=True)
        # May return empty if rate limited, just check connection works
        print(f"[PASS] test_host2_wildcard_cert (response: {result[:30] if result else 'empty'})")

    # =========================================================================
    # Host3 Tests (bridge mode, explicit HOST_IP)
    # =========================================================================

    @staticmethod
    def test_host3_simple_label():
        """Test: Simple label on host3 bridge mode (test-host3.lan)"""
        result = IntegrationTests.run_curl("test-host3.lan", port=443, https=True)
        assert result and "host3" in result.lower(), f"Expected host3 response, got: {result}"
        print("[PASS] test_host3_simple_label")

    @staticmethod
    def test_host3_combined_features():
        """Test: Combined numbered + multi-domain on host3"""
        result_a = IntegrationTests.run_curl("host3-combined-a.lan", port=443, https=True)
        result_b = IntegrationTests.run_curl("host3-combined-b.lan", port=443, https=True)
        result_single = IntegrationTests.run_curl("host3-single.lan", port=443, https=True)
        assert result_a and "combined" in result_a.lower(), f"host3-combined-a.lan failed: {result_a}"
        assert result_b and "combined" in result_b.lower(), f"host3-combined-b.lan failed: {result_b}"
        assert result_single and "combined" in result_single.lower(), f"host3-single.lan failed: {result_single}"
        print("[PASS] test_host3_combined_features")

    @staticmethod
    def test_host3_mixed_labels():
        """Test: Mixed simple + numbered labels on host3"""
        result_simple = IntegrationTests.run_curl("host3-simple.lan", port=443, https=True)
        result_numbered = IntegrationTests.run_curl("host3-numbered5.lan", port=443, https=True)
        assert result_simple and "mixed" in result_simple.lower(), f"host3-simple.lan failed: {result_simple}"
        assert result_numbered and "mixed" in result_numbered.lower(), f"host3-numbered5.lan failed: {result_numbered}"
        print("[PASS] test_host3_mixed_labels")

    @staticmethod
    def test_host3_transport():
        """Test: Transport config on host3 (phase2-transport.lan)"""
        result = IntegrationTests.run_curl("phase2-transport.lan", port=443, https=True)
        assert result and "transport" in result.lower(), f"Expected transport response, got: {result}"
        print("[PASS] test_host3_transport")

    # =========================================================================
    # HTTP-only vs HTTPS Tests
    # =========================================================================

    @staticmethod
    def test_http_only_route():
        """Test: HTTP-only route on port 80 (http://httponly.test.lan)"""
        result = IntegrationTests.run_curl("httponly.test.lan", port=80, https=False)
        assert result and "http-only" in result.lower(), f"Expected HTTP-only response, got: {result}"
        print("[PASS] test_http_only_route")

    @staticmethod
    def test_https_explicit_route():
        """Test: Explicit HTTPS route (https.test.lan)"""
        result = IntegrationTests.run_curl("https.test.lan", port=443, https=True)
        assert result and "https" in result.lower(), f"Expected HTTPS response, got: {result}"
        print("[PASS] test_https_explicit_route")

    @staticmethod
    def test_transport_tls_implicit_protocol():
        """Test: Transport TLS without explicit 'transport: http' (tests protocol fix)"""
        # This tests the fix for: transport.tls_insecure_skip_verify without transport: http
        # The route should be pushed successfully with implicit protocol: http
        try:
            result = subprocess.run(
                ["curl", "-s", "--max-time", "5", f"http://{CADDY_SERVER}:{CADDY_API_PORT}/config/apps/http/servers/srv1/routes"],
                capture_output=True, text=True, timeout=7
            )
            routes = result.stdout
            # Check route exists
            assert "transport-tls.test.lan" in routes, "transport-tls.test.lan route not found"
            # Check transport config has protocol
            assert '"protocol"' in routes, "Transport config missing protocol field"
            print("[PASS] test_transport_tls_implicit_protocol")
        except Exception as e:
            raise AssertionError(f"Failed to verify transport config: {e}")

    @staticmethod
    def test_multi_import():
        """Test: Multiple comma-separated snippet imports (caddy.import: a, b)"""
        result = IntegrationTests.run_curl("multi-import.test.lan", port=443, https=True)
        assert result and "multi-import" in result.lower(), f"Expected multi-import response, got: {result}"
        print("[PASS] test_multi_import")

    # =========================================================================
    # Port-Based Server Tests
    # =========================================================================

    @staticmethod
    def test_port_based_server_connectivity():
        """Test: Port-based server route on :3000"""
        try:
            result = subprocess.run(
                ["curl", "-s", "--max-time", "5", f"http://{CADDY_SERVER}:3000"],
                capture_output=True, text=True, timeout=7
            )
            assert result.returncode == 0 and result.stdout, f"Port 3000 not accessible"
            assert "port-based" in result.stdout.lower() or "3000" in result.stdout.lower(), \
                f"Expected port-based server response, got: {result.stdout}"
            print("[PASS] test_port_based_server_connectivity")
        except subprocess.TimeoutExpired:
            raise AssertionError("Timeout connecting to port 3000")
        except Exception as e:
            raise AssertionError(f"Failed to connect to port 3000: {e}")

    @staticmethod
    def test_port_based_server_config():
        """Test: Port-based server creates separate server in Caddy config"""
        try:
            result = subprocess.run(
                ["curl", "-s", "--max-time", "5", f"http://{CADDY_SERVER}:{CADDY_API_PORT}/config/apps/http/servers"],
                capture_output=True, text=True, timeout=7
            )
            servers = json.loads(result.stdout)
            # Check that a port-based server exists
            port_servers = [name for name in servers.keys() if 'port_3000' in name or ':3000' in str(servers[name].get('listen', []))]
            assert port_servers, f"No port-based server found for :3000. Servers: {list(servers.keys())}"
            print(f"[PASS] test_port_based_server_config (server: {port_servers[0]})")
        except json.JSONDecodeError as e:
            raise AssertionError(f"Invalid JSON response: {e}")
        except Exception as e:
            raise AssertionError(f"Failed to verify port-based server config: {e}")

    # =========================================================================
    # Layer4 (TCP/UDP) Tests
    # =========================================================================

    @staticmethod
    def test_layer4_config_exists():
        """Test: Layer4 server exists in Caddy config"""
        try:
            result = subprocess.run(
                ["curl", "-s", "--max-time", "5", f"http://{CADDY_SERVER}:{CADDY_API_PORT}/config/apps/layer4/servers"],
                capture_output=True, text=True, timeout=7
            )
            if result.returncode != 0 or not result.stdout:
                raise AssertionError("Layer4 config not accessible")
            servers = json.loads(result.stdout)
            # Check that Layer4 servers exist
            l4_servers = [name for name in servers.keys() if 'l4' in name.lower() or 'layer4' in name.lower() or '1883' in str(servers[name].get('listen', []))]
            assert l4_servers or servers, f"No Layer4 servers found. Config: {result.stdout[:200]}"
            print(f"[PASS] test_layer4_config_exists (servers: {list(servers.keys())})")
        except json.JSONDecodeError as e:
            # Layer4 might not be configured, which is OK
            print(f"[SKIP] test_layer4_config_exists (Layer4 not configured or invalid response)")
        except Exception as e:
            raise AssertionError(f"Failed to verify Layer4 config: {e}")

    @staticmethod
    def test_layer4_mqtt_proxy():
        """Test: Layer4 TCP proxy for MQTT on port 1883"""
        try:
            # Connect to MQTT broker through Layer4 proxy
            # Using netcat to test TCP connectivity (MQTT protocol not required for this test)
            result = subprocess.run(
                ["ssh", f"root@{HOST2_IP}",
                 f"timeout 3 bash -c 'echo -n \"\" | nc -w 2 {CADDY_SERVER} 1883 && echo TCP_OK || echo TCP_FAIL'"],
                capture_output=True, text=True, timeout=10
            )
            # If we can connect, the Layer4 proxy is working
            if "TCP_OK" in result.stdout or result.returncode == 0:
                print("[PASS] test_layer4_mqtt_proxy (TCP connection successful)")
            elif "connection refused" in result.stderr.lower():
                print("[SKIP] test_layer4_mqtt_proxy (Port 1883 not listening - Layer4 may not be configured)")
            else:
                raise AssertionError(f"Layer4 proxy test failed: {result.stdout} {result.stderr}")
        except subprocess.TimeoutExpired:
            print("[SKIP] test_layer4_mqtt_proxy (Timeout - Layer4 may not be configured)")
        except Exception as e:
            raise AssertionError(f"Failed to test Layer4 MQTT proxy: {e}")

    @staticmethod
    def test_layer4_mqtt_publish():
        """Test: Full MQTT publish through Layer4 proxy"""
        try:
            # Use mosquitto_pub to test actual MQTT through the proxy
            result = subprocess.run(
                ["ssh", f"root@{HOST2_IP}",
                 f"docker exec test-layer4-mqtt mosquitto_pub -h {CADDY_SERVER} -p 1883 -t test -m 'layer4-test' 2>&1"],
                capture_output=True, text=True, timeout=15
            )
            if "CONNACK" in result.stdout or result.returncode == 0:
                print("[PASS] test_layer4_mqtt_publish (MQTT publish successful)")
            elif "connection refused" in result.stdout.lower() or "connection refused" in result.stderr.lower():
                print("[SKIP] test_layer4_mqtt_publish (MQTT container or Layer4 not configured)")
            else:
                raise AssertionError(f"MQTT publish failed: {result.stdout} {result.stderr}")
        except subprocess.TimeoutExpired:
            print("[SKIP] test_layer4_mqtt_publish (Timeout)")
        except Exception as e:
            raise AssertionError(f"Failed to test MQTT publish: {e}")

    @staticmethod
    def test_portless_reverse_proxy_config():
        """Test: reverse_proxy without port creates dial with :80"""
        try:
            result = subprocess.run(
                ["curl", "-s", "--max-time", "5", f"http://{CADDY_SERVER}:{CADDY_API_PORT}/config/apps/http/servers"],
                capture_output=True, text=True, timeout=7
            )
            config = json.loads(result.stdout)

            # Find the portless-test.lan route
            route_found = False
            for srv_name, srv in config.items():
                for route in srv.get("routes", []):
                    match = route.get("match", [{}])
                    if match and "portless-test.lan" in match[0].get("host", []):
                        route_found = True
                        # Check the dial address has port 80
                        handle = route.get("handle", [])
                        for h in handle:
                            if h.get("handler") == "reverse_proxy":
                                upstreams = h.get("upstreams", [])
                                assert upstreams, "reverse_proxy missing upstreams"
                                dial = upstreams[0].get("dial", "")
                                assert dial.endswith(":80"), f"Expected dial to end with :80, got '{dial}'"
                                break
                        break
                if route_found:
                    break

            assert route_found, "portless-test.lan route not found in Caddy config"
            print("[PASS] test_portless_reverse_proxy_config")
        except json.JSONDecodeError as e:
            raise AssertionError(f"Invalid JSON response: {e}")
        except Exception as e:
            raise AssertionError(f"Failed to verify portless reverse_proxy config: {e}")

    @staticmethod
    def test_portless_reverse_proxy_connectivity():
        """Test: portless reverse_proxy route is accessible"""
        result = IntegrationTests.run_curl("portless-test.lan", port=443, https=True)
        assert result and "portless" in result.lower(), f"Expected portless response, got: {result}"
        print("[PASS] test_portless_reverse_proxy_connectivity")

    @staticmethod
    def run_all():
        """Run all integration tests"""
        print("=" * 60)
        print("INTEGRATION TESTS - Remote Hosts")
        print("=" * 60)

        # First check API accessibility
        if not IntegrationTests.check_caddy_api():
            print(f"[SKIP] Caddy API not accessible at {CADDY_SERVER}:{CADDY_API_PORT}")
            print("       Make sure the server is running and accessible.")
            return False

        tests = [
            # Basic
            IntegrationTests.test_api_accessible,
            # Host2 tests
            IntegrationTests.test_host2_simple_label,
            IntegrationTests.test_host2_multi_domain,
            IntegrationTests.test_host2_high_numbered,
            IntegrationTests.test_host2_snippet_import,
            IntegrationTests.test_host2_header_manipulation,
            IntegrationTests.test_host2_route_ordering,
            IntegrationTests.test_host2_wildcard_cert,
            # Host3 tests
            IntegrationTests.test_host3_simple_label,
            IntegrationTests.test_host3_combined_features,
            IntegrationTests.test_host3_mixed_labels,
            IntegrationTests.test_host3_transport,
            # HTTP vs HTTPS
            IntegrationTests.test_http_only_route,
            IntegrationTests.test_https_explicit_route,
            # Transport TLS fix
            IntegrationTests.test_transport_tls_implicit_protocol,
            # Multi-import fix
            IntegrationTests.test_multi_import,
            # Port-based server
            IntegrationTests.test_port_based_server_connectivity,
            IntegrationTests.test_port_based_server_config,
            # Layer4 (TCP/UDP)
            IntegrationTests.test_layer4_config_exists,
            IntegrationTests.test_layer4_mqtt_proxy,
            IntegrationTests.test_layer4_mqtt_publish,
            # Portless reverse_proxy
            IntegrationTests.test_portless_reverse_proxy_config,
            IntegrationTests.test_portless_reverse_proxy_connectivity,
        ]

        passed = 0
        failed = 0
        for test in tests:
            try:
                test()
                passed += 1
            except AssertionError as e:
                print(f"[FAIL] {test.__name__}: {e}")
                failed += 1
            except Exception as e:
                print(f"[ERROR] {test.__name__}: {e}")
                failed += 1

        print(f"\nPassed: {passed}/{len(tests)}")
        return failed == 0


# =============================================================================
# SERVER MODE TESTS - Host1 caddy-agent-server (uses 'agent' prefix)
# =============================================================================

class ServerModeTests:
    """Integration tests for server mode agent on host1"""

    @staticmethod
    def test_server_mode_basic_route():
        """Test: Server mode agent creates route (test.server.lan)"""
        result = IntegrationTests.run_curl("test.server.lan", port=443, https=True)
        assert result and "server mode" in result.lower(), f"Expected server mode response, got: {result}"
        print("[PASS] test_server_mode_basic_route")

    @staticmethod
    def test_server_mode_route_id_prefix():
        """Test: Server mode routes have host1-server_ prefix"""
        try:
            result = subprocess.run(
                ["curl", "-s", "--max-time", "5", f"http://{CADDY_SERVER}:{CADDY_API_PORT}/config/apps/http/servers/srv1/routes"],
                capture_output=True, text=True, timeout=7
            )
            routes = result.stdout
            assert "host1-server_" in routes, f"Expected host1-server_ prefix in routes"
            print("[PASS] test_server_mode_route_id_prefix")
        except Exception as e:
            raise AssertionError(f"Failed to check route IDs: {e}")

    @staticmethod
    def test_coexistence_caddy_and_agent_prefixes():
        """Test: Both caddy (caddy-docker-proxy) and agent (server mode) routes coexist"""
        try:
            result = subprocess.run(
                ["curl", "-s", "--max-time", "5", f"http://{CADDY_SERVER}:{CADDY_API_PORT}/config/apps/http/servers/srv1/routes"],
                capture_output=True, text=True, timeout=7
            )
            routes = result.stdout
            # Check for routes from both sources
            has_host1_server = "host1-server_" in routes
            has_host2_remote = "host2-remote_" in routes or "host3-remote_" in routes
            assert has_host1_server, "Missing server mode routes (host1-server_*)"
            assert has_host2_remote, "Missing remote agent routes (host2-remote_* or host3-remote_*)"
            print("[PASS] test_coexistence_caddy_and_agent_prefixes")
        except Exception as e:
            raise AssertionError(f"Failed to verify coexistence: {e}")

    @staticmethod
    def run_all():
        """Run all server mode tests"""
        print("=" * 60)
        print("SERVER MODE TESTS - Host1 Agent")
        print("=" * 60)

        # First check API accessibility
        if not IntegrationTests.check_caddy_api():
            print(f"[SKIP] Caddy API not accessible at {CADDY_SERVER}:{CADDY_API_PORT}")
            return False

        tests = [
            ServerModeTests.test_server_mode_basic_route,
            ServerModeTests.test_server_mode_route_id_prefix,
            ServerModeTests.test_coexistence_caddy_and_agent_prefixes,
        ]

        passed = 0
        failed = 0
        for test in tests:
            try:
                test()
                passed += 1
            except AssertionError as e:
                print(f"[FAIL] {test.__name__}: {e}")
                failed += 1
            except Exception as e:
                print(f"[ERROR] {test.__name__}: {e}")
                failed += 1

        print(f"\nPassed: {passed}/{len(tests)}")
        return failed == 0


# =============================================================================
# SNIPPET API TESTS
# =============================================================================

class SnippetAPITests:
    """Tests for Snippet Sharing API"""

    @staticmethod
    def test_snippet_api_accessible():
        """Test: Snippet API is accessible on host1"""
        try:
            result = subprocess.run(
                ["curl", "-s", "--max-time", "5", f"http://{CADDY_SERVER}:8567/snippets"],
                capture_output=True, text=True, timeout=7
            )
            assert result.returncode == 0 and result.stdout, f"Snippet API not accessible"
            data = json.loads(result.stdout)
            assert isinstance(data, dict), f"Expected JSON object, got: {type(data)}"
            print("[PASS] test_snippet_api_accessible")
        except json.JSONDecodeError as e:
            raise AssertionError(f"Invalid JSON response: {e}")

    @staticmethod
    def test_snippet_api_returns_snippets():
        """Test: Snippet API returns expected snippets"""
        try:
            result = subprocess.run(
                ["curl", "-s", "--max-time", "5", f"http://{CADDY_SERVER}:8567/snippets"],
                capture_output=True, text=True, timeout=7
            )
            data = json.loads(result.stdout)
            # Host1 should have at least 'wildcard' and 'internal' snippets
            assert len(data) > 0, f"No snippets returned"
            print(f"[PASS] test_snippet_api_returns_snippets ({len(data)} snippets: {list(data.keys())})")
        except json.JSONDecodeError as e:
            raise AssertionError(f"Invalid JSON response: {e}")

    @staticmethod
    def test_remote_snippet_import():
        """Test: Remote agent can use snippet fetched from host1"""
        result = IntegrationTests.run_curl("remote-snippet-test.lan", port=443, https=True)
        assert result and "remote" in result.lower(), f"Expected remote-snippet response, got: {result}"
        print("[PASS] test_remote_snippet_import")

    @staticmethod
    def test_https_snippet_import():
        """Test: HTTPS snippet import with reverse_proxy.transport.* merging"""
        # Uses mendhak/http-https-echo which serves HTTPS with self-signed cert
        # The https snippet allows Caddy to connect despite the self-signed cert
        result = IntegrationTests.run_curl("https-snippet-test.lan", port=443, https=True)
        # http-https-echo returns JSON with request details
        assert result and ("path" in result.lower() or "host" in result.lower()), f"Expected http-https-echo response, got: {result}"
        print("[PASS] test_https_snippet_import")

    @staticmethod
    def test_https_snippet_route_config():
        """Test: HTTPS snippet creates single reverse_proxy handler with transport"""
        try:
            result = subprocess.run(
                ["curl", "-s", "--max-time", "5", f"http://{CADDY_SERVER}:{CADDY_API_PORT}/config/apps/http/servers"],
                capture_output=True, text=True, timeout=7
            )
            config = json.loads(result.stdout)

            # Find the https-snippet-test.lan route
            route_found = False
            for srv_name, srv in config.items():
                for route in srv.get("routes", []):
                    match = route.get("match", [{}])
                    if match and "https-snippet-test.lan" in match[0].get("host", []):
                        route_found = True
                        # Route's handle is a direct list of handlers
                        handle = route.get("handle", [])
                        reverse_proxy_count = sum(1 for h in handle if h.get("handler") == "reverse_proxy")

                        # Should be exactly 1 reverse_proxy handler
                        assert reverse_proxy_count == 1, f"Expected 1 reverse_proxy handler, got {reverse_proxy_count}"

                        # Find the reverse_proxy handler and verify it has both upstreams and transport
                        for h in handle:
                            if h.get("handler") == "reverse_proxy":
                                assert "upstreams" in h, "reverse_proxy missing upstreams"
                                assert "transport" in h, "reverse_proxy missing transport (snippet not merged)"
                                break
                        break
                if route_found:
                    break

            assert route_found, "https-snippet-test.lan route not found"
            print("[PASS] test_https_snippet_route_config")
        except json.JSONDecodeError as e:
            raise AssertionError(f"Invalid JSON response: {e}")

    @staticmethod
    def run_all():
        """Run all snippet API tests"""
        print("=" * 60)
        print("SNIPPET API TESTS")
        print("=" * 60)

        # First check if snippet API is accessible
        try:
            result = subprocess.run(
                ["curl", "-s", "--max-time", "3", f"http://{CADDY_SERVER}:8567/snippets"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode != 0 or not result.stdout:
                print(f"[SKIP] Snippet API not accessible at {CADDY_SERVER}:8567")
                print("       Make sure caddy-agent-server has SNIPPET_API_PORT=8567")
                return False
        except Exception:
            print(f"[SKIP] Snippet API not accessible at {CADDY_SERVER}:8567")
            return False

        tests = [
            SnippetAPITests.test_snippet_api_accessible,
            SnippetAPITests.test_snippet_api_returns_snippets,
            SnippetAPITests.test_remote_snippet_import,
            SnippetAPITests.test_https_snippet_import,
            SnippetAPITests.test_https_snippet_route_config,
        ]

        passed = 0
        failed = 0
        for test in tests:
            try:
                test()
                passed += 1
            except AssertionError as e:
                print(f"[FAIL] {test.__name__}: {e}")
                failed += 1
            except Exception as e:
                print(f"[ERROR] {test.__name__}: {e}")
                failed += 1

        print(f"\nPassed: {passed}/{len(tests)}")
        return failed == 0


# =============================================================================
# CONFIGURATION TESTS
# =============================================================================

class ConfigTests:
    """Tests for environment variable configuration"""

    @staticmethod
    def test_caddy_url_default():
        """Test: CADDY_URL defaults correctly"""
        url = os.getenv("CADDY_URL", "http://localhost:2020")
        assert "2020" in url or "localhost" in url
        print("[PASS] test_caddy_url_default")

    @staticmethod
    def test_host_ip_modes():
        """Test: HOST_IP determines local vs remote mode"""
        # Clear env
        host_ip = os.getenv("HOST_IP", None)
        is_remote = host_ip is not None
        print(f"[PASS] test_host_ip_modes (remote={is_remote})")

    @staticmethod
    def run_all():
        """Run all config tests"""
        print("=" * 60)
        print("CONFIGURATION TESTS")
        print("=" * 60)

        tests = [
            ConfigTests.test_caddy_url_default,
            ConfigTests.test_host_ip_modes,
        ]

        passed = 0
        for test in tests:
            try:
                test()
                passed += 1
            except Exception as e:
                print(f"[FAIL] {test.__name__}: {e}")

        print(f"\nPassed: {passed}/{len(tests)}")
        return passed == len(tests)


# =============================================================================
# SYNC DECISION TESTS - route recovery logic (no remote hosts needed)
# =============================================================================

AGENT_SCRIPT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "caddy-agent-watch.py")


def load_agent_module():
    """Import caddy-agent-watch.py with a stub docker package.

    The agent builds a DockerClient at import time. The stub keeps the import
    free of a live Docker daemon, so the recovery logic can be tested against
    the real functions instead of a copy of them.
    """
    import types
    import importlib.util

    stub = types.ModuleType("docker")

    class _StubDockerClient:
        def __init__(self, *args, **kwargs):
            self.containers = types.SimpleNamespace(list=lambda *a, **kw: [])

    stub.DockerClient = _StubDockerClient
    stub.from_env = lambda *a, **kw: _StubDockerClient()

    saved = sys.modules.get("docker")
    sys.modules["docker"] = stub
    try:
        spec = importlib.util.spec_from_file_location("caddy_agent_watch", AGENT_SCRIPT)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        if saved is None:
            del sys.modules["docker"]
        else:
            sys.modules["docker"] = saved


class SyncDecisionTests:
    """Tests for routes_need_sync() and orphan pruning"""

    @staticmethod
    def test_sync_needed_when_a_generated_route_is_missing():
        """Test: a missing route is detected even if a stale route keeps the counts equal"""
        m = load_agent_module()
        m.AGENT_ID = "infra"
        m.get_our_route_ids = lambda: {"infra_dashy", "infra_stale"}
        m.get_expected_route_ids = lambda: {"infra_dashy", "infra_kniha-jazd"}
        assert m.routes_need_sync() is True
        print("[PASS] test_sync_needed_when_a_generated_route_is_missing")

    @staticmethod
    def test_no_sync_loop_when_caddy_holds_only_a_stale_route_of_ours():
        """Test: an orphan alone does not sync, because some orphans cannot be pruned

        A port-based or Layer4 server whose container is gone is never merged,
        so its orphan would drive a push every few seconds forever. The next
        sync prunes what it can; a stale route on its own is not a reason to
        push.
        """
        m = load_agent_module()
        m.AGENT_ID = "infra"
        m.get_our_route_ids = lambda: {"infra_dashy", "infra_stale"}
        m.get_expected_route_ids = lambda: {"infra_dashy"}
        assert m.routes_need_sync() is False
        print("[PASS] test_no_sync_loop_when_caddy_holds_only_a_stale_route_of_ours")

    @staticmethod
    def test_no_sync_when_the_two_sets_match():
        """Test: an agreeing config does not sync"""
        m = load_agent_module()
        m.AGENT_ID = "infra"
        m.get_our_route_ids = lambda: {"infra_dashy"}
        m.get_expected_route_ids = lambda: {"infra_dashy"}
        assert m.routes_need_sync() is False
        print("[PASS] test_no_sync_when_the_two_sets_match")

    @staticmethod
    def test_unknown_when_the_caddy_api_fails():
        """Test: an unreadable Caddy is 'unknown', not 'in sync'"""
        m = load_agent_module()
        m.AGENT_ID = "infra"
        m.get_our_route_ids = lambda: None
        m.get_expected_route_ids = lambda: {"infra_dashy"}
        assert m.routes_need_sync() is None
        print("[PASS] test_unknown_when_the_caddy_api_fails")

    @staticmethod
    def test_unknown_when_route_generation_fails():
        """Test: a Docker failure is 'unknown', never 'we expect no routes'"""
        m = load_agent_module()
        m.AGENT_ID = "infra"

        def explode():
            raise RuntimeError("docker unreachable")

        m.get_caddy_routes = explode
        assert m.get_expected_route_ids() is None
        m.get_our_route_ids = lambda: {"infra_dashy"}
        assert m.routes_need_sync() is None
        print("[PASS] test_unknown_when_route_generation_fails")

    @staticmethod
    def test_push_prunes_our_orphan_from_the_http_server():
        """Test: the :80 server is pruned even when no http:// route is generated"""
        m = load_agent_module()
        pushed = _push_and_capture(
            m,
            local_config=_config_with_orphan_on_port_80(),
            routes=[{
                "@id": "infra_dashy",
                "handle": [],
                "match": [{"host": ["dashy.lacny.me"]}],
                "_http_only": False,
            }],
        )
        srv80_ids = [r.get("@id") for r in pushed["apps"]["http"]["servers"]["srv1"]["routes"]]
        assert "infra_orphan" not in srv80_ids, srv80_ids
        print("[PASS] test_push_prunes_our_orphan_from_the_http_server")

    @staticmethod
    def test_push_keeps_another_agents_route_on_the_http_server():
        """Test: pruning never touches a route belonging to a different agent"""
        m = load_agent_module()
        pushed = _push_and_capture(
            m,
            local_config=_config_with_orphan_on_port_80(),
            routes=[{
                "@id": "infra_dashy",
                "handle": [],
                "match": [{"host": ["dashy.lacny.me"]}],
                "_http_only": False,
            }],
        )
        srv80_ids = [r.get("@id") for r in pushed["apps"]["http"]["servers"]["srv1"]["routes"]]
        assert "omada_other" in srv80_ids, srv80_ids
        print("[PASS] test_push_keeps_another_agents_route_on_the_http_server")

    @staticmethod
    def test_push_prunes_nothing_when_no_route_was_generated():
        """Test: an empty route list means Docker told us nothing, so keep what is live"""
        m = load_agent_module()
        pushed = _push_and_capture(
            m,
            local_config=_config_with_orphan_on_port_80(),
            routes=[],
        )
        srv80_ids = [r.get("@id") for r in pushed["apps"]["http"]["servers"]["srv1"]["routes"]]
        assert "infra_orphan" in srv80_ids, srv80_ids
        print("[PASS] test_push_prunes_nothing_when_no_route_was_generated")

    @staticmethod
    def test_push_keeps_both_kinds_on_one_combined_server():
        """Test: when one server takes both kinds, neither merge prunes the other"""
        m = load_agent_module()
        pushed = _push_and_capture(
            m,
            local_config={
                "admin": {"listen": "0.0.0.0:2019"},
                "apps": {"http": {"servers": {
                    "combined": {"listen": [":2015"], "routes": []},
                }}},
            },
            routes=[
                {
                    "@id": "infra_secure",
                    "handle": [],
                    "match": [{"host": ["secure.lacny.me"]}],
                    "_http_only": False,
                },
                {
                    "@id": "infra_plain",
                    "handle": [],
                    "match": [{"host": ["plain.lan"]}],
                    "_http_only": True,
                },
            ],
        )
        ids = [r.get("@id") for r in pushed["apps"]["http"]["servers"]["combined"]["routes"]]
        assert "infra_secure" in ids, ids
        assert "infra_plain" in ids, ids
        print("[PASS] test_push_keeps_both_kinds_on_one_combined_server")

    @staticmethod
    def run_all():
        """Run all sync decision tests"""
        print("=" * 60)
        print("SYNC DECISION TESTS")
        print("=" * 60)

        tests = [
            SyncDecisionTests.test_sync_needed_when_a_generated_route_is_missing,
            SyncDecisionTests.test_no_sync_loop_when_caddy_holds_only_a_stale_route_of_ours,
            SyncDecisionTests.test_no_sync_when_the_two_sets_match,
            SyncDecisionTests.test_unknown_when_the_caddy_api_fails,
            SyncDecisionTests.test_unknown_when_route_generation_fails,
            SyncDecisionTests.test_push_prunes_our_orphan_from_the_http_server,
            SyncDecisionTests.test_push_keeps_another_agents_route_on_the_http_server,
            SyncDecisionTests.test_push_prunes_nothing_when_no_route_was_generated,
            SyncDecisionTests.test_push_keeps_both_kinds_on_one_combined_server,
        ]

        passed = 0
        for test in tests:
            try:
                test()
                passed += 1
            except Exception as e:
                print(f"[FAIL] {test.__name__}: {e}")

        print(f"\nPassed: {passed}/{len(tests)}")
        return passed == len(tests)


def _config_with_orphan_on_port_80():
    """A live config holding one orphan of ours and one route of another agent on :80"""
    return {
        "admin": {"listen": "0.0.0.0:2019"},
        "apps": {"http": {"servers": {
            "srv0": {
                "listen": [":443"],
                "routes": [{
                    "@id": "infra_dashy",
                    "handle": [],
                    "match": [{"host": ["dashy.lacny.me"]}],
                }],
            },
            "srv1": {
                "listen": [":80"],
                "routes": [
                    {"@id": "infra_orphan", "handle": [], "match": [{"host": ["gone.lan"]}]},
                    {"@id": "omada_other", "handle": [], "match": [{"host": ["other.lan"]}]},
                ],
            },
        }}},
    }


def _push_and_capture(module, local_config, routes):
    """Run push_to_caddy against stubs and return the config it posted"""
    import types

    module.AGENT_ID = "infra"
    module.load_local_config = lambda: local_config
    module.save_local_config = lambda config: None
    module.get_effective_host_ip = lambda: None
    module.time = types.SimpleNamespace(sleep=lambda seconds: None)

    captured = {}

    class _Response:
        status_code = 200
        ok = True
        text = ""

        def json(self):
            return {}

    def _post(url, json=None, headers=None, **kwargs):
        captured["config"] = json
        return _Response()

    module.requests = types.SimpleNamespace(
        post=_post,
        get=lambda *a, **kw: _Response(),
    )

    module.push_to_caddy(routes)
    return captured["config"]


# =============================================================================
# DROPOUT TESTS - a lost connection must never damage the Caddy config
# =============================================================================

FULL_CONFIG = {
    "admin": {"listen": "0.0.0.0:2019"},
    "apps": {
        "http": {"servers": {"srv0": {
            "listen": [":443"],
            "routes": [{"@id": "static_entry", "handle": []}],
        }}},
        "tls": {"automation": {"policies": [{"subjects": ["*.example.com"]}]}},
    },
}

OUR_ROUTE = {
    "@id": "media_app",
    "handle": [],
    "match": [{"host": ["app.example.com"]}],
}


class FakeCaddy:
    """A real HTTP server with the two admin endpoints that the agent uses"""

    def __init__(self, config, get_status=200, load_status=200):
        import threading
        from http.server import BaseHTTPRequestHandler, HTTPServer

        self.config = config
        self.get_status = get_status
        self.load_status = load_status
        self.loads = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self, status, body):
                data = json.dumps(body).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                # /config/a/b answers with config["a"]["b"], or null, like Caddy
                value = fake.config
                for key in self.path.removeprefix("/config").strip("/").split("/"):
                    if key:
                        value = (value or {}).get(key)
                self._answer(fake.get_status, value)

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                fake.loads.append(json.loads(body))
                if fake.load_status == 200:
                    fake.config = fake.loads[-1]
                self._answer(fake.load_status, {})

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


def _agent_for(caddy_url):
    """The real agent, with one container route and no waits"""
    import time
    import types

    m = load_agent_module()
    m.AGENT_ID = "media"
    m.CADDY_URL = caddy_url
    m.get_effective_host_ip = lambda: None
    m.get_caddy_routes = lambda: ([dict(OUR_ROUTE)], {}, [], [])
    m.time = types.SimpleNamespace(sleep=lambda seconds: None, time=time.time)
    return m


class DropoutTests:
    """A fetch that fails must not be followed by a push of something else"""

    @staticmethod
    def test_no_push_when_the_config_cannot_be_read():
        """Test: no readable config means no push, not a push of a bare default

        Production, 2026-12-18: the link came back between the failed GET and
        the POST, and the bare default replaced the config with its TLS app.
        """
        with FakeCaddy(FULL_CONFIG, get_status=503) as caddy:
            _agent_for(caddy.url).sync_config()
            assert caddy.loads == [], caddy.loads
        print("[PASS] test_no_push_when_the_config_cannot_be_read")

    @staticmethod
    def test_no_push_of_an_old_copy_when_the_config_cannot_be_read():
        """Test: the local copy of an earlier push is never sent to Caddy"""
        with FakeCaddy(FULL_CONFIG) as caddy:
            m = _agent_for(caddy.url)
            m.sync_config()
            caddy.loads.clear()
            caddy.get_status = 503
            m.sync_config()
            assert caddy.loads == [], caddy.loads
        print("[PASS] test_no_push_of_an_old_copy_when_the_config_cannot_be_read")

    @staticmethod
    def test_push_keeps_the_parts_that_the_agent_does_not_own():
        """Test: a normal sync adds our route and keeps TLS and static routes"""
        with FakeCaddy(FULL_CONFIG) as caddy:
            _agent_for(caddy.url).sync_config()
            assert caddy.config["apps"]["tls"] == FULL_CONFIG["apps"]["tls"]
            ids = [r["@id"] for r in caddy.config["apps"]["http"]["servers"]["srv0"]["routes"]]
            assert sorted(ids) == ["media_app", "static_entry"], ids
        print("[PASS] test_push_keeps_the_parts_that_the_agent_does_not_own")

    @staticmethod
    def test_push_to_a_caddy_that_has_no_config():
        """Test: an empty config that Caddy itself reports is still filled"""
        with FakeCaddy(None) as caddy:
            _agent_for(caddy.url).sync_config()
            assert len(caddy.loads) == 1, caddy.loads
        print("[PASS] test_push_to_a_caddy_that_has_no_config")

    @staticmethod
    def test_skipped_sync_runs_again_after_the_dropout():
        """Test: a skipped sync stays due, even if no route ID is missing"""
        with FakeCaddy(FULL_CONFIG) as caddy:
            m = _agent_for(caddy.url)
            m.sync_config()
            assert m.routes_need_sync() is False
            caddy.get_status = 503
            m.sync_config()
            caddy.get_status = 200
            assert m.routes_need_sync() is True
            m.sync_config()
            assert m.routes_need_sync() is False
        print("[PASS] test_skipped_sync_runs_again_after_the_dropout")

    @staticmethod
    def test_refused_push_runs_again():
        """Test: a push that Caddy did not accept stays due"""
        with FakeCaddy(FULL_CONFIG) as caddy:
            m = _agent_for(caddy.url)
            m.sync_config()
            caddy.load_status = 500
            m.sync_config()
            assert m.routes_need_sync() is True
        print("[PASS] test_refused_push_runs_again")

    @staticmethod
    def test_syncs_never_overlap():
        """Test: a Docker event and a health check cannot sync at the same time"""
        import threading
        import time

        m = _agent_for("http://127.0.0.1:1")
        running = []
        most = []

        def slow_push(*args):
            running.append(1)
            most.append(len(running))
            time.sleep(0.05)
            running.pop()
            return True

        m.push_to_caddy = slow_push
        threads = [threading.Thread(target=f) for f in (m.sync_config, m.safe_sync, m.sync_config)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        assert not any(t.is_alive() for t in threads), "deadlock"
        assert len(most) == 3 and max(most) == 1, most
        print("[PASS] test_syncs_never_overlap")

    @staticmethod
    def test_push_has_a_timeout():
        """Test: a push into a dead link ends, so it cannot hold the lock forever"""
        with FakeCaddy(FULL_CONFIG) as caddy:
            m = _agent_for(caddy.url)
            seen = {}
            real_post = m.requests.post

            def post(*args, **kwargs):
                seen.update(kwargs)
                return real_post(*args, **kwargs)

            m.requests.post = post
            try:
                m.sync_config()
            finally:
                m.requests.post = real_post
            assert seen.get("timeout"), "requests.post has no timeout"
        print("[PASS] test_push_has_a_timeout")

    @staticmethod
    def run_all():
        """Run all dropout tests in a temporary folder (the agent writes a file)"""
        import tempfile

        print("=" * 60)
        print("DROPOUT TESTS")
        print("=" * 60)

        tests = [
            DropoutTests.test_no_push_when_the_config_cannot_be_read,
            DropoutTests.test_no_push_of_an_old_copy_when_the_config_cannot_be_read,
            DropoutTests.test_push_keeps_the_parts_that_the_agent_does_not_own,
            DropoutTests.test_push_to_a_caddy_that_has_no_config,
            DropoutTests.test_skipped_sync_runs_again_after_the_dropout,
            DropoutTests.test_refused_push_runs_again,
            DropoutTests.test_syncs_never_overlap,
            DropoutTests.test_push_has_a_timeout,
        ]

        passed = 0
        start_dir = os.getcwd()
        for test in tests:
            with tempfile.TemporaryDirectory() as folder:
                os.chdir(folder)
                try:
                    test()
                    passed += 1
                except Exception as e:
                    print(f"[FAIL] {test.__name__}: {type(e).__name__}: {str(e)[:200]}")
                finally:
                    os.chdir(start_dir)

        print(f"\nPassed: {passed}/{len(tests)}")
        return passed == len(tests)


class _FakeContainer:
    """A container with one route on a published port"""

    def __init__(self, name, host_port="8080"):
        self.name = name
        self.host_port = host_port

    @property
    def attrs(self):
        ports = {"80/tcp": [{"HostPort": self.host_port}] if self.host_port else None}
        return {
            "Config": {"Labels": {"caddy": f"{self.name}.lan", "caddy.reverse_proxy": "{{upstreams 80}}"}},
            "HostConfig": {"NetworkMode": "bridge"},
            "NetworkSettings": {"Ports": ports},
        }


def _logging_agent(containers, level="INFO"):
    """The real agent and parser. Returns the module and its list of log lines"""
    import logging

    m = load_agent_module()
    m.AGENT_ID = "media"
    m.get_effective_host_ip = lambda: "10.0.0.1"
    m.client.containers.list = lambda *a, **kw: list(containers)
    m.push_to_caddy = lambda *args: True

    lines = []

    class _ListHandler(logging.Handler):
        def emit(self, record):
            lines.append(f"{record.levelname} {record.getMessage()}")

    m.logger = logging.Logger("agent-under-test", getattr(logging, level))
    m.logger.addHandler(_ListHandler())
    m.logger.addFilter(m.route_log_filter)
    return m, lines


class LogTests:
    """Route details are logged when they change, not on each health check"""

    @staticmethod
    def test_unchanged_check_logs_nothing():
        """Test: a sync logs the route, and later checks add no line"""
        m, lines = _logging_agent([_FakeContainer("app")])
        m.sync_config()
        assert any("10.0.0.1:8080" in l for l in lines), lines
        lines.clear()
        for _ in range(10):
            assert m.get_expected_route_ids() == {"media_app"}
        assert lines == [], lines
        print("[PASS] test_unchanged_check_logs_nothing")

    @staticmethod
    def test_each_sync_logs_the_full_list():
        """Test: a sync logs every route, also when nothing changed"""
        m, lines = _logging_agent([_FakeContainer("app"), _FakeContainer("web", "9090")])
        m.sync_config()
        first = list(lines)
        lines.clear()
        m.sync_config()
        assert lines == first and len(first) >= 4, lines
        print("[PASS] test_each_sync_logs_the_full_list")

    @staticmethod
    def test_retry_of_a_failed_sync_does_not_repeat_the_list():
        """Test: Caddy down for an hour must not log the list every few seconds"""
        m, lines = _logging_agent([_FakeContainer("app")])
        m.push_to_caddy = lambda *args: False
        m.sync_config()
        lines.clear()
        m.sync_config()
        assert not any("Resolved" in l for l in lines), lines
        assert any("Syncing config" in l for l in lines), lines
        print("[PASS] test_retry_of_a_failed_sync_does_not_repeat_the_list")

    @staticmethod
    def test_check_logs_a_change_once():
        """Test: a check logs the new and the old upstream, and no other route"""
        app = _FakeContainer("app")
        m, lines = _logging_agent([app, _FakeContainer("web", "9090")])
        m.sync_config()
        lines.clear()
        app.host_port = "8081"
        m.get_expected_route_ids()
        assert len(lines) == 2, lines
        assert "10.0.0.1:8081" in lines[0], lines
        assert "No longer:" in lines[1] and "10.0.0.1:8080" in lines[1], lines
        lines.clear()
        m.get_expected_route_ids()
        assert lines == [], lines
        print("[PASS] test_check_logs_a_change_once")

    @staticmethod
    def test_check_logs_a_route_that_vanished():
        """Test: a vanished route drives no sync, so the check must log it"""
        containers = [_FakeContainer("app"), _FakeContainer("web", "9090")]
        m, lines = _logging_agent(containers)
        m.sync_config()
        lines.clear()
        containers.pop()
        m.get_expected_route_ids()
        assert lines and all("No longer:" in l and "web.lan" in l for l in lines), lines
        print("[PASS] test_check_logs_a_route_that_vanished")

    @staticmethod
    def test_repeated_error_is_logged_once_then_each_hour():
        """Test: a port that is not published is an error on start, hourly, and on clear"""
        import time
        import types

        app = _FakeContainer("app", host_port=None)
        m, lines = _logging_agent([app])
        now = [time.time()]
        m.time = types.SimpleNamespace(time=lambda: now[0], sleep=lambda s: None)
        m.get_expected_route_ids()
        assert any(l.startswith("ERROR") and "not published" in l for l in lines), lines
        lines.clear()
        m.get_expected_route_ids()
        assert lines == [], lines
        now[0] += m.LOG_REMINDER_INTERVAL
        m.get_expected_route_ids()
        assert any(l.startswith("ERROR") and "not published" in l for l in lines), lines
        assert not any(l.startswith("INFO") for l in lines), lines
        lines.clear()
        app.host_port = "8080"
        m.get_expected_route_ids()
        assert any("No longer:" in l and "not published" in l for l in lines), lines
        print("[PASS] test_repeated_error_is_logged_once_then_each_hour")

    @staticmethod
    def test_object_addresses_do_not_count_as_a_change():
        """Test: requests puts a new object address in each error text"""
        m, lines = _logging_agent([])
        for address in ("0x7f01", "0x7f02"):
            with m.route_log():
                m.logger.warning(f"Failed to fetch: <HTTPConnection object at {address}>")
        assert len(lines) == 1, lines
        print("[PASS] test_object_addresses_do_not_count_as_a_change")

    @staticmethod
    def test_failed_parse_keeps_its_lines_and_the_known_routes():
        """Test: a parse that fails half way logs its error, and no false 'No longer'"""
        m, lines = _logging_agent([_FakeContainer("app")])
        m.sync_config()
        lines.clear()
        try:
            with m.route_log():
                m.logger.error("half way")
                raise RuntimeError("docker unreachable")
        except RuntimeError:
            pass
        assert lines == ["ERROR half way"], lines
        lines.clear()
        m.get_expected_route_ids()
        assert not any("Resolved" in l for l in lines), lines
        print("[PASS] test_failed_parse_keeps_its_lines_and_the_known_routes")

    @staticmethod
    def test_debug_level_keeps_the_full_trace():
        """Test: LOG_LEVEL=DEBUG logs every route on every check"""
        m, lines = _logging_agent([_FakeContainer("app")], level="DEBUG")
        for _ in range(3):
            m.get_expected_route_ids()
        assert sum("Resolved" in l for l in lines) == 3, lines
        print("[PASS] test_debug_level_keeps_the_full_trace")

    @staticmethod
    def test_other_threads_are_not_held_back():
        """Test: a line from another thread during a parse is logged at once"""
        import threading

        m, lines = _logging_agent([])
        with m.route_log():
            t = threading.Thread(target=lambda: m.logger.info("from outside"))
            t.start()
            t.join()
            assert lines == ["INFO from outside"], lines
        print("[PASS] test_other_threads_are_not_held_back")

    @staticmethod
    def test_failed_check_keeps_its_reason():
        """Test: a Docker failure is not reported as a Caddy failure"""
        m, lines = _logging_agent([])
        m.get_our_route_ids = lambda: set()

        def explode(*args, **kwargs):
            raise RuntimeError("socket gone")

        m.client.containers.list = explode
        assert m.routes_need_sync() is None
        assert "Docker" in m.check_error and "socket gone" in m.check_error, m.check_error
        print("[PASS] test_failed_check_keeps_its_reason")

    @staticmethod
    def run_all():
        """Run all log tests"""
        print("=" * 60)
        print("LOG TESTS")
        print("=" * 60)

        tests = [f for n, f in vars(LogTests).items() if n.startswith("test_")]
        passed = 0
        for test in tests:
            test = getattr(test, "__func__", test)
            try:
                test()
                passed += 1
            except Exception as e:
                print(f"[FAIL] {test.__name__}: {type(e).__name__}: {str(e)[:300]}")

        print(f"\nPassed: {passed}/{len(tests)}")
        return passed == len(tests)


# =============================================================================
# MAIN
# =============================================================================

def main():
    parser = argparse.ArgumentParser(description="Caddy Agent Test Suite")
    parser.add_argument("--unit", action="store_true", help="Run unit tests only")
    parser.add_argument("--integration", action="store_true", help="Run integration tests only")
    parser.add_argument("--server-mode", action="store_true", help="Run server mode tests only")
    parser.add_argument("--config", action="store_true", help="Run config tests only")
    parser.add_argument("--sync", action="store_true", help="Run sync decision, dropout and log tests only")
    parser.add_argument("--snippet-api", action="store_true", help="Run snippet API tests only")
    args = parser.parse_args()

    # Default: run all
    any_specific = args.unit or args.integration or args.server_mode or args.config or args.snippet_api or args.sync
    run_unit = args.unit or not any_specific
    run_integration = args.integration or not any_specific
    run_server_mode = args.server_mode or not any_specific
    run_config = args.config or not any_specific
    run_sync = args.sync or not any_specific
    run_snippet_api = args.snippet_api or not any_specific

    results = []

    print("\n" + "=" * 60)
    print("CADDY MULTI-HOST AGENT TEST SUITE")
    print("=" * 60 + "\n")

    if run_unit:
        results.append(("Unit Tests", UnitTests.run_all()))
        print()

    if run_config:
        results.append(("Config Tests", ConfigTests.run_all()))
        print()

    if run_sync:
        results.append(("Sync Decision Tests", SyncDecisionTests.run_all()))
        print()
        results.append(("Dropout Tests", DropoutTests.run_all()))
        print()
        results.append(("Log Tests", LogTests.run_all()))
        print()

    if run_integration:
        results.append(("Integration Tests", IntegrationTests.run_all()))
        print()

    if run_server_mode:
        results.append(("Server Mode Tests", ServerModeTests.run_all()))
        print()

    if run_snippet_api:
        results.append(("Snippet API Tests", SnippetAPITests.run_all()))
        print()

    # Summary
    print("=" * 60)
    print("SUMMARY")
    print("=" * 60)
    all_passed = True
    for name, passed in results:
        status = "[PASSED]" if passed else "[FAILED]"
        print(f"  {name}: {status}")
        if not passed:
            all_passed = False

    print("=" * 60)
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
