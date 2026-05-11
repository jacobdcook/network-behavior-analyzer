import json
import pytest
import pandas as pd
from pathlib import Path
from src.detectors import AnomalyDetector

FIXTURE_PATH = Path(__file__).parent.parent / 'data' / 'fixtures' / 'dns_events.json'


def load_fixture(key):
    data = json.loads(FIXTURE_PATH.read_text())
    return pd.DataFrame(data[key])


# ---------------------------------------------------------------------------
# 1. Tunnel detection — base64 payloads as subdomains
# ---------------------------------------------------------------------------

class TestDnsTunnelingDetection:
    def test_tunnel_traffic_flagged(self):
        """22 queries with long base64-style names to evil.com should fire."""
        df = load_fixture('tunnel_traffic')
        results = AnomalyDetector.detect_dns_tunneling(df)
        assert len(results) == 1
        assert results[0]['type'] == 'Potential DNS Tunneling'
        assert results[0]['apex_domain'] == 'evil.com'
        assert results[0]['technique'] == 'T1071.004'

    def test_tunnel_flags_populated(self):
        """Result must carry at least 2 behavioral flags."""
        df = load_fixture('tunnel_traffic')
        results = AnomalyDetector.detect_dns_tunneling(df)
        assert len(results[0]['flags']) >= 2

    def test_tunnel_query_count_correct(self):
        """query_count should match fixture row count."""
        df = load_fixture('tunnel_traffic')
        results = AnomalyDetector.detect_dns_tunneling(df)
        assert results[0]['query_count'] == len(df)

    def test_tunnel_avg_len_above_threshold(self):
        """Average query length for tunnel traffic should exceed 50 chars."""
        df = load_fixture('tunnel_traffic')
        results = AnomalyDetector.detect_dns_tunneling(df)
        assert results[0]['avg_query_len'] >= 50

    def test_unique_subdomains_above_threshold(self):
        """Each tunnel query carries a unique payload — unique_subdomains >= 10."""
        df = load_fixture('tunnel_traffic')
        results = AnomalyDetector.detect_dns_tunneling(df)
        assert results[0]['unique_subdomains'] >= 10


# ---------------------------------------------------------------------------
# 2. False positive prevention
# ---------------------------------------------------------------------------

class TestDnsFalsePositivePrevention:
    def test_normal_browsing_not_flagged(self):
        """Normal DNS queries (google, microsoft, github) must not trigger."""
        df = load_fixture('benign_dns')
        results = AnomalyDetector.detect_dns_tunneling(df)
        assert len(results) == 0, f"Benign DNS falsely flagged: {results}"

    def test_high_rate_short_names_not_flagged(self):
        """CDN-style traffic: high query count but short names — needs 2 flags."""
        df = load_fixture('high_rate_short_names')
        results = AnomalyDetector.detect_dns_tunneling(df)
        assert len(results) == 0, "CDN traffic with short names falsely flagged as tunneling"

    def test_empty_df_returns_empty(self):
        """Empty dataframe should return no results without error."""
        df = pd.DataFrame(columns=['timestamp', 'src', 'dst', 'query_name'])
        results = AnomalyDetector.detect_dns_tunneling(df)
        assert results == []

    def test_none_returns_empty(self):
        """None input should return empty list gracefully."""
        results = AnomalyDetector.detect_dns_tunneling(None)
        assert results == []

    def test_few_queries_not_flagged(self):
        """Fewer than rate threshold queries should not fire on rate signal alone."""
        rows = [
            {'timestamp': i, 'src': '10.0.0.5', 'dst': '8.8.8.8',
             'query_name': f'aGVsbG8gd29ybGQgbG9uZ3N1YmRvbWFpbg{i}.evil.com'}
            for i in range(5)
        ]
        results = AnomalyDetector.detect_dns_tunneling(pd.DataFrame(rows))
        assert len(results) == 0


# ---------------------------------------------------------------------------
# 3. Multi-host isolation
# ---------------------------------------------------------------------------

class TestDnsTunnelingIsolation:
    def test_tunnel_and_benign_host_isolated(self):
        """Tunnel host and benign host in same df — only attacker flagged."""
        tunnel = load_fixture('tunnel_traffic')
        benign = load_fixture('benign_dns')
        combined = pd.concat([tunnel, benign], ignore_index=True)
        results = AnomalyDetector.detect_dns_tunneling(combined)
        assert len(results) == 1
        assert results[0]['src'] == '10.0.0.5'

    def test_two_tunnel_hosts_both_flagged(self):
        """Two hosts doing DNS tunneling to different apex domains — both caught."""
        host1 = load_fixture('tunnel_traffic').copy()
        host2 = load_fixture('tunnel_traffic').copy()
        host2['src'] = '10.0.0.99'
        host2['query_name'] = host2['query_name'].str.replace('evil.com', 'bad.org')
        combined = pd.concat([host1, host2], ignore_index=True)
        results = AnomalyDetector.detect_dns_tunneling(combined)
        srcs = {r['src'] for r in results}
        assert '10.0.0.5' in srcs
        assert '10.0.0.99' in srcs


# ---------------------------------------------------------------------------
# 4. Threshold sensitivity
# ---------------------------------------------------------------------------

class TestDnsTunnelingThresholds:
    def test_custom_lower_thresholds_fire_earlier(self):
        """Lowering thresholds catches marginal traffic."""
        rows = [
            {'timestamp': i, 'src': '10.0.0.5', 'dst': '8.8.8.8',
             'query_name': f'bG9uZ3N1YmRvbWFpbmhlcmU{i}.suspect.io'}
            for i in range(8)
        ]
        df = pd.DataFrame(rows)
        results = AnomalyDetector.detect_dns_tunneling(
            df, query_rate_threshold=5, name_len_threshold=20, unique_subdomain_threshold=5
        )
        assert len(results) == 1

    def test_high_thresholds_suppress_tunnel_fixture(self):
        """Very high thresholds suppress even the tunnel fixture."""
        df = load_fixture('tunnel_traffic')
        results = AnomalyDetector.detect_dns_tunneling(
            df, query_rate_threshold=100, name_len_threshold=200, unique_subdomain_threshold=100
        )
        assert len(results) == 0
