import pandas as pd
import numpy as np

class AnomalyDetector:
    def __init__(self, df):
        self.df = df

    def detect_beaconing(self, threshold_std=0.1):
        """
        Identify potential C2 beaconing by detecting rhythmic traffic patterns.
        Calculates the standard deviation of time intervals between packets in a flow.
        """
        if self.df.empty:
            return []

        anomalies = []
        # Group by source, destination, and destination port
        grouped = self.df.groupby(['src', 'dst', 'proto'])

        for (src, dst, proto), group in grouped:
            if len(group) < 5:  # Need enough packets to determine a pattern
                continue
            
            # Calculate time differences between consecutive packets
            intervals = group['timestamp'].diff().dt.total_seconds().dropna()
            
            if intervals.empty:
                continue

            # Rhythmic traffic has low variance in intervals
            std_dev = intervals.std()
            avg_interval = intervals.mean()

            if std_dev < threshold_std and avg_interval > 0:
                anomalies.append({
                    'type': 'Potential Beaconing',
                    'src': src,
                    'dst': dst,
                    'avg_interval': round(avg_interval, 2),
                    'std_dev': round(std_dev, 4),
                    'count': len(group)
                })
        
        return anomalies

    def detect_exfiltration(self, byte_threshold=1000000):
        """
        Detect potential data exfiltration by monitoring unusual upload volumes.
        """
        if self.df.empty:
            return []

        anomalies = []
        # Group by source and destination
        usage = self.df.groupby(['src', 'dst'])['size'].sum().reset_index()

        for _, row in usage.iterrows():
            if row['size'] > byte_threshold:
                anomalies.append({
                    'type': 'High Volume Upload',
                    'src': row['src'],
                    'dst': row['dst'],
                    'total_bytes': row['size'],
                    'risk': 'High'
                })
        
        return anomalies

    @staticmethod
    def detect_dns_tunneling(dns_df, query_rate_threshold=20,
                              name_len_threshold=50, unique_subdomain_threshold=10):
        """
        Detect DNS tunneling (T1071.004).

        Attackers encode C2 traffic or exfil data as subdomains of a controlled
        apex domain. Three behavioral signals fire together to reduce false positives:
          1. High query rate to a single apex domain from one host
          2. Abnormally long query names (base64/hex encoding inflates length)
          3. High unique subdomain count (each request carries a unique payload chunk)

        dns_df columns: timestamp, src, dst, query_name
        """
        if dns_df is None or dns_df.empty:
            return []

        def apex(name):
            parts = name.rstrip('.').split('.')
            return '.'.join(parts[-2:]) if len(parts) >= 2 else name

        df = dns_df.copy()
        df['apex'] = df['query_name'].apply(apex)
        df['qlen'] = df['query_name'].apply(len)

        anomalies = []
        for (src, apex_domain), group in df.groupby(['src', 'apex']):
            count       = len(group)
            avg_len     = group['qlen'].mean()
            unique_subs = group['query_name'].nunique()

            flags = []
            if count         >= query_rate_threshold:     flags.append(f'high_query_rate({count})')
            if avg_len       >= name_len_threshold:       flags.append(f'long_names(avg={avg_len:.0f})')
            if unique_subs   >= unique_subdomain_threshold: flags.append(f'unique_subdomains({unique_subs})')

            has_long_names = any('long_names' in f for f in flags)
            if len(flags) >= 2 and has_long_names:
                anomalies.append({
                    'type':              'Potential DNS Tunneling',
                    'src':               src,
                    'apex_domain':       apex_domain,
                    'query_count':       count,
                    'avg_query_len':     round(avg_len, 1),
                    'unique_subdomains': unique_subs,
                    'flags':             flags,
                    'technique':         'T1071.004',
                })

        return anomalies


if __name__ == "__main__":
    pass
