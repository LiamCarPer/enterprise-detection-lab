# Lessons

- Network detections provide transport evidence but not process attribution.
- The lab does not capture packet payloads.
- DNS and IDS coverage must be correlated with endpoint and proxy telemetry in production.

## Detection gaps

- No packet capture evidence.
- No proxy or TLS inspection telemetry.
- No automated domain reputation enrichment.

## Telemetry gaps

- No NetFlow or proxy logs in the lab.
- Zeek and Suricata samples are small and synthetic.
