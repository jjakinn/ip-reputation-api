# IP Reputation & Threat Intel API

Check IP reputation, detect VPNs/proxies, and get threat intelligence for any IP address.

## Public URL

**Base URL:** `https://ip-reputation-api.onrender.com`

## Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/` | Service info |
| GET | `/health` | Health check |
| POST | `/check` | Check IP reputation |
| GET | `/docs` | Swagger UI |

## API Usage

### Check IP Reputation

```bash
curl -X POST https://ip-reputation-api.onrender.com/check \
  -H "Content-Type: application/json" \
  -d '{"ip": "8.8.8.8"}'
```

### Response

```json
{
  "ip": "8.8.8.8",
  "risk_score": 25,
  "risk_level": "low",
  "is_private": false,
  "is_loopback": false,
  "is_reserved": false,
  "is_multicast": false,
  "is_datacenter": true,
  "datacenter_provider": "Google Cloud",
  "is_vpn": false,
  "is_proxy": false,
  "is_tor": false,
  "reverse_dns": "dns.google",
  "classification": "datacenter",
  "geolocation": {
    "country": "United States",
    "country_code": "US",
    "city": "Mountain View",
    "isp": "Google LLC",
    "asn": "AS15169 Google LLC"
  },
  "threat_intel": {
    "risk_score": 25,
    "risk_level": "low",
    "risk_reasons": ["Datacenter/cloud hosting IP"],
    "known_malicious": false
  },
  "timestamp": "2026-05-20T22:00:00"
}
```

## Features

- **Risk Scoring**: 0-100 score with low/medium/high classification
- **IP Type Detection**: Private, loopback, reserved, multicast
- **Datacenter Detection**: Identifies AWS, Azure, GCP, DigitalOcean, Linode, Vultr
- **VPN/Proxy Detection**: Uses geolocation databases
- **Reverse DNS**: PTR lookup
- **Geolocation**: Country, city, ISP, ASN via ip-api.com
- **Classification**: residential, datacenter, mobile, suspicious, private

## Local Development

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload
```

## Docker

```bash
docker build -t ip-reputation .
docker run -p 8000:8000 ip-reputation
```

## License

MIT
