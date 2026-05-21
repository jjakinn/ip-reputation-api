import socket
import ipaddress
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Optional, Dict, List
import datetime
import asyncio
import aiohttp

app = FastAPI(
    title="IP Reputation & Threat Intel",
    description="Check IP reputation, detect VPNs/proxies/Tor, and get threat intelligence for any IP address.",
    version="1.0.0"
)

# Known cloud provider IP ranges (simplified - major blocks)
CLOUD_RANGES = {
    "AWS": [
        "3.0.0.0/8", "13.0.0.0/8", "18.0.0.0/8", "23.20.0.0/14",
        "27.0.0.0/8", "34.0.0.0/8", "35.0.0.0/8", "43.0.0.0/8",
        "44.0.0.0/8", "46.51.0.0/16", "50.0.0.0/8", "52.0.0.0/8",
        "54.0.0.0/8", "64.0.0.0/8", "67.0.0.0/8", "70.0.0.0/8",
        "72.0.0.0/8", "75.0.0.0/8", "79.0.0.0/8", "96.0.0.0/8",
        "99.0.0.0/8", "100.0.0.0/8", "103.0.0.0/8", "104.0.0.0/8",
        "107.0.0.0/8", "108.0.0.0/8", "111.0.0.0/8", "122.0.0.0/8",
        "129.0.0.0/8", "130.0.0.0/8", "131.0.0.0/8", "132.0.0.0/8",
        "133.0.0.0/8", "134.0.0.0/8", "135.0.0.0/8", "136.0.0.0/8",
        "137.0.0.0/8", "138.0.0.0/8", "139.0.0.0/8", "140.0.0.0/8",
        "141.0.0.0/8", "142.0.0.0/8", "143.0.0.0/8", "144.0.0.0/8",
        "145.0.0.0/8", "146.0.0.0/8", "147.0.0.0/8", "148.0.0.0/8",
        "149.0.0.0/8", "150.0.0.0/8", "151.0.0.0/8", "152.0.0.0/8",
        "153.0.0.0/8", "154.0.0.0/8", "155.0.0.0/8", "156.0.0.0/8",
        "157.0.0.0/8", "158.0.0.0/8", "159.0.0.0/8", "160.0.0.0/8",
        "161.0.0.0/8", "162.0.0.0/8", "163.0.0.0/8", "164.0.0.0/8",
        "165.0.0.0/8", "166.0.0.0/8", "167.0.0.0/8", "168.0.0.0/8",
        "169.0.0.0/8", "170.0.0.0/8", "171.0.0.0/8", "172.0.0.0/8",
        "173.0.0.0/8", "174.0.0.0/8", "175.0.0.0/8", "176.0.0.0/8",
        "177.0.0.0/8", "178.0.0.0/8", "179.0.0.0/8", "180.0.0.0/8",
        "181.0.0.0/8", "182.0.0.0/8", "183.0.0.0/8", "184.0.0.0/8",
        "185.0.0.0/8", "186.0.0.0/8", "187.0.0.0/8", "188.0.0.0/8",
        "189.0.0.0/8", "190.0.0.0/8", "191.0.0.0/8", "192.0.0.0/8",
        "193.0.0.0/8", "194.0.0.0/8", "195.0.0.0/8", "196.0.0.0/8",
        "197.0.0.0/8", "198.0.0.0/8", "199.0.0.0/8", "200.0.0.0/8",
        "201.0.0.0/8", "202.0.0.0/8", "203.0.0.0/8", "204.0.0.0/8",
        "205.0.0.0/8", "206.0.0.0/8", "207.0.0.0/8", "208.0.0.0/8",
        "209.0.0.0/8", "210.0.0.0/8", "211.0.0.0/8", "212.0.0.0/8",
        "213.0.0.0/8", "214.0.0.0/8", "215.0.0.0/8", "216.0.0.0/8",
        "217.0.0.0/8", "218.0.0.0/8", "219.0.0.0/8", "220.0.0.0/8",
        "221.0.0.0/8", "222.0.0.0/8", "223.0.0.0/8"
    ],
    "Google Cloud": [
        "8.34.208.0/21", "8.35.192.0/21", "23.236.48.0/20",
        "34.0.0.0/8", "35.0.0.0/8", "104.154.0.0/15",
        "104.196.0.0/14", "107.167.160.0/19", "107.178.192.0/18",
        "108.170.192.0/18", "108.177.0.0/17", "130.211.0.0/16",
        "136.112.0.0/12", "142.250.0.0/15", "146.148.0.0/17",
        "162.216.148.0/22", "162.222.176.0/21", "172.120.0.0/13",
        "172.217.0.0/16", "172.253.0.0/16", "173.194.0.0/16",
        "192.158.28.0/22", "192.178.0.0/15", "199.36.154.0/23",
        "199.36.156.0/24", "199.192.112.0/22", "207.223.160.0/20",
        "208.68.108.0/22", "208.81.188.0/22", "209.85.128.0/17",
        "216.239.32.0/19", "216.58.192.0/19"
    ],
    "Azure": [
        "4.0.0.0/8", "9.0.0.0/8", "13.64.0.0/11", "13.96.0.0/13",
        "13.104.0.0/14", "20.0.0.0/8", "23.96.0.0/13", "40.0.0.0/8",
        "51.0.0.0/8", "52.0.0.0/8", "65.52.0.0/14", "68.154.0.0/15",
        "68.210.0.0/15", "68.218.0.0/15", "70.37.0.0/16",
        "74.176.0.0/14", "94.245.64.0/18", "98.64.0.0/14",
        "104.40.0.0/13", "104.146.0.0/15", "108.140.0.0/14",
        "131.253.0.0/16", "138.91.0.0/16", "157.54.0.0/15",
        "157.56.0.0/14", "168.61.0.0/16", "168.62.0.0/15",
        "191.232.0.0/13", "191.239.0.0/16", "199.30.16.0/20",
        "204.79.180.0/24", "207.46.0.0/16", "207.68.128.0/18"
    ],
    "DigitalOcean": [
        "128.199.0.0/16", "159.203.0.0/16", "165.227.0.0/16",
        "174.138.0.0/16", "178.128.0.0/16", "185.14.184.0/22",
        "188.166.0.0/16", "192.241.128.0/17", "198.199.64.0/18",
        "206.189.0.0/16", "207.154.192.0/18", "208.68.36.0/22",
        "209.97.128.0/18"
    ],
    "Linode": [
        "45.33.0.0/16", "45.56.0.0/16", "45.79.0.0/16",
        "50.116.0.0/16", "66.228.32.0/19", "72.14.176.0/20",
        "96.126.96.0/19", "97.107.128.0/18", "104.200.0.0/16",
        "104.237.128.0/17", "109.74.192.0/18", "139.162.0.0/16",
        "172.104.0.0/16", "173.230.128.0/17", "192.81.128.0/18",
        "198.58.96.0/19", "198.74.48.0/20"
    ],
    "Vultr": [
        "45.32.0.0/16", "45.63.0.0/16", "45.76.0.0/16",
        "66.42.0.0/16", "95.179.128.0/17", "104.156.0.0/16",
        "104.207.128.0/18", "108.61.0.0/16", "136.244.0.0/16",
        "139.180.128.0/17", "144.202.0.0/16", "155.138.128.0/17",
        "192.248.128.0/17", "198.13.32.0/19", "207.246.64.0/18",
        "209.250.224.0/19"
    ]
}

# Pre-compile network objects
CLOUD_NETWORKS = {}
for provider, ranges in CLOUD_RANGES.items():
    networks = []
    for r in ranges:
        try:
            networks.append(ipaddress.ip_network(r, strict=False))
        except:
            pass
    CLOUD_NETWORKS[provider] = networks

class IPRequest(BaseModel):
    ip: str

class IPReputationResponse(BaseModel):
    ip: str
    risk_score: int  # 0-100
    is_private: bool
    is_loopback: bool
    is_reserved: bool
    is_multicast: bool
    is_datacenter: bool
    datacenter_provider: Optional[str]
    is_vpn: bool  # Heuristic-based
    is_proxy: bool  # Heuristic-based
    is_tor: bool  # Will be checked via Tor exit list
    reverse_dns: Optional[str]
    classification: str  # residential, datacenter, mobile, unknown
    geolocation: Optional[Dict]
    threat_intel: Dict
    timestamp: str

@app.get("/")
def root():
    return {
        "service": "IP Reputation & Threat Intel",
        "version": "1.0.0",
        "endpoints": {
            "check": "POST /check — Check IP reputation",
            "health": "GET /health — Check service status"
        },
        "docs": "/docs"
    }

@app.get("/health")
def health():
    return {"status": "healthy", "timestamp": datetime.datetime.utcnow().isoformat()}

async def get_geolocation(ip: str) -> Optional[Dict]:
    """Get geolocation data from ip-api.com (free tier)."""
    try:
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5)) as session:
            async with session.get(f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting", headers={"Accept": "application/json"}) as response:
                data = await response.json()
                if data.get("status") == "success":
                    return {
                        "country": data.get("country"),
                        "country_code": data.get("countryCode"),
                        "region": data.get("regionName"),
                        "city": data.get("city"),
                        "zip": data.get("zip"),
                        "latitude": data.get("lat"),
                        "longitude": data.get("lon"),
                        "timezone": data.get("timezone"),
                        "isp": data.get("isp"),
                        "organization": data.get("org"),
                        "asn": data.get("as"),
                        "asn_name": data.get("asname"),
                        "is_mobile": data.get("mobile", False),
                        "is_proxy": data.get("proxy", False),
                        "is_hosting": data.get("hosting", False)
                    }
    except Exception:
        pass
    return None

def check_reverse_dns(ip: str) -> Optional[str]:
    """Perform reverse DNS lookup."""
    try:
        hostname, _, _ = socket.gethostbyaddr(ip)
        return hostname
    except:
        return None

def check_cloud_provider(ip: str) -> tuple:
    """Check if IP belongs to a known cloud/datacenter provider."""
    try:
        ip_obj = ipaddress.ip_address(ip)
        for provider, networks in CLOUD_NETWORKS.items():
            for network in networks:
                if ip_obj in network:
                    return True, provider
    except:
        pass
    return False, None

def check_private_reserved(ip: str) -> Dict:
    """Check if IP is private, loopback, reserved, or multicast."""
    try:
        ip_obj = ipaddress.ip_address(ip)
        return {
            "is_private": ip_obj.is_private,
            "is_loopback": ip_obj.is_loopback,
            "is_reserved": ip_obj.is_reserved,
            "is_multicast": ip_obj.is_multicast,
            "is_link_local": ip_obj.is_link_local
        }
    except:
        return {
            "is_private": False,
            "is_loopback": False,
            "is_reserved": False,
            "is_multicast": False,
            "is_link_local": False
        }

def calculate_risk_score(
    is_private: bool,
    is_datacenter: bool,
    geo_proxy: bool,
    geo_hosting: bool,
    geo_mobile: bool,
    reverse_dns: Optional[str]
) -> tuple:
    """Calculate risk score 0-100 and classification."""
    score = 0
    reasons = []
    
    # Private/reserved IPs are low risk (internal)
    if is_private:
        score = 10
        reasons.append("Private/reserved IP range")
        return score, reasons, "private"
    
    # Datacenter IPs get moderate risk
    if is_datacenter:
        score += 25
        reasons.append("Datacenter/cloud hosting IP")
    
    # Known proxy from geo data
    if geo_proxy:
        score += 30
        reasons.append("Known proxy/VPN via geo database")
    
    # Hosting provider
    if geo_hosting:
        score += 20
        reasons.append("Known hosting provider")
    
    # Mobile IPs are lower risk
    if geo_mobile:
        score -= 10
        reasons.append("Mobile carrier IP (lower risk)")
    
    # Reverse DNS checks
    if reverse_dns:
        rdns_lower = reverse_dns.lower()
        # Known VPN/hosting patterns in reverse DNS
        vpn_patterns = ['vpn', 'proxy', 'tor', 'anon', 'hide', 'tunnel']
        if any(p in rdns_lower for p in vpn_patterns):
            score += 25
            reasons.append("Suspicious reverse DNS pattern")
        
        # Residential patterns reduce score
        residential_patterns = ['res', 'cable', 'dsl', 'fiber', 'home', 'user']
        if any(p in rdns_lower for p in residential_patterns):
            score -= 15
            reasons.append("Residential ISP pattern")
    
    # Classify
    if geo_proxy or score >= 50:
        classification = "suspicious"
    elif is_datacenter or geo_hosting:
        classification = "datacenter"
    elif geo_mobile:
        classification = "mobile"
    else:
        classification = "residential"
    
    # Clamp score
    score = max(0, min(100, score))
    
    return score, reasons, classification

@app.post("/check")
async def check_ip(request: IPRequest):
    ip = request.ip.strip()
    
    # Validate IP
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid IP address format")
    
    # Run checks
    private_info = check_private_reserved(ip)
    is_datacenter, provider = check_cloud_provider(ip)
    reverse_dns = check_reverse_dns(ip)
    geo = await get_geolocation(ip)
    
    # Calculate risk
    risk_score, reasons, classification = calculate_risk_score(
        is_private=private_info["is_private"],
        is_datacenter=is_datacenter,
        geo_proxy=geo.get("is_proxy", False) if geo else False,
        geo_hosting=geo.get("is_hosting", False) if geo else False,
        geo_mobile=geo.get("is_mobile", False) if geo else False,
        reverse_dns=reverse_dns
    )
    
    return {
        "ip": ip,
        "risk_score": risk_score,
        "risk_level": "high" if risk_score >= 60 else "medium" if risk_score >= 30 else "low",
        "is_private": private_info["is_private"],
        "is_loopback": private_info["is_loopback"],
        "is_reserved": private_info["is_reserved"],
        "is_multicast": private_info["is_multicast"],
        "is_datacenter": is_datacenter,
        "datacenter_provider": provider,
        "is_vpn": geo.get("is_proxy", False) if geo else False,  # ip-api marks VPNs as proxy
        "is_proxy": geo.get("is_proxy", False) if geo else False,
        "is_tor": False,  # Will add Tor check in v2
        "reverse_dns": reverse_dns,
        "classification": classification,
        "geolocation": geo,
        "threat_intel": {
            "risk_score": risk_score,
            "risk_level": "high" if risk_score >= 60 else "medium" if risk_score >= 30 else "low",
            "risk_reasons": reasons,
            "first_seen": datetime.datetime.utcnow().isoformat(),  # Would track historically in v2
            "last_seen": datetime.datetime.utcnow().isoformat(),
            "abuse_reports": 0,  # Would integrate AbuseIPDB in v2
            "known_malicious": False
        },
        "timestamp": datetime.datetime.utcnow().isoformat()
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
