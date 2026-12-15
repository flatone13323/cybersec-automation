import os
import argparse
from pathlib import Path
import ipaddress
from urllib.parse import urlparse
import requests
import base64
import json

def load_api_keys() -> dict[str, str]:
    """Load API keys from env variables / .env file and validate their presence """
    from dotenv import load_dotenv

    load_dotenv()

    keys = {
        "abuseipdb": os.getenv("ABUSEIPDB_API_KEY", "").strip(),
        "virustotal": os.getenv("VIRUSTOTAL_API_KEY", "").strip(),
    }
    missing_or_default =[
        name
        for name, value in keys.items()
        if not value or value.startswith("your_")
    ]

    if missing_or_default:
        missing_str = ", ".join(missing_or_default)
        raise EnvironmentError(
            f"Missing or invalid API keys in .env for: {missing_str}."
            "Check .env.example and amend .env file accordingly."
        )
    return keys

def parse_arguments() -> argparse.Namespace:
    """Parse command-line arguments for IOC checker script."""
    parser = argparse.ArgumentParser(
        prog="ioc_checker.py",
        description="Checks IP addresses reputation and URLs in AbuseIPDB and VirusTotal.",
    )

    target_group = parser.add_mutually_exclusive_group(required=True)
    target_group.add_argument(
        "-i",
        "--ioc",
        dest="ioc",
        type=str,
        help="Single IOC (IP address or URL), i.e. 8.8.8.8",
    )
    target_group.add_argument(
        "-f",
        "--file",
        dest="file",
        type=Path,
        help="File path containing IOCs list (one IOC per line)",
    )

    parser.add_argument(
        "-o",
        "--output",
        dest="output",
        type=Path,
        default=None,
        help="Optional path to save the output report (i.e. reports/result.json)",
    )

    return parser.parse_args()

def load_iocs_from_file(file_path: Path) -> list[str]:
    """Loads IOC list from a file, ignoring whitespace and comments."""
    if not file_path.is_file():
        raise FileNotFoundError(f"IOC list file not found: {file_path}")
    
    iocs: list[str] =[]
    with file_path.open(mode="r", encoding="utf-8") as handle:
        for raw_line in handle:
            line =raw_line.strip()
            if not line or line.startswith("#"):
                continue
            iocs.append(line)
    return iocs

def detect_ioc_type(ioc: str) -> str:
    """Detect, whether an IOC is an IP address ('ip'), URL ('url' or 'unknown'."""
    cleaned = ioc.strip()

    try:
        ipaddress.ip_address(cleaned)
        return "ip"
    except ValueError:
        pass

    parsed =urlparse(cleaned)
    if parsed.scheme in{"http", "https"} and parsed.netloc:
        return "url"

    return "unknown"

def check_abuseipdb(ip: str, api_key: str) -> dict:
    """Queries AbuseIPDB API v2 for an IP address and returns key reputation fields."""
    url = "https://api.abuseipdb.com/api/v2/check"
    headers ={
        "Key": api_key,
        "Accept": "application/json",
    }
    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90,
    }
    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
        response.raise_for_status()
        payload = response.json()
        data = payload.get("data",{})
    except requests.Timeout:
        return {"error": "Request timed out"}
    except requests.HTTPError as exc:
        status_code = exc.response.status_code if exc.response is not None else "Unknown"
        return {"error": f"HTTP error({status_code})"}
    except requests.RequestException as exc:
        return {"error": f"Network error: {exc}"}

    return {
        "ip": ip,
        "abuse_confidence_score": data.get("abuseConfidenceScore"),
        "country_code": data.get("countryCode"),
        "isp": data.get("isp"),
        "total_reports": data.get("totalReports"),
    }

def _encode_vt_url_id(url: str) -> str:
    """Encodes a URL into VirusTotal v3 URL identifier format."""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")

def check_virustotal_ip(ip: str, api_key: str) -> dict:
    """Queries VirusTotal API v3 for and IP address."""
    endpoint = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": api_key, "Accept": "application/json"}
    
    try:
        response = requests.get(endpoint, headers=headers, timeout=10)
        response.raise_for_status()

        attributes = response.json().get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
    except requests.Timeout:
        return {"error": "Request timed out"}
    except requests.HTTPError as exc:
        status_code = exc.response.status_code if exc.response is not None else "unknown"
        return {"error": f"HTTP error ({status_code})"}
    except requests.RequestException as exc:
        return {"error": f"Network error: {exc}"}

    return {"ip": ip,
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
        "country": attributes.get("country"),
        "as_owner": attributes.get("as_owner"),
    }

def check_virustotal_url(url:str, api_key: str) -> dict:
    """Queries VirusTotal API v3 for URL."""
    url_id = _encode_vt_url_id(url)
    endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    headers = {"x-apikey": api_key, "Accept": "application/json"}

    try:
        response = requests.get(endpoint, headers=headers, timeout=10)
        response.raise_for_status()

        attributes = response.json().get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})
    except requests.Timeout:
        return {"error": "Request timed out"}
    except requests.HTTPError as exc:
        status_code = exc.response.status_code if exc.response is not None else "unknown"
        return {"error": f"HTTP error ({status_code})"}
    except requests.RequestException as exc:
        return {"error": f"Network error: {exc}"}

    return {
        "url": url,
        "malicious": stats.get("malicious", 0),
        "suspicious": stats.get("suspicious", 0),
        "harmless": stats.get("harmless", 0),
    }  

def print_results_table(results:list[dict]) -> None:
    """Prints IOC reputation results as a clean ASCII table in the terminal."""
    if not results:
        print("No results to display.")
        return

    headers = ["IOC", "Type", "Source", "Score/Status", "Country", "ISP", "Reports"]
    rows: list[list[str]] = [
        [
            str(item.get("ioc", "")),
            str(item.get("type", "")),
            str(item.get("source", "")),
            str(item.get("score_or_status", "")),
            str(item.get("country", "-")),
            str(item.get("isp", "-")),
            str(item.get("reports", "-")),
        ]
        for item in results
    ]

    col_widths =[
        max(len(headers[i]), *(len(r[i]) for r in rows))
        for i in range(len(headers))
    ]

    def fmt_row(values: list[str]) -> str:
        return "| " + "-+-".join(values[i].center(col_widths[i]) for i in range(len(headers))) + " |"

    separator = "+" + "+".join("-" * (w + 2) for w in col_widths) + "+"

    print("\n" + separator)
    print(fmt_row(headers))
    print(separator)
    for r in rows:
        print(fmt_row(r))
    print(separator)

def save_results(results: list[dict], output_path: Path) -> None:
    """Saves IOC scan results to a file (.json or plain-text report)."""
    output_path.parent.mkdir(parents=True, exist_ok=True)

    if output_path.suffix.lower() == ".json":
        content = json.dumps(results, indent=2, ensure_ascii=False)
    else:
        lines = [
            f"{row.get('ioc')} | {row.get('type')} | {row.get('source')} |"
            f"{row.get('score_or_status')} | {row.get('country')} |"
            f"{row.get('isp')} | {row.get('reports')}"
            for row in results
        ]
        content = "\n".join(lines) + ("\n" if lines else "")

    output_path.write_text(content, encoding="utf-8")

if __name__ == "__main__":
    args = parse_arguments()
    print("[1/4] Parsed arguments:", args)

    loaded_keys = load_api_keys()
    print("[2/4] API keys loaded successfully for:", ", ".join(loaded_keys.keys()))

    if args.file:
        iocs = load_iocs_from_file(args.file)
        print(f"[3/4] Loaded {len(iocs)} IOC(s) from file '{args.file}': {iocs}")
    else:
        iocs = [args.ioc.strip()]
        print(f"[3/4] Single IOC provided {iocs}")

    results: list[dict] = []

    for item in iocs:
        ioc_type =detect_ioc_type(item)
        print(f"{item} -> type: {ioc_type}")

        if ioc_type == "ip":
            abuse_data = check_abuseipdb(item, loaded_keys["abuseipdb"])
            vt_data_ip = check_virustotal_ip(item, loaded_keys["virustotal"])
            if "error" in abuse_data:
                results.append({
                    "ioc": item,
                    "type": ioc_type,
                    "source": "AbuseIPDB",
                    "score_or_status": abuse_data["error"],
                    "country": abuse_data.get("country_code"),
                    "isp": abuse_data.get("isp"),
                    "reports": abuse_data.get("total_reports"),
                })
            else:
                results.append({
                    "ioc": item,
                    "type": ioc_type,
                    "source": "AbuseIPDB",
                    "score_or_status": f"{abuse_data.get('abuse_confidence_score')}%",
                    "country": abuse_data.get("country_code"),
                    "isp": abuse_data.get("isp"),
                    "reports": abuse_data.get("total_reports"),
                })

            if "error" in vt_data_ip:
                results.append({
                    "ioc": item,
                    "type": ioc_type,
                    "source": "VirusTotal",
                    "score_or_status": vt_data_ip["error"],
                    "country": "-",
                    "isp": "-",
                    "reports": "-",
                })
            else:
                results.append({
                    "ioc": item,
                    "type": ioc_type,
                    "source": "VirusTotal",
                    "score_or_status": f"mal:{vt_data_ip.get('malicious')} / susp:{vt_data_ip.get('suspicious')}",
                    "country": vt_data_ip.get("country"),
                    "isp": vt_data_ip.get("as_owner"),
                    "reports": "-",
                    })

        elif ioc_type == "url":
            vt_data_url = check_virustotal_url(item, loaded_keys["virustotal"])
            if "error" in vt_data_url:
                results.append({
                    "ioc": item,
                    "type": ioc_type,
                    "source": "VirusTotal",
                    "score_or_status": vt_data_url["error"],
                    "country": "-",
                    "isp": "-",
                    "reports": "-",
                    })

            else:
                results.append({
                    "ioc": item,
                    "type": ioc_type,
                    "source": "VirusTotal",
                    "score_or_status": f"mal:{vt_data_url.get('malicious')} / susp:{vt_data_url.get('suspicious')}",
                    "country": "-",
                    "isp": "-",
                    "reports": "-",
                })

        else:
            results.append({
                "ioc": item,
                "type": ioc_type,
                "source": "N/A",
                "score_or_status": "Unsupported  IOC",
                "country": "-",
                "isp": "-",
                "reports": "-",
            })

    print("[4/4] Final summary table:")
    print_results_table(results)

    if args.output:
            output_path = Path(args.output)
            save_results(results, output_path)
            print(f"[Saved] Results written to: {output_path}")

    
    
    

