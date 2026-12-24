"""Match CISA's Known Exploited Vulnerabilities against an asset inventory."""
import argparse
import csv
import json
import re
import sys
import urllib.request
from datetime import date, timedelta
from pathlib import Path

KEV_URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
)
EPSS_URL = "https://api.first.org/data/v1/epss?limit=100&cve="
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")


def fetch_json(url):
    request = urllib.request.Request(url, headers={"User-Agent": "vuln-watch"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def fetch_kev():
    errors = []
    for url in KEV_URLS:
        try:
            entries = fetch_json(url)["vulnerabilities"]
            if entries:
                return entries
            errors.append(f"{url}: empty catalog")
        except (OSError, ValueError, KeyError) as error:
            errors.append(f"{url}: {error}")
    raise RuntimeError("Could not download the KEV catalog. " + "; ".join(errors))


def fetch_epss(cves):
    """Return {cve: probability}. CVEs without a score are left out."""
    scores = {}
    for start in range(0, len(cves), 50):
        for row in fetch_json(EPSS_URL + ",".join(cves[start:start + 50]))["data"]:
            scores[row["cve"]] = float(row["epss"])
    return scores


def load_inventory(path):
    with open(path, newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def matches(asset, entry):
    """Same vendor, and the inventory product appears as whole words in the KEV product."""
    if asset["vendor"].strip().lower() != entry["vendorProject"].strip().lower():
        return False
    pattern = r"\b" + re.escape(asset["product"].strip()) + r"\b"
    return re.search(pattern, entry["product"], re.IGNORECASE) is not None


def priority(internet_facing, ransomware, epss):
    """P1: exposed AND likely to be used. P2: one of the two. P3: neither."""
    likely = ransomware or (epss is not None and epss >= 0.5)
    if internet_facing and likely:
        return "P1"
    return "P2" if internet_facing or likely else "P3"


def find_hits(inventory, kev, since):
    hits = []
    for entry in kev:
        if date.fromisoformat(entry["dateAdded"]) < since or not CVE_ID.match(entry["cveID"]):
            continue
        for asset in inventory:
            if matches(asset, entry):
                hits.append({
                    "asset": asset["asset"],
                    "internet_facing": asset["internet_facing"].strip().lower() == "yes",
                    "cve": entry["cveID"],
                    "name": entry["vulnerabilityName"],
                    "added": entry["dateAdded"],
                    "due": entry["dueDate"],
                    "ransomware": entry["knownRansomwareCampaignUse"].lower() == "known",
                })
    return hits


def score(hits, epss):
    for hit in hits:
        hit["epss"] = epss.get(hit["cve"])
        hit["priority"] = priority(hit["internet_facing"], hit["ransomware"], hit["epss"])
    hits.sort(key=lambda h: (h["priority"], -(h["epss"] or 0), h["cve"]))
    return hits


def cell(text):
    """Feed text is untrusted: stop it from breaking the table or adding markup."""
    text = str(text).replace("\\", "\\\\").replace("&", "&amp;").replace("<", "&lt;")
    return re.sub(r"([|\[\]`*_])", r"\\\1", " ".join(text.split()))


def render(hits, today, days, epss_ok=True):
    counts = {p: sum(h["priority"] == p for h in hits) for p in ("P1", "P2", "P3")}
    lines = [
        "# Vulnerability watch report", "",
        f"Date: {today}. Covers vulnerabilities CISA added in the last {days} days.", "",
        f"**{len(hits)} matches:** {counts['P1']} P1, {counts['P2']} P2, {counts['P3']} P3", "",
    ]
    if not epss_ok:
        lines += ["> EPSS scores were unavailable, so some priorities may be too low.", ""]
    if not hits:
        return "\n".join(lines + ["Nothing in the inventory matched.", ""])
    lines += ["| Priority | Asset | CVE | Vulnerability | EPSS | Ransomware | CISA due date |",
              "|---|---|---|---|---|---|---|"]
    for h in hits:
        epss = "n/a" if h["epss"] is None else f"{h['epss']:.1%}"
        lines.append(
            f"| {h['priority']} | {cell(h['asset'])} "
            f"| [{h['cve']}](https://nvd.nist.gov/vuln/detail/{h['cve']}) | {cell(h['name'])} "
            f"| {epss} | {'Yes' if h['ransomware'] else 'Not known'} | {cell(h['due'])} |")
    return "\n".join(lines + [""])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", default="inventory.csv")
    parser.add_argument("--output", default="reports/latest.md")
    parser.add_argument("--days", type=int, default=90)
    args = parser.parse_args()

    today = date.today()
    hits = find_hits(load_inventory(args.inventory), fetch_kev(), today - timedelta(days=args.days))
    epss, epss_ok = {}, True
    try:
        epss = fetch_epss(sorted({h["cve"] for h in hits}))
    except (OSError, ValueError, KeyError) as error:
        epss_ok = False
        print(f"warning: EPSS lookup failed: {error}", file=sys.stderr)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(render(score(hits, epss), today, args.days, epss_ok), encoding="utf-8", newline="\n")
    print(f"{len(hits)} matches written to {output}")


if __name__ == "__main__":
    main()
