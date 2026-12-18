import argparse
import json
import sys
import time
import urllib.error
import urllib.request

SAMPLES = [
    {
        "title": "Campus Analytics Intern - Interview Invite",
        "sender_email": "university-hiring@example-edu.org",
        "offer_text": (
            "Hello, following your coding round, we invite you to a technical interview "
            "for the Data Analytics Internship. No fees are ever requested during hiring."
        ),
    },
    {
        "title": "Remote QA Trainee - Recruiter Inquiry",
        "sender_email": "talent.team@gmail.com",
        "offer_text": (
            "We saw your resume on a job board and would like to share details about a "
            "part-time QA trainee role. Please reply with your portfolio link."
        ),
    },
    {
        "title": "Global AI Fellow - Instant Offer",
        "sender_email": "careers-google-cloud@gmail.com",
        "offer_text": (
            "Direct selection with no interview! Stipend of 1,50,000/month. "
            "Pay security deposit of Rs 2500 within 24 hours for limited seats. "
            "Submit bank account details and OTP at https://tinyurl.com/demo-offer"
        ),
    },
]


def post_scan(base_url: str, sample: dict) -> dict:
    url = base_url.rstrip("/") + "/api/scan"
    data = json.dumps(sample).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main():
    parser = argparse.ArgumentParser(description="OfferGuard live demo simulator")
    parser.add_argument("--url", default="http://127.0.0.1:8080", help="Target OfferGuard base URL")
    parser.add_argument("--delay", type=float, default=1.0, help="Delay between scans in seconds")
    args = parser.parse_args()

    print(f"Feeding {len(SAMPLES)} synthetic offers to {args.url} ...")
    for idx, sample in enumerate(SAMPLES, start=1):
        try:
            result = post_scan(args.url, sample)
            print(f"[{idx}/{len(SAMPLES)}] #{result['id']} {result['title']} -> {result['severity']} ({result['risk_score']}/100)")
        except urllib.error.URLError as exc:
            print(f"ERROR: Could not reach {args.url}: {exc}", file=sys.stderr)
            sys.exit(1)
        if idx < len(SAMPLES):
            time.sleep(args.delay)


if __name__ == "__main__":
    main()
