# SOC IP Intelligence

## Local setup (Python 3.11 recommended)
`python -m pip install -r requirements.txt`
Copy `.streamlit/secrets.example.toml` to `.streamlit/secrets.toml` and enter your keys locally. Never commit the real secrets file.
`python -m streamlit run app.py`

## Hosted setup
Create a private GitHub repository and upload the project files (not actual secrets). At https://share.streamlit.io create an app from the repository, select app.py, and paste the two TOML secrets in Advanced settings. Set app sharing to private and invite authorized viewers before using real indicators. Hosting availability and privacy limits depend on your plan. Use an approved internal server for sensitive SOC work.

## Notes
VT score is malicious/total results, ISP is AS owner, date is latest analysis UTC. Abuse score uses 90 days. Domain is from AbuseIPDB. Clean is not a guarantee of safety. Rate limiting is per running app process; separate instances or other API clients can consume quota. The app stops on HTTP 429. Reports remain in session memory and are not intentionally persisted by the app. Hosting providers may retain operational logs. Verify API licensing for professional use.

Excel input: upload an XLSX with an IP Address header on the first worksheet. Manual input may be left blank. Download Excel report (all IPs) exports all rows regardless of filters.
