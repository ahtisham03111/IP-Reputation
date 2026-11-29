import ipaddress, re, time, io
from datetime import datetime, timezone
import requests
from openpyxl import Workbook
from openpyxl.styles import Font, PatternFill, Alignment
from openpyxl.utils import get_column_letter

COLUMNS = ['S.NO','IP Address','VT Score','Abuse Score','Country','ISP','Domain','Verdict','Date/Time']

def parse_ips(text):
    valid, rejected = [], []
    for token in re.split(r'[\s,;]+', text.strip()):
        if not token: continue
        try:
            ip = ipaddress.ip_address(token)
            if not ip.is_global or ip.is_multicast or '%' in token: raise ValueError()
            if str(ip) not in valid: valid.append(str(ip))
        except ValueError: rejected.append(token)
    return valid, rejected

def verdict(m, s, a, total):
    if (m is not None and m >= 5) or (a is not None and a >= 75) or (m is not None and a is not None and m >= 3 and a >= 50): return 'Malicious'
    if m is None or s is None or a is None or not total: return 'Unknown'
    return 'Clean' if m == s == a == 0 else 'Suspicious'

def fetch(session, url, headers, params=None):
    try:
        r = session.get(url, headers=headers, params=params, timeout=25, allow_redirects=False)
        if r.status_code != 200: return None, f'HTTP {r.status_code}'
        return r.json(), ''
    except (requests.RequestException, ValueError): return None, 'Network or response error'

def lookup(session, ip, n, vt_key, abuse_key):
    v, ve = fetch(session, f'https://www.virustotal.com/api/v3/ip_addresses/{ip}', {'x-apikey':vt_key})
    b, be = fetch(session, 'https://api.abuseipdb.com/api/v2/check', {'Key':abuse_key,'Accept':'application/json'}, {'ipAddress':ip,'maxAgeInDays':90})
    v = (v or {}).get('data',{}).get('attributes',{})
    b = (b or {}).get('data',{})
    stats = v.get('last_analysis_stats') or {}
    m, s = stats.get('malicious'), stats.get('suspicious')
    total = sum(x for x in stats.values() if isinstance(x,int))
    a = b.get('abuseConfidenceScore')
    if not isinstance(a,int) or not 0 <= a <= 100: a = None
    stamp = v.get('last_analysis_date')
    date = datetime.fromtimestamp(stamp, timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC') if stamp else ''
    row = dict(zip(COLUMNS,[n,ip,f'{m}/{total}' if m is not None and total else 'N/A',a,v.get('country',''),v.get('as_owner',''),b.get('domain',''),verdict(m,s,a,total),date]))
    return row, [f'{ip}: {source} {error}' for source,error in [('VT',ve),('AbuseIPDB',be)] if error]

def excel(rows, errors):
    wb = Workbook(); ws = wb.active; ws.title = 'IP Reputation'
    ws.append(COLUMNS)
    colors = {'Malicious':'FCE0E0','Clean':'DDF3E4','Suspicious':'FFF0C2','Unknown':'E8EDF2'}
    for row in rows:
        ws.append([row.get(k) for k in COLUMNS])
        for cell in ws[ws.max_row]:
            if isinstance(cell.value,str): cell.data_type = 's'
        ws.cell(ws.max_row,8).fill = PatternFill('solid',fgColor=colors[row['Verdict']])
        ws.cell(ws.max_row,8).font = Font(bold=True)
    for cell in ws[1]:
        cell.fill = PatternFill('solid',fgColor='18334B'); cell.font = Font(color='FFFFFF',bold=True)
    for i,w in enumerate([9,42,15,16,12,38,35,18,29],1): ws.column_dimensions[get_column_letter(i)].width=w
    ws.freeze_panes='C2'; ws.auto_filter.ref=ws.dimensions
    notes=wb.create_sheet('Lookup notes'); notes.append(['Notes']); notes.append(['VT score = malicious / total analysis results. Abuse score = 0–100, 90-day window. Clean is not proof of safety. ISP = VT AS owner. Date = VT last analysis UTC.'])
    for e in errors:
        notes.append([e]); notes.cell(notes.max_row,1).data_type='s'
    notes.column_dimensions['A'].width=110
    notes['A2'].alignment=Alignment(wrap_text=True); notes.row_dimensions[2].height=45
    out=io.BytesIO(); wb.save(out); return out.getvalue()
