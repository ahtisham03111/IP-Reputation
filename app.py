import os, time, threading
from datetime import datetime, timezone
import requests
import pandas as pd
import streamlit as st
from engine import parse_ips, lookup, excel, COLUMNS

st.set_page_config(page_title='SOC IP Intelligence',page_icon='🛡️',layout='wide')
st.title('SOC IP Intelligence')
st.caption('Bulk IP reputation • VirusTotal + AbuseIPDB • Excel reporting')

def secret(name):
    try: return st.secrets.get(name,os.getenv(name,''))
    except Exception: return os.getenv(name,'')

@st.cache_resource
def gate(): return threading.Lock()

vt, abuse = str(secret('VT_API_KEY') or '').strip(), str(secret('ABUSEIPDB_API_KEY') or '').strip()
if not vt or not abuse:
    st.error('Configure VT_API_KEY and ABUSEIPDB_API_KEY in server secrets before running.'); st.stop()
st.info('Use only authorized public IP indicators. Lookups transmit IPs to both providers. Keep the hosted app private.')
text=st.text_area('IP addresses',height=180,placeholder='One IP per line, or separated by commas or spaces')
upload=st.file_uploader('Upload bulk IP list (Excel XLSX, CSV or TXT)',type=['txt','csv','xlsx'])
st.caption('Excel: first worksheet, with a header IP Address, IP, IP Addresses or IP_Address. Manual input is optional.')
with st.sidebar:
    st.header('Lookup settings')
    interval=st.number_input('Seconds between IP lookups',min_value=16,max_value=120,value=16,help='Conservative pacing for VT public API; daily quotas still apply.')
    st.caption('Maximum 100 unique public IPs per batch. AbuseIPDB window: 90 days.')
    st.caption('Malicious: VT ≥5, Abuse ≥75, or VT ≥3 and Abuse ≥50. Clean: both scores zero and no VT suspicious detections. Otherwise Suspicious or Unknown.')
if st.button('Check IP reputation',type='primary'):
    st.session_state.pop('report',None)
    try:
        if upload:
            if upload.size > 2_000_000: raise ValueError('File exceeds 2 MB')
            if upload.name.lower().endswith('.txt'): text+='\n'+upload.getvalue().decode('utf-8-sig')
            else:
                df=pd.read_csv(upload,dtype=str) if upload.name.lower().endswith('.csv') else pd.read_excel(upload,dtype=str)
                col=next((c for c in df.columns if str(c).strip().lower() in ['ip','ip address','ip addresses','ip_address']),None)
                if col is None: raise ValueError('CSV/XLSX requires an IP Address column')
                text+='\n'+'\n'.join(df[col].dropna().astype(str))
        ips,rejected=parse_ips(text)
        if not ips or len(ips)>100: raise ValueError('Enter 1–100 unique public IP addresses.')
    except Exception as e:
        st.error(str(e)); st.stop()
    lock=gate()
    if not lock.acquire(blocking=False): st.warning('Another batch is running. Try again later.'); st.stop()
    try:
        rows=[]; errors=[f'Skipped: {x}' for x in rejected]; bar=st.progress(0)
        with requests.Session() as session:
            for i,ip in enumerate(ips,1):
                if i>1: time.sleep(interval)
                row,issues=lookup(session,ip,i,vt,abuse); rows.append(row); errors.extend(issues)
                bar.progress(i/len(ips),text=f'Processed {i}/{len(ips)}')
                if any('HTTP 429' in x for x in issues):
                    errors.append('Batch stopped on provider rate limit; remaining IPs not queried.')
                    for j,remaining in enumerate(ips[i:],i+1):
                        rows.append(dict(zip(COLUMNS,[j,remaining,'N/A',None,'','','','Unknown',''])))
                    break
        st.session_state.report=(rows,errors,excel(rows,errors))
    finally: lock.release()
if 'report' in st.session_state:
    rows,errors,report=st.session_state.report
    df=pd.DataFrame(rows,columns=COLUMNS)
    metrics=st.columns(5)
    for c,label in zip(metrics,['Total','Malicious','Clean','Suspicious','Unknown']): c.metric(label,len(df) if label=='Total' else int((df.Verdict==label).sum()))
    selected=st.multiselect('Filter verdicts', ['Malicious','Clean','Suspicious','Unknown'],default=['Malicious','Clean','Suspicious','Unknown'])
    st.dataframe(df[df.Verdict.isin(selected)],hide_index=True,use_container_width=True)
    st.download_button('Download Excel report (all IPs)',report,file_name='IP_Reputation_'+datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')+'.xlsx',mime='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet')
    if errors:
        with st.expander('Lookup notes / errors'): st.text('\n'.join(errors))
