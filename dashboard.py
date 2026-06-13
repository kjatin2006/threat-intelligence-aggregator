VT_API_KEY = "PASTE_YOUR_API_KEY_HERE"
from modules.database import init_db, save_ioc, get_all_iocs
import pydeck as pdk
import requests
import ipaddress
import streamlit as st
import pandas as pd
import requests
import re

def get_ip_location(ip):
    try:
        r = requests.get(
            f"http://ip-api.com/json/{ip}",
            timeout=5
        )
        data = r.json()

        if data["status"] == "success":
            return {
                "ip": ip,
                "lat": data["lat"],
                "lon": data["lon"],
                "country": data["country"]
            }
    except:
        pass

    return None

def detect_ioc_type(ioc):
    if re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", ioc):
        return "IP"

    elif ioc.startswith("http://") or ioc.startswith("https://"):
        return "URL"

    elif "@" in ioc:
        return "Email"

    elif re.match(r"^[a-fA-F0-9]{32,64}$", ioc):
        return "Hash"

    elif "." in ioc:
        return "Domain"

    return "Unknown"
from collections import defaultdict, Counter

from modules.loader import load_file
from modules.parser import extract_iocs

def check_virustotal(ioc):
    url = f"https://www.virustotal.com/api/v3/search?query={ioc}"

    headers = {
        "x-apikey": VT_API_KEY
    }

    try:
        response = requests.get(url, headers=headers, timeout=10)

        if response.status_code == 200:
            data = response.json()
            return data
        else:
            return None
    except:
        return None

# -----------------------------------
# PAGE
# -----------------------------------
st.set_page_config(
    page_title="Threat Intelligence Aggregator",
    page_icon="🛡️",
    layout="wide"
)
def confidence_score(severity, source_count, ioc_type, count):
    score = 20

    # Severity weight
    if severity == "High":
        score += 35
    elif severity == "Medium":
        score += 20
    else:
        score += 5

    # Sources weight
    score += source_count * 10

    # Count weight
    score += count * 5

    # IOC type trust
    if ioc_type in ["Hash", "IP"]:
        score += 10
    elif ioc_type in ["Domain", "URL"]:
        score += 5

    return min(score, 100)
def priority_label(score):
    if score >= 90:
        return "🔴 Critical"
    elif score >= 70:
        return "🟠 High"
    elif score >= 50:
        return "🟡 Medium"
    else:
        return "🟢 Low"

# -----------------------------------
# UPLOAD
# -----------------------------------
uploaded_file = st.file_uploader(
    "Upload Threat Feed",
    type=["txt", "csv"]
)

use_live_feed = st.checkbox("Enable Live Threat Feeds")

# -----------------------------------
# SOURCES
# -----------------------------------
local_files = [
    "feeds/sample_feed1.txt",
    "feeds/sample_feed2.txt"
]

live_feeds = {
    "URLHaus": "https://urlhaus.abuse.ch/downloads/text/",
    "EmergingThreats": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt"
}
# -----------------------------------
# IOC TRACKING
# -----------------------------------
ioc_sources = defaultdict(set)
all_iocs = []

def add_results(results, source_name):
    global all_iocs

    for category in results:
        for item in results[category]:
            all_iocs.append(item)
            ioc_sources[item].add(source_name)

# -----------------------------------
# LOAD LOCAL
# -----------------------------------
#for file in local_files:
 #   data = load_file(file)

 #   if data:
  #      results = extract_iocs(data)
   #     add_results(results, file)

# -----------------------------------
# LOAD UPLOAD
# -----------------------------------
if uploaded_file is not None:
    try:
        data = uploaded_file.read().decode("utf-8")
        results = extract_iocs(data)
        add_results(results, "Uploaded File")
        st.success("Uploaded feed loaded.")
    except:
        st.error("Upload failed.")

# -----------------------------------
# LOAD LIVE
# -----------------------------------
if use_live_feed:
    loaded = 0

    for name, url in live_feeds.items():
        try:
            r = requests.get(url, timeout=10)

            if r.status_code == 200:
                results = extract_iocs(r.text)
                add_results(results, name)
                loaded += 1
        except:
            pass

    st.success(f"Loaded {loaded} live feed(s).")

# -----------------------------------
# CORRELATION
# -----------------------------------
counter = Counter(all_iocs)

rows = []

for ioc, count in counter.items():

    # Severity logic
    if count >= 3:
        severity = "High"
    elif count == 2:
        severity = "Medium"
    else:
        severity = "Low"

    # Detect IOC type
    ioc_type = detect_ioc_type(ioc)

    # Confidence score
    score = confidence_score(
        severity,
        len(ioc_sources[ioc]),
        ioc_type,
        count
    )

    # Add row to dataframe list
    rows.append({
        "indicator": ioc,
        "type": ioc_type,
        "count": count,
        "severity": severity,
        "sources": ", ".join(sorted(ioc_sources[ioc])),
        "source_count": len(ioc_sources[ioc]),
        "confidence": score,
        "priority": priority_label(score)
    })
# Create dataframe
main_df = pd.DataFrame(rows)

# If no IOCs exist, create empty dataframe with required columns
if main_df.empty:
    main_df = pd.DataFrame(
        columns=[
            "indicator",
            "type",
            "count",
            "severity",
            "sources",
            "source_count",
            "confidence",
            "priority"
        ]
    )

# Working copy for filters
df = main_df.copy()

# Sort only if dataframe contains data
if not df.empty:
    df = df.sort_values(
        by=["confidence", "source_count", "count"],
        ascending=[False, False, False]
    ).reset_index(drop=True)

# Save into database only if data exists
if not df.empty:
    for _, row in df.iterrows():
        save_ioc(
            row["indicator"],
            row["severity"],
            row["sources"]
        )

# METRICS

if df.empty:
    total_iocs = 0
    unique_iocs = 0
    medium_risk = 0
    high_risk = 0
else:
    total_iocs = len(all_iocs)
    unique_iocs = len(main_df)
    medium_risk = len(main_df[main_df["severity"] == "Medium"])
    high_risk = len(main_df[main_df["severity"] == "High"])

c1, c2, c3, c4 = st.columns(4)

c1.metric("Total IOCs", total_iocs)
c2.metric("Unique IOCs", unique_iocs)
c3.metric("Medium Risk", medium_risk)
c4.metric("High Risk", high_risk)

st.divider()
# -----------------------------------
# METRICS
# -----------------------------------
if not all_iocs:
    total_iocs = 0
    unique_iocs = 0
    medium_risk = 0
    high_risk = 0
else:
    total_iocs = len(all_iocs)
    unique_iocs = len(main_df)
    medium_risk = len(main_df[main_df["severity"] == "Medium"])
    high_risk = len(main_df[main_df["severity"] == "High"])

c1, c2, c3, c4 = st.columns(4)

c1.metric("Total IOCs", total_iocs)
c2.metric("Unique IOCs", unique_iocs)
c3.metric("Medium Risk", medium_risk)
c4.metric("High Risk", high_risk)
# -----------------------------------
# SEARCH
# -----------------------------------
# SEARCH + FILTERS

st.sidebar.header("🔎 Filters")

type_filter = st.sidebar.selectbox(
    "IOC Type",
    ["All"] + sorted(df["type"].unique().tolist())
)

severity_filter = st.sidebar.selectbox(
    "Severity",
    ["All"] + sorted(df["severity"].unique().tolist())
)

priority_filter = st.sidebar.selectbox(
    "Priority",
    ["All"] + sorted(df["priority"].unique().tolist())
)

search = st.text_input("Search IOC")

if type_filter != "All":
    df = df[df["type"] == type_filter]

if severity_filter != "All":
    df = df[df["severity"] == severity_filter]

if priority_filter != "All":
    df = df[df["priority"] == priority_filter]

if search:
    df = df[
        df["indicator"].str.contains(
            search,
            case=False,
            na=False
        )
    ]
# =========================
# 📋 TABLE
# =========================

st.subheader("Threat Indicators with Sources")

# 🔥 Priority color function
def highlight_priority(row):
    if row["priority"] == "🔴 Critical":
        return ["background-color: #ff4d4d"] * len(row)
    elif row["priority"] == "🟠 High":
        return ["background-color: #ffa64d"] * len(row)
    elif row["priority"] == "🟡 Medium":
        return ["background-color: #ffff99"] * len(row)
    else:
        return ["background-color: #ccffcc"] * len(row)

# Apply styling
styled_df = df.style.apply(highlight_priority, axis=1)

# Show table
st.subheader("🚀 Bulk Threat Analysis")

if st.button("Scan All IOCs"):
    progress = st.progress(0)
    results = {}

    iocs = df["indicator"].unique()
    total = len(iocs)

    with st.spinner("Scanning all IOCs..."):
        for idx, ioc in enumerate(iocs):
            result = check_virustotal(ioc)
            results[ioc] = result

            progress.progress((idx + 1) / total)
            time.sleep(0.2)

    st.session_state["bulk_results"] = results
    st.success("Bulk scan completed ✅")

def highlight_vt_risk(row):
    if row["Malicious"] > 5:
        return ["background-color: #ff4d4d"] * len(row)   # 🔴 High Risk
    elif row["Malicious"] > 0:
        return ["background-color: #ffa64d"] * len(row)   # 🟠 Suspicious
    else:
        return ["background-color: #ccffcc"] * len(row)   # 🟢 Safe
# =========================
# 📊 BULK RESULTS DISPLAY
# =========================

if "bulk_results" in st.session_state:

    st.subheader("📊 Bulk Scan Results")

    rows = []

    for ioc, result in st.session_state["bulk_results"].items():
        try:
            if result and "data" in result:
                attr = result["data"][0]["attributes"]
                stats = attr["last_analysis_stats"]

                rows.append({
                    "IOC": ioc,
                    "Malicious": stats.get("malicious", 0),
                    "Suspicious": stats.get("suspicious", 0),
                    "Harmless": stats.get("harmless", 0),
                    "Undetected": stats.get("undetected", 0)
                })
        except:
            pass

    bulk_df = pd.DataFrame(rows)

    # 🔥 OPTIONAL FILTER
    danger_only = st.checkbox("⚠ Show only dangerous IOCs")

    if danger_only:
        bulk_df = bulk_df[bulk_df["Malicious"] > 0]

    # 🔥 STYLE FUNCTION
    def highlight_bulk(row):
        if row["Malicious"] > 5:
            return ["background-color: #ff4d4d"] * len(row)
        elif row["Malicious"] > 0:
            return ["background-color: #ffa64d"] * len(row)
        else:
            return ["background-color: #ccffcc"] * len(row)

    styled_bulk = bulk_df.style.apply(highlight_bulk, axis=1)

    # ✅ DISPLAY (THIS WAS YOUR ERROR LINE)
    st.dataframe(styled_bulk, use_container_width=True)

# =========================
# 📋 INTERACTIVE TABLE
# =========================

st.subheader("Threat Indicators with Actions")

for i, row in df.iterrows():
    col1, col2, col3, col4, col5 = st.columns([3, 1, 1, 1, 1])

    col1.write(row["indicator"])
    col2.write(row["severity"])
    col3.write(row["type"])
    col4.write(row["priority"])

    # 🔥 Scan button per row
    if col5.button("Scan", key=f"scan_{i}"):

        st.subheader(f"🔍 VirusTotal Analysis: {row['indicator']}")

        result = check_virustotal(row["indicator"])

        if result and "data" in result:
            try:
                attributes = result["data"][0]["attributes"]
                stats = attributes["last_analysis_stats"]

                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                harmless = stats.get("harmless", 0)
                undetected = stats.get("undetected", 0)

                c1, c2, c3, c4 = st.columns(4)

                c1.metric("🔴 Malicious", malicious)
                c2.metric("🟠 Suspicious", suspicious)
                c3.metric("🟢 Harmless", harmless)
                c4.metric("⚪ Undetected", undetected)

                # Risk label
                if malicious > 5:
                    st.error("🚨 High Risk IOC")
                elif malicious > 0:
                    st.warning("⚠️ Suspicious IOC")
                else:
                    st.success("✅ Likely Safe")

            except:
                st.error("Could not parse VT data")

        else:
            st.error("No VirusTotal data found")

    st.divider()
# =========================
# 📊 VISUAL ANALYTICS
# =========================

st.divider()
st.subheader("📊 Visual Analytics")

# Create 2 columns for charts
col1, col2 = st.columns(2)

# -------------------------
# Severity Distribution
# -------------------------
with col1:
    st.subheader("📊 Severity Distribution")
    
    if not df.empty:
        severity_counts = df["severity"].value_counts()
        st.bar_chart(severity_counts)
    else:
        st.info("No data available")

# -------------------------
# IOC Type Distribution
# -------------------------
with col2:
    st.subheader("📈 IOC Type Distribution")
    
    if not df.empty:
        type_counts = df["type"].value_counts()
        st.bar_chart(type_counts)
    else:
        st.info("No data available")

# =========================
# 🔥 TOP 10 DANGEROUS INDICATORS
# =========================

st.divider()
st.subheader("🔥 Top 10 Dangerous Indicators")

if not main_df.empty:

    score_map = {
        "High": 3,
        "Medium": 2,
        "Low": 1
    }

    leaderboard = main_df.copy()

    leaderboard["risk_score"] = (
        leaderboard["severity"].map(score_map)
        + leaderboard["source_count"]
    )

    leaderboard = leaderboard.sort_values(
        by="risk_score",
        ascending=False
    ).head(10)

    leaderboard_display = leaderboard[
        ["indicator", "severity", "source_count", "risk_score"]
    ]

    st.dataframe(leaderboard_display, width="stretch")

else:
    st.info("No indicators available")
# -----------------------------------
# CHART
# -----------------------------------
st.subheader("Risk Distribution")

st.bar_chart(df["severity"].value_counts())

# -----------------------------------
# DOWNLOAD
# -----------------------------------
csv = df.to_csv(index=False).encode("utf-8")

st.download_button(
    "Download CSV Report",
    csv,
    "ioc_report.csv",
    "text/csv"
)
st.subheader("🛡️ Export Blocklists by IOC Type")

def make_download(df_filter, filename, label):
    data = "\n".join(df_filter["indicator"].tolist())

    st.download_button(
        label=label,
        data=data,
        file_name=filename,
        mime="text/plain"
    )

ip_df = df[df["type"] == "IP"]
domain_df = df[df["type"] == "Domain"]
url_df = df[df["type"] == "URL"]
hash_df = df[df["type"] == "Hash"]
email_df = df[df["type"] == "Email"]

c1, c2, c3 = st.columns(3)
c4, c5 = st.columns(2)

with c1:
    make_download(ip_df, "ip_blocklist.txt", "Download IP Blocklist")

with c2:
    make_download(domain_df, "domain_blocklist.txt", "Download Domain Blocklist")

with c3:
    make_download(url_df, "url_blocklist.txt", "Download URL Blocklist")

with c4:
    make_download(hash_df, "hash_blocklist.txt", "Download Hash Blocklist")

with c5:
    make_download(email_df, "email_iocs.txt", "Download Email IOC List")
st.subheader("📚 IOC History Database")

history = get_all_iocs()

history_df = pd.DataFrame(
    history,
    columns=[
        "Indicator",
        "Severity",
        "Sources",
        "Date Added"
    ]
)
st.subheader("🌍 Malicious IP World Map")

ip_rows = df[df["type"] == "IP"]

locations = []

for ip in ip_rows["indicator"].head(10):
    loc = get_ip_location(ip)
    if loc:
        locations.append(loc)

if locations:
    map_df = pd.DataFrame(locations)

    st.map(
        map_df.rename(
            columns={"lat": "latitude", "lon": "longitude"}
        )
    )

    st.dataframe(map_df, width="stretch")
else:
    st.info("No IP locations available.")
st.subheader("📈 IOC Trend Analytics")

# Severity Count Chart
st.write("### Severity Breakdown")

severity_counts = history_df["Severity"].value_counts()

st.bar_chart(severity_counts)

# Indicators Added Over Time
st.write("### Indicators Added Over Time")

history_df["Date Only"] = pd.to_datetime(
    history_df["Date Added"]
).dt.date

daily_counts = history_df.groupby("Date Only").size()

st.line_chart(daily_counts)

# Top Sources
st.write("### Top IOC Sources")

source_counts = history_df["Sources"].value_counts().head(10)

st.bar_chart(source_counts)
st.dataframe(history_df, width="stretch")

# =========================
# 🔍 VirusTotal IOC Lookup
# =========================

st.subheader("🔍 VirusTotal IOC Lookup")

ioc_input = st.text_input("Enter IOC")

if st.button("Scan IOC"):
    if ioc_input:
        result = check_virustotal(ioc_input)

        if result:
            try:
                attributes = result["data"][0]["attributes"]
                stats = attributes["last_analysis_stats"]

                malicious = stats.get("malicious", 0)
                suspicious = stats.get("suspicious", 0)
                harmless = stats.get("harmless", 0)
                undetected = stats.get("undetected", 0)

                st.success("Analysis Complete ✅")

                # =========================
                # 📊 Metrics
                # =========================
                col1, col2, col3, col4 = st.columns(4)
                col1.metric("Malicious", malicious)
                col2.metric("Suspicious", suspicious)
                col3.metric("Harmless", harmless)
                col4.metric("Undetected", undetected)

                # =========================
                # 🧠 Engine Detection
                # =========================
                analysis_results = attributes.get("last_analysis_results", {})

                malicious_engines = []

                for engine, engine_result in analysis_results.items():
                    if engine_result["category"] == "malicious":
                        malicious_engines.append(engine)

                if malicious_engines:
                    st.subheader("🧠 Detected by Engines")
                    st.write(", ".join(malicious_engines))

                # =========================
                # 🚨 Risk Label
                # =========================
                if malicious > 5:
                    st.error("🚨 High Risk IOC")
                elif malicious > 0:
                    st.warning("⚠️ Suspicious IOC")
                else:
                    st.success("✅ Likely Safe")

                # =========================
                # 📈 Chart
                # =========================
                import pandas as pd

                chart_data = pd.DataFrame({
                    "Category": ["Malicious", "Suspicious", "Harmless", "Undetected"],
                    "Count": [malicious, suspicious, harmless, undetected]
                })

                st.bar_chart(chart_data.set_index("Category"))

                # =========================
                # 📊 Threat Confidence Score
                # =========================
                total_engines = malicious + suspicious + harmless + undetected

                if total_engines > 0:
                    confidence = round((malicious / total_engines) * 100, 2)
                else:
                    confidence = 0

                st.metric("Threat Confidence (%)", confidence)

            except:
                st.error("Could not parse VirusTotal response")

        else:
            st.error("Failed to fetch data")
