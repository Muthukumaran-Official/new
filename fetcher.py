import requests
import pandas as pd
import sqlite3

url="https://services.nvd.nist.gov/rest/json/cves/2.0"

def fetch_cves(start=0, limit=2000):
    params={"startIndex": start, "resultsPerPage":limit}
    return requests.get(url,params=params).json()["vulnerabilities"]

def process_data(data):
    return pd.DataFrame([{
        "cve_id":item["cve"].get("id"),
        "source":item["cve"].get("sourceIdentifier"),
        "published":item["cve"].get("published"),
        "last_modifed":item["cve"].get("lastModified"),
        "status":item["cve"].get("vulnStatus"),
        "score":item["cve"].get("metrics",{}).get("cvssMetricV2",[{}])[0].get("cvssData",{}).get("baseScore")
    } for item in data])

def save_db(df, db_name="cves.db",table_name="cve_database"):
    conn = sqlite3.connect(db_name)
    df.to_sql(table_name,conn,if_exists="append",index=False)
    conn.close()

if __name__ == "__main__":
    start = 0
    limit = 2000
    while True:
        data = fetch_cves(start=start, limit=limit)
        if not data: break
        df = process_data(data)
        save_db(df)
        start += limit
    print("Done.")
