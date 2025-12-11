from fastapi import FastAPI
import pandas as pd
import sqlite3

app = FastAPI()
db_name = "cves.db"

def query_db(query, params=()):
    conn = sqlite3.connect(db_name)
    df = pd.read_sql_query(query, conn, params=params)
    conn.close()
    return df.to_dict(orient="records")

@app.get("/cve/{cve_id}")
def get_cve(cve_id: str):
    query = "SELECT * FROM cve_database WHERE cve_id = ?"
    return query_db(query, (cve_id,))

@app.get("/severity/{score}")
def get_score(score: float):
    query = "SELECT * FROM cve_database WHERE CAST(score AS REAL) >= ?"
    return query_db(query, (score,))