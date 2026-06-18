import os
import duckdb

def ingest_csv_to_duckdb(db_path, csv_path):
    print(f"Connecting to DuckDB database at: {db_path}")
    conn = duckdb.connect(db_path)
    
    # Define exact columns and types
    print("Creating table schema if it does not exist...")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS server_logs (
            timestamp TIMESTAMP,
            ip_address VARCHAR,
            method VARCHAR,
            path VARCHAR,
            status_code INTEGER,
            response_size INTEGER,
            user_agent VARCHAR
        )
    """)
    
    # Empty table to avoid duplicate entries on re-runs
    print("Clearing any existing logs in table...")
    conn.execute("DELETE FROM server_logs")
    
    # Use DuckDB's high-performance native CSV reader to load the file
    print(f"Ingesting CSV data from: {csv_path}")
    conn.execute(f"""
        INSERT INTO server_logs 
        SELECT * FROM read_csv_auto('{csv_path.replace(os.sep, "/")}')
    """)
    
    # Run a quick check
    result = conn.execute("SELECT COUNT(*) FROM server_logs").fetchone()
    print(f"Successfully ingested {result[0]} rows into 'server_logs' table.")
    
    # Display the first few rows to confirm ingestion looks correct
    preview = conn.execute("SELECT * FROM server_logs LIMIT 3").fetchall()
    print("\nData Preview:")
    for row in preview:
        print(row)
        
    conn.close()
    print("Database connection closed.")

if __name__ == "__main__":
    script_dir = os.path.dirname(os.path.abspath(__file__))
    db_file = os.path.join(script_dir, "logs.db")
    csv_file = os.path.join(script_dir, "server_logs.csv")
    
    if not os.path.exists(csv_file):
        print(f"Error: {csv_file} not found. Please run generate_logs.py first.")
    else:
        ingest_csv_to_duckdb(db_file, csv_file)
