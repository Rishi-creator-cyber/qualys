import pandas as pd
import requests
import json
from datetime import datetime
import os

# --------------------------
# CONFIGURATION
# --------------------------
CSV_FILE = "asset_ids.csv"        # CSV file containing only the qualysAssetId column
BATCH_SIZE = 50                   # Number of assets per API request

API_URL = "https://gateway.qg1.apps.qualys.ae/rest/2.0/update/am/asset/business/metadata"

# Bearer token authentication (Replace Token_Value with your Token)
BEARER_TOKEN = "Token_Value"

# Log files
SUCCESS_LOG = "success_log.txt"
ERROR_LOG = "error_log.txt"
RETRY_FILE = "retry_failed_assets.csv"

# --------------------------
# Load asset IDs
# --------------------------
df = pd.read_csv(CSV_FILE).fillna("")

if "qualysAssetId" not in df.columns:
    raise ValueError("CSV must contain a column named 'qualysAssetId'.")

asset_ids = df["qualysAssetId"].astype(str).tolist()

print(f"Loaded {len(asset_ids)} asset IDs")

# --------------------------
# Static metadata template
# --------------------------
def build_asset_payload(asset_id):
    return {
        "qualysAssetId": asset_id,
        "metadata": {
            "operationalStatus": "value",
            "environment": "value",
            "company": "value",
            "department": "value",
            "ownedBy": "value",
            "managedBy": "value",
            "supportedBy": "value",
            "supportGroup": "value",
            "assignedLocation": {
                "name": "value",
                "street": "value",
                "city": "value",
                "state": "value",
                "country": "value"
            }
        }
    }

# --------------------------
# Prepare session
# --------------------------
session = requests.Session()
session.headers.update({
    "Content-Type": "application/json",
    "Authorization": f"Bearer {BEARER_TOKEN}"
})

# --------------------------
# Prepare retry list
# --------------------------
retry_failed = []

# --------------------------
# Logging utilities
# --------------------------
def log_success(asset_ids):
    with open(SUCCESS_LOG, "a") as f:
        f.write(f"{datetime.now()} - SUCCESS: {asset_ids}\n")

def log_error(asset_ids, response):
    with open(ERROR_LOG, "a") as f:
        f.write(f"{datetime.now()} - FAILED: {asset_ids}\n")
        f.write(f"Status Code: {response.status_code}\n")
        f.write(f"Response: {response.text}\n\n")

# --------------------------
# Process assets in batches
# --------------------------
for i in range(0, len(asset_ids), BATCH_SIZE):
    batch_ids = asset_ids[i : i + BATCH_SIZE]

    payload = {
        "data": [build_asset_payload(aid) for aid in batch_ids]
    }

    print(f"\nSending batch {i//BATCH_SIZE + 1} ({len(batch_ids)} assets)...")

    response = session.post(API_URL, data=json.dumps(payload))

    if response.status_code == 200:
        print(f"SUCCESS ? Batch updated: {batch_ids}")
        log_success(batch_ids)
    else:
        print(f"FAILED ? Batch: {batch_ids}")
        print(f"Status Code: {response.status_code}")
        print(f"Response: {response.text}")

        # Log failure
        log_error(batch_ids, response)

        # Add individual IDs to retry list
        retry_failed.extend(batch_ids)

# --------------------------
# Save retry file if any failures
# --------------------------
if retry_failed:
    retry_df = pd.DataFrame({"qualysAssetId": retry_failed})
    retry_df.to_csv(RETRY_FILE, index=False)
    print(f"\n?? Some assets failed. Saved retry file: {RETRY_FILE}")
else:
    if os.path.exists(RETRY_FILE):
        os.remove(RETRY_FILE)
    print("\n? All assets updated successfully. No retry file needed.")

print("\n?? Completed updating all assets.")
print(f"? Success log saved to: {SUCCESS_LOG}")
print(f"? Error log saved to: {ERROR_LOG}")
