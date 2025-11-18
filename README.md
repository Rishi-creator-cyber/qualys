**Bulk Asset Metadata Update Script (Qualys API)**

This repository contains a Python script used to bulk-update Business Metadata for Qualys assets using the Qualys CSAM API (Asset Management).
The script reads asset IDs from a CSV file, builds metadata payloads, sends them to the API in batches, and logs the results.

**Disclaimer**
This script is provided as-is and should be used at your own risk.
Before running it:
Ensure that your Bearer Token has the correct API permissions for
CSAM → Update Business Metadata in Qualys.
Validate the metadata values before pushing them to production assets.
Test the script in a non-production environment whenever possible.

The author is not responsible for any unintended changes made to your asset metadata.

**Features**
Reads asset IDs from asset_ids.csv
Sends metadata updates in batches of 50
Logs:
Successful updates → success_log.txt
Failed updates → error_log.txt
Generates retry_failed_assets.csv for assets that need reprocessing
Uses Bearer Token authentication
Fully automated and scalable for large environments

**Prerequisites**
Input File: asset_ids.csv
This file must contain a column qualysAssetId

Before running the script, ensure the following:
->Install Python 3.8 or later
->Install required Python modules: pip install pandas requests
->Ensure the following files are in the same directory as the script:
  asset_ids.csv
  The Python script itself (Business-Info.py)
  Update your Bearer Token
  Replace the placeholder in the script:
  BEARER_TOKEN = "Token_Value"

  **API EndPoint Used**
  https://gateway.qg1.apps.qualys.ae/rest/2.0/update/am/asset/business/metadata

  Payload structure sent to the API:
  {
  "data": [
    {
      "qualysAssetId": "AssetID",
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
  ]
}
Replace the value with the actual value that you want to assign to the assets in the metadata.

