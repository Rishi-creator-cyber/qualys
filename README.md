# Qualys Tag to Auth Record Updater (IPv4)

## Overview

This Python script automates the process of:

* Fetching IPv4 addresses from a **Qualys Tag**
* Compressing IPs into ranges
* Adding them to a **Authentication Record**


---
## 🧰 Requirements

* Python 3.7+
* Required packages:

```bash
pip install requests defusedxml
```

---

## 🔧 Configuration

Update API endpoints if required:

```python
HOST_ASSET_URL  = "https://qualysapi.qg1.apps.qualys.ca/qps/rest/2.0/search/am/hostasset"
AUTH_RECORD_URL = "https://qualysapi.qg1.apps.qualys.ca/api/2.0/fo/auth/unix/"
```
Unix here used for Cisco Auth record. Similarly for Network SSH use following
AUTH_RECORD_URL = "https://qualysapi.qg1.apps.qualys.ca/api/2.0/fo/auth/network_ssh/"

---

## ▶️ Usage

Run the script:

```bash
python3 qualys_tag_to_auth_cisco.py
```

You will be prompted for:

* Qualys Username
* Qualys Password
* Tag Name
* Auth Record ID

---

## 🔄 Workflow

1. Fetch assets by tag
2. Extract valid IPv4 addresses
3. Remove unwanted IPs (loopback, virtual, etc.)
4. Compress into ranges
5. Push to auth record in batches

---

## ⚠️ Notes

* Only IPv4 addresses are supported
* IPv6 addresses are skipped
* Duplicate IPs are automatically removed
* Existing IPs in auth record are skipped (HTTP 409 handled)
* Ensure that the IPs that will be added are not part of any other authentication record.

---

## 🔒 Security Considerations

* Credentials are not stored
* Memory cleanup after execution
* Input validation prevents injection
* Safe XML parsing prevents XXE attacks

---

## 🛠 Example Output

```
[1/2] Fetching IPv4 addresses for tag: 'EASM'
Total IPv4 addresses found: 120

[2/2] Adding IPs to auth record ID 123456
Batch 1 accepted
Batch 2 accepted

Done! 120 IPv4(s) added.
```

---

