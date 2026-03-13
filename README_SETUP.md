# 🚀 TITAN TRAFFIC — Setup & Run Guide

> **For absolute beginners.** Every single step is listed below. Follow them in order.

---

## 📋 Prerequisites

You need **Python 3.8 or newer** installed on your machine.

### Check if Python is installed

Open your **terminal** (Command Prompt on Windows, Terminal on Mac/Linux) and type:

```bash
python --version
```

You should see something like `Python 3.10.12`. If you get an error, [download Python here](https://www.python.org/downloads/).

> **Windows Users:** During installation, make sure to check ✅ **"Add Python to PATH"**.

---

## 📦 Step 1: Install the Required Library

We need one external library called `influxdb-client`. Run this command in your terminal:

```bash
pip install influxdb-client
```

**What this does:** Downloads and installs the official InfluxDB client so our script can send data to InfluxDB.

> **Note:** If `pip` doesn't work, try `pip3 install influxdb-client` or `python -m pip install influxdb-client`.

> **Don't have InfluxDB running yet?** That's OK! The script will still work — it will analyze the traffic and print results to your terminal. It will just skip the InfluxDB push with a friendly warning.

---

## ▶️ Step 2: Run the Policy Engine

Navigate to the `TITAN TRAFFIC` folder and run:

```bash
python policy_engine.py
```

**That's it!** The script will:

1. Load the sample traffic data from `sample_traffic.json`
2. Check every packet against the Golden Configuration
3. Print a beautiful table showing ALLOWED ✅ and VIOLATION 🔴 verdicts
4. Calculate a **Total Drift Score**
5. Push results to InfluxDB (if available)

---

## 📊 Expected Output

You should see something like this:

```
🚀 TITAN TRAFFIC — Zero-Trust Policy Drift Detection Engine
   Starting analysis...

📦 Loaded 10 packets from 'sample_traffic.json'

====================================================================================================
  TITAN TRAFFIC — Policy Drift Analysis Report
====================================================================================================

#    Source IP      Dest IP        Port    Proto   Src Zone       Dst Zone       Verdict      Score
----------------------------------------------------------------------------------------------------
1    10.6.0.2       10.2.0.10      80      TCP     user_subnet    web_subnet     🟢 ALLOWED    0
     └─ Traffic user_subnet -> web_subnet on port 80 is permitted
2    10.6.0.2       10.4.0.20      5432    TCP     user_subnet    db_subnet      🔴 VIOLATION  10
     └─ No rule allows traffic from user_subnet to db_subnet
...

  🔥 TOTAL DRIFT SCORE   : 35 points
  🟠 Status: MODERATE DRIFT — Significant policy violations found.
```

---

## 🔧 Connecting to InfluxDB (Optional)

If you have InfluxDB 2.x running (e.g., in Docker), edit these values at the top of `policy_engine.py`:

| Variable | Default Value | What to change it to |
|---|---|---|
| `INFLUXDB_URL` | `http://localhost:8086` | Your InfluxDB URL |
| `INFLUXDB_TOKEN` | `my-super-secret-token` | Your actual InfluxDB API token |
| `INFLUXDB_ORG` | `titan_traffic` | Your InfluxDB organization name |
| `INFLUXDB_BUCKET` | `network_events` | Your InfluxDB bucket name |

### Quick InfluxDB Docker Setup

```bash
docker run -d --name influxdb \
  -p 8086:8086 \
  -e DOCKER_INFLUXDB_INIT_MODE=setup \
  -e DOCKER_INFLUXDB_INIT_USERNAME=admin \
  -e DOCKER_INFLUXDB_INIT_PASSWORD=adminpassword \
  -e DOCKER_INFLUXDB_INIT_ORG=titan_traffic \
  -e DOCKER_INFLUXDB_INIT_BUCKET=network_events \
  -e DOCKER_INFLUXDB_INIT_ADMIN_TOKEN=my-super-secret-token \
  influxdb:2.7
```

After running this, the default values in the script will work with no changes.

---

## 📁 File Overview

| File | Purpose |
|---|---|
| `policy_engine.py` | The main script — run this |
| `sample_traffic.json` | Fake network traffic for testing |
| `README_SETUP.md` | This file — setup instructions |

---

## 🧪 Adding Your Own Test Traffic

Edit `sample_traffic.json` to add or change packets. Each packet looks like:

```json
{
  "src_ip": "10.6.0.2",
  "dst_ip": "10.4.0.20",
  "dst_port": 5432,
  "protocol": "TCP"
}
```

The 4 fields are:
- **`src_ip`** — Who sent the packet (must start with `10.6.`, `10.2.`, `10.3.`, or `10.4.`)
- **`dst_ip`** — Who receives the packet
- **`dst_port`** — The port number being accessed
- **`protocol`** — Usually `"TCP"` or `"UDP"`
