# =============================================================================
# TITAN TRAFFIC — Live Zero-Trust Policy Drift Detection Engine (IDS)
# =============================================================================
# This script is a LIVE Intrusion Detection System. It does 4 things:
#   1. Captures live network packets from a Docker container using tshark
#   2. Checks every packet against a strict "Golden Configuration"
#   3. Calculates a real-time "Security Drift Score"
#   4. Pushes every result to InfluxDB so Grafana can display live dashboards
# =============================================================================

# --- Import all the libraries we need ---

import subprocess    # subprocess lets us run shell commands (like docker exec) from Python
import sys           # sys lets us control terminal output encoding
import re            # re (regular expressions) helps us extract numbers from messy text

# --- FIX FOR WINDOWS: Force the terminal to use UTF-8 encoding ---
# Without this, Windows Command Prompt crashes on emoji characters.
sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# influxdb_client is the official library to talk to InfluxDB 2.x
# We wrap this import in try/except so the script doesn't crash if it's not installed yet
try:
    from influxdb_client import InfluxDBClient, Point  # Point = one row of data in InfluxDB
    from influxdb_client.client.write_api import SYNCHRONOUS  # SYNCHRONOUS = wait for write to finish
    INFLUXDB_AVAILABLE = True  # Flag: the library IS installed
except ImportError:
    INFLUXDB_AVAILABLE = False  # Flag: the library is NOT installed
    print("[WARNING] 'influxdb-client' is not installed.")
    print("  The script will still analyze traffic, but won't push to InfluxDB.")
    print("  To install:  pip install influxdb-client")
    print()


# =============================================================================
# SECTION 1: THE GOLDEN CONFIGURATION (What traffic is ALLOWED)
# =============================================================================
# This is the single source of truth for your Zero-Trust policy.
# Any traffic NOT explicitly listed here is a VIOLATION.
#
# Format:
#   Key   = (source_zone_name, destination_zone_name)
#   Value = list of allowed destination port numbers
# =============================================================================

GOLDEN_CONFIG = {
    # Users CAN reach Web Servers on HTTP (80) and HTTPS (443)
    ("user_subnet", "web_subnet"): [80, 443],

    # Web Servers CAN reach App Servers on HTTP, HTTPS, and common app port 8080
    ("web_subnet", "app_subnet"): [80, 443, 8080],

    # App Servers CAN reach Databases on PostgreSQL (5432) and MySQL (3306)
    ("app_subnet", "db_subnet"): [5432, 3306],
}


# =============================================================================
# SECTION 2: SUBNET DEFINITIONS (Map IP addresses to zone names)
# =============================================================================
# Each Docker network uses a different IP range (defined in docker-compose.yml).
# We map the IP prefix to a human-readable zone name.
# =============================================================================

SUBNETS = {
    "user_subnet": "10.6.",   # 10.6.x.x = User zone
    "web_subnet":  "10.2.",   # 10.2.x.x = Web zone
    "app_subnet":  "10.3.",   # 10.3.x.x = App zone
    "db_subnet":   "10.4.",   # 10.4.x.x = Database zone
}


# =============================================================================
# SECTION 3: INFLUXDB CONNECTION SETTINGS
# =============================================================================
# These must match the environment variables in your docker-compose.yml.
# If you used the default values, these will work out of the box.
# =============================================================================

INFLUXDB_URL    = "http://localhost:8086"    # Where InfluxDB is running
INFLUXDB_TOKEN  = "my-super-secret-token"   # Auth token from docker-compose
INFLUXDB_ORG    = "titan_traffic"           # Organization name
INFLUXDB_BUCKET = "network_events"          # Bucket (like a database)


# =============================================================================
# SECTION 4: DRIFT SCORING WEIGHTS
# =============================================================================
# Higher score = more critical violation.
# =============================================================================

SCORE_DB_VIOLATION      = 10   # Unauthorized access to Database zone = critical
SCORE_GENERAL_VIOLATION = 5    # Any other unauthorized traffic = moderate
SCORE_ALLOWED           = 0    # Legitimate traffic = no drift


# =============================================================================
# SECTION 5: THE TSHARK COMMAND
# =============================================================================
# This is the exact command we run inside the Docker container to capture
# live network packets. Each captured packet outputs one CSV line:
#   source_ip,destination_ip,destination_port,protocol
#
# Flags explained:
#   docker exec web_server  → Run this command inside the "web_server" container
#   tshark                  → The packet capture tool (Wireshark's CLI version)
#   -l                      → Line-buffered output (print each packet immediately)
#   -i any                  → Capture on ALL network interfaces
#   -T fields               → Output as plain-text fields (not full packet decode)
#   -E separator=,          → Separate fields with commas (CSV format)
#   -e ip.src               → Field 1: Source IP address
#   -e ip.dst               → Field 2: Destination IP address
#   -e tcp.dstport          → Field 3: Destination TCP port
#   -e _ws.col.Protocol     → Field 4: Protocol name (e.g., TCP, HTTP, TLS)
#   -f tcp                  → Only capture TCP traffic (ignore ARP, ICMP, etc.)
# =============================================================================

TSHARK_CMD = [
    "docker", "exec", "web_server",
    "tshark", "-l", "-i", "any",
    "-T", "fields",
    "-E", "separator=,",
    "-e", "ip.src",
    "-e", "ip.dst",
    "-e", "tcp.dstport",
    "-e", "_ws.col.Protocol",
    "-f", "tcp"
]


# =============================================================================
# FUNCTION: classify_ip(ip_address)
# =============================================================================
# Takes an IP address (like "10.6.0.10") and returns which zone it belongs to.
# Returns "unknown" if the IP doesn't match any known subnet.
# =============================================================================

def classify_ip(ip_address):
    # Loop through each subnet name and its IP prefix
    for zone_name, ip_prefix in SUBNETS.items():
        # Check if the IP address starts with this prefix
        if ip_address.startswith(ip_prefix):
            return zone_name  # Found it! Return the zone name
    # No match found
    return "unknown"


# =============================================================================
# FUNCTION: extract_port(raw_port_string)
# =============================================================================
# tshark can sometimes output quirky port formats like "80,80" or "443,443"
# (when a packet matches multiple protocol layers). This function safely
# extracts just the FIRST valid integer from whatever tshark gives us.
# =============================================================================

def extract_port(raw_port_string):
    # Use a regex to find the first sequence of digits in the string
    match = re.search(r"\d+", raw_port_string)
    if match:
        return int(match.group())  # Convert the matched digits to an integer
    return 0  # If no number found at all, return 0 (will be flagged as a violation)


# =============================================================================
# FUNCTION: evaluate_packet(src_ip, dst_ip, dst_port, protocol)
# =============================================================================
# Takes the 4 fields from a captured packet and checks them against the
# Golden Configuration. Returns a dictionary with the verdict, score, and reason.
# =============================================================================

def evaluate_packet(src_ip, dst_ip, dst_port, protocol):
    # --- INFRASTRUCTURE WHITELIST ---
    # Docker gateways always end in ".1" (e.g., 10.2.0.1, 10.6.0.1).
    # These are background network chatter, not real user traffic — skip them.
    if src_ip.endswith(".1") or dst_ip.endswith(".1"):
        return {
            "src_ip": src_ip, "dst_ip": dst_ip, "dst_port": dst_port,
            "protocol": protocol, "src_zone": "infrastructure", "dst_zone": "infrastructure",
            "verdict": "ALLOWED", "drift_score": 0, "reason": "Docker Gateway Network Chatter",
        }

    # Classify both IPs into their zones
    src_zone = classify_ip(src_ip)   # e.g., "user_subnet"
    dst_zone = classify_ip(dst_ip)   # e.g., "web_subnet"

    # Build the route key to look up in the Golden Config
    route = (src_zone, dst_zone)     # e.g., ("user_subnet", "web_subnet")

    # --- Decision Logic ---

    if route in GOLDEN_CONFIG:
        # This route IS defined in the Golden Config
        allowed_ports = GOLDEN_CONFIG[route]  # Get the allowed ports for this route

        if dst_port in allowed_ports:
            # ALLOWED: Both the route and the port are permitted
            verdict     = "ALLOWED"
            drift_score = SCORE_ALLOWED
            reason      = f"{src_zone} -> {dst_zone} on port {dst_port} is permitted"
        else:
            # VIOLATION: The route exists but this specific port is NOT allowed
            verdict     = "VIOLATION"
            drift_score = SCORE_DB_VIOLATION if dst_zone == "db_subnet" else SCORE_GENERAL_VIOLATION
            reason      = f"Port {dst_port} is NOT allowed on route {src_zone} -> {dst_zone}"
    else:
        # VIOLATION: This route doesn't exist in the Golden Config at all
        verdict     = "VIOLATION"
        drift_score = SCORE_DB_VIOLATION if dst_zone == "db_subnet" else SCORE_GENERAL_VIOLATION
        reason      = f"No rule allows traffic from {src_zone} to {dst_zone}"

    # Return all the analysis as a dictionary
    return {
        "src_ip":      src_ip,
        "dst_ip":      dst_ip,
        "dst_port":    dst_port,
        "protocol":    protocol,
        "src_zone":    src_zone,
        "dst_zone":    dst_zone,
        "verdict":     verdict,
        "drift_score": drift_score,
        "reason":      reason,
    }


# =============================================================================
# FUNCTION: push_to_influxdb(write_api, record)
# =============================================================================
# Pushes a single evaluated packet record to InfluxDB.
# Wrapped in try/except so if InfluxDB is down, the live stream keeps running.
# =============================================================================

def push_to_influxdb(write_api, record):
    # If we don't have a write_api (library missing or connection failed), skip silently
    if write_api is None:
        return

    try:
        # Build an InfluxDB Point (= one row of time-series data)
        point = (
            Point("traffic_events")                       # Measurement name (like a table)
            .tag("src_zone", record["src_zone"])          # Tag: source zone (indexed, fast queries)
            .tag("dst_zone", record["dst_zone"])          # Tag: destination zone
            .tag("verdict", record["verdict"])            # Tag: ALLOWED or VIOLATION
            .field("src_ip", record["src_ip"])            # Field: source IP address
            .field("dst_ip", record["dst_ip"])            # Field: destination IP address
            .field("dst_port", record["dst_port"])        # Field: destination port number
            .field("drift_score", record["drift_score"])  # Field: drift penalty points
            .field("reason", record["reason"])            # Field: human-readable explanation
        )

        # Write this point to InfluxDB
        write_api.write(bucket=INFLUXDB_BUCKET, record=point)

    except Exception:
        # Silently pass — don't clutter the live terminal stream with DB errors
        pass


# =============================================================================
# FUNCTION: connect_influxdb()
# =============================================================================
# Tries to connect to InfluxDB and returns a write_api object.
# If the library isn't installed or the connection fails, returns None.
# =============================================================================

def connect_influxdb():
    # Check if the library is even installed
    if not INFLUXDB_AVAILABLE:
        return None, None  # Return None for both client and write_api

    try:
        # Create the InfluxDB client
        client = InfluxDBClient(
            url=INFLUXDB_URL,
            token=INFLUXDB_TOKEN,
            org=INFLUXDB_ORG
        )
        # Create a synchronous write API (waits for each write to complete)
        write_api = client.write_api(write_options=SYNCHRONOUS)
        print("[OK] Connected to InfluxDB at", INFLUXDB_URL)
        return client, write_api

    except Exception as e:
        print(f"[WARNING] Could not connect to InfluxDB: {e}")
        print("  Continuing without database — live terminal stream will still work.")
        return None, None


# =============================================================================
# FUNCTION: main()
# =============================================================================
# The main orchestrator. It:
#   1. Connects to InfluxDB
#   2. Launches the tshark subprocess inside the Docker container
#   3. Reads each line of live output (one packet per line)
#   4. Evaluates, prints, and pushes each packet in real-time
# =============================================================================

def main():
    # --- Startup Banner ---
    print()
    print("=" * 80)
    print("  TITAN TRAFFIC — Live Zero-Trust Policy Drift Detection Engine")
    print("=" * 80)
    print()

    # --- Step 1: Connect to InfluxDB ---
    client, write_api = connect_influxdb()
    print()

    # --- Step 2: Show what Golden Config rules are active ---
    print("[INFO] Golden Configuration loaded:")
    for route, ports in GOLDEN_CONFIG.items():
        print(f"  {route[0]:15} -> {route[1]:15} : ports {ports}")
    print()

    # --- Step 3: Launch tshark inside the Docker container ---
    print("[INFO] Starting live packet capture...")
    print(f"[INFO] Command: {' '.join(TSHARK_CMD)}")
    print()

    # Running counters for the live summary
    total_packets    = 0   # Total packets analyzed
    total_violations = 0   # Total violations found
    total_drift      = 0   # Cumulative drift score

    try:
        # Start the tshark process
        # - stdout=PIPE: We read its output line by line
        # - stderr=PIPE: We capture error messages separately
        # - text=True:   Output comes as strings (not raw bytes)
        # - bufsize=1:   Line-buffered (process one line at a time)
        process = subprocess.Popen(
            TSHARK_CMD,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1
        )

        print("[LIVE] Waiting for packets... (press Ctrl+C to stop)")
        print("-" * 80)

        # --- Step 4: Read packets one at a time, forever ---
        # process.stdout is a stream — we iterate over it, and each line is one packet
        for line in process.stdout:
            # Remove any whitespace/newlines from the edges of the line
            line = line.strip()

            # Skip empty lines (tshark sometimes outputs blank lines)
            if not line:
                continue

            # Split the CSV line into its 4 fields
            # Expected format: "source_ip,dest_ip,dest_port,protocol"
            parts = line.split(",")

            # We need at least 3 fields (src_ip, dst_ip, port) to evaluate
            # If tshark gave us a malformed line, skip it
            if len(parts) < 3:
                continue

            # Extract each field from the split line
            src_ip   = parts[0].strip()             # Field 1: Source IP
            dst_ip   = parts[1].strip()             # Field 2: Destination IP
            raw_port = parts[2].strip()             # Field 3: Destination port (may need cleaning)
            protocol = parts[3].strip() if len(parts) > 3 else "TCP"  # Field 4: Protocol (default to TCP)

            # Skip lines where the IP fields are empty (non-IP packets that slipped through)
            if not src_ip or not dst_ip:
                continue

            # Clean up the port — tshark might give us "80,80" so we grab the first number
            dst_port = extract_port(raw_port)

            # --- Evaluate this packet against the Golden Config ---
            result = evaluate_packet(src_ip, dst_ip, dst_port, protocol)

            # --- Update running counters ---
            total_packets += 1
            total_drift   += result["drift_score"]
            if result["verdict"] == "VIOLATION":
                total_violations += 1

            # --- Print a clean single-line log to the terminal ---
            if result["verdict"] == "VIOLATION":
                icon = "\U0001f534"  # Red circle emoji
            else:
                icon = "\U0001f7e2"  # Green circle emoji

            # Format: [icon] #count | src_ip -> dst_ip:port | VERDICT (score) | reason
            log_line = (
                f"{icon} #{total_packets:<5} "
                f"{result['src_ip']:>15} -> {result['dst_ip']:<15}:{result['dst_port']:<6} "
                f"| {result['verdict']:<10} (drift: {result['drift_score']}) "
                f"| {result['reason']}"
            )
            print(log_line)

            # --- Push this record to InfluxDB ---
            push_to_influxdb(write_api, result)

    except KeyboardInterrupt:
        # The user pressed Ctrl+C to stop the capture — this is the normal way to exit
        print()
        print("-" * 80)
        print()
        print("=" * 80)
        print("  CAPTURE STOPPED — Final Summary")
        print("=" * 80)
        print(f"  Total Packets Analyzed : {total_packets}")
        print(f"  Total Violations       : {total_violations}")
        print(f"  Total Drift Score      : {total_drift} points")
        print()

        # Give a severity assessment
        if total_drift == 0:
            print("  [OK] ZERO DRIFT — Network is fully compliant!")
        elif total_drift <= 15:
            print("  [LOW] Minor policy deviations detected.")
        elif total_drift <= 40:
            print("  [MODERATE] Significant policy violations found.")
        else:
            print("  [CRITICAL] Immediate action required!")

        print("=" * 80)
        print()

    except FileNotFoundError:
        # This happens if Docker is not installed or not in the system PATH
        print()
        print("[ERROR] Could not run the tshark command.")
        print("  Make sure Docker is installed and running.")
        print("  Make sure the 'web_server' container is running:")
        print("    docker-compose up -d")
        print()

    except Exception as e:
        # Catch any other unexpected error so the script exits cleanly
        print(f"\n[ERROR] Unexpected error: {e}")

    finally:
        # Clean up: close InfluxDB connection if it was opened
        if client is not None:
            try:
                client.close()  # Release the InfluxDB connection
            except Exception:
                pass  # Ignore errors during cleanup


# =============================================================================
# ENTRY POINT
# =============================================================================
# Standard Python pattern: only run main() if this file is executed directly.
# =============================================================================

if __name__ == "__main__":
    main()
