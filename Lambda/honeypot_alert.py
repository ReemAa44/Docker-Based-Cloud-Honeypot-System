import json 

import boto3 

import datetime 

import urllib.request 

import base64 

import gzip 

import decimal 

import re 

 

# ----------------------------- 

# SNS 

# ----------------------------- 

sns = boto3.client("sns", region_name="eu-north-1") 

TOPIC_ARN = "arn:aws:sns:eu-north-1:265911026715:honeypot-alerts" 

 

# ----------------------------- 

# DynamoDB 

# ----------------------------- 

dynamodb = boto3.resource("dynamodb") 

table = dynamodb.Table("honeypot-failed-logins") 

 

# ----------------------------- 

# SAFE JSON HANDLER 

# ----------------------------- 

def json_serializer(obj): 

if isinstance(obj, decimal.Decimal): 

return int(obj) 

raise TypeError 

 

# ----------------------------- 

# IP NORMALIZATION 

# ----------------------------- 

def normalize_ip(ip): 

if not ip: 

return None 

return ip.split(",")[0].strip() 

 

# ----------------------------- 

# IP ENRICHMENT 

# ----------------------------- 

def enrich_ip(ip): 

try: 

if not ip: 

return {} 

 

if ip.startswith(("10.", "192.168.", "127.", "172.")): 

return { 

"country": "private_network", 

"asn": "local", 

"org": "docker/internal", 

"ip": ip, 

"country_code": "LOCAL" 

} 

 

url = f"https://ipapi.co/{ip}/json/" 

with urllib.request.urlopen(url, timeout=5) as response: 

data = json.loads(response.read().decode()) 

 

return { 

"country": data.get("country_name"), 

"asn": data.get("asn"), 

"org": data.get("org"), 

"ip": data.get("ip"), 

"country_code": data.get("country_code") 

} 

 

except: 

return {"ip": ip} 

 

# ----------------------------- 

# EVENT PARSER 

# ----------------------------- 

def parse_event(event): 

if "awslogs" in event: 

compressed = base64.b64decode(event["awslogs"]["data"]) 

decompressed = gzip.decompress(compressed) 

data = json.loads(decompressed) 

 

message = data["logEvents"][0]["message"] 

 

try: 

return json.loads(message) 

except: 

return {"raw": message} 

 

return event 

 

# ----------------------------- 

# TRACK FAILED LOGINS 

# ----------------------------- 

def track_failed_login(ip): 

if not ip: 

return 0 

 

item = table.get_item(Key={"ip": ip}).get("Item", {}) 

count = item.get("count", 0) + 1 

 

table.put_item( 

Item={ 

"ip": ip, 

"count": count, 

"last_seen": str(datetime.datetime.utcnow()) 

} 

) 

 

return count 

 

# ----------------------------- 

# SQL INJECTION DETECTION 

# ----------------------------- 

SQLI_PATTERNS = [ 

r"(?i)('|\")\s*or\s*\d+\s*=\s*\d+", 

r"(?i)\bunion(\s+all)?\s+select\b", 

r"(?i)\bdrop\s+table\b", 

r"(?i)\binsert\s+into\b", 

r"(?i)--", 

r"(?i)#", 

r"(?i)/\*.*?\*/", 

r"(?i)\bor\s+1=1\b", 

r"(?i)\band\s+1=1\b" 

] 

 

def detect_sql_injection(log): 

if not log: 

return [] 

 

combined = " ".join([ 

str(log.get("username", "")), 

str(log.get("password", "")), 

str(log.get("endpoint", "")), 

str(log.get("user_agent", "")), 

str(log.get("raw", "")) 

]) 

 

matches = [] 

 

for pattern in SQLI_PATTERNS: 

if re.search(pattern, combined): 

matches.append(pattern) 

 

return matches 

 

# ----------------------------- 

# LAMBDA HANDLER 

# ----------------------------- 

def lambda_handler(event, context): 

 

log = parse_event(event) 

 

parsed = { 

"ip": normalize_ip(log.get("ip")), 

"username": log.get("username"), 

"password": log.get("password"), 

"user_agent": log.get("user_agent"), 

"endpoint": log.get("endpoint"), 

"status": (log.get("status") or "").lower().strip(), 

"timestamp": log.get("timestamp") or str(datetime.datetime.utcnow()) 

} 

 

ip = parsed["ip"] 

enriched = enrich_ip(ip) 

 

# ----------------------------- 

# ALWAYS FRESH PER EVENT 

# ----------------------------- 

trigger_reasons = [] 

risk_score = 0 

failed_count = 0 

 

def add_trigger(reason): 

if reason not in trigger_reasons: 

trigger_reasons.append(reason) 

 

# ----------------------------- 

# FAILURE TRACKING 

# ----------------------------- 

if parsed["status"] != "success": 

failed_count = track_failed_login(ip) 

 

if parsed["status"] == "success" and ip: 

table.delete_item(Key={"ip": ip}) 

 

# ----------------------------- 

# RISK SCORING 

# ----------------------------- 

if parsed["user_agent"] and any(x in parsed["user_agent"].lower() for x in ["bot", "curl", "python"]): 

risk_score += 30 

add_trigger("suspicious_user_agent") 

 

if parsed["endpoint"] and any(x in parsed["endpoint"].lower() for x in ["admin", "login", ".env"]): 

risk_score += 30 

add_trigger("suspicious_endpoint") 

 

# ----------------------------- 

# SQL INJECTION CHECK 

# ----------------------------- 

sqli_matches = detect_sql_injection(parsed) 

 

if sqli_matches: 

risk_score += 60 

add_trigger("sql_injection_attempt") 

 

# ----------------------------- 

# BRUTE FORCE 

# ----------------------------- 

if failed_count >= 5: 

add_trigger("bruteforce_detected") 

 

# ----------------------------- 

# HIGH RISK FLAG 

# ----------------------------- 

if risk_score >= 60: 

add_trigger("high_risk_activity") 

 

# ----------------------------- 

# SNS ALERT 

# ----------------------------- 

if trigger_reasons: 

 

sns_message = { 

"ip": ip, 

"failed_login_count": failed_count, 

"risk_score": risk_score, 

"trigger_reasons": trigger_reasons, # ONLY THIS EVENT 

"sql_injection_patterns": sqli_matches if sqli_matches else None, 

"log": parsed, 

"enrichment": enriched, 

"alert_time": str(datetime.datetime.utcnow()) 

} 

 

try: 

response = sns.publish( 

TopicArn=TOPIC_ARN, 

Subject="🚨 Honeypot Alert", 

Message=json.dumps(sns_message, default=json_serializer, indent=2) 

) 

 

print("SNS SUCCESS:", response) 

 

except Exception as e: 

print("SNS FAILED:", repr(e)) 

 

return { 

"statusCode": 200, 

"body": json.dumps({ 

"failed_login_count": failed_count, 

"risk_score": risk_score, 

"trigger_reasons": trigger_reasons 

}, default=json_serializer) 

} 