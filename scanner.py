import requests
from datetime import datetime
import socket
from OpenSSL import SSL 
header_info = {

    "X-Frame-Options": {
        "impact": "May allow Clickjacking attacks",
        "severity": "Low",
        "recommendation": "Configure X-Frame-Options header"
    },

    "Strict-Transport-Security": {
        "impact": "May allow HTTPS downgrade attacks",
        "severity": "Medium",
        "recommendation": "Enable HSTS"
    },

    "Content-Security-Policy": {
        "impact": "May increase exposure to XSS attacks",
        "severity": "Medium",
        "recommendation": "Implement a Content Security Policy"
    },

    "X-Content-Type-Options": {
        "impact": "May allow MIME type sniffing",
        "severity": "Low",
        "recommendation": "Set X-Content-Type-Options: nosniff"
    }

}

def ref():
	guide = """
====
HEADER REFERENCE GUIDE
====
"""
	for header, info in header_info.items():
		guide += f"""	

	{header}
	Impact:{info['impact']}
	Severity: {info['severity']}
	Recommendation: {info['recommendation']}	"""

	return guide

def calculate_risk(score):
	if score>=75:
		risk = "Low"
	elif score>=50:
		risk = "Medium"
	else:
		risk = "High"
	print(f"Risk Level : {risk}")
	return risk

def check_status(response):
	print(f"\nStatus Code : {response.status_code}")
	return response.status_code

def check_server_disclosure(server):
    if server != "Unknown":
        print("[!] Server Information Exposed")
    else:
        print("[+] Server Information Hidden")

def get_server_info(response):
	print("\nServer Info : ")
	server = response.headers.get("Server","Unknown")
	print(server)
	return server

def save_report(url,score,risk,server,scan_time,status_code,https_status,redirect_status,results,expiry,days_remaining,grade,cookie_result
			):

	report = f"""
	=====

Target : {url}
Status Code : {status_code}
HTTPS : {https_status}
Security Score : {score}%
Risk Level : {risk}
Server : {server}
Scan Time: {scan_time}
Redirect : {redirect_status}
SSL Expiry : {expiry}
Days Remaining : {days_remaining}
Grade : {grade}
Headers Checked
COOKIE SECURITY ANALYSIS
{chr(10).join(cookie_result)}
{chr(10).join(results)}


"""
	file = open("scan_report.txt","a")
	file.write(report)
	file.close()
	print("\n Report saved as Scan_report.txt")

def check_redirect(response):
	if response.history:
		print("[+] Redirect detected")
		for redirect in response.history:
			print(f"Redirected From: {redirect.url}")
		print(f"Final URL : {response.url}")
		return "Detected"
	else:
		print("[-] No Redirect Detected")
		return "Not Detected"

def check_ssl(hostname):
	try:
		context = SSL.Context(SSL.TLS_CLIENT_METHOD)
		sock = socket.socket(socket.AF_INET,socket.SOCK_STREAM)
		connection = SSL.Connection(context, sock)
		connection.connect((hostname,443))
		connection.set_tlsext_host_name(hostname.encode())
		connection.do_handshake()
		cert = connection.get_peer_certificate()
		expiry_date = cert.get_notAfter().decode("utf-8")
		expiry = datetime.strptime(expiry_date,"%Y%m%d%H%M%SZ")
		days_remaining = (expiry - datetime.utcnow()).days
		print("\nSSL Certificate Found :")
		print(f"Expiry Date : {expiry_date}")
		print(f"Days Remaining : {days_remaining}")
		return expiry,days_remaining
	except Exception as e:
		print(f"\n SSL Check Failed : {e}")
		return "Unknown"

def check_https(url):
	if url.startswith("https://"):
		print("[+] HTTPS Enabled")
		return "Enabled"
	else:
		print("[-] HTTPS Not Enabled")
		return "Disabled"

def check_headers(response):
	security_headers = [
	"X-Frame-Options","Strict-Transport-Security","Content-Security-Policy",
"X-Content-Type-Options"]
	results = []
	found_count=0

	for header in security_headers:
		if header in response.headers:
			print(f"[+] {header} Found")
			found_count+=1
			results.append(f"[+] {header} Found")
		else:
			print(f"[-] {header} missing")
			results.append(f"[-] {header} Missing")
	return found_count,len(security_headers),results

def cal_grade(score):
	if score>=90:
		return "A"
	elif score>=80:
		return "B"
	elif score>=70:
		return "C"
	elif score >= 60:
		return "D"
	else:
		return "F"

def check_cookies(response):
	cookies = response.headers.get("Set-Cookie", "").lower()
	results = []
	print("\nCOOKIE SECURITY ANALYSIS")
	#print(cookies)
	if "secure" in cookies:
		print("[+] Secure Cookie Flag Found")
		results.append("[+] Secure Cookie Flag Found")
	else:
		print("[-] Secure Cookie Flag Missing")
		results.append("[-] Secure Cookie Flag Missing")

	if "httponly" in cookies:
		print("[+] HttpOnly Cookie Flag Found")
		results.append("[+] HttpOnly Cookie Flag Found")
	else:
		print("[-] HttpOnly Cookie Flag Missing")
		results.append("[-] HttpOnly Cookie Flag Missing")

	if "samesite" in cookies:
		print("[+] SameSite Cookie Flag Found")
		results.append("[+] SameSite Cookie Flag Found")
	else:
		print("[-] SameSite Cookie Flag Missing")
		results.append("[-] SameSite Cookie Flag Missing")
	return results

def scan(url):
	hostname = url.replace("https://", "").replace("http://", "").split("/")[0]
	try:
		response = requests.get(url,timeout=5)
	except:
		print("Unable to connect to the website.")
		exit()
	scan_time= datetime.now().strftime("%Y-%m-%d %H:%M:%S")
	found_count , total_headers , results  = check_headers(response)
	status_code = check_status(response)
	redirect_status = check_redirect(response)
	score=(found_count/total_headers)*100
	print(f"\nSecurity Score : {score}%")
	risk = calculate_risk(score)
	grade = cal_grade(score)
	server = get_server_info(response)
	cookie_result=check_cookies(response)
	expiry, days_remaining = check_ssl(hostname)
	https_status = check_https(url)
	check_server_disclosure(server)
	save_report(url,score,risk,server,scan_time,status_code,https_status,redirect_status,results,expiry,days_remaining,grade,cookie_result)
	return grade, risk

open("scan_report.txt", "w").close()
with open("targets.txt","r") as file:
	urls = file.readlines()
	grade_a = 0
	grade_b = 0
	grade_c = 0
	grade_d = 0
	grade_f = 0

	low_risk = 0
	medium_risk = 0
	high_risk = 0
for url in urls:
	url = url.strip()
	print("\n"+"="*50)
	print(f"Scanning : {url}")
	print("="*50)
	grade,risk=scan(url)
	if grade == "A":
		grade_a += 1

	elif grade == "B":
		grade_b += 1
	elif grade == "C":
		grade_c += 1
	elif grade == "D":
		grade_d += 1
	else:
		grade_f += 1
	if risk == "Low":
		low_risk += 1
	elif risk == "Medium":
		medium_risk += 1
	else:
		high_risk += 1
ref_g = ref()
summary = f"""
========================================
SCAN SUMMARY
========================================

Total Targets : {len(urls)}

Grade A : {grade_a}
Grade B : {grade_b}
Grade C : {grade_c}
Grade D : {grade_d}
Grade F : {grade_f}

Low Risk : {low_risk}
Medium Risk : {medium_risk}
High Risk : {high_risk}

========================================

"""
with open("scan_report.txt", "r") as file:
    old_report = file.read()

with open("scan_report.txt", "w") as file:
    file.write(summary)
    file.write(old_report)
    file.write(ref_g)