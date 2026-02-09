import tkinter as tk
from tkinter import scrolledtext, messagebox, filedialog
import threading
import requests
from urllib.parse import urlparse, urlencode, urljoin
import socket
import ssl
import json
import datetime
import re

# =====================================================
# GLOBAL WORDLISTS
# =====================================================

DIR_WORDLIST = []
SUB_WORDLIST = []

# =====================================================
# BASE TOOL CLASS
# =====================================================

class BaseTool:
    def __init__(self, target, log_callback, result_store):
        self.target = target
        self.log = log_callback
        self.results = result_store
        self.running = True

    def stop(self):
        self.running = False


# =====================================================
# TOOL REGISTRY
# =====================================================

TOOLS = {}

def register_tool(name, tool_class):
    TOOLS[name] = tool_class


# =====================================================
# OFFENSIVE SCANNERS
# =====================================================

class XSSScanner(BaseTool):
    payloads = ["<script>alert(1)</script>", "'\"><svg/onload=alert(1)>"]

    def run(self):
        self.log("Running XSS Scan...", "INFO")
        try:
            r = requests.get(self.target, timeout=10)
            for p in self.payloads:
                if p in r.text:
                    self.log(f"XSS FOUND: {p}", "VULN")
                    self.results.append({"tool": "XSS", "payload": p})
        except Exception as e:
            self.log(str(e), "ERROR")


register_tool("XSS Scanner", XSSScanner)


class SQLiScanner(BaseTool):
    payloads = ["' OR 1=1--", "' OR 'a'='a"]

    def run(self):
        self.log("Running SQL Injection Scan...", "INFO")
        parsed = urlparse(self.target)
        base = parsed.scheme + "://" + parsed.netloc + parsed.path

        for p in self.payloads:
            test_url = base + "?" + urlencode({"id": p})
            try:
                r = requests.get(test_url, timeout=10)
                if "sql" in r.text.lower():
                    self.log(f"SQLi FOUND: {test_url}", "VULN")
                    self.results.append({"tool": "SQLi", "url": test_url})
            except:
                pass


register_tool("SQL Injection Scanner", SQLiScanner)


class CommandInjectionScanner(BaseTool):
    payloads = [";id", "&& whoami"]

    def run(self):
        self.log("Running Command Injection Scan...", "INFO")
        base = self.target.split("?")[0]

        for p in self.payloads:
            test_url = base + "?" + urlencode({"cmd": p})
            try:
                r = requests.get(test_url, timeout=10)
                if "uid=" in r.text.lower():
                    self.log(f"Command Injection FOUND: {test_url}", "VULN")
                    self.results.append({"tool": "Command Injection", "url": test_url})
            except:
                pass


register_tool("Command Injection Scanner", CommandInjectionScanner)


class SSTIScanner(BaseTool):
    payloads = ["{{7*7}}", "${7*7}"]

    def run(self):
        self.log("Running SSTI Scan...", "INFO")
        base = self.target.split("?")[0]

        for p in self.payloads:
            test_url = base + "?" + urlencode({"q": p})
            try:
                r = requests.get(test_url, timeout=10)
                if "49" in r.text:
                    self.log(f"SSTI FOUND: {test_url}", "VULN")
                    self.results.append({"tool": "SSTI", "url": test_url})
            except:
                pass


register_tool("SSTI Scanner", SSTIScanner)


class LFIScanner(BaseTool):
    payloads = ["../../../../etc/passwd", "..\\..\\windows\\win.ini"]

    def run(self):
        self.log("Running LFI Scan...", "INFO")
        base = self.target.split("?")[0]

        for p in self.payloads:
            test_url = base + "?" + urlencode({"file": p})
            try:
                r = requests.get(test_url, timeout=10)
                if "root:" in r.text.lower():
                    self.log(f"LFI FOUND: {test_url}", "VULN")
                    self.results.append({"tool": "LFI", "url": test_url})
            except:
                pass


register_tool("LFI / Path Traversal Scanner", LFIScanner)


class SSRFScanner(BaseTool):
    payloads = ["http://127.0.0.1", "http://169.254.169.254"]

    def run(self):
        self.log("Running SSRF Scan...", "INFO")
        base = self.target.split("?")[0]

        for p in self.payloads:
            test_url = base + "?" + urlencode({"url": p})
            try:
                r = requests.get(test_url, timeout=10)
                if r.status_code == 200:
                    self.log(f"SSRF POSSIBLE: {test_url}", "VULN")
                    self.results.append({"tool": "SSRF", "url": test_url})
            except:
                pass


register_tool("SSRF Scanner", SSRFScanner)


class OpenRedirectScanner(BaseTool):
    payloads = ["https://evil.com", "//evil.com"]

    def run(self):
        self.log("Running Open Redirect Scan...", "INFO")
        base = self.target.split("?")[0]

        for p in self.payloads:
            test_url = base + "?" + urlencode({"redirect": p})
            try:
                r = requests.get(test_url, allow_redirects=False, timeout=10)
                if "evil.com" in r.headers.get("Location", ""):
                    self.log(f"Open Redirect FOUND: {test_url}", "VULN")
                    self.results.append({"tool": "Open Redirect", "url": test_url})
            except:
                pass


register_tool("Open Redirect Scanner", OpenRedirectScanner)


class IDORScanner(BaseTool):
    ids = ["1", "2", "999"]

    def run(self):
        self.log("Running IDOR Scan...", "INFO")
        base = self.target.split("?")[0]

        for uid in self.ids:
            test_url = base + "?" + urlencode({"user_id": uid})
            try:
                r = requests.get(test_url, timeout=10)
                if uid in r.text:
                    self.log(f"IDOR FOUND: {test_url}", "VULN")
                    self.results.append({"tool": "IDOR", "url": test_url})
            except:
                pass


register_tool("IDOR Scanner", IDORScanner)


# =====================================================
# RECON & DISCOVERY
# =====================================================

class DirectoryScanner(BaseTool):
    default_dirs = ["/admin", "/login", "/backup", "/config"]

    def run(self):
        self.log("Running Directory Scan...", "INFO")
        wordlist = DIR_WORDLIST if DIR_WORDLIST else self.default_dirs

        for d in wordlist:
            if not d.startswith("/"):
                d = "/" + d

            url = self.target.rstrip("/") + d.strip()

            try:
                r = requests.get(url, timeout=5)
                if r.status_code in [200, 403]:
                    self.log(f"Directory FOUND: {url}", "INFO")
                    self.results.append({"tool": "Directory", "url": url})
            except:
                pass


register_tool("Directory Brute Scanner", DirectoryScanner)


class SubdomainScanner(BaseTool):
    default_subs = ["www", "api", "dev", "staging"]

    def run(self):
        domain = urlparse(self.target).netloc
        self.log("Running Subdomain Scan...", "INFO")

        subs = SUB_WORDLIST if SUB_WORDLIST else self.default_subs

        for sub in subs:
            host = f"{sub.strip()}.{domain}"

            try:
                socket.gethostbyname(host)
                self.log(f"Subdomain FOUND: {host}", "INFO")
                self.results.append({"tool": "Subdomain", "host": host})
            except:
                pass


register_tool("Subdomain Enumerator", SubdomainScanner)


class CMSDetector(BaseTool):
    cms = {"WordPress": "wp-content", "Drupal": "drupal"}

    def run(self):
        self.log("Running CMS Detection...", "INFO")
        try:
            r = requests.get(self.target, timeout=10)
            html = r.text.lower()
            for name, sig in self.cms.items():
                if sig in html:
                    self.log(f"CMS Detected: {name}", "INFO")
                    self.results.append({"tool": "CMS", "cms": name})
        except:
            pass


register_tool("CMS Detector", CMSDetector)


class JSSecretScanner(BaseTool):
    patterns = [r"api[_-]?key\s*=\s*['\"](.*?)['\"]"]

    def run(self):
        self.log("Running JS Secret Scan...", "INFO")
        try:
            r = requests.get(self.target, timeout=10)
            js_links = re.findall(r'src=["\'](.*?\.js)["\']', r.text)

            for js in js_links:
                js_url = urljoin(self.target, js)
                js_resp = requests.get(js_url, timeout=10)

                for pat in self.patterns:
                    matches = re.findall(pat, js_resp.text)
                    for m in matches:
                        self.log(f"JS Secret FOUND: {m}", "VULN")
                        self.results.append({"tool": "JS Secret", "secret": m})
        except:
            pass


register_tool("JS Secret Extractor", JSSecretScanner)


class TechStackScanner(BaseTool):
    def run(self):
        self.log("Running Tech Stack Detection...", "INFO")
        try:
            r = requests.get(self.target, timeout=10)
            for h in ["Server", "X-Powered-By"]:
                if h in r.headers:
                    self.log(f"{h}: {r.headers[h]}", "INFO")
        except:
            pass


register_tool("Tech Stack Detector", TechStackScanner)


# =====================================================
# SECURITY / INFRASTRUCTURE
# =====================================================

class HeadersScanner(BaseTool):
    def run(self):
        self.log("Checking Security Headers...", "INFO")
        try:
            r = requests.get(self.target, timeout=10)
            for h in ["CSP", "X-Frame-Options", "HSTS"]:
                if h not in r.headers:
                    self.log(f"{h} MISSING", "VULN")
                    self.results.append({"tool": "Headers", "missing": h})
        except:
            pass


register_tool("Security Headers Scanner", HeadersScanner)


class CORSScanner(BaseTool):
    def run(self):
        self.log("Checking CORS...", "INFO")
        try:
            r = requests.get(self.target, headers={"Origin": "https://evil.com"}, timeout=10)
            if r.headers.get("Access-Control-Allow-Origin") in ["*", "https://evil.com"]:
                self.log("CORS MISCONFIGURATION FOUND", "VULN")
                self.results.append({"tool": "CORS", "issue": "Wildcard"})
        except:
            pass


register_tool("CORS Misconfiguration Scanner", CORSScanner)


class CookieScanner(BaseTool):
    def run(self):
        self.log("Checking Cookie Security...", "INFO")
        try:
            r = requests.get(self.target, timeout=10)
            if "Set-Cookie" in r.headers:
                cookies = r.headers["Set-Cookie"]
                if "Secure" not in cookies:
                    self.log("Cookie missing Secure flag", "VULN")
                if "HttpOnly" not in cookies:
                    self.log("Cookie missing HttpOnly flag", "VULN")
        except:
            pass


register_tool("Cookie Security Scanner", CookieScanner)


class PortScanner(BaseTool):
    ports = [80, 443, 22, 21, 8080]

    def run(self):
        host = urlparse(self.target).hostname
        self.log("Checking Common Ports...", "INFO")

        for p in self.ports:
            try:
                with socket.create_connection((host, p), timeout=2):
                    self.log(f"Port OPEN: {p}", "INFO")
                    self.results.append({"tool": "Port Scan", "port": p})
            except:
                pass


register_tool("Safe Port Exposure Scanner", PortScanner)


class TLSScanner(BaseTool):
    def run(self):
        host = urlparse(self.target).hostname
        self.log("Checking TLS...", "INFO")

        try:
            context = ssl.create_default_context()
            with socket.create_connection((host, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    self.log(f"TLS Version: {ssock.version()}", "INFO")
        except:
            pass


register_tool("TLS / HTTPS Inspector", TLSScanner)


# =====================================================
# GUI APPLICATION
# =====================================================

class VulnSuiteGUI:
    def __init__(self, root):
        self.root = root
        root.title("Web Vulnerability Scanner Suite — FULL + WORDLISTS")
        root.geometry("1200x760")

        self.results_store = []
        self.history = []

        top = tk.Frame(root)
        top.pack(fill=tk.X, padx=10, pady=6)

        tk.Label(top, text="Target URL:").pack(side=tk.LEFT)
        self.url_entry = tk.Entry(top, width=80)
        self.url_entry.pack(side=tk.LEFT, padx=6)
        self.url_entry.insert(0, "https://target.com")

        tk.Button(top, text="Export JSON", command=self.export_json).pack(side=tk.RIGHT, padx=5)
        tk.Button(top, text="Export HTML", command=self.export_html).pack(side=tk.RIGHT, padx=5)
        tk.Button(top, text="Clear Console", command=self.clear_console).pack(side=tk.RIGHT, padx=5)

        panel = tk.Frame(root)
        panel.pack(side=tk.LEFT, fill=tk.Y, padx=8, pady=8)

        tk.Label(panel, text="Tools").pack()
        self.tool_list = tk.Listbox(panel, height=30, width=55, selectmode=tk.MULTIPLE)
        self.tool_list.pack()

        for tool in TOOLS:
            self.tool_list.insert(tk.END, tool)

        tk.Button(panel, text="Run Selected", command=self.start_scan).pack(pady=4)

        tk.Button(panel, text="Load Directory Wordlist", command=self.load_dir_wordlist).pack(pady=2)
        tk.Button(panel, text="Load Subdomain Wordlist", command=self.load_sub_wordlist).pack(pady=2)

        console_frame = tk.Frame(root)
        console_frame.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

        self.console = scrolledtext.ScrolledText(console_frame, bg="#0f0f0f", fg="#00ff9c", font=("Courier", 10))
        self.console.pack(fill=tk.BOTH, expand=True)

    def log(self, msg, level="INFO"):
        self.console.insert(tk.END, f"[{level}] {msg}\n")
        self.console.see(tk.END)

    def clear_console(self):
        self.console.delete("1.0", tk.END)

    def get_target(self):
        url = self.url_entry.get().strip()
        if not url.startswith("http"):
            messagebox.showerror("Error", "Enter a valid URL")
            return None
        return url

    def start_scan(self):
        selections = self.tool_list.curselection()
        if not selections:
            return messagebox.showwarning("Select Tool", "Pick at least one tool")

        target = self.get_target()
        if not target:
            return

        self.console.delete("1.0", tk.END)
        self.results_store.clear()

        def run_all():
            for i in selections:
                tool_name = self.tool_list.get(i)
                tool_class = TOOLS[tool_name]
                self.log(f"Running {tool_name}...", "INFO")
                tool = tool_class(target, self.log, self.results_store)
                tool.run()

            self.save_history(target)

        threading.Thread(target=run_all).start()

    def load_dir_wordlist(self):
        global DIR_WORDLIST
        file = filedialog.askopenfilename(filetypes=[("Text Files", "*.txt")])
        if file:
            with open(file, "r", encoding="utf-8", errors="ignore") as f:
                DIR_WORDLIST = [line.strip() for line in f if line.strip()]
            self.log(f"Loaded Directory Wordlist: {len(DIR_WORDLIST)} entries", "SUCCESS")

    def load_sub_wordlist(self):
        global SUB_WORDLIST
        file = filedialog.askopenfilename(filetypes=[("Text Files", "*.txt")])
        if file:
            with open(file, "r", encoding="utf-8", errors="ignore") as f:
                SUB_WORDLIST = [line.strip() for line in f if line.strip()]
            self.log(f"Loaded Subdomain Wordlist: {len(SUB_WORDLIST)} entries", "SUCCESS")

    def export_json(self):
        if not self.results_store:
            return
        file = filedialog.asksaveasfilename(defaultextension=".json")
        if file:
            with open(file, "w") as f:
                json.dump(self.results_store, f, indent=2)
            self.log(f"JSON Exported: {file}", "SUCCESS")

    def export_html(self):
        if not self.results_store:
            return
        file = filedialog.asksaveasfilename(defaultextension=".html")
        if file:
            html = "<html><body><h2>Scan Report</h2><ul>"
            for r in self.results_store:
                html += f"<li>{r}</li>"
            html += "</ul></body></html>"
            with open(file, "w") as f:
                f.write(html)
            self.log(f"HTML Exported: {file}", "SUCCESS")

    def save_history(self, target):
        self.history.append({
            "target": target,
            "time": str(datetime.datetime.now()),
            "results": list(self.results_store)
        })


# =====================================================
# MAIN
# =====================================================

if __name__ == "__main__":
    root = tk.Tk()
    VulnSuiteGUI(root)
    root.mainloop()
