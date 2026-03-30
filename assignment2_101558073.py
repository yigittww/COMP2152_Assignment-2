"""
Author: Yigit Alkoc
Assignment: #2
Description: Port Scanner — A tool that scans a target machine for open network ports
"""

import socket
import threading
import sqlite3
import os
import platform
import datetime

# Print system environment information
print(f"Python Version: {platform.python_version()}")
print(f"Operating System: {os.name}")

# Dictionary mapping common port numbers to service names
common_ports = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
    53: "DNS", 80: "HTTP", 110: "POP3", 143: "IMAP",
    443: "HTTPS", 3306: "MySQL", 3389: "RDP", 8080: "HTTP-Alt"
}

class NetworkTool:
    def __init__(self, target):
        self.__target = target

    # Q3: What is the benefit of using @property and @target.setter?
    # Using @property and @target.setter provides encapsulation, allowing us to control access to the private __target variable. 
    # It ensures data validation, such as preventing empty strings, before the assignment is made.
    @property
    def target(self):
        return self.__target

    @target.setter
    def target(self, value):
        if value != "":
            self.__target = value
        else:
            print("Error: Target cannot be empty")

    def __del__(self):
        print("NetworkTool instance destroyed")

# Q1: How does PortScanner reuse code from NetworkTool?
# PortScanner inherits from NetworkTool, automatically gaining the __target property and its associated getter and setter methods. 
# By calling super().__init__(target), it reuses the parent's initialization logic without duplicating code.
class PortScanner(NetworkTool):
    def __init__(self, target):
        super().__init__(target)
        self.scan_results = []
        self.lock = threading.Lock()

    def __del__(self):
        print("PortScanner instance destroyed")
        super().__del__()

    def scan_port(self, port):
        # Q4: What would happen without try-except here?
        # Without a try-except block, encountering a network error or attempting to scan an unreachable port would raise an unhandled exception. 
        # This would cause the entire program to crash immediately instead of continuing to scan the remaining ports.
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((self.target, port))
            
            status = "Open" if result == 0 else "Closed"
            service = common_ports.get(port, "Unknown")
            
            with self.lock:
                self.scan_results.append((port, status, service))
        except socket.error as e:
            print(f"Error scanning port {port}: {e}")
        finally:
            sock.close()

    def get_open_ports(self):
        # Using list comprehension to filter only open ports
        return [res for res in self.scan_results if res[1] == "Open"]

    # Q2: Why do we use threading instead of scanning one port at a time?
    # Threading allows us to scan multiple ports concurrently rather than waiting for each port's timeout sequentially. 
    # If we scanned 1024 ports one by one with a 1-second timeout, it would take over 17 minutes instead of a few seconds.
    def scan_range(self, start_port, end_port):
        threads = []
        for port in range(start_port, end_port + 1):
            t = threading.Thread(target=self.scan_port, args=(port,))
            threads.append(t)
            
        for t in threads: 
            t.start()
            
        for t in threads: 
            t.join()

def save_results(target, results):
    try:
        conn = sqlite3.connect("scan_history.db")
        cursor = conn.cursor()
        cursor.execute("""CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT,
            port INTEGER,
            status TEXT,
            service TEXT,
            scan_date TEXT
        )""")
        
        for port, status, service in results:
            cursor.execute("INSERT INTO scans (target, port, status, service, scan_date) VALUES (?, ?, ?, ?, ?)",
                           (target, port, status, service, str(datetime.datetime.now())))
        conn.commit()
        conn.close()
    except sqlite3.Error as e:
        print(f"Database error: {e}")

def load_past_scans():
    try:
        conn = sqlite3.connect("scan_history.db")
        cursor = conn.cursor()
        cursor.execute("SELECT scan_date, target, port, service, status FROM scans")
        rows = cursor.fetchall()
        for row in rows:
            print(f"[{row[0]}] {row[1]} : Port {row[2]} ({row[3]}) - {row[4]}")
        conn.close()
    except sqlite3.Error:
        print("No past scans found.")

if __name__ == "__main__":
    try:
        target_ip = input("Enter target IP (default 127.0.0.1): ")
        if target_ip == "":
            target_ip = "127.0.0.1"
            
        start = int(input("Start port (1-1024): "))
        end = int(input("End port (1-1024): "))

        if start < 1 or start > 1024 or end < 1 or end > 1024:
            print("Port must be between 1 and 1024.")
        elif end < start:
            print("Port must be between 1 and 1024.")
        else:
            scanner = PortScanner(target_ip)
            print(f"Scanning {target_ip} from port {start} to {end}...")
            scanner.scan_range(start, end)
            
            open_ports = scanner.get_open_ports()
            print(f"--- Scan Results for {target_ip} ---")
            for p, s, svc in open_ports:
                print(f"Port {p}: Open ({svc})")
            print(f"------")
            print(f"Total open ports found: {len(open_ports)}")
            
            save_results(target_ip, scanner.scan_results)
            
            history_choice = input("Would you like to see past scan history? (yes/no): ")
            if history_choice.lower() == "yes":
                load_past_scans()
                
    except ValueError:
        print("Invalid input. Please enter a valid integer.")

# Q5: New Feature Proposal
# I would add a 'Port Risk Classifier' that categorizes open ports by security risk level. 
# This feature would use a nested if-statement to evaluate the port number, assigning "HIGH" risk to ports like 22 or 3389, "MEDIUM" to email ports, and "LOW" to all others.
# Diagram: See diagram_101558073.png in the repository root