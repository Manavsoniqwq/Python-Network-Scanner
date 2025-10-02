# ====================================================================================
# PROJECT: SIMPLE NETWORK SCANNER (Device Discovery, Port Scan, Banner, Vulnerability Check)
# Yeh script network scanning ke logic ko samajhne ke liye banaya gaya hai.
# ====================================================================================

# Zaroori Libraries Import Karein
import scapy.all as scapy  # Low-level packet crafting (ARP) ke liye
import socket             # TCP/IP connections (Port Scanning) ke liye
import time               # Delays aur timeouts manage karne ke liye

# --- Configuration (Set Up) ---
# Woh ports jinhe hum scan karna chahte hain (common services)
TARGET_PORTS = [21, 22, 23, 80, 443, 3389, 8080, 25, 110] 

# --- Sahayak Functions (Helper Functions) ---

def get_service_name(port):
    """Diye gaye TCP port ka standard service naam nikalta hai."""
    try:
        # socket library se standard service name pata karte hain
        return socket.getservbyport(port, 'tcp')
    except OSError:
        return "Unknown"

def check_vulnerability(service, version):
    """Service version ke aadhar par basic vulnerability ka pata lagata hai."""
    version_lower = version.lower()
    
    # Example 1: Puraane OpenSSH versions ko check karna
    if 'ssh' in service or 'ssh' in version_lower:
        if 'openssh_7.2' in version_lower or 'openssh_7.4' in version_lower:
            return "SAMBHAVIT VULNERABILITY: Puraana OpenSSH version mila."

    # Example 2: Bahut puraane Apache web server versions ko check karna
    elif 'apache' in version_lower:
        if 'apache/2.2' in version_lower:
            return "HIGH VULNERABILITY: Bahut puraana Apache 2.2 mila."
            
    # Example 3: vsftpd 2.3.4 mein maujood famous backdoor ko check karna
    elif 'ftp' in service and 'vsftpd 2.3.4' in version_lower:
         return "CRITICAL: Vsftpd 2.3.4 Backdoor Version."
             
    elif 'banner failed' in version_lower:
        return "Manual Review Zaroori (Banner Nahi Mila)"
        
    # Agar koi obvious vulnerability na mile
    return "Status: Koi version-based vulnerability nahi mili."

# --- Core Scanner Logic (Mukhya Scanner Kaam) ---

def scan_network_layer2(ip_range):
    """Layer 2 (ARP) ka upyog karke active devices (hosts) ko dhoondhta hai."""
    print("\n[INFO] Layer 2 par devices dhoondhna shuru...")
    
    # ARP Request packet banao: 'pdst' mein target IP range set karo
    arp_request = scapy.ARP(pdst=ip_range)
    # Ethernet frame banao: 'dst' mein broadcast address (sabko bhejo) set karo
    broadcast_frame = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    
    # Dono layers ko jodkar final packet banao
    final_packet = broadcast_frame / arp_request
    
    # Packet bhejo aur reply ka intezaar karo (1 second timeout)
    answered_list = scapy.srp(final_packet, timeout=1, verbose=False)[0]
    
    devices_list = []
    for element in answered_list:
        # Har reply se IP (psrc) aur MAC (hwsrc) address nikal kar store karo
        devices_list.append({"ip": element[1].psrc, "mac": element[1].hwsrc})
        
    return devices_list

def scan_ports_and_grab_banner(target_ip):
    """Common ports ko scan karta hai aur service ka Banner/Version nikalta hai."""
    open_ports_data = []
    
    for port in TARGET_PORTS:
        # IPv4 aur TCP (STREAM) ke liye socket banao
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        # Connection ka timeout set karo (slow services ke liye zaroori)
        sock.settimeout(9) 
        
        # Connect karne ki koshish karo
        result = sock.connect_ex((target_ip, port))
        
        # Agar result 0 hai, toh port open hai
        if result == 0:
            service = get_service_name(port)
            version_info = "Banner N/A"
            
            try:
                time.sleep(2)  
                
                # Agar yeh command-based service hai toh 'HELP' command bhejkar banner maango
                if port in [21, 110, 23, 25]:
                    sock.send(b'HELP\r\n') 

                # Server ka response receive karo
                banner = sock.recv(1024)
                # Response ko decode karke sirf pehli line nikal lo
                version_info = banner.decode('utf-8', errors='ignore').strip().split('\n')[0]
                
                if len(version_info) > 55:
                    version_info = version_info[:52] + "..."
                
            except Exception:
                version_info = "Banner failed (Timeout ho gaya)"

            # Open port ki poori jaankari store karo
            open_ports_data.append({
                "port": port,
                "service": service,
                "version": version_info
            })
            
        sock.close() 
        
    return open_ports_data

# --- Reporting aur Execution (Report aur Chalana) ---

def print_scan_report(results_list):
    """Final results ko ek saaf table format mein print karta hai."""
    print("\n" + "=" * 160)
    print(f"| {'IP Address':<18} | {'MAC Address':<20} | {'Port':<6} | {'Service':<8} | {'Version/Banner Information':<55} | {'Vulnerability Status':<40} |")
    print("=" * 160)
    
    for client in results_list:
        ip = client['ip']
        mac = client['mac']
        
        print(f"\n[+] Host Ko Process Kar Rahe Hain: {ip}...")
        ports_data = scan_ports_and_grab_banner(ip)

        if not ports_data:
            print(f"| {ip:<18} | {mac:<20} | {'-':<6} | {'-':<8} | {'Koi Common Port Open Nahi Hai':<55} | {'Status: Clean':<40} |")
        
        for i, port_info in enumerate(ports_data):
            port = port_info['port']
            service = port_info['service']
            version = port_info['version']
            
            # Vulnerability check chalao
            vulnerability_status = check_vulnerability(service, version)
            
            # IP aur MAC address sirf pehli line mein dikhao
            ip_display = ip if i == 0 else ""
            mac_display = mac if i == 0 else ""
            
            # Final report line print karo
            print(f"| {ip_display:<18} | {mac_display:<20} | {port:<6} | {service:<8} | {version:<55} | {vulnerability_status:<40} |")

        print("-" * 160)

# Mukhya Execution Block (Program yahan se shuru hota hai)
if __name__ == "__main__":
    try:
        # User se network range input lo
        ip_range = input("Apna Network Range Daalein (e.g., 192.168.1.1/24): ")
        
        # 1. Device Discovery
        active_hosts = scan_network_layer2(ip_range)
        
        if active_hosts:
            # 2. Port Scan, Banner Grabbing aur Report Print karo
            print_scan_report(active_hosts)
            print(f"\n[INFO] Scan Pura Hua. {len(active_hosts)} active hosts mile.")
        else:
            print("\n[ERROR] Koi active host nahi mila. Network range ya Npcap driver check karein.")
            
    except KeyboardInterrupt:
        print("\n[EXIT] User dwara program roka gaya.")
    except Exception as e:
        print(f"\n[CRITICAL ERROR] Ek anukchit galti hui. Details: {e}")