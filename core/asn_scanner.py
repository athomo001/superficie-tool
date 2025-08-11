#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import socket
import time
import re
from typing import List, Optional, Dict
from config import Config
from utils.common import append_to_unified_output, print_progress
from core.dns_scanner import resolve_a_records

def whois_cymru(ip: str) -> Optional[Dict[str, str]]:
    """Consulta ASN info usando Team Cymru whois"""
    try:
        query = f" -v {ip}\n"
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(Config.WHOIS_TIMEOUT)
        sock.connect(("whois.cymru.com", 43))
        sock.sendall(query.encode())
        
        data = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
        sock.close()
        
        text = data.decode(errors="ignore").splitlines()
        
        # Buscar línea con datos (formato: ASN | IP | BGP Prefix | CC | Registry | Allocated | AS Name)
        for line in text:
            if line.strip().startswith("AS") or "AS Name" in line:
                continue
            
            parts = [p.strip() for p in line.split("|")]
            if len(parts) >= 7 and re.match(r'^\d+$', parts[0]):
                return {
                    "asn": parts[0],
                    "ip": parts[1],
                    "prefix": parts[2],
                    "cc": parts[3],
                    "registry": parts[4],
                    "allocated": parts[5],
                    "as_name": parts[6],
                }
        return None
    except Exception:
        return None

def scan_asn(domains: List[str], delay: float) -> None:
    """Escanea información ASN de múltiples dominios"""
    total = len(domains)
    for i, domain in enumerate(domains, 1):
        print_progress(i, total, domain, "ASN")
        
        ips = resolve_a_records(domain)
        lines = []
        
        if not ips:
            lines.append(f"{domain} | No se pudieron resolver IPs")
        else:
            for ip in ips:
                info = whois_cymru(ip)
                if info:
                    line = (f"{domain} | {ip} | ASN {info['asn']} | "
                           f"{info['as_name']} | {info['prefix']} | "
                           f"{info['cc']}/{info['registry']} | {info['allocated']}")
                    lines.append(line)
                else:
                    lines.append(f"{domain} | {ip} | ASN ? | Info no disponible")
                
                # Micro-delay entre consultas whois para no saturar
                time.sleep(0.2)
        
        # Escribir al archivo unificado
        append_to_unified_output(domain, "ASN", lines)
        
        if i < total:
            time.sleep(delay)
    
    print()
