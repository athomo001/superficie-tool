#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import socket
import time
from typing import List, Dict
from config import Config
from utils.dependencies import dep_manager
from utils.common import append_to_unified_output, print_progress

def resolve_a_records(domain: str) -> List[str]:
    """Resuelve registros A y AAAA usando dnspython si está disponible"""
    ips = []
    
    if dep_manager.is_available('dns.resolver'):
        try:
            import dns.resolver
            r = dns.resolver.Resolver()
            r.lifetime = Config.DNS_TIMEOUT
            
            for rrtype in ["A", "AAAA"]:
                try:
                    ans = r.resolve(domain, rrtype, lifetime=Config.DNS_TIMEOUT)
                    ips.extend([str(x) for x in ans])
                except Exception:
                    pass
        except ImportError:
            pass
    
    # Fallback usando socket para registros A
    if not ips:
        try:
            _, _, addrs = socket.gethostbyname_ex(domain)
            ips.extend(addrs)
        except Exception:
            pass
    
    return sorted(set(ips))

def dns_records(domain: str) -> Dict[str, List[str]]:
    """Obtiene todos los registros DNS para un dominio"""
    out = {rr_type: [] for rr_type in Config.DNS_RECORD_TYPES}
    
    if not dep_manager.is_available('dns.resolver'):
        # Solo registros A con socket
        out["A"] = resolve_a_records(domain)
        return out
    
    try:
        import dns.resolver
        r = dns.resolver.Resolver()
        r.lifetime = Config.DNS_TIMEOUT
        
        for rr in Config.DNS_RECORD_TYPES:
            try:
                ans = r.resolve(domain, rr, lifetime=Config.DNS_TIMEOUT)
                vals = []
                for rrset in ans:
                    s = str(rrset).strip()
                    # Limpiar formato específico de registros
                    if rr == "MX":
                        s = s.rstrip('.')
                    elif rr in ["NS", "CNAME"]:
                        s = s.rstrip('.')
                    vals.append(s)
                out[rr] = vals
            except Exception:
                pass
    except ImportError:
        out["A"] = resolve_a_records(domain)
    
    return out

def scan_dns(domains: List[str], delay: float) -> None:
    """Escanea DNS de múltiples dominios"""
    total = len(domains)
    for i, domain in enumerate(domains, 1):
        print_progress(i, total, domain, "DNS")
        
        records = dns_records(domain)
        lines = []
        
        for rr_type in Config.DNS_RECORD_TYPES:
            if records.get(rr_type):
                lines.append(f"## {rr_type}")
                lines.extend(records[rr_type])
                lines.append("")  # Línea vacía entre secciones
        
        if not lines:
            lines = ["# No se encontraron registros DNS"]
        
        # Escribir al archivo unificado en lugar de archivos separados
        append_to_unified_output(domain, "DNS", lines)
        
        if i < total:  # No hacer delay en el último
            time.sleep(delay)
    
    print()  # Nueva línea después del progreso
