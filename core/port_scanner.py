#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Módulo de escaneo de puertos peligrosos
Detecta puertos comúnmente expuestos que pueden representar riesgos de seguridad
"""

import socket
import threading
from typing import Dict, List, Optional, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed
import time

from utils.common import print_progress, append_to_unified_output

# Puertos peligrosos comunes y sus alternativas
DANGEROUS_PORTS = {
    # SSH
    22: {
        "service": "SSH",
        "risk": "ALTO",
        "description": "Acceso SSH directo - objetivo común de ataques de fuerza bruta",
        "alternatives": [2222, 2022, 22022],
        "mitigation": "Usar puerto no estándar, autenticación por clave, fail2ban"
    },
    
    # Telnet
    23: {
        "service": "Telnet", 
        "risk": "CRÍTICO",
        "description": "Protocolo sin cifrado - credenciales en texto plano",
        "alternatives": [22],  # SSH como alternativa
        "mitigation": "DESACTIVAR - usar SSH en su lugar"
    },
    
    # FTP
    21: {
        "service": "FTP",
        "risk": "ALTO", 
        "description": "Transferencia de archivos sin cifrado",
        "alternatives": [22, 990, 989],  # SFTP, FTPS
        "mitigation": "Usar SFTP/FTPS, restringir acceso por IP"
    },
    
    # MySQL
    3306: {
        "service": "MySQL",
        "risk": "ALTO",
        "description": "Base de datos expuesta directamente",
        "alternatives": [33060, 3307],
        "mitigation": "Usar VPN, túnel SSH, restringir por IP"
    },
    
    # PostgreSQL
    5432: {
        "service": "PostgreSQL", 
        "risk": "ALTO",
        "description": "Base de datos expuesta directamente",
        "alternatives": [5433, 54320],
        "mitigation": "Usar VPN, túnel SSH, restringir por IP"
    },
    
    # Redis
    6379: {
        "service": "Redis",
        "risk": "CRÍTICO",
        "description": "Cache/DB sin autenticación por defecto",
        "alternatives": [6380, 16379],
        "mitigation": "Activar AUTH, bind a localhost, usar túnel"
    },
    
    # MongoDB
    27017: {
        "service": "MongoDB",
        "risk": "ALTO", 
        "description": "Base de datos NoSQL expuesta",
        "alternatives": [27018, 27019],
        "mitigation": "Activar autenticación, bind a localhost"
    },
    
    # VNC
    5900: {
        "service": "VNC",
        "risk": "ALTO",
        "description": "Acceso remoto al escritorio",
        "alternatives": [5901, 5902, 15900],
        "mitigation": "Usar VPN, autenticación fuerte, túnel SSH"
    },
    
    # RDP
    3389: {
        "service": "RDP (Windows)",
        "risk": "ALTO", 
        "description": "Escritorio remoto Windows - objetivo de ransomware",
        "alternatives": [3390, 33389, 13389],
        "mitigation": "Usar VPN, autenticación de dos factores, puerto no estándar"
    },
    
    # SMTP
    25: {
        "service": "SMTP",
        "risk": "MEDIO",
        "description": "Servidor de correo - puede ser usado para spam",
        "alternatives": [587, 2525],
        "mitigation": "Autenticación obligatoria, rate limiting"
    },
    
    # SMB/NetBIOS
    445: {
        "service": "SMB/CIFS",
        "risk": "ALTO",
        "description": "Compartir archivos Windows - vulnerable a exploits",
        "alternatives": [4450, 44445],
        "mitigation": "Desactivar si no es necesario, VPN, parches actualizados"
    },
    
    139: {
        "service": "NetBIOS",
        "risk": "ALTO", 
        "description": "Servicio Windows legacy - información sensible",
        "alternatives": [],
        "mitigation": "DESACTIVAR - no necesario en redes modernas"
    },
    
    # SNMP
    161: {
        "service": "SNMP",
        "risk": "MEDIO",
        "description": "Monitoreo de red - información del sistema",
        "alternatives": [1610, 16161],
        "mitigation": "SNMPv3 con cifrado, community strings fuertes"
    },
    
    # Elasticsearch
    9200: {
        "service": "Elasticsearch",
        "risk": "ALTO",
        "description": "Motor de búsqueda sin autenticación por defecto", 
        "alternatives": [9201, 19200],
        "mitigation": "Activar X-Pack Security, bind a localhost"
    },
    
    # Kubernetes API
    6443: {
        "service": "Kubernetes API",
        "risk": "CRÍTICO",
        "description": "Control total del cluster K8s",
        "alternatives": [6444, 8443],
        "mitigation": "RBAC estricto, autenticación por certificado"
    },
    
    # Docker API
    2376: {
        "service": "Docker API (TLS)",
        "risk": "ALTO",
        "description": "Control de contenedores Docker",
        "alternatives": [2377, 12376],
        "mitigation": "Certificados cliente, VPN"
    },
    
    2375: {
        "service": "Docker API (sin TLS)",
        "risk": "CRÍTICO",
        "description": "Control de contenedores sin cifrado",
        "alternatives": [2376],  # Versión con TLS
        "mitigation": "ACTIVAR TLS obligatorio o desactivar API"
    }
}

def scan_port(host: str, port: int, timeout: float = 2.0) -> bool:
    """Escanea un puerto específico"""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        return result == 0
    except:
        return False

def scan_dangerous_ports(domain: str, timeout: float = 2.0, max_workers: int = 50) -> Dict:
    """Escanea puertos peligrosos en un dominio"""
    results = {
        "domain": domain,
        "open_ports": [],
        "critical_risks": [],
        "high_risks": [],
        "medium_risks": [],
        "recommendations": []
    }
    
    try:
        # Resolver dominio a IP
        ip = socket.gethostbyname(domain)
        results["ip"] = ip
        
        ports_to_scan = list(DANGEROUS_PORTS.keys())
        
        # Escanear puertos usando threading
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_port = {
                executor.submit(scan_port, ip, port, timeout): port 
                for port in ports_to_scan
            }
            
            for future in as_completed(future_to_port):
                port = future_to_port[future]
                try:
                    is_open = future.result()
                    if is_open:
                        port_info = DANGEROUS_PORTS[port].copy()
                        port_info["port"] = port
                        results["open_ports"].append(port_info)
                        
                        # Categorizar por riesgo
                        risk_level = port_info["risk"]
                        if risk_level == "CRÍTICO":
                            results["critical_risks"].append(port_info)
                        elif risk_level == "ALTO":
                            results["high_risks"].append(port_info)
                        elif risk_level == "MEDIO":
                            results["medium_risks"].append(port_info)
                            
                except Exception as e:
                    continue
    
    except socket.gaierror:
        results["error"] = f"No se pudo resolver el dominio: {domain}"
    except Exception as e:
        results["error"] = f"Error al escanear: {str(e)}"
    
    return results

def generate_port_report(scan_result: Dict) -> List[str]:
    """Genera reporte de puertos peligrosos"""
    lines = []
    domain = scan_result["domain"]
    
    if "error" in scan_result:
        lines.append(f"❌ Error: {scan_result['error']}")
        return lines
    
    ip = scan_result.get("ip", "N/A")
    lines.append(f"🔍 Dominio: {domain} ({ip})")
    lines.append("")
    
    open_ports = scan_result["open_ports"]
    
    if not open_ports:
        lines.append("✅ No se encontraron puertos peligrosos abiertos")
        return lines
    
    lines.append(f"⚠️  PUERTOS PELIGROSOS DETECTADOS: {len(open_ports)}")
    lines.append("=" * 50)
    
    # Resumen por criticidad
    critical = len(scan_result["critical_risks"])
    high = len(scan_result["high_risks"])
    medium = len(scan_result["medium_risks"])
    
    if critical > 0:
        lines.append(f"🚨 CRÍTICO: {critical} puertos")
    if high > 0:
        lines.append(f"⚠️  ALTO: {high} puertos")
    if medium > 0:
        lines.append(f"⚡ MEDIO: {medium} puertos")
    lines.append("")
    
    # Detalles de cada puerto
    for port_info in open_ports:
        port = port_info["port"]
        service = port_info["service"]
        risk = port_info["risk"]
        desc = port_info["description"]
        alternatives = port_info["alternatives"]
        mitigation = port_info["mitigation"]
        
        risk_icon = "🚨" if risk == "CRÍTICO" else "⚠️" if risk == "ALTO" else "⚡"
        
        lines.append(f"{risk_icon} PUERTO {port} - {service} [{risk}]")
        lines.append(f"   📝 Descripción: {desc}")
        lines.append(f"   🔧 Mitigación: {mitigation}")
        
        if alternatives:
            alt_text = ", ".join(map(str, alternatives))
            lines.append(f"   🔄 Puertos alternativos: {alt_text}")
        
        lines.append("")
    
    # Recomendaciones generales
    if open_ports:
        lines.append("🛡️  RECOMENDACIONES GENERALES:")
        lines.append("• Usar firewall para restringir acceso por IP")
        lines.append("• Implementar VPN para servicios internos")
        lines.append("• Cambiar puertos por defecto a alternativas")
        lines.append("• Monitorear logs de acceso regularmente")
        lines.append("• Actualizar servicios y aplicar parches")
        lines.append("• Usar autenticación de dos factores cuando sea posible")
    
    return lines

def scan_ports(domains: List[str], delay: float = 0.5):
    """Escanea puertos peligrosos para múltiples dominios"""
    total = len(domains)
    
    for i, domain in enumerate(domains, 1):
        print_progress(i, total, domain, "PORT SCAN")
        
        # Escanear puertos
        scan_result = scan_dangerous_ports(domain)
        
        # Generar reporte
        lines = generate_port_report(scan_result)
        
        # Guardar en archivo unificado
        append_to_unified_output(domain, "PORT SCAN", lines)
        
        # Delay entre dominios
        if delay > 0 and i < total:
            time.sleep(delay)
