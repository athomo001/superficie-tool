#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Generador de reportes técnicos para Superficie Tool
Convierte reportes TXT a HTML, Markdown y TXT mejorado
"""

import os
import re
import json
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Optional, Any
from dataclasses import dataclass
from collections import defaultdict

@dataclass
class DomainData:
    """Datos estructurados de un dominio"""
    name: str
    ip: str = "Sin IP"
    dns_records: List[str] = None
    http_status: Optional[int] = None
    http_redirections: List[str] = None
    tls_valid_until: Optional[datetime] = None
    tls_issuer: str = ""
    security_headers: Dict[str, bool] = None
    dangerous_ports: List[int] = None
    port_details: List[Dict[str, Any]] = None
    ports_scanned: bool = False  # Indica si se ejecutó el escaneo de puertos
    whois_data: Dict[str, str] = None
    technologies: List[str] = None
    geolocation: Dict[str, str] = None
    ip_reputation: Dict[str, Any] = None
    favicon_hash: Optional[str] = None
    shodan_results: List[str] = None
    is_alive: bool = False
    error_message: str = ""

    def __post_init__(self):
        if self.dns_records is None:
            self.dns_records = []
        if self.http_redirections is None:
            self.http_redirections = []
        if self.security_headers is None:
            self.security_headers = {}
        if self.dangerous_ports is None:
            self.dangerous_ports = []
        if self.port_details is None:
            self.port_details = []
        if self.whois_data is None:
            self.whois_data = {}
        if self.technologies is None:
            self.technologies = []
        if self.geolocation is None:
            self.geolocation = {}
        if self.ip_reputation is None:
            self.ip_reputation = {}
        if self.shodan_results is None:
            self.shodan_results = []

class ReportParser:
    """Parser para extraer datos del reporte TXT"""
    
    def __init__(self, report_content: str):
        self.content = report_content
        self.domains = {}
        self.execution_date = None
        self.parse_report()
    
    def parse_report(self):
        """Parse principal del reporte"""
        lines = self.content.split('\n')
        current_domain = None
        current_module = None
        module_content = []
        
        for line in lines:
            line = line.strip()
            
            # Detectar fecha de ejecución
            if "Fecha de ejecución:" in line:
                date_match = re.search(r'(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})', line)
                if date_match:
                    self.execution_date = datetime.strptime(date_match.group(1), '%Y-%m-%d %H:%M:%S')
            
            # Detectar nuevo dominio (ignorar secciones de metadata)
            if line.startswith("DOMINIO:"):
                domain_name = line.replace("DOMINIO:", "").strip()
                
                # Procesar módulo anterior si existe
                if current_domain and current_module and current_domain not in ["ANÁLISIS_INICIAL", "RESUMEN_INICIAL", "ANÁLISIS"]:
                    self._process_module_content(current_domain, current_module, module_content)
                
                # Ignorar dominios de metadata
                if domain_name in ["ANÁLISIS_INICIAL", "RESUMEN_INICIAL", "ANÁLISIS"]:
                    current_domain = None
                    current_module = None
                    module_content = []
                    continue
                
                current_domain = domain_name
                if current_domain not in self.domains:
                    self.domains[current_domain] = DomainData(name=current_domain)
                module_content = []
                continue
            
            # Detectar nuevo módulo
            if line.startswith("MÓDULO:"):
                if current_domain and current_module and current_domain not in ["ANÁLISIS_INICIAL", "RESUMEN_INICIAL"]:
                    self._process_module_content(current_domain, current_module, module_content)
                
                current_module = line.replace("MÓDULO:", "").strip()
                module_content = []
                continue
            
            # Acumular contenido del módulo solo si no es metadata
            if line and not line.startswith("=") and current_domain and current_domain not in ["ANÁLISIS_INICIAL", "RESUMEN_INICIAL"]:
                module_content.append(line)
        
        # Procesar último módulo
        if current_domain and current_module and current_domain not in ["ANÁLISIS_INICIAL", "RESUMEN_INICIAL"]:
            self._process_module_content(current_domain, current_module, module_content)
            
        # Parsear información global del archivo para obtener IPs y estado
        self._parse_global_info()
    
    def _parse_global_info(self):
        """Parsea información global del archivo como IPs y estado de dominios"""
        lines = self.content.split('\n')
        
        # Buscar tabla de IPs en el resumen inicial
        for i, line in enumerate(lines):
            if "TABLA DOMINIO → IP:" in line or "→" in line:
                # Leer las siguientes líneas hasta encontrar una línea vacía o nueva sección
                j = i + 1 if "TABLA DOMINIO → IP:" in line else i
                while j < len(lines) and lines[j].strip() and not lines[j].startswith("="):
                    ip_line = lines[j].strip()
                    if "→" in ip_line:
                        parts = ip_line.split("→")
                        if len(parts) == 2:
                            domain_name = parts[0].strip()
                            ip = parts[1].strip()
                            if domain_name in self.domains:
                                self.domains[domain_name].ip = ip
                    j += 1
        
        # Buscar información de estado de dominios al final o en secciones HTTP
        for i, line in enumerate(lines):
            if "DOMINIOS VIVOS" in line or ("✅" in line and any(domain in line for domain in self.domains.keys())):
                # Leer dominios vivos
                j = i if "✅" in line else i + 1
                while j < len(lines) and not lines[j].startswith("=") and j < i + 20:  # Limitar búsqueda
                    line_content = lines[j].strip()
                    if line_content.startswith("✅"):
                        # Extraer nombre del dominio
                        domain_match = re.search(r'✅\s+([^\s]+)', line_content)
                        if domain_match:
                            domain_name = domain_match.group(1)
                            if domain_name in self.domains:
                                self.domains[domain_name].is_alive = True
                                
                                # Buscar IP en líneas siguientes
                                for k in range(j + 1, min(j + 5, len(lines))):
                                    if "IP:" in lines[k]:
                                        ip_match = re.search(r'IP:\s+([^\s]+)', lines[k])
                                        if ip_match:
                                            self.domains[domain_name].ip = ip_match.group(1)
                                    
                                    # Buscar estado HTTP
                                    if "Estado:" in lines[k]:
                                        status_match = re.search(r'Estado:\s+(\d+)', lines[k])
                                        if status_match:
                                            self.domains[domain_name].http_status = int(status_match.group(1))
                    j += 1
        
        # Buscar sección de resumen de estado de dominios
        in_status_section = False
        status_section_started = False  # Para ignorar la primera línea de separadores
        for i, line in enumerate(lines):
            line = line.strip()
            if "RESUMEN DE ESTADO DE DOMINIOS" in line:
                in_status_section = True
                status_section_started = False  # Resetear bandera
                continue
            elif in_status_section and line.startswith("="):
                if not status_section_started:
                    # Primera línea de separadores después del título, ignorar
                    status_section_started = True
                    continue
                else:
                    # Segunda línea de separadores, fin de sección
                    in_status_section = False
                    continue
            elif in_status_section and "|" in line and ("VIVO" in line or "MUERTO" in line):
                # Parsear línea: "cecasalud.cl | 104.21.112.1 | VIVO"
                parts = [p.strip() for p in line.split("|")]
                if len(parts) == 3:
                    domain_name = parts[0]
                    ip = parts[1]
                    status = parts[2]
                    
                    if domain_name in self.domains:
                        if ip != "Sin IP":
                            self.domains[domain_name].ip = ip
                        self.domains[domain_name].is_alive = (status == "VIVO")
        
        # Si no encontramos estado de dominios, marcar como vivos si tienen IP
        for domain in self.domains.values():
            if domain.ip != "Sin IP":
                domain.is_alive = True  # Asumir vivo si tiene IP
                
        # Si tenemos información ASN pero no IP, usar la primera IP de ASN
        for domain in self.domains.values():
            if domain.ip == "Sin IP" and domain.whois_data:
                # Buscar primera IP en los datos ASN
                for key, value in domain.whois_data.items():
                    if key.startswith("ASN_") and "." in key:
                        # Extraer IP del key "ASN_104.21.112.1"
                        ip = key.replace("ASN_", "")
                        domain.ip = ip
                        domain.is_alive = True
                        break
    
    def _process_module_content(self, domain_name: str, module: str, content: List[str]):
        """Procesa el contenido de un módulo específico"""
        domain = self.domains[domain_name]
        content_text = '\n'.join(content)
        
        if "DNS" in module:
            self._parse_dns(domain, content_text)
        elif "HTTP" in module:
            self._parse_http(domain, content_text)
        elif "TLS" in module:
            self._parse_tls(domain, content_text)
        elif "HEADERS" in module or "SEGURIDAD" in module:
            self._parse_security_headers(domain, content_text)
        elif "PORT" in module or "PUERTOS" in module:
            self._parse_ports(domain, content_text)
        elif "WHOIS" in module:
            self._parse_whois(domain, content_text)
        elif "TECNOLOG" in module or "TECH" in module:
            self._parse_technologies(domain, content_text)
        elif "GEO" in module or "LOCALIZ" in module:
            self._parse_geolocation(domain, content_text)
        elif "REPUTAC" in module or "ABUSE" in module:
            self._parse_ip_reputation(domain, content_text)
        elif "FAVICON" in module:
            self._parse_favicon(domain, content_text)
        elif "SHODAN" in module:
            self._parse_shodan(domain, content_text)
        elif "ASN" in module:
            self._parse_asn(domain, content_text)
    
    def _parse_ip_summary(self, content: List[str]):
        """Extrae IPs del resumen inicial"""
        for line in content:
            # Buscar líneas con formato "dominio → IP"
            if "→" in line and not line.startswith("#"):
                parts = line.split("→")
                if len(parts) == 2:
                    domain_name = parts[0].strip()
                    ip = parts[1].strip()
                    if domain_name in self.domains:
                        self.domains[domain_name].ip = ip
    
    def _parse_dns(self, domain: DomainData, content: str):
        """Extrae registros DNS"""
        lines = content.split('\n')
        current_type = None
        
        for line in lines:
            # Buscar líneas que empiecen con ## (registros DNS)
            if line.startswith("##"):
                current_type = line.replace("##", "").strip()
                domain.dns_records.append(f"{current_type}:")
            elif line.strip() and not line.startswith("#") and not line.startswith("==") and current_type:
                # Es un valor de registro DNS
                value = line.strip()
                domain.dns_records.append(f"{current_type}: {value}")
                
                # Si es un registro A y no tenemos IP, usar la primera
                if current_type == "A" and domain.ip == "Sin IP":
                    domain.ip = value
    
    def _parse_asn(self, domain: DomainData, content: str):
        """Extrae información ASN"""
        lines = content.split('\n')
        asn_numbers = set()
        
        for line in lines:
            line = line.strip()
            if not line or line.startswith('#') or line.startswith('='):
                continue
                
            # Formato: dominio | IP | ASN info | organización, país | rango | registro | fecha
            if "|" in line and ("ASN" in line or "AS" in line):
                parts = [p.strip() for p in line.split("|")]
                if len(parts) >= 4:
                    ip = parts[1]
                    asn_info = parts[2]
                    org_info = parts[3] if len(parts) > 3 else ""
                    network_range = parts[4] if len(parts) > 4 else ""
                    registry = parts[5] if len(parts) > 5 else ""
                    date = parts[6] if len(parts) > 6 else ""
                    
                    # Extraer número ASN
                    asn_match = re.search(r'ASN\s+(\d+)', asn_info)
                    if asn_match:
                        asn_number = asn_match.group(1)
                        asn_numbers.add(asn_number)
                        
                        # Almacenar datos ASN completos
                        domain.whois_data[f"ASN {ip}"] = f"AS{asn_number}"
                        domain.whois_data[f"Organización {ip}"] = org_info
                        domain.whois_data[f"Rango Red {ip}"] = network_range
                        domain.whois_data[f"Registro {ip}"] = registry
                        domain.whois_data[f"Fecha {ip}"] = date
            
            # También buscar líneas con formato "ASN: XXXXX"
            if line.startswith("ASN:") or "AS Number:" in line:
                domain.whois_data["ASN"] = line.split(":", 1)[1].strip()
        
        # Agregar ASN principal si hay múltiples
        if asn_numbers:
            # Contar occurrencias por ASN
            asn_counts = {}
            for asn in asn_numbers:
                asn_counts[asn] = asn_counts.get(asn, 0) + 1
            
            # El ASN principal es el más frecuente
            main_asn = max(asn_counts.keys(), key=lambda x: asn_counts[x])
            domain.whois_data["ASN Principal"] = f"AS{main_asn}"
    
    def _parse_http(self, domain: DomainData, content: str):
        """Extrae información HTTP"""
        lines = content.split('\n')
        for line in lines:
            # Buscar códigos de estado con redirección
            if "->" in line and any(code in line for code in ["200", "301", "302", "303", "404", "500"]):
                # Formato: 303 -> https://domain.com/
                parts = line.split("->")
                if len(parts) == 2:
                    status_code = parts[0].strip()
                    url = parts[1].strip()
                    
                    try:
                        status_num = int(status_code)
                        domain.http_status = status_num
                        domain.is_alive = 200 <= status_num < 400
                        
                        if status_num in [301, 302, 303, 307, 308]:
                            domain.http_redirections.append(f"{url} [{status_num}]")
                    except ValueError:
                        pass
    
    def _parse_tls(self, domain: DomainData, content: str):
        """Extrae información TLS"""
        lines = content.split('\n')
        for line in lines:
            # Buscar información del certificado con diferentes formatos
            if "Valid Until:" in line or "Válido hasta:" in line:
                # Buscar formato completo de fecha
                date_match = re.search(r'(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4})', line)
                if date_match:
                    try:
                        # Convertir formato "Nov 17 23:55:31 2025 GMT" a datetime
                        date_str = date_match.group(1)
                        domain.tls_valid_until = datetime.strptime(date_str, '%b %d %H:%M:%S %Y')
                    except:
                        # Fallback al formato simple YYYY-MM-DD
                        date_match = re.search(r'(\d{4}-\d{2}-\d{2})', line)
                        if date_match:
                            try:
                                domain.tls_valid_until = datetime.strptime(date_match.group(1), '%Y-%m-%d')
                            except:
                                pass
            elif "Subject CN:" in line:
                domain.tls_issuer = line.replace("Subject CN:", "").strip()
            elif "Issuer CN:" in line:
                domain.tls_issuer = line.replace("Issuer CN:", "").strip()
            elif "Issuer:" in line and not "Subject" in line:
                domain.tls_issuer = line.replace("Issuer:", "").strip()
    
    def _parse_security_headers(self, domain: DomainData, content: str):
        """Extrae headers de seguridad"""
        headers = [
            'Strict-Transport-Security', 'Content-Security-Policy', 'X-Frame-Options',
            'X-Content-Type-Options', 'Referrer-Policy', 'Permissions-Policy',
            'X-XSS-Protection'
        ]
        
        lines = content.split('\n')
        
        for header in headers:
            found = False
            for line in lines:
                if header in line:
                    found = True
                    # Verificar si está presente o ausente
                    if "<no presente>" in line or "no presente" in line.lower():
                        domain.security_headers[header] = False
                    else:
                        domain.security_headers[header] = True
                    break
            
            # Si no se menciona el header, asumir ausente
            if not found:
                domain.security_headers[header] = False
        
        # También verificar el análisis del archivo
        for line in lines:
            if "✅ Todos los headers de seguridad están presentes" in line:
                # Marcar todos como presentes si el análisis dice que están
                for header in headers:
                    domain.security_headers[header] = True
                break
            elif "Headers de seguridad presentes:" in line:
                # Extraer información del análisis
                match = re.search(r'Headers de seguridad presentes: (\d+)/(\d+)', line)
                if match:
                    present_count = int(match.group(1))
                    total_count = int(match.group(2))
                    
                    # Si todos están presentes según el análisis
                    if present_count == total_count:
                        for header in headers:
                            domain.security_headers[header] = True
    
    def _parse_ports(self, domain: DomainData, content: str):
        """Extrae puertos peligrosos con sus descripciones"""
        # Marcar que se ejecutó el escaneo de puertos
        domain.ports_scanned = True
        
        lines = content.split('\n')
        for line in lines:
            # Buscar líneas con formato "PUERTO XX - Servicio [NIVEL]"
            if "PUERTO" in line and "[" in line and "]" in line:
                port_match = re.search(r'PUERTO\s+(\d+)\s*-\s*([^[]+)\[([^\]]+)\]', line)
                if port_match:
                    port = int(port_match.group(1))
                    service = port_match.group(2).strip()
                    level = port_match.group(3).strip()
                    
                    # Almacenar como diccionario con información detallada
                    port_info = {
                        'port': port,
                        'service': service,
                        'level': level,
                        'description': self._get_port_description(port, service)
                    }
                    
                    # Convertir dangerous_ports a lista de diccionarios si es necesario
                    if not hasattr(domain, 'port_details'):
                        domain.port_details = []
                    domain.port_details.append(port_info)
                    
                    # Mantener la lista simple para compatibilidad
                    domain.dangerous_ports.append(port)
    
    def _get_port_description(self, port: int, service: str) -> str:
        """Obtiene descripción detallada del puerto"""
        port_descriptions = {
            21: "FTP - Protocolo de transferencia de archivos (sin cifrado)",
            22: "SSH - Acceso remoto seguro (objetivo de ataques de fuerza bruta)",
            23: "Telnet - Acceso remoto sin cifrado (altamente inseguro)",
            25: "SMTP - Servidor de correo (puede permitir spam)",
            53: "DNS - Servidor de nombres (posible amplificación DDoS)",
            80: "HTTP - Servidor web sin cifrado",
            110: "POP3 - Correo sin cifrado",
            111: "RPC - Llamadas a procedimientos remotos",
            135: "RPC Endpoint Mapper - Windows (WannaCry, BlueKeep)",
            139: "NetBIOS - Compartir archivos Windows",
            143: "IMAP - Correo sin cifrado",
            161: "SNMP - Gestión de red (community strings débiles)",
            389: "LDAP - Directorio sin cifrado",
            445: "SMB - Compartir archivos Windows (EternalBlue)",
            993: "IMAPS - IMAP sobre SSL",
            995: "POP3S - POP3 sobre SSL",
            1433: "MSSQL - Base de datos Microsoft SQL Server",
            1521: "Oracle DB - Base de datos Oracle",
            2049: "NFS - Sistema de archivos de red",
            3306: "MySQL - Base de datos MySQL/MariaDB",
            3389: "RDP - Escritorio remoto Windows",
            5432: "PostgreSQL - Base de datos PostgreSQL",
            5900: "VNC - Control remoto de escritorio",
            6379: "Redis - Base de datos en memoria",
            8080: "HTTP Proxy - Servidor web alternativo",
            27017: "MongoDB - Base de datos NoSQL"
        }
        
        # Si tenemos descripción específica, usarla
        if port in port_descriptions:
            return port_descriptions[port]
        
        # Si no, usar el servicio del scan
        return f"{service} - Servicio detectado en puerto no estándar"
    
    def _parse_whois(self, domain: DomainData, content: str):
        """Extrae datos WHOIS"""
        lines = content.split('\n')
        for line in lines:
            if ':' in line:
                key, value = line.split(':', 1)
                domain.whois_data[key.strip()] = value.strip()
    
    def _parse_technologies(self, domain: DomainData, content: str):
        """Extrae tecnologías detectadas"""
        lines = content.split('\n')
        for line in lines:
            if line.strip() and not line.startswith('#'):
                domain.technologies.append(line.strip())
    
    def _parse_geolocation(self, domain: DomainData, content: str):
        """Extrae geolocalización"""
        geo_fields = ['País', 'Ciudad', 'ISP', 'ASN']
        for field in geo_fields:
            match = re.search(f'{field}:\\s*([^\\n]+)', content)
            if match:
                domain.geolocation[field] = match.group(1).strip()
    
    def _parse_ip_reputation(self, domain: DomainData, content: str):
        """Extrae reputación IP"""
        if "Reportes de abuso" in content:
            abuse_match = re.search(r'Reportes de abuso:\s*(\d+)', content)
            if abuse_match:
                domain.ip_reputation['abuse_reports'] = int(abuse_match.group(1))
    
    def _parse_favicon(self, domain: DomainData, content: str):
        """Extrae hash de favicon"""
        hash_match = re.search(r'Hash mmh3:\s*([^\s]+)', content)
        if hash_match:
            domain.favicon_hash = hash_match.group(1).strip()
    
    def _parse_shodan(self, domain: DomainData, content: str):
        """Extrae resultados de Shodan"""
        lines = content.split('\n')
        for line in lines:
            if line.strip() and not line.startswith('#'):
                domain.shodan_results.append(line.strip())
    
    def _parse_domain_status(self, domain: DomainData, content: str):
        """Extrae estado del dominio"""
        if "✅" in content:
            domain.is_alive = True
        elif "❌" in content:
            domain.is_alive = False
            error_match = re.search(r'Error:\s*([^\\n]+)', content)
            if error_match:
                domain.error_message = error_match.group(1).strip()

class ReportGenerator:
    """Generador de reportes en múltiples formatos"""
    
    def __init__(self, parser: ReportParser):
        self.parser = parser
        self.domains = parser.domains
        self.execution_date = parser.execution_date or datetime.now()
    
    def calculate_criticality(self) -> str:
        """Calcula el nivel de criticidad del reporte"""
        critical_count = 0
        high_count = 0
        medium_count = 0
        
        for domain in self.domains.values():
            # CRÍTICO: Puertos peligrosos o TLS expira en <30 días
            if domain.dangerous_ports:
                critical_count += 1
            
            if domain.tls_valid_until:
                days_to_expire = (domain.tls_valid_until - datetime.now()).days
                if days_to_expire < 30:
                    critical_count += 1
                elif days_to_expire < 60:
                    high_count += 1
            
            # MEDIO: Headers de seguridad faltantes
            if domain.security_headers:
                missing_headers = sum(1 for present in domain.security_headers.values() if not present)
                if missing_headers > 0:
                    medium_count += 1
        
        if critical_count > 0:
            return "CRÍTICO"
        elif high_count > 0:
            return "ALTO"
        elif medium_count > 0:
            return "MEDIO"
        else:
            return "BAJO"
    
    def calculate_kpis(self) -> Dict[str, Any]:
        """Calcula KPIs del reporte"""
        total_domains = len(self.domains)
        alive_domains = sum(1 for d in self.domains.values() if d.is_alive)
        unique_ips = len(set(d.ip for d in self.domains.values() if d.ip != "Sin IP"))
        dangerous_ports_total = sum(len(d.dangerous_ports) for d in self.domains.values())
        
        certs_expiring = 0
        for domain in self.domains.values():
            if domain.tls_valid_until:
                days_to_expire = (domain.tls_valid_until - datetime.now()).days
                if days_to_expire < 60:
                    certs_expiring += 1
        
        redirections_total = sum(len(d.http_redirections) for d in self.domains.values())
        
        return {
            'total_domains': total_domains,
            'alive_domains': alive_domains,
            'unique_ips': unique_ips,
            'dangerous_ports': dangerous_ports_total,
            'certs_expiring': certs_expiring,
            'redirections': redirections_total
        }
    
    def generate_html(self, base_name: str) -> str:
        """Genera reporte HTML responsivo con modo oscuro"""
        kpis = self.calculate_kpis()
        criticality = self.calculate_criticality()
        
        html_content = f"""<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Superficie Tool - Reporte de Reconocimiento</title>
    <style>
        :root {{
            --bg-color: #ffffff;
            --text-color: #333333;
            --border-color: #e0e0e0;
            --card-bg: #f8f9fa;
            --primary-color: #007bff;
            --success-color: #28a745;
            --warning-color: #ffc107;
            --danger-color: #dc3545;
            --info-color: #17a2b8;
        }}
        
        [data-theme="dark"] {{
            --bg-color: #1a1a1a;
            --text-color: #ffffff;
            --border-color: #333333;
            --card-bg: #2d2d2d;
            --primary-color: #4dabf7;
            --success-color: #51cf66;
            --warning-color: #ffd43b;
            --danger-color: #ff6b6b;
            --info-color: #22b8cf;
        }}
        
        * {{
            margin: 0;
            padding: 0;
            box-sizing: border-box;
        }}
        
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background-color: var(--bg-color);
            color: var(--text-color);
            line-height: 1.6;
            transition: all 0.3s ease;
        }}
        
        .container {{
            max-width: 1600px;
            margin: 0 auto;
            padding: 20px;
        }}
        
        .header {{
            display: flex;
            justify-content: space-between;
            align-items: center;
            margin-bottom: 40px;
            padding: 50px 40px;
            background: var(--card-bg);
            border-radius: 12px;
            border: 2px solid var(--border-color);
            min-height: 160px;
        }}
        
        .header-left {{
            text-align: left;
            flex: 1;
        }}
        
        .header-right {{
            flex-shrink: 0;
            margin-left: 20px;
        }}
        
        .header h1 {{
            font-size: 2.5rem;
            font-weight: 700;
            margin-bottom: 0.5rem;
            color: var(--primary-color);
        }}
        
        .header p {{
            font-size: 1.1rem;
            color: var(--text-color);
            opacity: 0.8;
        }}
        
        /* Responsive header */
        @media (max-width: 768px) {{
            .header {{
                flex-direction: column;
                text-align: center;
                padding: 30px 20px;
            }}
            
            .header-left {{
                text-align: center;
                margin-bottom: 20px;
            }}
            
            .header-right {{
                margin-left: 0;
            }}
            
            .header h1 {{
                font-size: 2rem;
            }}
        }}
        
        .theme-toggle {{
            position: fixed;
            top: 20px;
            right: 20px;
            padding: 10px;
            background: var(--primary-color);
            color: white;
            border: none;
            border-radius: 5px;
            cursor: pointer;
        }}
        
        .badge {{
            display: inline-block;
            padding: 12px 24px;
            border-radius: 25px;
            font-weight: 700;
            font-size: 1.1rem;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            box-shadow: 0 2px 8px rgba(0,0,0,0.15);
        }}
        
        .badge.critico {{ background: var(--danger-color); color: white; }}
        .badge.alto {{ background: var(--warning-color); color: black; }}
        .badge.medio {{ background: var(--info-color); color: white; }}
        .badge.bajo {{ background: var(--success-color); color: white; }}
        
        .kpis {{
            display: grid;
            grid-template-columns: repeat(6, 1fr);
            gap: 15px;
            margin-bottom: 30px;
            padding: 20px;
            background: var(--card-bg);
            border-radius: 12px;
            border: 2px solid var(--border-color);
        }}
        
        .kpi-card {{
            background: var(--bg-color);
            padding: 15px 10px;
            border-radius: 8px;
            border: 1px solid var(--border-color);
            text-align: center;
            transition: transform 0.2s ease, box-shadow 0.2s ease;
        }}
        
        .kpi-card:hover {{
            transform: translateY(-2px);
            box-shadow: 0 4px 12px rgba(0,0,0,0.1);
        }}
        
        .kpi-value {{
            font-size: 1.4em;
            font-weight: 700;
            color: var(--primary-color);
            margin-bottom: 4px;
        }}
        
        .kpi-value.danger {{
            color: var(--danger-color);
        }}
        
        .kpi-card div:last-child {{
            font-size: 0.75rem;
            color: var(--text-color);
            opacity: 0.8;
            font-weight: 500;
            line-height: 1.2;
        }}
        
        /* Responsive KPIs */
        @media (max-width: 1024px) {{
            .kpis {{
                grid-template-columns: repeat(3, 1fr);
                padding: 15px;
                gap: 12px;
            }}
        }}
        
        @media (max-width: 576px) {{
            .kpis {{
                grid-template-columns: repeat(2, 1fr);
                padding: 15px;
                gap: 10px;
            }}
            
            .kpi-card {{
                padding: 12px 8px;
            }}
            
            .kpi-value {{
                font-size: 1.2em;
            }}
            
            .kpi-card div:last-child {{
                font-size: 0.7rem;
            }}
        }}
        
        .filters {{
            margin-bottom: 20px;
            padding: 15px;
            background: var(--card-bg);
            border-radius: 10px;
            border: 1px solid var(--border-color);
        }}
        
        .filters input, .filters button {{
            margin: 5px;
            padding: 8px 12px;
            border: 1px solid var(--border-color);
            border-radius: 5px;
            background: var(--bg-color);
            color: var(--text-color);
        }}
        
        /* Grilla de resultados de dominios - CSS Grid más ancho */
        .domains-grid {{
            display: grid;
            gap: 20px;
            margin-top: 20px;
            grid-template-columns: repeat(2, 1fr);
            grid-auto-rows: min-content;
            align-items: start;
            max-width: 100%;
        }}
        
        .domains-grid > .domain-section {{
            /* Remover propiedades de flexbox */
        }}
        
        /* Layout siempre 2×N - simplificado */
        .domains-grid.single-item {{
            grid-template-columns: 1fr;
            max-width: 600px;
            margin: 20px auto 0;
        }}
        
        /* Para pantallas grandes: mantener 2×N */
        @media (min-width: 1200px) {{
            .domains-grid {{
                grid-template-columns: repeat(2, 1fr);
                gap: 30px;
            }}
        }}
        
        /* Para tablets: mantener 2×N */
        @media (max-width: 1024px) {{
            .domains-grid {{
                grid-template-columns: repeat(2, 1fr);
                gap: 20px;
            }}
            
            .domains-grid.single-item {{
                max-width: 100%;
                margin: 20px 0 0;
            }}
        }}
        
        /* Para móviles: cambiar a 1×N */
        @media (max-width: 768px) {{
            .domains-grid,
            .domains-grid.single-item {{
                grid-template-columns: 1fr;
                gap: 20px;
                max-width: 100%;
                margin: 20px 0 0;
            }}
        }}
        
        /* Para móviles pequeños */
        @media (max-width: 480px) {{
            .domains-grid,
            .domains-grid.single-item,
            .domains-grid.two-items,
            .domains-grid.multi-items {{
                grid-template-columns: 1fr;
                gap: 15px;
            }}
        }}
        
        .domain-section {{
            margin-bottom: 0;
            border: 2px solid var(--border-color);
            border-radius: 12px;
            overflow: hidden;
            transition: transform 0.2s ease, box-shadow 0.2s ease, height 0.3s ease;
            display: flex;
            flex-direction: column;
            height: auto;
            min-height: auto;
            min-width: 500px;
        }}
        
        .domain-section:hover {{
            transform: translateY(-2px);
            box-shadow: 0 6px 20px rgba(0,0,0,0.1);
        }}
        
        .domain-header {{
            background: var(--card-bg);
            padding: 15px 12px;
            cursor: pointer;
            display: flex;
            justify-content: space-between;
            align-items: flex-start;
            border-bottom: 1px solid var(--border-color);
            flex-wrap: wrap;
            gap: 8px;
        }}
        
        .domain-header h3 {{
            margin: 0;
            font-size: 1.1rem;
            font-weight: 600;
            flex: 1;
            min-width: 200px;
            word-break: break-word;
        }}
        
        .domain-info {{
            display: flex;
            flex-wrap: wrap;
            gap: 6px;
            align-items: center;
            justify-content: flex-end;
            flex: 1;
            min-width: 200px;
        }}
        
        .domain-header:hover {{
            background: var(--primary-color);
            color: white;
        }}
        
        .domain-content {{
            max-height: 0;
            overflow: hidden;
            padding: 0 25px;
            background: var(--bg-color);
            transition: max-height 0.3s ease, padding 0.3s ease;
            height: auto;
        }}
        
        .domain-content.active {{
            max-height: 10000px;
            height: auto;
            padding: 25px;
            overflow: visible;
        }}
        
        .module-section {{
            margin-bottom: 20px;
            border: 1px solid var(--border-color);
            border-radius: 5px;
            overflow: visible;
        }}
        
        .module-header {{
            background: var(--card-bg);
            padding: 10px 15px;
            cursor: pointer;
            font-weight: bold;
        }}
        
        .module-content {{
            display: none;
            padding: 15px;
            overflow: visible;
            max-height: none;
        }}
        
        .module-content.active {{
            display: block;
            overflow: visible;
        }}
        
        table {{
            width: 100%;
            border-collapse: collapse;
            margin: 10px 0;
            table-layout: auto;
            overflow: visible;
            word-wrap: break-word;
        }}
        
        /* Contenedor con scroll para tablas largas ASN */
        .asn-table-container {{
            max-height: 400px;
            overflow-y: auto;
            border: 1px solid var(--border-color);
            border-radius: 8px;
            margin: 10px 0;
        }}
        
        .asn-table-container table {{
            margin: 0;
            border-radius: 0;
        }}
        
        .asn-table-container::-webkit-scrollbar {{
            width: 8px;
        }}
        
        .asn-table-container::-webkit-scrollbar-track {{
            background: var(--bg-color);
        }}
        
        .asn-table-container::-webkit-scrollbar-thumb {{
            background: var(--border-color);
            border-radius: 4px;
        }}
        
        .asn-table-container::-webkit-scrollbar-thumb:hover {{
            background: var(--primary-color);
        }}
        
        th, td {{
            padding: 12px 15px;
            text-align: left;
            border: 1px solid var(--border-color);
            vertical-align: top;
            word-wrap: break-word;
            overflow-wrap: break-word;
            hyphens: auto;
        }}
        
        th {{
            background: var(--card-bg);
            font-weight: bold;
        }}
        
        tr:nth-child(even) {{
            background: var(--card-bg);
        }}
        
        /* Celdas de estado con mejor espaciado pero flexibles */
        td:last-child {{
            min-width: 100px;
            padding: 10px 12px;
            word-wrap: break-word;
        }}
        
        /* Todas las celdas pueden expandirse verticalmente */
        td {{
            white-space: normal;
            word-break: break-word;
            line-height: 1.4;
        }}
        
        .status-badge {{
            display: inline-block;
            padding: 4px 10px;
            border-radius: 12px;
            font-size: 0.75em;
            font-weight: bold;
            text-align: center;
            min-width: 60px;
            margin: 2px 0;
            box-shadow: 0 1px 3px rgba(0,0,0,0.2);
        }}
        
        .status-success {{ 
            background: var(--success-color); 
            color: white; 
            border: 1px solid rgba(255,255,255,0.3);
        }}
        .status-warning {{ 
            background: var(--warning-color); 
            color: #333; 
            border: 1px solid rgba(0,0,0,0.2);
        }}
        .status-danger {{ 
            background: var(--danger-color); 
            color: white; 
            border: 1px solid rgba(255,255,255,0.3);
        }}
        
        .danger-badge {{ animation: pulse 2s infinite; }}
        .warning-badge {{ animation: pulse 3s infinite; }}
        
        @keyframes pulse {{
            0% {{ opacity: 1; }}
            50% {{ opacity: 0.7; }}
            100% {{ opacity: 1; }}
        }}
        
        .no-data {{
            text-align: center;
            padding: 20px;
            color: #666;
            font-style: italic;
        }}
        
        .copy-btn, .download-btn {{
            background: var(--primary-color);
            color: white;
            border: none;
            padding: 5px 10px;
            border-radius: 3px;
            cursor: pointer;
            margin: 5px;
        }}
        
        .footer {{
            text-align: center;
            margin-top: 50px;
            padding: 20px;
            color: #666;
            border-top: 1px solid var(--border-color);
        }}
        
        @media (max-width: 768px) {{
            .container {{
                padding: 10px;
            }}
            
            .kpis {{
                grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            }}
            
            th, td {{
                padding: 5px 8px;
                font-size: 0.9em;
            }}
        }}
    </style>
</head>
<body>
    <button class="theme-toggle" onclick="toggleTheme()">🌙/☀️</button>
    
    <div class="container">
        <div class="header">
            <div class="header-left">
                <h1>🛡️ Superficie Tool - Reporte de Reconocimiento</h1>
                <p>Fecha: {self.execution_date.strftime('%Y-%m-%d %H:%M:%S')}</p>
            </div>
            <div class="header-right">
                <div class="badge {criticality.lower()}">{criticality}</div>
            </div>
        </div>
        
        <div class="kpis">
            <div class="kpi-card">
                <div class="kpi-value">{kpis['total_domains']}</div>
                <div>Dominios Totales</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-value">{kpis['alive_domains']}</div>
                <div>Dominios Vivos</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-value">{kpis['unique_ips']}</div>
                <div>IPs Únicas</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-value{' danger' if kpis['dangerous_ports'] > 0 else ''}">{kpis['dangerous_ports']}</div>
                <div>Puertos Peligrosos</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-value">{kpis['certs_expiring']}</div>
                <div>Certs. por Vencer</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-value">{kpis['redirections']}</div>
                <div>Redirecciones</div>
            </div>
        </div>
        
        <div class="filters">
            <input type="text" id="searchInput" placeholder="🔍 Buscar dominio..." onkeyup="filterDomains()">
            <button onclick="expandAll()">📂 Expandir Todos</button>
            <button class="download-btn" onclick="downloadHTML()">📥 Descargar HTML</button>
        </div>
        
        <div id="domainsContainer" class="domains-grid">
"""
        
        # Generar secciones por dominio
        for domain_name, domain in self.domains.items():
            html_content += self._generate_domain_section_html(domain_name, domain)
        
        html_content += """
        </div>
    </div>
    
    <script>
        function toggleTheme() {
            const body = document.body;
            const currentTheme = body.getAttribute('data-theme');
            body.setAttribute('data-theme', currentTheme === 'dark' ? 'light' : 'dark');
            localStorage.setItem('theme', body.getAttribute('data-theme'));
        }
        
        function toggleDomain(domainName) {
            const content = document.getElementById('domain-' + domainName.replace(/\\./g, '-'));
            content.classList.toggle('active');
            
            // Forzar reorganización completa del grid con delay más largo
            setTimeout(() => {
                forceGridReorganization();
            }, 400); // Más tiempo para que termine la animación
        }
        
        function forceGridReorganization() {
            const container = document.getElementById('domainsContainer');
            const sections = Array.from(container.querySelectorAll('.domain-section'));
            
            // Remover todos los elementos
            sections.forEach(section => section.remove());
            
            // Forzar reflow
            container.offsetHeight;
            
            // Reagregar todos los elementos
            sections.forEach(section => container.appendChild(section));
            
            // Ajustar layout
            const visibleDomains = document.querySelectorAll('.domain-section:not([style*="display: none"])');
            adjustGridLayout(container, visibleDomains.length);
        }
        
        function toggleModule(domainName, moduleName) {
            const content = document.getElementById('module-' + domainName.replace(/\\./g, '-') + '-' + moduleName.replace(/\\s/g, '-'));
            content.classList.toggle('active');
        }
        
        function filterDomains() {
            const input = document.getElementById('searchInput');
            const filter = input.value.toLowerCase();
            const domains = document.querySelectorAll('.domain-section');
            const container = document.getElementById('domainsContainer');
            
            let visibleCount = 0;
            domains.forEach(domain => {
                const domainName = domain.querySelector('.domain-header h3').textContent.toLowerCase();
                const isVisible = domainName.includes(filter);
                domain.style.display = isVisible ? 'block' : 'none';
                if (isVisible) visibleCount++;
            });
            
            // Ajustar grilla según cantidad visible
            adjustGridLayout(container, visibleCount);
        }
        
        function adjustGridLayout(container, visibleCount) {
            // Solo manejar el caso de 1 item (centrado)
            container.classList.remove('single-item');
            
            if (visibleCount === 1) {
                container.classList.add('single-item');
            }
            // Para 2 o más items, usar el grid 2×N por defecto
            
            // Forzar recálculo del layout CSS Grid
            container.style.display = 'none';
            container.offsetHeight; // Trigger reflow
            container.style.display = 'grid';
        }
        
        function copySection(elementId) {
            const element = document.getElementById(elementId);
            const text = element.innerText;
            navigator.clipboard.writeText(text).then(() => {
                alert('Sección copiada al portapapeles');
            });
        }
        
        function downloadHTML() {
            const html = document.documentElement.outerHTML;
            const blob = new Blob([html], {type: 'text/html'});
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = 'superficie_report.html';
            document.body.appendChild(a);
            a.click();
            document.body.removeChild(a);
            URL.revokeObjectURL(url);
        }
        
        function expandAll() {
            const domains = document.querySelectorAll('.domain-content');
            const modules = document.querySelectorAll('.module-content');
            const button = event.target;
            const isExpanding = button.textContent.includes('Expandir');
            
            domains.forEach(domain => {
                if (isExpanding) {
                    domain.classList.add('active');
                } else {
                    domain.classList.remove('active');
                }
            });
            
            modules.forEach(module => {
                if (isExpanding) {
                    module.classList.add('active');
                } else {
                    module.classList.remove('active');
                }
            });
            
            button.textContent = isExpanding ? '📁 Contraer Todos' : '📂 Expandir Todos';
        }
        
        // Auto-expandir TODOS los dominios al cargar
        window.addEventListener('DOMContentLoaded', () => {
            const savedTheme = localStorage.getItem('theme') || 'light';
            document.body.setAttribute('data-theme', savedTheme);
            
            // Inicializar layout según cantidad de dominios
            const container = document.getElementById('domainsContainer');
            const totalDomains = document.querySelectorAll('.domain-section').length;
            adjustGridLayout(container, totalDomains);
            
            // Auto-expandir TODOS los dominios (vivos y muertos)
            const domains = document.querySelectorAll('.domain-section');
            domains.forEach(domain => {
                const content = domain.querySelector('.domain-content');
                if (content) {
                    content.classList.add('active');
                    
                    // Expandir TODOS los módulos
                    const modules = content.querySelectorAll('.module-content');
                    modules.forEach(module => {
                        module.classList.add('active');
                    });
                }
            });
        });
    </script>
</body>
</html>"""
        
        return html_content
    
    def _generate_domain_section_html(self, domain_name: str, domain: DomainData) -> str:
        """Genera sección HTML para un dominio"""
        status_class = "success" if domain.is_alive else "danger"
        status_text = "✅ Vivo" if domain.is_alive else "❌ Muerto"
        
        # Agregar badges de alerta para puertos peligrosos
        alert_badges = ""
        if domain.dangerous_ports:
            alert_badges += f'<span class="status-badge status-danger danger-badge">🚨 {len(domain.dangerous_ports)} Puertos</span>'
        
        if domain.tls_valid_until:
            days_to_expire = (domain.tls_valid_until - datetime.now()).days
            if days_to_expire < 30:
                alert_badges += f'<span class="status-badge status-danger">🔒 Expira en {days_to_expire}d</span>'
            elif days_to_expire < 60:
                alert_badges += f'<span class="status-badge status-warning warning-badge">🔒 Expira en {days_to_expire}d</span>'
        
        if domain.security_headers:
            missing_headers = sum(1 for present in domain.security_headers.values() if not present)
            if missing_headers > 0:
                alert_badges += f'<span class="status-badge status-warning warning-badge">⚠️ {missing_headers} Headers</span>'
        
        safe_domain_name = domain_name.replace('.', '-')
        
        html = f"""
        <div class="domain-section" data-domain="{domain_name}">
            <div class="domain-header" onclick="toggleDomain('{domain_name}')">
                <h3>🌐 {domain_name}</h3>
                <div class="domain-info">
                    <span class="status-badge status-{status_class}">{status_text}</span>
                    <span>📍 {domain.ip}</span>
                    {alert_badges}
                    <span>▼</span>
                </div>
            </div>
            <div class="domain-content" id="domain-{safe_domain_name}">
                <button class="copy-btn" onclick="copySection('domain-{safe_domain_name}')">📋 Copiar Sección</button>
        """
        
        # Módulos con información disponible
        modules = []
        
        if domain.dns_records:
            modules.append(("DNS", self._format_dns_module(domain)))
            
        if domain.http_status:
            modules.append(("HTTP", self._format_http_module(domain)))
            
        if domain.tls_valid_until or domain.tls_issuer:
            modules.append(("TLS", self._format_tls_module(domain)))
            
        if domain.security_headers:
            modules.append(("Headers", self._format_headers_module(domain)))
            
        if domain.ports_scanned:  # Mostrar siempre si se ejecutó el escaneo
            modules.append(("🚨 Puertos Peligrosos", self._format_ports_module(domain)))
            
        if domain.whois_data:
            modules.append(("WHOIS", self._format_whois_module(domain)))
            
        if domain.technologies:
            modules.append(("Tecnologías", self._format_technologies_module(domain)))
            
        if domain.geolocation:
            modules.append(("Geolocalización", self._format_geo_module(domain)))
            
        if domain.ip_reputation:
            modules.append(("Reputación", self._format_reputation_module(domain)))
            
        if domain.favicon_hash or domain.shodan_results:
            modules.append(("Favicon/Shodan", self._format_favicon_module(domain)))
            
        # Verificar si hay información ASN en whois_data
        if domain.whois_data and any("ASN" in key for key in domain.whois_data.keys()):
            modules.append(("🌐 ASN", self._format_asn_module(domain)))
        
        # Solo mostrar módulos que tienen contenido
        for module_name, module_content in modules:
            if module_content and module_content != "<p>Sin información</p>":
                safe_module_name = module_name.replace(' ', '-').replace('🚨', 'alert')
                html += f"""
                <div class="module-section">
                    <div class="module-header" onclick="toggleModule('{domain_name}', '{module_name}')">
                        📋 {module_name} ▼
                    </div>
                    <div class="module-content" id="module-{safe_domain_name}-{safe_module_name}">
                        {module_content}
                    </div>
                </div>
                """
        
        # Si no hay módulos, mostrar mensaje
        if not modules or all(not content or content == "<p>Sin información</p>" for _, content in modules):
            html += '<p class="no-data">ℹ️ No hay información detallada disponible para este dominio.</p>'
        
        html += """
            </div>
        </div>
        """
        
        return html
    
    def _format_dns_module(self, domain: DomainData) -> str:
        """Formatea módulo DNS para HTML"""
        if not domain.dns_records:
            return "<p>Sin registros DNS</p>"
        
        html = "<table><tr><th>Tipo</th><th>Valor</th></tr>"
        for record in domain.dns_records:
            if ':' in record:
                tipo, valor = record.split(':', 1)
                html += f"<tr><td>{tipo.strip()}</td><td>{valor.strip()}</td></tr>"
        html += "</table>"
        return html
    
    def _format_http_module(self, domain: DomainData) -> str:
        """Formatea módulo HTTP para HTML"""
        if not domain.http_status:
            return "<p>Sin información HTTP</p>"
        
        status_class = "success" if 200 <= domain.http_status < 300 else "warning" if 300 <= domain.http_status < 400 else "danger"
        
        html = f'<p>Estado: <span class="status-badge status-{status_class}">{domain.http_status}</span></p>'
        
        if domain.http_redirections:
            html += "<h4>Redirecciones:</h4><ul>"
            for redirect in domain.http_redirections:
                html += f"<li>{redirect}</li>"
            html += "</ul>"
        
        return html
    
    def _format_tls_module(self, domain: DomainData) -> str:
        """Formatea módulo TLS para HTML"""
        if not domain.tls_valid_until and not domain.tls_issuer:
            return "<p>Sin certificado TLS</p>"
        
        # Si tenemos al menos alguna información TLS
        html = "<table><tr><th>Campo</th><th>Valor</th></tr>"
        
        if domain.tls_valid_until:
            days_to_expire = (domain.tls_valid_until - datetime.now()).days
            expire_class = "danger" if days_to_expire < 30 else "warning" if days_to_expire < 60 else "success"
            
            html += f"<tr><td>Válido hasta</td><td>{domain.tls_valid_until.strftime('%Y-%m-%d')}</td></tr>"
            html += f"<tr><td>Expira en</td><td><span class='status-badge status-{expire_class}'>{days_to_expire} días</span></td></tr>"
        
        if domain.tls_issuer:
            html += f"<tr><td>Emisor</td><td>{domain.tls_issuer}</td></tr>"
        
        html += "</table>"
        return html
    
    def _format_headers_module(self, domain: DomainData) -> str:
        """Formatea módulo Headers para HTML"""
        if not domain.security_headers:
            return "<p>Sin información de headers</p>"
        
        html = "<table><tr><th>Header</th><th>Estado</th></tr>"
        for header, present in domain.security_headers.items():
            status = "✅ Presente" if present else "⚠️ Ausente"
            status_class = "success" if present else "warning"
            html += f'<tr><td>{header}</td><td><span class="status-badge status-{status_class}">{status}</span></td></tr>'
        html += "</table>"
        return html
    
    def _format_ports_module(self, domain: DomainData) -> str:
        """Formatea módulo Puertos para HTML"""
        if not domain.dangerous_ports:
            return "<p>✅ Sin puertos peligrosos detectados</p>"
        
        html = "<table><tr><th>Puerto</th><th>Servicio</th><th>Descripción</th><th>Estado</th></tr>"
        
        # Usar port_details si está disponible, sino usar dangerous_ports básico
        if hasattr(domain, 'port_details') and domain.port_details:
            for port_info in domain.port_details:
                port = port_info['port']
                service = port_info['service']
                level = port_info['level']
                description = port_info['description']
                
                level_class = "danger" if level == "ALTO" else "warning" if level == "MEDIO" else "info"
                level_emoji = "🚨" if level == "ALTO" else "⚠️" if level == "MEDIO" else "ℹ️"
                
                html += f'''<tr>
                    <td><strong>{port}</strong></td>
                    <td>{service}</td>
                    <td title="{description}">{description}</td>
                    <td><span class="status-badge status-{level_class}">{level_emoji} {level}</span></td>
                </tr>'''
        else:
            # Fallback para puertos sin detalles
            for port in domain.dangerous_ports:
                description = self._get_port_description(port, "Unknown")
                html += f'''<tr>
                    <td><strong>{port}</strong></td>
                    <td>Desconocido</td>
                    <td title="{description}">{description}</td>
                    <td><span class="status-badge status-danger">🚨 Abierto</span></td>
                </tr>'''
        
        html += "</table>"
        return html
    
    def _format_whois_module(self, domain: DomainData) -> str:
        """Formatea módulo WHOIS para HTML"""
        if not domain.whois_data:
            return "<p>Sin información WHOIS</p>"
        
        html = "<table><tr><th>Campo</th><th>Valor</th></tr>"
        for key, value in domain.whois_data.items():
            html += f"<tr><td>{key}</td><td>{value}</td></tr>"
        html += "</table>"
        return html
    
    def _format_technologies_module(self, domain: DomainData) -> str:
        """Formatea módulo Tecnologías para HTML"""
        if not domain.technologies:
            return "<p>Sin tecnologías detectadas</p>"
        
        html = "<ul>"
        for tech in domain.technologies:
            html += f"<li>{tech}</li>"
        html += "</ul>"
        return html
    
    def _format_geo_module(self, domain: DomainData) -> str:
        """Formatea módulo Geolocalización para HTML"""
        if not domain.geolocation:
            return "<p>Sin información de geolocalización</p>"
        
        html = "<table><tr><th>Campo</th><th>Valor</th></tr>"
        for key, value in domain.geolocation.items():
            html += f"<tr><td>{key}</td><td>{value}</td></tr>"
        html += "</table>"
        return html
    
    def _format_reputation_module(self, domain: DomainData) -> str:
        """Formatea módulo Reputación para HTML"""
        if not domain.ip_reputation:
            return "<p>Sin información de reputación</p>"
        
        abuse_count = domain.ip_reputation.get('abuse_reports', 0)
        status_class = "danger" if abuse_count > 0 else "success"
        
        return f'<p>Reportes de abuso: <span class="status-badge status-{status_class}">{abuse_count}</span></p>'
    
    def _format_favicon_module(self, domain: DomainData) -> str:
        """Formatea módulo Favicon/Shodan para HTML"""
        html = ""
        
        if domain.favicon_hash:
            html += f"<p><strong>Hash Favicon:</strong> {domain.favicon_hash}</p>"
            html += f"<p><strong>Query Shodan:</strong> <code>http.favicon.hash:{domain.favicon_hash}</code></p>"
        
        if domain.shodan_results:
            html += "<h4>Resultados Shodan:</h4><ul>"
            for result in domain.shodan_results:
                html += f"<li>{result}</li>"
            html += "</ul>"
        
        return html if html else "<p>Sin información de favicon/Shodan</p>"
    
    def _format_asn_module(self, domain: DomainData) -> str:
        """Formatea módulo ASN para HTML"""
        if not domain.whois_data:
            return "<p>Sin información ASN</p>"
        
        # Buscar campos relacionados con ASN
        asn_fields = {}
        ips_processed = set()
        
        # Primero agregar ASN principal si existe
        if "ASN Principal" in domain.whois_data:
            asn_fields["ASN Principal"] = domain.whois_data["ASN Principal"]
        
        # Procesar datos por IP para mantener orden
        for key, value in domain.whois_data.items():
            if key.startswith("ASN "):
                ip = key.replace("ASN ", "")
                if ip not in ips_processed:
                    ips_processed.add(ip)
                    asn_fields[f"ASN {ip}"] = value
                    
                    # Agregar información adicional de esta IP
                    if f"Organización {ip}" in domain.whois_data:
                        asn_fields[f"Organización {ip}"] = domain.whois_data[f"Organización {ip}"]
                    if f"Rango Red {ip}" in domain.whois_data:
                        asn_fields[f"Rango Red {ip}"] = domain.whois_data[f"Rango Red {ip}"]
                    if f"Registro {ip}" in domain.whois_data:
                        asn_fields[f"Registro {ip}"] = domain.whois_data[f"Registro {ip}"]
                    if f"Fecha {ip}" in domain.whois_data:
                        asn_fields[f"Fecha {ip}"] = domain.whois_data[f"Fecha {ip}"]
        
        # Si no encontramos datos estructurados, buscar cualquier campo ASN
        if not asn_fields:
            asn_fields = {key: value for key, value in domain.whois_data.items() 
                         if "ASN" in key.upper() or key in ["ISP", "Organization"]}
        
        if not asn_fields:
            return "<p>Sin información ASN</p>"
        
        # Crear tabla
        table_html = "<table><tr><th>Campo</th><th>Valor</th></tr>"
        
        for key, value in asn_fields.items():
            display_key = key.replace("_", " ").title()
            # Aplicar estilos especiales para mejor legibilidad
            if "Principal" in key:
                table_html += f"<tr><td><strong>{display_key}</strong></td><td><strong>{value}</strong></td></tr>"
            elif any(word in key for word in ["ASN", "Organización"]):
                table_html += f"<tr><td><strong>{display_key}</strong></td><td>{value}</td></tr>"
            else:
                table_html += f"<tr><td>{display_key}</td><td>{value}</td></tr>"
        
        table_html += "</table>"
        
        # Si hay muchas entradas (más de 10 filas), usar contenedor con scroll
        if len(asn_fields) > 10:
            return f'<div class="asn-table-container">{table_html}</div><p style="font-size: 0.9em; color: var(--text-color); opacity: 0.7; margin: 5px 0;"><em>📋 {len(asn_fields)} entradas ASN (scroll para ver más)</em></p>'
        else:
            return table_html
    
    def generate_markdown(self, base_name: str) -> str:
        """Genera reporte en formato Markdown"""
        kpis = self.calculate_kpis()
        criticality = self.calculate_criticality()
        
        md_content = f"""# 🛡️ Superficie Tool - Reporte de Reconocimiento

**Fecha:** {self.execution_date.strftime('%Y-%m-%d %H:%M:%S')}  
**Estado:** {criticality}

## 📊 KPIs del Reporte

| Métrica | Valor |
|---------|-------|
| Dominios Totales | {kpis['total_domains']} |
| Dominios Vivos | {kpis['alive_domains']} |
| IPs Únicas | {kpis['unique_ips']} |
| Puertos Peligrosos | {kpis['dangerous_ports']} |
| Certificados por Vencer | {kpis['certs_expiring']} |
| Redirecciones | {kpis['redirections']} |

## 🎯 Hallazgos Clave

"""
        
        # Generar hallazgos clave
        findings = self._generate_key_findings()
        for finding in findings:
            md_content += f"- {finding}\n"
        
        md_content += "\n## 🌐 Análisis por Dominio\n\n"
        
        # Generar secciones por dominio
        for domain_name, domain in self.domains.items():
            md_content += self._generate_domain_section_md(domain_name, domain)
        
        md_content += f"""
## ✅ Checklist de Mitigaciones

### Crítico 🔴
- [ ] Cerrar puertos peligrosos expuestos
- [ ] Renovar certificados TLS que expiran en <30 días

### Alto 🟠  
- [ ] Planificar renovación de certificados que expiran en 30-60 días
- [ ] Revisar configuración de servicios en puertos sensibles

### Medio 🟡
- [ ] Implementar headers de seguridad faltantes
- [ ] Configurar políticas CSP y HSTS

### Bajo 🟢
- [ ] Mantener monitoreo continuo
- [ ] Documentar configuraciones actuales

---
*Reporte generado por Superficie Tool - {self.execution_date.strftime('%Y-%m-%d %H:%M:%S')}*
"""
        
        return md_content
    
    def _generate_key_findings(self) -> List[str]:
        """Genera lista de hallazgos clave con emojis"""
        findings = []
        
        for domain_name, domain in self.domains.items():
            # Puertos peligrosos
            if domain.dangerous_ports:
                findings.append(f"🔴 **{domain_name}** tiene puertos peligrosos abiertos: {', '.join(map(str, domain.dangerous_ports))}")
            
            # Certificados por expirar
            if domain.tls_valid_until:
                days_to_expire = (domain.tls_valid_until - datetime.now()).days
                if days_to_expire < 30:
                    findings.append(f"🔴 **{domain_name}** certificado TLS expira en {days_to_expire} días")
                elif days_to_expire < 60:
                    findings.append(f"🟠 **{domain_name}** certificado TLS expira en {days_to_expire} días")
            
            # Headers de seguridad
            if domain.security_headers:
                missing_headers = [h for h, present in domain.security_headers.items() if not present]
                if missing_headers:
                    findings.append(f"🟡 **{domain_name}** headers de seguridad faltantes: {', '.join(missing_headers)}")
            
            # Dominios muertos
            if not domain.is_alive:
                findings.append(f"🟡 **{domain_name}** no responde: {domain.error_message}")
        
        if not findings:
            findings.append("🟢 No se encontraron hallazgos críticos")
        
        return findings
    
    def _generate_domain_section_md(self, domain_name: str, domain: DomainData) -> str:
        """Genera sección Markdown para un dominio"""
        status = "✅ Vivo" if domain.is_alive else "❌ Muerto"
        
        md = f"""### 🌐 {domain_name}

**Estado:** {status}  
**IP:** {domain.ip}

"""
        
        # DNS
        if domain.dns_records:
            md += "#### 📋 Registros DNS\n\n"
            md += "| Tipo | Valor |\n|------|-------|\n"
            for record in domain.dns_records:
                if ':' in record:
                    tipo, valor = record.split(':', 1)
                    md += f"| {tipo.strip()} | {valor.strip()} |\n"
            md += "\n"
        
        # TLS
        if domain.tls_valid_until:
            days_to_expire = (domain.tls_valid_until - datetime.now()).days
            emoji = "🔴" if days_to_expire < 30 else "🟠" if days_to_expire < 60 else "🟢"
            md += f"#### 🔒 TLS\n\n"
            md += f"- **Válido hasta:** {domain.tls_valid_until.strftime('%Y-%m-%d')}\n"
            md += f"- **Expira en:** {emoji} {days_to_expire} días\n"
            md += f"- **Emisor:** {domain.tls_issuer}\n\n"
        
        # Puertos
        if domain.dangerous_ports:
            md += "#### 🚨 Puertos Peligrosos\n\n"
            for port in domain.dangerous_ports:
                md += f"- **Puerto {port}:** 🔴 Abierto\n"
            md += "\n"
        
        # Headers de seguridad
        if domain.security_headers:
            md += "#### 🛡️ Headers de Seguridad\n\n"
            md += "| Header | Estado |\n|--------|--------|\n"
            for header, present in domain.security_headers.items():
                status_emoji = "✅" if present else "⚠️"
                status_text = "Presente" if present else "Ausente"
                md += f"| {header} | {status_emoji} {status_text} |\n"
            md += "\n"
        
        # Tecnologías
        if domain.technologies:
            md += "#### 💻 Tecnologías\n\n"
            for tech in domain.technologies:
                md += f"- {tech}\n"
            md += "\n"
        
        return md
    
    def generate_txt(self, base_name: str) -> str:
        """Genera reporte en formato TXT mejorado"""
        kpis = self.calculate_kpis()
        criticality = self.calculate_criticality()
        
        txt_content = f"""SUPERFICIE TOOL - REPORTE DE RECONOCIMIENTO
{'='*60}

Fecha de ejecución: {self.execution_date.strftime('%Y-%m-%d %H:%M:%S')}
Estado del reporte: {criticality}

RESUMEN EJECUTIVO
{'-'*30}

Dominios analizados: {kpis['total_domains']}
Dominios vivos: {kpis['alive_domains']}
IPs únicas identificadas: {kpis['unique_ips']}
Puertos peligrosos detectados: {kpis['dangerous_ports']}
Certificados por vencer: {kpis['certs_expiring']}
Redirecciones encontradas: {kpis['redirections']}

HALLAZGOS PRINCIPALES
{'-'*30}

"""
        
        findings = self._generate_key_findings()
        for finding in findings:
            # Limpiar markdown para TXT
            clean_finding = finding.replace('**', '').replace('🔴', '[CRITICO]').replace('🟠', '[ALTO]').replace('🟡', '[MEDIO]').replace('🟢', '[BAJO]')
            txt_content += f"• {clean_finding}\n"
        
        txt_content += f"\n\nANÁLISIS DETALLADO POR DOMINIO\n{'='*60}\n\n"
        
        # Análisis por dominio
        for domain_name, domain in self.domains.items():
            txt_content += self._generate_domain_section_txt(domain_name, domain)
        
        txt_content += f"""
RECOMENDACIONES DE MITIGACIÓN
{'-'*40}

CRÍTICO:
- Cerrar inmediatamente puertos peligrosos expuestos
- Renovar certificados TLS que expiran en menos de 30 días

ALTO:
- Planificar renovación de certificados que expiran en 30-60 días
- Revisar configuración de servicios en puertos sensibles

MEDIO:
- Implementar headers de seguridad faltantes
- Configurar políticas CSP y HSTS apropiadas

BAJO:
- Mantener monitoreo continuo de la superficie de ataque
- Documentar todas las configuraciones actuales

{'-'*60}
Reporte generado por Superficie Tool
{self.execution_date.strftime('%Y-%m-%d %H:%M:%S')}
"""
        
        return txt_content
    
    def _generate_domain_section_txt(self, domain_name: str, domain: DomainData) -> str:
        """Genera sección TXT para un dominio"""
        status = "VIVO" if domain.is_alive else "MUERTO"
        
        txt = f"""{domain_name}
{'-'*len(domain_name)}

Estado: {status}
IP: {domain.ip}

"""
        
        if domain.dns_records:
            txt += "Registros DNS:\n"
            for record in domain.dns_records:
                txt += f"  • {record}\n"
            txt += "\n"
        
        if domain.tls_valid_until:
            days_to_expire = (domain.tls_valid_until - datetime.now()).days
            criticality_txt = "CRITICO" if days_to_expire < 30 else "ALTO" if days_to_expire < 60 else "NORMAL"
            txt += f"Certificado TLS:\n"
            txt += f"  • Válido hasta: {domain.tls_valid_until.strftime('%Y-%m-%d')}\n"
            txt += f"  • Expira en: {days_to_expire} días [{criticality_txt}]\n"
            txt += f"  • Emisor: {domain.tls_issuer}\n\n"
        
        if domain.dangerous_ports:
            txt += "Puertos peligrosos detectados:\n"
            for port in domain.dangerous_ports:
                txt += f"  • Puerto {port}: ABIERTO [CRITICO]\n"
            txt += "\n"
        
        if domain.security_headers:
            txt += "Headers de seguridad:\n"
            for header, present in domain.security_headers.items():
                status_txt = "PRESENTE" if present else "AUSENTE"
                txt += f"  • {header}: {status_txt}\n"
            txt += "\n"
        
        if domain.technologies:
            txt += "Tecnologías detectadas:\n"
            for tech in domain.technologies:
                txt += f"  • {tech}\n"
            txt += "\n"
        
        return txt + "\n"

def generate_reports(report_file: str, output_format: str = "txt", base_name: str = None) -> List[str]:
    """
    Función principal para generar reportes
    
    Args:
        report_file: Ruta al archivo de reporte TXT
        output_format: Formato de salida ("html", "md", "both", "txt")
        base_name: Nombre base para los archivos (opcional)
    
    Returns:
        Lista de rutas de archivos generados
    """
    
    # Leer archivo de reporte
    try:
        with open(report_file, 'r', encoding='utf-8') as f:
            content = f.read()
    except Exception as e:
        raise Exception(f"Error leyendo archivo de reporte: {e}")
    
    # Generar nombre base si no se proporciona
    if not base_name:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        base_name = f"superficie_{timestamp}"
    
    # Parsear reporte
    parser = ReportParser(content)
    generator = ReportGenerator(parser)
    
    # Calcular criticidad y KPIs para resumen
    criticality = generator.calculate_criticality()
    kpis = generator.calculate_kpis()
    
    # Mostrar resumen en consola
    print(f"""
🛡️  RESUMEN DEL REPORTE
{'='*40}
Estado: {criticality}
Dominios: {kpis['total_domains']} total, {kpis['alive_domains']} vivos
IPs únicas: {kpis['unique_ips']}
Puertos peligrosos: {kpis['dangerous_ports']}
Certificados por vencer: {kpis['certs_expiring']}
{'='*40}
""")
    
    generated_files = []
    
    # Asegurar que existe el directorio salida
    output_dir = "salida"
    os.makedirs(output_dir, exist_ok=True)
    
    # Generar archivos según formato solicitado
    if output_format in ["html", "both"]:
        html_content = generator.generate_html(base_name)
        html_file = os.path.join(output_dir, f"{base_name}.html")
        with open(html_file, 'w', encoding='utf-8') as f:
            f.write(html_content)
        generated_files.append(html_file)
        print(f"✅ Generado: {html_file}")
    
    if output_format in ["md", "both"]:
        md_content = generator.generate_markdown(base_name)
        md_file = os.path.join(output_dir, f"{base_name}.md")
        with open(md_file, 'w', encoding='utf-8') as f:
            f.write(md_content)
        generated_files.append(md_file)
        print(f"✅ Generado: {md_file}")
    
    if output_format == "txt" or (output_format not in ["html", "md", "both"]):
        txt_content = generator.generate_txt(base_name)
        txt_file = os.path.join(output_dir, f"{base_name}.txt")
        with open(txt_file, 'w', encoding='utf-8') as f:
            f.write(txt_content)
        generated_files.append(txt_file)
        print(f"✅ Generado: {txt_file}")
    
    print(f"\n🎉 Reportes generados en: {', '.join(generated_files)}")
    return generated_files

if __name__ == "__main__":
    import argparse
    
    parser = argparse.ArgumentParser(description="Generador de reportes para Superficie Tool")
    parser.add_argument("reporte", help="Archivo de reporte TXT a procesar")
    parser.add_argument("--out", choices=["html", "md", "both", "txt"], default="txt",
                        help="Formato de salida (default: txt)")
    parser.add_argument("--name", help="Nombre base para archivos (default: superficie_YYYYMMDD_HHMMSS)")
    
    args = parser.parse_args()
    
    try:
        generate_reports(args.reporte, args.out, args.name)
    except Exception as e:
        print(f"❌ Error: {e}")
