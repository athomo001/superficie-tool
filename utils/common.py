#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import re
import sys
from urllib.parse import urlparse
from typing import List, Tuple, Dict
from utils.dependencies import dep_manager
from config import Config

def ensure_dir(path: str):
    """Crea directorio si no existe"""
    os.makedirs(path, exist_ok=True)

def load_targets(path: str) -> List[str]:
    """Carga lista de dominios/URLs desde archivo"""
    if not os.path.isfile(path):
        print(f"❌ Archivo no encontrado: {path}")
        sys.exit(1)
    
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            lines = f.read().splitlines()
    except Exception as e:
        print(f"❌ Error leyendo archivo {path}: {e}")
        sys.exit(1)
    
    items = []
    for line_num, line in enumerate(lines, 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        items.append(line)
    
    if not items:
        print(f"⚠️  No se encontraron dominios válidos en {path}")
        sys.exit(1)
    
    return items

def to_domain_and_url(s: str) -> Tuple[str, str]:
    """Normaliza entrada: devuelve (dominio, url_base_https)"""
    s = s.strip()
    
    # Si no tiene esquema, agregar https://
    if not re.match(r'^[a-z]+://', s, re.I):
        url = "https://" + s
    else:
        url = s
    
    try:
        parsed = urlparse(url)
        host = parsed.netloc or parsed.path
        host = host.strip()
        
        # Limpiar el host
        host = re.sub(r'/.*$', '', host).strip()
        host = host.replace(" ", "")
        
        # Remover puerto si está presente para el dominio
        domain = re.sub(r':\d+$', '', host)
        
        # URL base https
        base = f"https://{host}"
        
        return domain, base
    except Exception:
        return s, f"https://{s}"

def write_lines(path: str, lines: List[str]):
    """Escribe líneas a archivo"""
    ensure_dir(os.path.dirname(path))
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + ("\n" if lines else ""))
    except Exception as e:
        print(f"⚠️  Error escribiendo archivo {path}: {e}")

def get_parent_domain(domain: str) -> str:
    """Extrae el dominio padre de un subdominio"""
    # Lista de TLDs especiales que requieren 3 niveles
    special_tlds = [
        '.com.ar', '.com.br', '.com.mx', '.com.co', '.com.pe', '.com.cl',
        '.co.uk', '.co.za', '.co.jp', '.co.kr', '.co.in',
        '.org.uk', '.org.ar', '.org.br',
        '.net.ar', '.net.br', '.net.mx',
        '.edu.ar', '.edu.br', '.edu.mx', '.edu.co', '.edu.pe', '.edu.cl',
        '.gov.ar', '.gov.br', '.gov.mx', '.gov.co', '.gov.pe', '.gov.cl',
        '.mil.ar', '.mil.br', '.mil.mx',
        '.gob.ar', '.gob.mx', '.gob.pe', '.gob.cl'
    ]
    
    domain = domain.lower().strip()
    
    # Verificar si tiene TLD especial
    for tld in special_tlds:
        if domain.endswith(tld):
            parts = domain.split('.')
            if len(parts) >= 3:
                # Para TLD especial, tomar los últimos 3 componentes
                return '.'.join(parts[-3:])
            return domain
    
    # Para TLD normal, tomar los últimos 2 componentes
    parts = domain.split('.')
    if len(parts) >= 2:
        return '.'.join(parts[-2:])
    
    return domain

def group_domains_by_parent(domains: List[str]) -> Dict[str, List[str]]:
    """Agrupa dominios por su dominio padre"""
    from collections import defaultdict
    
    groups = defaultdict(list)
    
    for domain in domains:
        # Extraer dominio base (sin protocolo ni path)
        clean_domain, _ = to_domain_and_url(domain)
        parent = get_parent_domain(clean_domain)
        groups[parent].append(clean_domain)
    
    return dict(groups)

def format_domain_groups(domain_groups: Dict[str, List[str]]) -> List[str]:
    """Formatea grupos de dominios para mostrar"""
    lines = []
    lines.append("📊 AGRUPACIÓN POR DOMINIO PADRE")
    lines.append("=" * 50)
    lines.append("")
    
    for parent_domain, subdomains in sorted(domain_groups.items()):
        lines.append(f"🏢 DOMINIO PADRE: {parent_domain}")
        lines.append(f"   📈 Total subdominios: {len(subdomains)}")
        lines.append("   📋 Lista:")
        
        for subdomain in sorted(set(subdomains)):  # Remover duplicados y ordenar
            if subdomain == parent_domain:
                lines.append(f"      • {subdomain} (dominio principal)")
            else:
                lines.append(f"      • {subdomain}")
        
        lines.append("")
    
    return lines

def append_to_unified_output(domain: str, module_name: str, content: List[str]):
    """Agrega contenido al archivo de salida unificado"""
    filepath = Config.get_output_filepath()
    ensure_dir(os.path.dirname(filepath))
    
    try:
        with open(filepath, "a", encoding="utf-8") as f:
            # Escribir encabezado del dominio y módulo
            f.write(f"\n{'='*80}\n")
            f.write(f"DOMINIO: {domain}\n")
            f.write(f"MÓDULO: {module_name.upper()}\n")
            f.write(f"{'='*80}\n\n")
            
            # Escribir contenido
            if content:
                f.write("\n".join(content))
                f.write("\n")
            else:
                f.write("# No se encontró información\n")
            
            f.write("\n")
    except Exception as e:
        print(f"⚠️  Error escribiendo al archivo unificado {filepath}: {e}")

def initialize_unified_output():
    """Inicializa el archivo de salida unificado con cabecera"""
    from datetime import datetime
    
    filepath = Config.get_output_filepath()
    ensure_dir(os.path.dirname(filepath))
    
    try:
        with open(filepath, "w", encoding="utf-8") as f:
            f.write("SUPERFICIE TOOL - REPORTE DE RECONOCIMIENTO\n")
            f.write(f"Fecha de ejecución: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"{'='*80}\n\n")
    except Exception as e:
        print(f"⚠️  Error inicializando archivo unificado {filepath}: {e}")

def validate_domain(domain: str) -> bool:
    """Valida que el dominio tenga formato correcto"""
    # Patrón básico para validar dominios
    pattern = r'^[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?)*$'
    return bool(re.match(pattern, domain)) and len(domain) <= 253

def colorize_text(text: str, color: str = "white") -> str:
    """Colorea texto si colorama está disponible"""
    if not dep_manager.is_available('colorama'):
        return text
    
    try:
        from colorama import Fore, Style, init
        init()
        
        colors = {
            'red': Fore.RED,
            'green': Fore.GREEN,
            'yellow': Fore.YELLOW,
            'blue': Fore.BLUE,
            'cyan': Fore.CYAN,
            'magenta': Fore.MAGENTA,
            'white': Fore.WHITE
        }
        
        color_code = colors.get(color.lower(), Fore.WHITE)
        return f"{color_code}{text}{Style.RESET_ALL}"
    except:
        return text

def print_status(message: str, status: str = "info"):
    """Imprime mensaje con estado coloreado"""
    status_colors = {
        'info': 'cyan',
        'success': 'green', 
        'warning': 'yellow',
        'error': 'red'
    }
    
    status_icons = {
        'info': 'ℹ️',
        'success': '✅',
        'warning': '⚠️',
        'error': '❌'
    }
    
    color = status_colors.get(status, 'white')
    icon = status_icons.get(status, '')
    
    colored_message = colorize_text(message, color)
    print(f"{icon} {colored_message}")

def print_progress(current: int, total: int, domain: str, action: str):
    """Imprime progreso de la operación"""
    percentage = (current / total) * 100
    bar_length = 30
    filled_length = int(bar_length * current // total)
    bar = '█' * filled_length + '-' * (bar_length - filled_length)
    
    progress_text = f"[{bar}] {percentage:.1f}% ({current}/{total})"
    action_text = colorize_text(f"[{action}]", "cyan")
    domain_text = colorize_text(domain, "yellow")
    
    print(f"\r{progress_text} {action_text} {domain_text}", end='', flush=True)

def resolve_domain_ips(domains: List[str]) -> Dict[str, str]:
    """Resuelve las IPs de todos los dominios"""
    import socket
    
    domain_ips = {}
    
    for domain in domains:
        # Extraer dominio limpio
        clean_domain, _ = to_domain_and_url(domain)
        
        try:
            ip = socket.gethostbyname(clean_domain)
            domain_ips[clean_domain] = ip
        except socket.gaierror:
            domain_ips[clean_domain] = "❌ No resuelve"
        except Exception as e:
            domain_ips[clean_domain] = f"❌ Error: {str(e)}"
    
    return domain_ips

def format_ip_summary(domain_ips: Dict[str, str]) -> List[str]:
    """Formatea el resumen de IPs para mostrar"""
    lines = []
    lines.append("🌐 RESUMEN DE IPs - TODOS LOS DOMINIOS")
    lines.append("=" * 60)
    lines.append("")
    
    # Calcular ancho máximo para alineación
    max_domain_length = max(len(domain) for domain in domain_ips.keys()) if domain_ips else 0
    
    # Agrupar por IP para mostrar dominios que comparten IP
    ip_to_domains = {}
    for domain, ip in domain_ips.items():
        if ip not in ip_to_domains:
            ip_to_domains[ip] = []
        ip_to_domains[ip].append(domain)
    
    # Mostrar tabla dominio -> IP
    lines.append("📋 TABLA DOMINIO → IP:")
    lines.append("-" * 40)
    
    for domain, ip in sorted(domain_ips.items()):
        domain_padded = domain.ljust(max_domain_length)
        if ip.startswith("❌"):
            lines.append(f"   {domain_padded} → {ip}")
        else:
            lines.append(f"   {domain_padded} → {ip}")
    
    lines.append("")
    
    # Mostrar agrupación por IP
    lines.append("🔗 AGRUPACIÓN POR IP:")
    lines.append("-" * 40)
    
    for ip, domains in sorted(ip_to_domains.items()):
        if ip.startswith("❌"):
            continue  # Omitir IPs que no resolvieron
            
        if len(domains) > 1:
            lines.append(f"   📍 IP: {ip}")
            lines.append(f"      🏢 Dominios ({len(domains)}):")
            for domain in sorted(domains):
                lines.append(f"         • {domain}")
            lines.append("")
        else:
            lines.append(f"   📍 IP: {ip} → {domains[0]}")
    
    lines.append("")
    
    # Estadísticas
    total_domains = len(domain_ips)
    resolved_domains = len([ip for ip in domain_ips.values() if not ip.startswith("❌")])
    unique_ips = len(set([ip for ip in domain_ips.values() if not ip.startswith("❌")]))
    
    lines.append("📊 ESTADÍSTICAS:")
    lines.append("-" * 40)
    lines.append(f"   📈 Total dominios: {total_domains}")
    lines.append(f"   ✅ Dominios resueltos: {resolved_domains}")
    lines.append(f"   ❌ Dominios no resueltos: {total_domains - resolved_domains}")
    lines.append(f"   🌐 IPs únicas: {unique_ips}")
    
    if unique_ips < resolved_domains:
        shared_count = resolved_domains - unique_ips
        lines.append(f"   🔗 Dominios compartiendo IP: {shared_count}")
    
    lines.append("")
    
    return lines

def show_ip_summary(domains: List[str]):
    """Muestra resumen de IPs de todos los dominios y lo guarda en el archivo"""
    print_status("Resolviendo IPs de todos los dominios...", "info")
    
    # Resolver IPs
    domain_ips = resolve_domain_ips(domains)
    
    # Formatear resumen
    summary_lines = format_ip_summary(domain_ips)
    
    # Mostrar en pantalla
    print()
    for line in summary_lines:
        print(line)
    print()
    
    # Guardar en archivo
    append_to_unified_output("RESUMEN_INICIAL", "IPs DE TODOS LOS DOMINIOS", summary_lines)
    
    print_status("Resumen de IPs completado", "success")
    print()
    
    return domain_ips
