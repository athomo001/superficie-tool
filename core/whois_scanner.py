#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Módulo de análisis WHOIS
Obtiene información detallada de registro de dominios
"""

import socket
import subprocess
import re
import shutil
import os
from typing import Dict, List, Optional
import time

from utils.common import print_progress, append_to_unified_output

def check_whois_available() -> bool:
    """Verifica si el comando whois está disponible en el sistema"""
    # Primero intentar con shutil.which (PATH estándar)
    if shutil.which('whois') is not None:
        return True
    
    # En Windows, buscar en ubicaciones comunes de WinGet y otros
    if os.name == 'nt':  # Windows
        possible_paths = [
            'whois.exe',
            os.path.expanduser('~/AppData/Local/Microsoft/WinGet/Links/whois.exe'),
            'C:/Program Files/whois/whois.exe',
            'C:/Windows/System32/whois.exe',
            'C:/tools/whois.exe'
        ]
        
        for path in possible_paths:
            try:
                # Intentar ejecutar whois con --help para verificar que funciona
                subprocess.run([path, '--help'], 
                             capture_output=True, 
                             timeout=5,
                             check=False)
                return True
            except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
                continue
    
    return False

def get_whois_command() -> str:
    """Obtiene el comando whois apropiado para el sistema"""
    # Primero intentar con shutil.which (PATH estándar)
    whois_cmd = shutil.which('whois')
    if whois_cmd is not None:
        return whois_cmd
    
    # En Windows, buscar en ubicaciones comunes
    if os.name == 'nt':  # Windows
        possible_paths = [
            'whois.exe',
            os.path.expanduser('~/AppData/Local/Microsoft/WinGet/Links/whois.exe'),
            'C:/Program Files/whois/whois.exe',
            'C:/Windows/System32/whois.exe',
            'C:/tools/whois.exe'
        ]
        
        for path in possible_paths:
            try:
                # Intentar ejecutar whois con --help para verificar que funciona
                subprocess.run([path, '--help'], 
                             capture_output=True, 
                             timeout=5,
                             check=False)
                return path
            except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
                continue
    
    return 'whois'  # Fallback

def whois_query(domain: str) -> Dict[str, str]:
    """Ejecuta consulta WHOIS usando comando del sistema"""
    result = {
        "domain": domain,
        "registrar": "",
        "creation_date": "",
        "expiration_date": "",
        "name_servers": [],
        "registrant": "",
        "admin_contact": "",
        "tech_contact": "",
        "status": [],
        "raw_output": "",
        "error": ""
    }
    
    # Verificar si whois está disponible
    if not check_whois_available():
        result["error"] = "WHOIS_NOT_AVAILABLE"
        result["message"] = "Comando 'whois' no disponible. En Windows instala: 'choco install whois' o descarga Microsoft Sysinternals WHOIS"
        return result
    
    try:
        # Obtener el comando whois apropiado
        whois_cmd = get_whois_command()
        
        # Intentar con comando whois del sistema
        process = subprocess.run(
            [whois_cmd, domain], 
            capture_output=True, 
            text=True, 
            timeout=30
        )
        
        if process.returncode == 0:
            raw_output = process.stdout
            result["raw_output"] = raw_output
            
            # Parsear información común
            lines = raw_output.lower()
            
            # Registrar
            registrar_patterns = [
                r'registrar:\s*(.+)',
                r'sponsoring registrar:\s*(.+)',
                r'registrar name:\s*(.+)'
            ]
            for pattern in registrar_patterns:
                match = re.search(pattern, lines)
                if match:
                    result["registrar"] = match.group(1).strip()
                    break
            
            # Fechas
            creation_patterns = [
                r'creation date:\s*(.+)',
                r'created:\s*(.+)',
                r'registered:\s*(.+)',
                r'domain create date:\s*(.+)'
            ]
            for pattern in creation_patterns:
                match = re.search(pattern, lines)
                if match:
                    result["creation_date"] = match.group(1).strip()
                    break
            
            expiration_patterns = [
                r'expiration date:\s*(.+)',
                r'expires:\s*(.+)',
                r'expiry date:\s*(.+)',
                r'domain expiration date:\s*(.+)'
            ]
            for pattern in expiration_patterns:
                match = re.search(pattern, lines)
                if match:
                    result["expiration_date"] = match.group(1).strip()
                    break
            
            # Name servers
            ns_pattern = r'name server:\s*(.+)'
            ns_matches = re.findall(ns_pattern, lines)
            result["name_servers"] = [ns.strip() for ns in ns_matches]
            
            # Status
            status_pattern = r'status:\s*(.+)'
            status_matches = re.findall(status_pattern, lines)
            result["status"] = [status.strip() for status in status_matches]
            
        else:
            result["error"] = f"Error ejecutando whois: {process.stderr}"
            
    except subprocess.TimeoutExpired:
        result["error"] = "Timeout en consulta WHOIS"
    except FileNotFoundError:
        result["error"] = "Comando 'whois' no encontrado. Instalar: sudo apt install whois (Linux) o brew install whois (Mac)"
    except Exception as e:
        result["error"] = f"Error en consulta WHOIS: {str(e)}"
    
    return result

def format_whois_report(whois_data: Dict) -> List[str]:
    """Formatea reporte de WHOIS"""
    lines = []
    domain = whois_data["domain"]
    
    lines.append(f"🔍 WHOIS: {domain}")
    lines.append("=" * 50)
    
    if whois_data["error"]:
        if whois_data["error"] == "WHOIS_NOT_AVAILABLE":
            lines.append("⚠️ Comando WHOIS no está disponible en el sistema")
            lines.append("📋 Para instalar WHOIS:")
            lines.append("   • Windows: https://docs.microsoft.com/en-us/sysinternals/downloads/whois")
            lines.append("   • Linux: sudo apt-get install whois")
            lines.append("   • macOS: brew install whois")
        else:
            lines.append(f"❌ Error: {whois_data['error']}")
        return lines
    
    # Información básica
    if whois_data["registrar"]:
        lines.append(f"🏢 Registrar: {whois_data['registrar']}")
    
    if whois_data["creation_date"]:
        lines.append(f"📅 Fecha creación: {whois_data['creation_date']}")
    
    if whois_data["expiration_date"]:
        lines.append(f"⏰ Fecha expiración: {whois_data['expiration_date']}")
    
    # Name servers
    if whois_data["name_servers"]:
        lines.append(f"\n🌐 Servidores DNS:")
        for ns in whois_data["name_servers"]:
            lines.append(f"   • {ns}")
    
    # Status
    if whois_data["status"]:
        lines.append(f"\n📋 Estado del dominio:")
        for status in whois_data["status"]:
            lines.append(f"   • {status}")
    
    # Raw output (útil para análisis manual)
    if whois_data["raw_output"]:
        lines.append(f"\n📄 Información completa:")
        lines.append("─" * 30)
        raw_lines = whois_data["raw_output"].split('\n')
        for line in raw_lines[:20]:  # Primeras 20 líneas
            if line.strip():
                lines.append(f"   {line.strip()}")
        
        if len(raw_lines) > 20:
            lines.append(f"   ... (truncado, {len(raw_lines)} líneas totales)")
    
    return lines

def scan_whois(domains: List[str], delay: float = 1.0):
    """Escanea información WHOIS para múltiples dominios"""
    
    # Verificar si WHOIS está disponible antes de procesar
    if not check_whois_available():
        from utils.common import print_status
        print_status("⚠️  WHOIS no está disponible en el sistema", "warning")
        print_status("   Opciones para instalar WHOIS:", "info")
        print_status("   • Windows: Descargar desde https://docs.microsoft.com/en-us/sysinternals/downloads/whois", "info")
        print_status("   • Windows con Chocolatey: choco install whois", "info")
        print_status("   • Windows con WSL: sudo apt-get install whois", "info")
        print_status("   • Linux: sudo apt-get install whois", "info")
        print_status("   • macOS: brew install whois", "info")
        print_status("⏭️  Continuando sin análisis WHOIS...", "info")
        
        # Crear reporte indicando que WHOIS no está disponible
        for domain in domains:
            lines = [
                "⚠️ COMANDO WHOIS NO DISPONIBLE",
                "==================================================",
                "El comando 'whois' no está instalado en este sistema.",
                "",
                "Para instalar WHOIS:",
                "• Windows: Descargar desde Microsoft Sysinternals",
                "• Windows + Chocolatey: choco install whois", 
                "• Windows + WSL: sudo apt-get install whois",
                "• Linux: sudo apt-get install whois",
                "• macOS: brew install whois",
                "",
                "Una vez instalado, ejecuta el análisis nuevamente."
            ]
            append_to_unified_output(domain, "WHOIS", lines)
        return
    
    total = len(domains)
    
    for i, domain in enumerate(domains, 1):
        print_progress(i, total, domain, "WHOIS")
        
        # Consulta WHOIS
        whois_data = whois_query(domain)
        
        # Generar reporte
        lines = format_whois_report(whois_data)
        
        # Guardar en archivo unificado
        append_to_unified_output(domain, "WHOIS", lines)
        
        # Delay entre dominios
        if delay > 0 and i < total:
            time.sleep(delay)
