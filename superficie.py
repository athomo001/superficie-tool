#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Superficie Tool - Herramienta de reconocimiento de superficie de ataque

Una herramienta modular para recopilar información de dominios/URLs incluyendo:
- Registros DNS
- Información ASN
- Análisis HTTP/HTTPS
- Certificados TLS
- Headers de seguridad  
- Hashes de favicon para Shodan

Autor: Desarrollado por el equipo
Versión: 2.0
"""

import sys
import os
import argparse
import time
from typing import List

# Agregar el directorio actual al path para imports
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config import Config
from utils.dependencies import dep_manager
from utils.common import (
    load_targets, to_domain_and_url, validate_domain, 
    print_status, colorize_text, ensure_dir, initialize_unified_output,
    group_domains_by_parent, format_domain_groups, append_to_unified_output,
    show_ip_summary
)

# Importar módulos principales
from core.dns_scanner import scan_dns
from core.asn_scanner import scan_asn 
from core.http_scanner import scan_http, scan_security_headers
from core.tls_scanner import scan_tls
from core.favicon_scanner import scan_favicon
from core.port_scanner import scan_ports
from core.whois_scanner import scan_whois
from core.subdomain_scanner import scan_subdomains
from core.tech_scanner import scan_technologies
from core.geolocation_scanner import scan_geolocation
from core.abuseipdb_scanner import scan_ip_reputation
from core.virustotal_scanner import check_virustotal_domain, format_virustotal_results, apply_virustotal_delay
from core.shodan_scanner import scan_favicon as scan_shodan, setup_shodan_api_key, get_shodan_api_key

def scan_virustotal_module(domain: str) -> List[str]:
    """
    Función wrapper para integrar VirusTotal en el sistema de módulos.
    """
    lines = []
    try:
        print_status(f"Analizando {domain} con VirusTotal...", "info")
        
        # Aplicar delay específico de VirusTotal si usa API
        apply_virustotal_delay()
        
        # Analizar dominio
        vt_results = check_virustotal_domain(domain)
        
        # Formatear resultados
        formatted_lines = format_virustotal_results(vt_results)
        lines.extend(formatted_lines)
        
        return lines
        
    except Exception as e:
        error_msg = f"Error en análisis VirusTotal: {str(e)}"
        print_status(error_msg, "error")
        return [f"❌ {error_msg}"]

def setup_dependencies(auto_install: bool = False) -> bool:
    """Configura las dependencias necesarias"""
    
    # Verificar dependencias requeridas
    if not dep_manager.ensure_required_dependencies():
        print_status("Error: No se pudieron instalar las dependencias requeridas", "error")
        return False
    
    # Verificar dependencias opcionales
    missing_optional = dep_manager.get_missing_optional()
    
    if missing_optional and auto_install:
        print_status("Instalando dependencias opcionales...", "info")
        dep_manager.install_optional_dependencies()
    elif missing_optional:
        print_status(f"Dependencias opcionales disponibles: {', '.join(missing_optional)}", "warning")
        print_status("Usa --install-deps para instalarlas automáticamente", "info")
    
    return True

def print_banner():
    """Imprime banner de la aplicación"""
    banner = f"""
{colorize_text('╔══════════════════════════════════════════════════════════════╗', 'cyan')}
{colorize_text('║', 'cyan')}                    {colorize_text('SUPERFICIE TOOL v2.0', 'yellow')}                    {colorize_text('║', 'cyan')}
{colorize_text('║', 'cyan')}              {colorize_text('Herramienta de Reconocimiento', 'white')}              {colorize_text('║', 'cyan')}
{colorize_text('╚══════════════════════════════════════════════════════════════╝', 'cyan')}
"""
    print(banner)

def show_menu() -> str:
    """Muestra el menú interactivo y retorna la opción elegida"""
    # Verificar si hay API de Shodan configurada
    has_shodan_api = get_shodan_api_key() is not None
    
    menu = f"""
{colorize_text('📋 MÓDULOS BÁSICOS:', 'cyan')}

{colorize_text('[1]', 'yellow')} DNS básico (A/AAAA/CNAME/NS/MX/TXT)
{colorize_text('[2]', 'yellow')} ASN y prefijo (Team Cymru) por IP resuelta  
{colorize_text('[3]', 'yellow')} HTTP: cadena de redirecciones + headers finales
{colorize_text('[4]', 'yellow')} TLS: resumen de certificado (emisor/validez)
{colorize_text('[5]', 'yellow')} Headers de seguridad (HSTS, CSP, XFO, etc.)
{colorize_text('[6]', 'yellow')} Puertos peligrosos (SSH, FTP, DB, etc.)

{colorize_text('📋 RECONOCIMIENTO PASIVO (Sin API):', 'green')}

{colorize_text('[7]', 'green')} WHOIS detallado (registrar, fechas, contactos)
{colorize_text('[8]', 'green')} Subdominios via crt.sh y CertSpotter
{colorize_text('[9]', 'green')} Tecnologías web (frameworks, CMS, librerías)
{colorize_text('[10]', 'green')} Geolocalización IP (país, ciudad, ISP)
{colorize_text('[11]', 'green')} Reputación IP (AbuseIPDB + fuentes públicas)
{colorize_text('[12]', 'green')} Análisis VirusTotal (dominio/IP + delay automático)
{colorize_text('[13]', 'cyan')} Ejecutar TODO Básico + Pasivo (1→12)

{colorize_text('📋 MÓDULOS ESPECIALES:', 'magenta')}

{colorize_text('[14]', 'cyan')} Favicon hash (mmh3) + query de Shodan
{colorize_text('[15]', 'cyan')} Favicon + búsqueda automática en Shodan {'✅ (API configurada)' if has_shodan_api else '❌ (requiere API)'}
{colorize_text('[A]', 'green')} Ejecutar TODO COMPLETO {'(incluye Shodan API)' if has_shodan_api else '(sin Shodan API)'}

{colorize_text('📋 ANÁLISIS:', 'white')}

{colorize_text('[I]', 'cyan')} Mostrar resumen de IPs de todos los dominios
{colorize_text('[G]', 'cyan')} Mostrar agrupación por dominio padre
{colorize_text('[C]', 'cyan')} Configurar API key de Shodan
{colorize_text('[0]', 'red')} Salir

"""
    print(menu)
    return input(f"{colorize_text('➤ Elige opción:', 'green')} ").strip()

def validate_domains(domains: List[str]) -> List[str]:
    """Valida y normaliza la lista de dominios"""
    valid_domains = []
    invalid_count = 0
    
    for domain_input in domains:
        domain, _ = to_domain_and_url(domain_input)
        
        if validate_domain(domain):
            valid_domains.append(domain)
        else:
            print_status(f"Dominio inválido ignorado: {domain_input}", "warning")
            invalid_count += 1
    
    # Remover duplicados manteniendo orden
    seen = set()
    unique_domains = []
    for domain in valid_domains:
        if domain not in seen:
            seen.add(domain)
            unique_domains.append(domain)
    
    print_status(f"Dominios válidos cargados: {len(unique_domains)}", "success")
    if invalid_count > 0:
        print_status(f"Dominios inválidos ignorados: {invalid_count}", "warning")
    
    return unique_domains

def run_interactive_mode(domains: List[str], delay: float):
    """Ejecuta el modo interactivo"""
    ensure_dir(Config.OUTPUT_DIR)
    initialize_unified_output()
    
    # Mostrar resumen de IPs al comienzo
    show_ip_summary(domains)
    
    # Mostrar agrupación inicial
    domain_groups = group_domains_by_parent(domains)
    group_lines = format_domain_groups(domain_groups)
    append_to_unified_output("ANÁLISIS_INICIAL", "AGRUPACIÓN POR DOMINIO", group_lines)
    
    while True:
        option = show_menu()
        
        if option == "0":
            print_status(f"Resultados guardados en: {Config.get_output_filepath()}", "success")
            break
            
        elif option == "1":
            if not dep_manager.is_available('dns.resolver'):
                print_status("Para DNS avanzado instala: pip install dnspython", "warning")
            print_status("Iniciando escaneo DNS...", "info")
            scan_dns(domains, delay)
            print_status("Escaneo DNS completado", "success")
            
        elif option == "2":
            print_status("Iniciando escaneo ASN...", "info")
            scan_asn(domains, delay)
            print_status("Escaneo ASN completado", "success")
            
        elif option == "3":
            print_status("Iniciando escaneo HTTP...", "info")
            scan_http(domains, delay)
            print_status("Escaneo HTTP completado", "success")
            
        elif option == "4":
            print_status("Iniciando escaneo TLS...", "info")
            scan_tls(domains, delay)
            print_status("Escaneo TLS completado", "success")
            
        elif option == "5":
            print_status("Iniciando escaneo de headers de seguridad...", "info")
            scan_security_headers(domains, delay)
            print_status("Escaneo de headers completado", "success")
            
        elif option == "6":
            print_status("Iniciando escaneo de puertos peligrosos...", "info")
            scan_ports(domains, delay)
            print_status("Escaneo de puertos completado", "success")
            
        elif option == "7":
            print_status("Iniciando escaneo WHOIS...", "info")
            scan_whois(domains, delay)
            print_status("Escaneo WHOIS completado", "success")
            
        elif option == "8":
            print_status("Iniciando búsqueda de subdominios...", "info")
            scan_subdomains(domains, delay)
            print_status("Búsqueda de subdominios completada", "success")
            
        elif option == "9":
            print_status("Iniciando detección de tecnologías...", "info")
            scan_technologies(domains, delay)
            print_status("Detección de tecnologías completada", "success")
            
        elif option == "10":
            print_status("Iniciando geolocalización IP...", "info")
            scan_geolocation(domains, delay)
            print_status("Geolocalización IP completada", "success")
            
        elif option == "11":
            print_status("Iniciando análisis de reputación IP...", "info")
            scan_ip_reputation(domains, delay)
            print_status("Análisis de reputación IP completado", "success")
            
        elif option == "12":
            print_status("Iniciando análisis VirusTotal...", "info")
            for domain in domains:
                lines = scan_virustotal_module(domain)
                append_to_unified_output(domain, "VIRUSTOTAL", lines)
            print_status("Análisis VirusTotal completado", "success")
            
        elif option == "13":
            print_status("Ejecutando módulos básicos + reconocimiento pasivo (1→12)...", "info")
            
            # Lista de módulos básicos + pasivos (actualizada para incluir VirusTotal)
            all_basic_modules = [
                ("DNS", scan_dns),
                ("ASN", scan_asn),
                ("HTTP", scan_http),
                ("TLS", scan_tls),
                ("Headers", scan_security_headers),
                ("Puertos", scan_ports),
                ("WHOIS", scan_whois),
                ("Subdominios", scan_subdomains),
                ("Tecnologías", scan_technologies),
                ("Geolocalización", scan_geolocation),
                ("Reputación IP", scan_ip_reputation),
                ("VirusTotal", lambda d, delay: None)  # Manejo especial para VirusTotal
            ]
            
            for module_name, scan_func in all_basic_modules:
                print_status(f"Ejecutando módulo {module_name}...", "info")
                if module_name == "VirusTotal":
                    # Manejo especial para VirusTotal
                    for domain in domains:
                        lines = scan_virustotal_module(domain)
                        append_to_unified_output(domain, "VIRUSTOTAL", lines)
                else:
                    scan_func(domains, delay)
                print_status(f"Módulo {module_name} completado", "success")
            
            print_status("¡Escaneo completo de módulos básicos + pasivos finalizado!", "success")
            
        elif option == "14":
            if not dep_manager.is_available('mmh3'):
                print_status("Para favicon hash instala: pip install mmh3", "warning")
            print_status("Iniciando escaneo de favicon...", "info")
            scan_favicon(domains, delay)
            print_status("Escaneo de favicon completado", "success")
            
        elif option == "15":
            if not dep_manager.is_available('mmh3'):
                print_status("Para favicon hash instala: pip install mmh3", "warning")
            
            # Verificar si hay API de Shodan configurada
            api_key = get_shodan_api_key()
            if not api_key:
                print_status("❌ No se encontró API key de Shodan configurada", "warning")
                print_status("Usa opción [C] para configurar la API key", "info")
                continue
                
            print_status("Iniciando escaneo de favicon con búsqueda en Shodan...", "info")
            scan_shodan(domains, delay, use_api=True)
            print_status("Escaneo de favicon con Shodan completado", "success")
            
        elif option.upper() == "A":
            print_status("Ejecutando escaneo COMPLETO (todos los módulos)...", "info")
            
            # Todos los módulos básicos y pasivos
            all_modules = [
                ("DNS", scan_dns),
                ("ASN", scan_asn), 
                ("HTTP", scan_http),
                ("TLS", scan_tls),
                ("Headers", scan_security_headers),
                ("Puertos", scan_ports),
                ("WHOIS", scan_whois),
                ("Subdominios", scan_subdomains),
                ("Tecnologías", scan_technologies),
                ("Geolocalización", scan_geolocation),
                ("Reputación IP", scan_ip_reputation)
            ]
            
            # Módulos especiales
            special_modules = [
                ("Favicon", scan_favicon)
            ]
            
            # Verificar si incluir Shodan API
            api_key = get_shodan_api_key()
            if api_key:
                special_modules.append(("Shodan", lambda d, delay: scan_shodan(d, delay, use_api=True)))
                print_status("✅ API de Shodan configurada - se incluirá búsqueda automática", "success")
            else:
                print_status("⚠️  API de Shodan no configurada - solo hash de favicon", "warning")
            
            complete_modules = all_modules + special_modules
            
            for module_name, scan_func in complete_modules:
                print_status(f"Ejecutando módulo {module_name}...", "info")
                scan_func(domains, delay)
                print_status(f"Módulo {module_name} completado", "success")
            
            print_status("¡Escaneo COMPLETO finalizado!", "success")
            
        elif option.upper() == "I":
            print_status("Mostrando resumen de IPs...", "info")
            show_ip_summary(domains)
            
        elif option.upper() == "G":
            print_status("Mostrando agrupación por dominio padre...", "info")
            domain_groups = group_domains_by_parent(domains)
            group_lines = format_domain_groups(domain_groups)
            
            # Mostrar en pantalla
            print()
            for line in group_lines:
                print(line)
            print()
            
            # También guardar en archivo
            append_to_unified_output("ANÁLISIS", "AGRUPACIÓN POR DOMINIO", group_lines)
            print_status("Agrupación guardada en archivo de salida", "success")
            
        elif option.upper() == "C":
            setup_shodan_api_key()
            print()  # Línea en blanco después de configuración
            
        else:
            print_status("Opción no válida", "error")
        
        print()  # Línea en blanco entre operaciones

def run_batch_mode(domains: List[str], delay: float, modules: List[str], use_shodan_api: bool = False):
    """Ejecuta modo batch con módulos específicos"""
    ensure_dir(Config.OUTPUT_DIR)
    initialize_unified_output()
    
    # Mostrar resumen de IPs al comienzo
    show_ip_summary(domains)
    
    # Agregar agrupación inicial
    domain_groups = group_domains_by_parent(domains)
    group_lines = format_domain_groups(domain_groups)
    append_to_unified_output("ANÁLISIS_INICIAL", "AGRUPACIÓN POR DOMINIO", group_lines)
    
    module_map = {
        'dns': ('DNS', scan_dns),
        'asn': ('ASN', scan_asn),
        'http': ('HTTP', scan_http), 
        'tls': ('TLS', scan_tls),
        'headers': ('Headers de seguridad', scan_security_headers),
        'ports': ('Puertos peligrosos', scan_ports),
        'whois': ('WHOIS', scan_whois),
        'subdomains': ('Subdominios', scan_subdomains),
        'tech': ('Tecnologías web', scan_technologies),
        'geolocation': ('Geolocalización IP', scan_geolocation),
        'abuseipdb': ('Reputación IP (AbuseIPDB)', scan_ip_reputation),
        'virustotal': ('Análisis VirusTotal', lambda d, delay: scan_virustotal_module(d)),
        'favicon': ('Favicon', scan_favicon),
        'shodan': ('Favicon + Shodan', lambda d, delay: scan_shodan(d, delay, use_api=True)),
        'all': ('Todos los módulos', None)
    }
    
    if 'all' in modules:
        # Módulos básicos y pasivos siempre incluidos (actualizado para incluir VirusTotal)
        modules = ['dns', 'asn', 'http', 'tls', 'headers', 'ports', 'whois', 'subdomains', 'tech', 'geolocation', 'abuseipdb', 'virustotal', 'favicon']
        
        # Verificar si incluir Shodan según configuración
        if use_shodan_api:
            api_key = get_shodan_api_key()
            if api_key:
                modules.append('shodan')
                print_status("✅ API de Shodan configurada - se incluirá búsqueda automática", "success")
            else:
                print_status("⚠️  API de Shodan no configurada - se omitirá módulo Shodan", "warning")
                print_status("Usa --setup-shodan para configurar la API key", "info")
    
    for module in modules:
        if module not in module_map:
            print_status(f"Módulo desconocido: {module}", "error")
            continue
        
        # Verificar dependencias específicas para Shodan
        if module == 'shodan':
            api_key = get_shodan_api_key()
            if not api_key:
                print_status("❌ Módulo Shodan omitido: API key no configurada", "warning")
                continue
        
        # Manejo especial para VirusTotal
        if module == 'virustotal':
            print_status("Ejecutando módulo VirusTotal...", "info")
            for domain in domains:
                lines = scan_virustotal_module(domain)
                append_to_unified_output(domain, "VIRUSTOTAL", lines)
            print_status("Módulo VirusTotal completado", "success")
            continue
            
        module_name, scan_func = module_map[module]
        print_status(f"Ejecutando módulo {module_name}...", "info")
        scan_func(domains, delay)
        print_status(f"Módulo {module_name} completado", "success")
    
    print_status(f"Resultados guardados en: {Config.get_output_filepath()}", "success")

def create_parser() -> argparse.ArgumentParser:
    """Crea el parser de argumentos"""
    parser = argparse.ArgumentParser(
        description="Superficie Tool - Herramienta de reconocimiento de superficie de ataque",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Ejemplos de uso:

  # Modo interactivo (recomendado para principiantes)
  python superficie.py targets.txt

  # Escaneo completo con delay personalizado
  python superficie.py targets.txt --delay 2.0

  # Ejecutar módulos específicos en modo batch
  python superficie.py targets.txt --batch --modules dns http tls

  # Instalar dependencias automáticamente
  python superficie.py targets.txt --install-deps

  # Escaneo completo en modo batch
  python superficie.py targets.txt --batch --modules all

Formato del archivo de targets:
  - Un dominio o URL por línea
  - Acepta dominios simples: example.com
  - Acepta URLs completas: https://example.com
  - Líneas que empiecen con # son comentarios
        """
    )
    
    parser.add_argument(
        'targets_file',
        help='Archivo con dominios/URLs objetivo (uno por línea)'
    )
    
    parser.add_argument(
        '--delay', '-d',
        type=float,
        default=Config.DEFAULT_DELAY,
        help=f'Delay entre dominios en segundos (default: {Config.DEFAULT_DELAY})'
    )
    
    parser.add_argument(
        '--batch', '-b',
        action='store_true',
        help='Modo batch (no interactivo)'
    )
    
    parser.add_argument(
        '--modules', '-m',
        nargs='+',
        choices=['dns', 'asn', 'http', 'tls', 'headers', 'ports', 'whois', 'subdomains', 'tech', 'geolocation', 'abuseipdb', 'virustotal', 'favicon', 'shodan', 'all'],
        default=['all'],
        help='Módulos a ejecutar en modo batch (default: all)'
    )
    
    parser.add_argument(
        '--shodan-api',
        action='store_true',
        help='Usar API de Shodan para búsquedas automáticas (requiere API key)'
    )
    
    parser.add_argument(
        '--setup-shodan',
        action='store_true', 
        help='Configurar API key de Shodan y salir'
    )
    
    parser.add_argument(
        '--install-deps',
        action='store_true',
        help='Instalar dependencias opcionales automáticamente'
    )
    
    parser.add_argument(
        '--output', '-o',
        help=f'Directorio de salida (default: {Config.OUTPUT_DIR})'
    )
    
    parser.add_argument(
        '--version', '-v',
        action='version',
        version='Superficie Tool 2.0'
    )
    
    return parser

def main():
    """Función principal"""
    
    # Mostrar banner
    print_banner()
    
    # Verificar argumentos mínimos
    if len(sys.argv) == 1:
        print_status("Usa --help para ver las opciones disponibles", "info")
        print()
        parser = create_parser()
        parser.print_help()
        sys.exit(1)
    
    # Parsear argumentos
    parser = create_parser()
    args = parser.parse_args()
    
    # Configurador de Shodan
    if args.setup_shodan:
        setup_shodan_api_key()
        sys.exit(0)
    
    # Configurar directorio de salida si se especifica
    if args.output:
        Config.OUTPUT_DIR = args.output
    
    # Configurar dependencias
    if not setup_dependencies(args.install_deps):
        sys.exit(1)
    
    # Cargar y validar dominios
    print_status(f"Cargando targets desde: {args.targets_file}", "info")
    domains_raw = load_targets(args.targets_file)
    domains = validate_domains(domains_raw)
    
    if not domains:
        print_status("No se encontraron dominios válidos", "error")
        sys.exit(1)
    
    print_status(f"Delay configurado: {args.delay} segundos", "info")
    print_status(f"Archivo de salida: {Config.get_output_filename()}", "info")
    print()
    
    # Ejecutar según el modo
    try:
        if args.batch:
            print_status("Ejecutando en modo batch...", "info")
            run_batch_mode(domains, args.delay, args.modules, args.shodan_api)
        else:
            print_status("Ejecutando en modo interactivo...", "info")
            run_interactive_mode(domains, args.delay)
    except KeyboardInterrupt:
        print()
        print_status("Operación cancelada por el usuario", "warning")
        sys.exit(1)
    except Exception as e:
        print_status(f"Error inesperado: {e}", "error")
        sys.exit(1)

if __name__ == "__main__":
    main()
