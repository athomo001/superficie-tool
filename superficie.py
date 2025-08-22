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
    show_ip_summary, show_only_domain_status, run_module_with_time_tracking,
    run_virustotal_with_time_tracking, quick_domain_status_check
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
{colorize_text('[S]', 'cyan')} Verificar estado de dominios (vivos/muertos + redirecciones)
{colorize_text('[G]', 'cyan')} Mostrar agrupación por dominio padre
{colorize_text('[T]', 'cyan')} Mostrar total de dominios a procesar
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

def show_colorful_format_menu():
    """Muestra el menú de formatos de manera llamativa"""
    print()
    print("🌈" + "="*60 + "🌈")
    print(f"{colorize_text('💾 ¡ESCANEO COMPLETADO! 💾', 'green')}")
    print("🌈" + "="*60 + "🌈")
    print()
    print(f"{colorize_text('📁 ¿En qué formato quieres guardar el reporte?', 'cyan')}")
    print(f"{colorize_text('   (El programa se cerrará después de tu elección)', 'yellow')}")
    print()
    print(f"{colorize_text('[1]', 'yellow')} Solo TXT (ya guardado)")
    print(f"{colorize_text('[2]', 'green')} 🌐 HTML (recomendado)")
    print(f"{colorize_text('[3]', 'blue')} 📝 Markdown")
    print(f"{colorize_text('[4]', 'magenta')} 🌐📝 HTML + Markdown")
    print(f"{colorize_text('[0]', 'red')} ❌ No guardar nada adicional")
    print()
    return input(f"{colorize_text('➤ Elige formato:', 'green')} ").strip()

def ask_for_format_after_scan(report_name=None):
    """Pregunta por el formato después de completar un scan y luego termina"""
    format_option = show_colorful_format_menu()
    
    format_mapping = {
        "1": None,
        "2": "html", 
        "3": "md",
        "4": "both",
        "0": None
    }
    
    selected_format = format_mapping.get(format_option, None)
    
    if selected_format:
        print()
        print_status("Generando reportes en formatos adicionales...", "info")
        try:
            from core.report_generator import generate_reports
            
            # Usar el archivo de salida generado por el escaneo
            report_file = Config.get_output_filepath()
            
            if os.path.exists(report_file):
                generated_files = generate_reports(report_file, selected_format, report_name)
                
                if generated_files:
                    print()
                    # Mostrar resumen del reporte
                    from utils.common import get_summary_stats
                    summary = get_summary_stats()
                    
                    print(f"{colorize_text('🛡️  RESUMEN DEL REPORTE', 'cyan')}")
                    print("="*40)
                    print(f"Estado: {colorize_text(summary.get('status', 'UNKNOWN'), 'green' if summary.get('status') == 'BAJO' else 'yellow')}")
                    print(f"Dominios: {summary.get('total_domains', 0)} total, {summary.get('alive_domains', 0)} vivos")
                    print(f"IPs únicas: {summary.get('unique_ips', 0)}")
                    print(f"Puertos peligrosos: {colorize_text(str(summary.get('dangerous_ports', 0)), 'red' if summary.get('dangerous_ports', 0) > 0 else 'green')}")
                    print(f"Certificados por vencer: {colorize_text(str(summary.get('expiring_certs', 0)), 'red' if summary.get('expiring_certs', 0) > 0 else 'green')}")
                    print("="*40)
                    print()
                    
                    for file_path in generated_files:
                        print_status(f"Generado: {file_path}", "success")
                    
                    print()
                    print(f"{colorize_text('🎉 Reportes generados en:', 'green')} {', '.join(generated_files)}")
                    print_status(f"Reportes adicionales generados: {len(generated_files)} archivo(s)", "success")
            else:
                print_status("No se encontró archivo de reporte para procesar", "warning")
        except ImportError:
            print_status("Módulo generador de reportes no disponible", "warning")
        except Exception as e:
            print_status(f"Error generando reportes adicionales: {e}", "error")
    else:
        print_status("No se generarán reportes adicionales", "info")
    
    # Siempre terminar después de elegir formato (o no elegir)
    print()
    print_status("¡Gracias por usar Superficie Tool! 👋", "success")
    return "exit"

def run_interactive_mode(domains: List[str], delay: float, output_format: str = None, report_name: str = None):
    """Ejecuta el modo interactivo"""
    ensure_dir(Config.OUTPUT_DIR)
    initialize_unified_output()
    
    while True:
        option = show_menu()
        
        if option == "0":
            print_status(f"Resultados guardados en: {Config.get_output_filepath()}", "success")
            
            # Si no se especificó formato, preguntar al usuario
            if not output_format:
                print()
                print("📁 ¿En qué formato adicional quieres guardar el reporte?")
                print()
                print("[1] Solo TXT (actual)")
                print("[2] HTML")
                print("[3] Markdown")
                print("[4] HTML + Markdown")
                print("[0] Ninguno adicional")
                print()
                
                format_option = input("➤ Elige formato: ").strip()
                
                format_mapping = {
                    "1": None,
                    "2": "html", 
                    "3": "md",
                    "4": "both",
                    "0": None
                }
                
                output_format = format_mapping.get(format_option, None)
            
            # Generar reportes en formatos adicionales si se solicita
            if output_format:
                print()
                print_status("Generando reportes en formatos adicionales...", "info")
                try:
                    from core.report_generator import generate_reports
                    
                    # Usar el archivo de salida generado por el escaneo
                    report_file = Config.get_output_filepath()
                    
                    if os.path.exists(report_file):
                        generated_files = generate_reports(report_file, output_format, report_name)
                        print_status(f"Reportes adicionales generados: {len(generated_files)} archivo(s)", "success")
                    else:
                        print_status("No se encontró archivo de reporte para procesar", "warning")
                except ImportError:
                    print_status("Módulo generador de reportes no disponible", "warning")
                except Exception as e:
                    print_status(f"Error generando reportes adicionales: {e}", "error")
            
            break
            
        elif option == "1":
            if not dep_manager.is_available('dns.resolver'):
                print_status("Para DNS avanzado instala: pip install dnspython", "warning")
            run_module_with_time_tracking(scan_dns, domains, delay, "DNS")
            # Verificación rápida de estado
            quick_domain_status_check(domains)
            # Preguntar por formato después del scan
            result = ask_for_format_after_scan(report_name)
            if result == "exit":
                break
            
        elif option == "2":
            run_module_with_time_tracking(scan_asn, domains, delay, "ASN")
            # Verificación rápida de estado
            quick_domain_status_check(domains)
            # Preguntar por formato después del scan
            result = ask_for_format_after_scan(report_name)
            if result == "exit":
                break
            
        elif option == "3":
            run_module_with_time_tracking(scan_http, domains, delay, "HTTP")
            # Verificación rápida de estado
            quick_domain_status_check(domains)
            # Preguntar por formato después del scan
            result = ask_for_format_after_scan(report_name)
            if result == "exit":
                break
            
        elif option == "4":
            run_module_with_time_tracking(scan_tls, domains, delay, "TLS")
            # Verificación rápida de estado
            quick_domain_status_check(domains)
            # Preguntar por formato después del scan
            result = ask_for_format_after_scan(report_name)
            if result == "exit":
                break
            
        elif option == "5":
            run_module_with_time_tracking(scan_security_headers, domains, delay, "Headers")
            # Verificación rápida de estado
            quick_domain_status_check(domains)
            # Preguntar por formato después del scan
            result = ask_for_format_after_scan(report_name)
            if result == "exit":
                break
            
        elif option == "6":
            run_module_with_time_tracking(scan_ports, domains, delay, "Puertos")
            # Verificación rápida de estado
            quick_domain_status_check(domains)
            # Preguntar por formato después del scan
            result = ask_for_format_after_scan(report_name)
            if result == "exit":
                break
            
        elif option == "7":
            run_module_with_time_tracking(scan_whois, domains, delay, "WHOIS")
            # Verificación rápida de estado
            quick_domain_status_check(domains)
            # Preguntar por formato después del scan
            result = ask_for_format_after_scan(report_name)
            if result == "exit":
                break
            
        elif option == "8":
            run_module_with_time_tracking(scan_subdomains, domains, delay, "Subdominios")
            # Verificación rápida de estado
            quick_domain_status_check(domains)
            # Preguntar por formato después del scan
            result = ask_for_format_after_scan(report_name)
            if result == "exit":
                break
            
        elif option == "9":
            run_module_with_time_tracking(scan_technologies, domains, delay, "Tecnologías")
            # Verificación rápida de estado
            quick_domain_status_check(domains)
            # Preguntar por formato después del scan
            result = ask_for_format_after_scan(report_name)
            if result == "exit":
                break
            
        elif option == "10":
            run_module_with_time_tracking(scan_geolocation, domains, delay, "Geolocalización")
            # Verificación rápida de estado
            quick_domain_status_check(domains)
            # Preguntar por formato después del scan
            result = ask_for_format_after_scan(report_name)
            if result == "exit":
                break
            
        elif option == "11":
            run_module_with_time_tracking(scan_ip_reputation, domains, delay, "Reputación IP")
            # Verificación rápida de estado
            quick_domain_status_check(domains)
            # Preguntar por formato después del scan
            result = ask_for_format_after_scan(report_name)
            if result == "exit":
                break
            
        elif option == "12":
            run_virustotal_with_time_tracking(domains)
            # Verificación rápida de estado
            quick_domain_status_check(domains)
            # Preguntar por formato después del scan
            result = ask_for_format_after_scan(report_name)
            if result == "exit":
                break
            
        elif option == "13":
            print_status("Ejecutando módulos básicos + reconocimiento pasivo (1→12)...", "info")
            
            # Lista de módulos básicos + pasivos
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
                ("Reputación IP", scan_ip_reputation)
            ]
            
            for module_name, scan_func in all_basic_modules:
                run_module_with_time_tracking(scan_func, domains, delay, module_name)
            
            # VirusTotal al final
            run_virustotal_with_time_tracking(domains)
            
            print_status("¡Escaneo completo de módulos básicos + pasivos finalizado!", "success")
            # Preguntar por formato después del scan
            result = ask_for_format_after_scan(report_name)
            if result == "exit":
                break
            
        elif option == "14":
            if not dep_manager.is_available('mmh3'):
                print_status("Para favicon hash instala: pip install mmh3", "warning")
            run_module_with_time_tracking(scan_favicon, domains, delay, "Favicon")
            # Verificación rápida de estado
            quick_domain_status_check(domains)
            # Preguntar por formato después del scan
            result = ask_for_format_after_scan(report_name)
            if result == "exit":
                break
            
        elif option == "15":
            if not dep_manager.is_available('mmh3'):
                print_status("Para favicon hash instala: pip install mmh3", "warning")
            
            # Verificar si hay API de Shodan configurada
            api_key = get_shodan_api_key()
            if not api_key:
                print_status("❌ No se encontró API key de Shodan configurada", "warning")
                print_status("Usa opción [C] para configurar la API key", "info")
                continue
                
            run_module_with_time_tracking(lambda d, delay: scan_shodan(d, delay, use_api=True), domains, delay, "Shodan")
            # Verificación rápida de estado
            quick_domain_status_check(domains)
            # Preguntar por formato después del scan
            result = ask_for_format_after_scan(report_name)
            if result == "exit":
                break
            
        elif option.upper() == "A":
            print_status("Ejecutando escaneo COMPLETO (todos los módulos)...", "info")
            
            # PRIMERO: Generar resumen de IPs al inicio
            print_status("📊 Generando resumen inicial de IPs...", "info")
            show_ip_summary(domains, "RESUMEN_INICIAL")
            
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
            
            # Ejecutar todos los módulos básicos
            for module_name, scan_func in all_modules:
                run_module_with_time_tracking(scan_func, domains, delay, module_name)
            
            # VirusTotal
            run_virustotal_with_time_tracking(domains)
            
            # Módulos especiales
            run_module_with_time_tracking(scan_favicon, domains, delay, "Favicon")
            
            # Verificar si incluir Shodan API
            api_key = get_shodan_api_key()
            if api_key:
                run_module_with_time_tracking(lambda d, delay: scan_shodan(d, delay, use_api=True), domains, delay, "Shodan")
                print_status("✅ API de Shodan configurada - se incluirá búsqueda automática", "success")
            else:
                print_status("⚠️  API de Shodan no configurada - solo hash de favicon", "warning")
            
            # AL FINAL: Solo verificar estado de dominios si es necesario
            print_status("Generando resúmenes finales...", "info")
            print()
            
            # Estado de dominios (solo si hay pocos dominios para no hacer muy lento)
            if len(domains) <= 20:
                print_status("🔍 Verificando estado de dominios...", "info")
                show_only_domain_status(domains)
            else:
                print_status(f"⏭️  Omitiendo verificación de estado (muchos dominios: {len(domains)})", "info")
                print_status("💡 Usa opción [S] manualmente si quieres verificar el estado", "info")
            
            print_status("¡Escaneo COMPLETO finalizado!", "success")
            # Preguntar por formato después del scan
            result = ask_for_format_after_scan(report_name)
            if result == "exit":
                break
            
        elif option.upper() == "I":
            print_status("Mostrando resumen de IPs...", "info")
            show_ip_summary(domains)
            
        elif option.upper() == "S":
            print_status("Verificando estado de dominios...", "info")
            show_only_domain_status(domains)
            
        elif option.upper() == "T":
            total_domains = len(domains)
            print_status(f"Total de dominios cargados: {total_domains}", "info")
            if total_domains > 0:
                print()
                print("📋 Lista de dominios:")
                for i, domain in enumerate(domains[:10], 1):
                    clean_domain, _ = to_domain_and_url(domain)
                    print(f"   {i:2d}. {clean_domain}")
                
                if total_domains > 10:
                    print(f"   ... y {total_domains - 10} dominios más")
                print()
                
                if total_domains > 20:
                    print_status("💡 Sugerencia: Para listas grandes, considera usar modo batch", "info")
                    print_status("   Ejemplo: python superficie.py targets.txt --batch --modules dns", "info")
            print()
            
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

def run_batch_mode(domains: List[str], delay: float, modules: List[str], use_shodan_api: bool = False, output_format: str = None, report_name: str = None):
    """Ejecuta modo batch con módulos específicos"""
    ensure_dir(Config.OUTPUT_DIR)
    initialize_unified_output()
    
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
    
    # Generar reportes en formatos adicionales si se solicita
    if output_format:
        print()
        print_status("Generando reportes en formatos adicionales...", "info")
        try:
            from core.report_generator import generate_reports
            
            # Usar el archivo de salida generado por el escaneo
            report_file = Config.get_output_filepath()
            
            if os.path.exists(report_file):
                generated_files = generate_reports(report_file, output_format, report_name)
                print_status(f"Reportes adicionales generados: {len(generated_files)} archivo(s)", "success")
            else:
                print_status("No se encontró archivo de reporte para procesar", "warning")
        except ImportError:
            print_status("Módulo generador de reportes no disponible", "warning")
        except Exception as e:
            print_status(f"Error generando reportes adicionales: {e}", "error")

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
        '--out',
        choices=['html', 'md', 'both', 'txt'],
        help='Formato de reporte a generar (html, md, both, txt). Si no se especifica, solo se guarda en TXT legado'
    )
    
    parser.add_argument(
        '--name',
        help='Nombre base para archivos de reporte (default: superficie_YYYYMMDD_HHMMSS)'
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
            run_batch_mode(domains, args.delay, args.modules, args.shodan_api, args.out, args.name)
        else:
            print_status("Ejecutando en modo interactivo...", "info")
            run_interactive_mode(domains, args.delay, args.out, args.name)
        
    except KeyboardInterrupt:
        print()
        print_status("Operación cancelada por el usuario", "warning")
        sys.exit(1)
    except Exception as e:
        print_status(f"Error inesperado: {e}", "error")
        sys.exit(1)

if __name__ == "__main__":
    main()
