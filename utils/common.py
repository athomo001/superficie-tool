#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import re
import sys
import time
from datetime import datetime, timedelta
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

def format_duration(seconds: float) -> str:
    """Formatea duración en segundos a formato legible"""
    if seconds < 60:
        return f"{seconds:.1f}s"
    elif seconds < 3600:
        minutes = int(seconds // 60)
        secs = int(seconds % 60)
        return f"{minutes}m {secs}s"
    else:
        hours = int(seconds // 3600)
        minutes = int((seconds % 3600) // 60)
        return f"{hours}h {minutes}m"

def print_time_info(start_time: float, current: int, total: int, operation_name: str = "Operación"):
    """Imprime información de tiempo y progreso"""
    current_time = time.time()
    elapsed = current_time - start_time
    
    if current > 0:
        # Calcular tiempo estimado basado en progreso actual
        avg_time_per_item = elapsed / current
        remaining_items = total - current
        estimated_remaining = avg_time_per_item * remaining_items
        estimated_total = elapsed + estimated_remaining
        estimated_end = datetime.now() + timedelta(seconds=estimated_remaining)
        
        percentage = (current / total) * 100
        
        # Información de tiempo
        start_datetime = datetime.fromtimestamp(start_time)
        current_datetime = datetime.now()
        
        print()
        print(f"⏰ {colorize_text('INFORMACIÓN DE TIEMPO:', 'cyan')}")
        print(f"   📅 Iniciado: {start_datetime.strftime('%H:%M:%S')}")
        print(f"   🕐 Actual: {current_datetime.strftime('%H:%M:%S')}")
        print(f"   ⏱️  Transcurrido: {colorize_text(format_duration(elapsed), 'yellow')}")
        print(f"   📊 Progreso: {colorize_text(f'{percentage:.1f}%', 'green')} ({current}/{total})")
        print(f"   🎯 Estimado restante: {colorize_text(format_duration(estimated_remaining), 'cyan')}")
        print(f"   🏁 Finalización estimada: {colorize_text(estimated_end.strftime('%H:%M:%S'), 'green')}")
        print()

def print_enhanced_progress(start_time: float, current: int, total: int, domain: str, action: str, error_msg: str = None):
    """Imprime progreso mejorado con información de tiempo y manejo de errores"""
    current_time = time.time()
    elapsed = current_time - start_time
    
    # Calcular progreso
    percentage = (current / total) * 100
    bar_length = 25
    filled_length = int(bar_length * current // total)
    bar = '█' * filled_length + '░' * (bar_length - filled_length)
    
    # Calcular tiempo estimado
    if current > 0:
        avg_time_per_item = elapsed / current
        remaining_items = total - current
        estimated_remaining = avg_time_per_item * remaining_items
        estimated_end = datetime.now() + timedelta(seconds=estimated_remaining)
        
        elapsed_str = format_duration(elapsed)
        remaining_str = format_duration(estimated_remaining)
        end_time_str = estimated_end.strftime('%H:%M:%S')
        
        progress_text = f"[{bar}] {percentage:.1f}% ({current}/{total})"
        time_text = f"⏱️ {elapsed_str} | 🎯 {remaining_str} restante | 🏁 {end_time_str}"
        action_text = colorize_text(f"[{action}]", "cyan")
        domain_text = colorize_text(domain[:30] + "..." if len(domain) > 30 else domain, "yellow")
        
        # Limpiar línea anterior y mostrar progreso
        print(f"\r{' ' * 120}", end='')  # Limpiar línea
        
        if error_msg:
            # Mostrar error en rojo
            error_short = error_msg[:60] + "..." if len(error_msg) > 60 else error_msg
            error_text = colorize_text(f"⚠️ {error_short}", "red")
            print(f"\r{progress_text} {action_text} {domain_text} - {error_text}")
        else:
            print(f"\r{progress_text} {action_text} {domain_text}", end='', flush=True)
            print(f"\n{time_text}", end='', flush=True)
            print(f"\r{progress_text} {action_text} {domain_text}", end='', flush=True)
    else:
        # Solo mostrar progreso básico al inicio
        progress_text = f"[{bar}] {percentage:.1f}% ({current}/{total})"
        action_text = colorize_text(f"[{action}]", "cyan")
        domain_text = colorize_text(domain, "yellow")
        
        print(f"\r{progress_text} {action_text} {domain_text}", end='', flush=True)

def resolve_domain_ips(domains: List[str]) -> Dict[str, str]:
    """Resuelve las IPs de todos los dominios"""
    import socket
    
    domain_ips = {}
    total = len(domains)
    start_time = time.time()
    
    print_status(f"Iniciando resolución de {total} dominios...", "info")
    start_datetime = datetime.now()
    print(f"🕐 Hora de inicio: {colorize_text(start_datetime.strftime('%H:%M:%S'), 'cyan')}")
    print()
    
    for i, domain in enumerate(domains):
        # Extraer dominio limpio
        clean_domain, _ = to_domain_and_url(domain)
        
        # Mostrar progreso con tiempo
        print_enhanced_progress(start_time, i, total, clean_domain, "Resolviendo IP")
        
        try:
            ip = socket.gethostbyname(clean_domain)
            domain_ips[clean_domain] = ip
        except socket.gaierror:
            domain_ips[clean_domain] = "❌ No resuelve"
        except Exception as e:
            domain_ips[clean_domain] = f"❌ Error: {str(e)}"
    
    # Progreso final
    print_enhanced_progress(start_time, total, total, "Completado", "Finalizado")
    print()  # Nueva línea
    
    # Resumen final de tiempo
    end_time = time.time()
    total_duration = end_time - start_time
    end_datetime = datetime.now()
    
    print()
    print(f"✅ {colorize_text('RESOLUCIÓN COMPLETADA:', 'green')}")
    print(f"   🕐 Finalizado: {end_datetime.strftime('%H:%M:%S')}")
    print(f"   ⏱️  Duración total: {colorize_text(format_duration(total_duration), 'yellow')}")
    print(f"   📊 Dominios procesados: {total}")
    print(f"   ⚡ Promedio: {colorize_text(f'{total_duration/total:.1f}s', 'cyan')} por dominio")
    print()
    
    return domain_ips

def check_domain_status(domain: str, timeout: int = 10) -> Dict[str, any]:
    """Verifica si un dominio está vivo y obtiene información de redirección"""
    import requests
    from urllib.parse import urlparse
    
    result = {
        'domain': domain,
        'is_alive': False,
        'status_code': None,
        'final_url': None,
        'redirections': [],
        'error': None,
        'response_time': None
    }
    
    try:
        import time
        start_time = time.time()
        
        # Intentar HTTPS primero
        test_url = f"https://{domain}"
        
        # Configurar requests para seguir redirecciones manualmente
        session = requests.Session()
        session.max_redirects = 10
        
        response = session.get(
            test_url, 
            timeout=timeout, 
            allow_redirects=True,
            verify=False,  # Permitir certificados autofirmados
            headers={
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
            }
        )
        
        end_time = time.time()
        result['response_time'] = round((end_time - start_time) * 1000, 2)  # en ms
        
        result['is_alive'] = True
        result['status_code'] = response.status_code
        result['final_url'] = response.url
        
        # Obtener cadena de redirecciones del historial
        if response.history:
            for resp in response.history:
                result['redirections'].append({
                    'url': resp.url,
                    'status': resp.status_code
                })
        
    except requests.exceptions.SSLError:
        # Si falla HTTPS, intentar HTTP
        try:
            test_url = f"http://{domain}"
            response = session.get(
                test_url, 
                timeout=timeout, 
                allow_redirects=True,
                headers={
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
                }
            )
            
            end_time = time.time()
            result['response_time'] = round((end_time - start_time) * 1000, 2)
            
            result['is_alive'] = True
            result['status_code'] = response.status_code
            result['final_url'] = response.url
            
            if response.history:
                for resp in response.history:
                    result['redirections'].append({
                        'url': resp.url,
                        'status': resp.status_code
                    })
                    
        except Exception as e:
            result['error'] = f"Error HTTP/HTTPS: {str(e)}"
            
    except requests.exceptions.Timeout:
        result['error'] = "Timeout - no responde"
    except requests.exceptions.ConnectionError:
        result['error'] = "Error de conexión"
    except Exception as e:
        result['error'] = f"Error: {str(e)}"
    
    return result

def check_all_domains_status(domains: List[str]) -> Dict[str, Dict]:
    """Verifica el estado de todos los dominios"""
    domain_status = {}
    total = len(domains)
    start_time = time.time()
    
    print_status(f"Iniciando verificación de estado de {total} dominios...", "info")
    start_datetime = datetime.now()
    print(f"🕐 Hora de inicio: {colorize_text(start_datetime.strftime('%H:%M:%S'), 'cyan')}")
    
    # Estimación inicial (aproximadamente 3-5 segundos por dominio)
    estimated_duration = total * 4  # 4 segundos promedio por dominio
    estimated_end = start_datetime + timedelta(seconds=estimated_duration)
    print(f"🎯 Duración estimada: {colorize_text(format_duration(estimated_duration), 'yellow')}")
    print(f"🏁 Finalización estimada: {colorize_text(estimated_end.strftime('%H:%M:%S'), 'green')}")
    print()
    
    for i, domain in enumerate(domains, 1):
        clean_domain, _ = to_domain_and_url(domain)
        
        # Mostrar progreso con tiempo cada 5 dominios o en el último
        if i % 5 == 0 or i == total:
            print_enhanced_progress(start_time, i-1, total, clean_domain, "Verificando estado")
        else:
            # Progreso simple para no saturar la pantalla
            percentage = (i / total) * 100
            bar_length = 25
            filled_length = int(bar_length * i // total)
            bar = '█' * filled_length + '░' * (bar_length - filled_length)
            progress_text = f"[{bar}] {percentage:.1f}% ({i}/{total})"
            domain_text = colorize_text(clean_domain[:40] + "..." if len(clean_domain) > 40 else clean_domain, "yellow")
            print(f"\r{progress_text} {domain_text}", end='', flush=True)
        
        status = check_domain_status(clean_domain)
        domain_status[clean_domain] = status
    
    print()  # Nueva línea
    
    # Resumen final de tiempo
    end_time = time.time()
    total_duration = end_time - start_time
    end_datetime = datetime.now()
    
    print()
    print(f"✅ {colorize_text('VERIFICACIÓN COMPLETADA:', 'green')}")
    print(f"   🕐 Finalizado: {end_datetime.strftime('%H:%M:%S')}")
    print(f"   ⏱️  Duración total: {colorize_text(format_duration(total_duration), 'yellow')}")
    print(f"   📊 Dominios verificados: {total}")
    print(f"   ⚡ Promedio: {colorize_text(f'{total_duration/total:.1f}s', 'cyan')} por dominio")
    print()
    
    return domain_status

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

def format_domain_status_summary(domain_status: Dict[str, Dict], domain_ips: Dict[str, str]) -> List[str]:
    """Formatea el resumen de estado de dominios"""
    lines = []
    lines.append("🌐 ESTADO DE DOMINIOS - ANÁLISIS DE CONECTIVIDAD")
    lines.append("=" * 70)
    lines.append("")
    
    # Separar dominios vivos y muertos
    alive_domains = []
    dead_domains = []
    
    for domain, status in domain_status.items():
        if status['is_alive']:
            alive_domains.append((domain, status))
        else:
            dead_domains.append((domain, status))
    
    # Estadísticas generales
    total_domains = len(domain_status)
    alive_count = len(alive_domains)
    dead_count = len(dead_domains)
    
    lines.append("📊 ESTADÍSTICAS GENERALES:")
    lines.append("-" * 40)
    lines.append(f"   📈 Total dominios analizados: {total_domains}")
    lines.append(f"   ✅ Dominios vivos: {alive_count} ({alive_count/total_domains*100:.1f}%)")
    lines.append(f"   ❌ Dominios muertos: {dead_count} ({dead_count/total_domains*100:.1f}%)")
    lines.append("")
    
    # Sección de dominios vivos
    if alive_domains:
        lines.append("🟢 DOMINIOS VIVOS (RESPONDEN)")
        lines.append("=" * 50)
        lines.append("")
        
        for domain, status in sorted(alive_domains):
            ip = domain_ips.get(domain, "Sin IP")
            lines.append(f"✅ {domain}")
            lines.append(f"   🌐 IP: {ip}")
            lines.append(f"   📊 Estado: {status['status_code']}")
            
            if status['response_time']:
                lines.append(f"   ⏱️  Tiempo: {status['response_time']}ms")
            
            # Mostrar redirecciones si las hay
            if status['redirections']:
                lines.append(f"   🔄 Redirecciones ({len(status['redirections'])}):")
                for redir in status['redirections']:
                    lines.append(f"      → {redir['url']} [{redir['status']}]")
                lines.append(f"   🎯 URL final: {status['final_url']}")
            else:
                lines.append(f"   🎯 URL: {status['final_url']}")
            
            lines.append("")
    
    # Sección de dominios muertos
    if dead_domains:
        lines.append("🔴 DOMINIOS MUERTOS (NO RESPONDEN)")
        lines.append("=" * 50)
        lines.append("")
        
        for domain, status in sorted(dead_domains):
            ip = domain_ips.get(domain, "Sin IP")
            lines.append(f"❌ {domain}")
            lines.append(f"   🌐 IP: {ip}")
            lines.append(f"   ⚠️  Error: {status['error']}")
            lines.append("")
    
    # Resumen de redirecciones
    redirect_domains = [d for d, s in alive_domains if s['redirections']]
    if redirect_domains:
        lines.append("🔄 RESUMEN DE REDIRECCIONES")
        lines.append("=" * 50)
        lines.append("")
        lines.append(f"📈 Dominios con redirecciones: {len(redirect_domains)}")
        lines.append("📋 Lista:")
        
        for domain in redirect_domains:
            status = domain_status[domain]
            redirect_count = len(status['redirections'])
            lines.append(f"   • {domain} → {redirect_count} redirección(es)")
        
        lines.append("")
    
    return lines

def show_ip_summary(domains: List[str], section_name: str = "RESUMEN_INICIAL"):
    """Muestra resumen de IPs de todos los dominios y lo guarda en el archivo"""
    total_domains = len(domains)
    start_time = time.time()
    start_datetime = datetime.now()
    
    print_status(f"Iniciando análisis de {total_domains} dominios...", "info")
    print(f"🕐 Hora de inicio: {colorize_text(start_datetime.strftime('%H:%M:%S'), 'cyan')}")
    
    # Estimación inicial (aproximadamente 1 segundo por dominio para resolución IP)
    estimated_duration = total_domains * 1
    estimated_end = start_datetime + timedelta(seconds=estimated_duration)
    print(f"🎯 Duración estimada para IPs: {colorize_text(format_duration(estimated_duration), 'yellow')}")
    print(f"🏁 Finalización estimada: {colorize_text(estimated_end.strftime('%H:%M:%S'), 'green')}")
    print()
    
    # Resolver IPs
    domain_ips = resolve_domain_ips(domains)
    
    # Formatear resumen de IPs
    summary_lines = format_ip_summary(domain_ips)
    
    # Mostrar en pantalla
    print()
    for line in summary_lines:
        print(line)
    print()
    
    # Guardar en archivo con el nombre de sección apropiado
    append_to_unified_output(section_name, "IPs DE TODOS LOS DOMINIOS", summary_lines)
    
    # Tiempo total del resumen de IPs
    end_time = time.time()
    total_duration = end_time - start_time
    end_datetime = datetime.now()
    
    print(f"✅ {colorize_text('RESUMEN DE IPs COMPLETADO:', 'green')}")
    print(f"   🕐 Finalizado: {end_datetime.strftime('%H:%M:%S')}")
    print(f"   ⏱️  Duración total: {colorize_text(format_duration(total_duration), 'yellow')}")
    print()
    
    return domain_ips

def show_domain_status_summary(domains: List[str], domain_ips: Dict[str, str]):
    """Muestra resumen de estado de dominios y lo guarda en el archivo"""
    # Verificar estado de todos los dominios
    domain_status = check_all_domains_status(domains)
    
    # Formatear resumen
    summary_lines = format_domain_status_summary(domain_status, domain_ips)
    
    # Mostrar en pantalla
    print()
    for line in summary_lines:
        print(line)
    print()
    
    # Guardar en archivo
    append_to_unified_output("RESUMEN_INICIAL", "ESTADO DE DOMINIOS", summary_lines)
    
    print_status("Análisis de estado de dominios completado", "success")
    print()
    
    return domain_status

def show_only_domain_status(domains: List[str]):
    """Muestra solo el estado de dominios (para uso desde menú)"""
    total_domains = len(domains)
    
    # Estimación de tiempo más precisa
    estimated_duration = total_domains * 4  # 4 segundos promedio por dominio
    estimated_minutes = estimated_duration / 60
    
    # Si hay muchos dominios, pedir confirmación con estimación de tiempo
    if total_domains > 10:
        print_status(f"Se encontraron {total_domains} dominios para verificar.", "warning")
        print(f"🎯 Tiempo estimado: {colorize_text(format_duration(estimated_duration), 'yellow')}")
        if estimated_minutes > 5:
            print_status("Esta operación puede tomar bastante tiempo...", "info")
        
        try:
            response = input(f"¿Continuar con la verificación de {total_domains} dominios? (s/n): ").strip().lower()
            if response not in ['s', 'si', 'y', 'yes']:
                print_status("Operación cancelada por el usuario", "info")
                return None
        except KeyboardInterrupt:
            print()
            print_status("Operación cancelada por el usuario", "warning")
            return None
    
    start_time = time.time()
    start_datetime = datetime.now()
    
    print_status(f"Iniciando verificación completa de {total_domains} dominios...", "info")
    print(f"🕐 Hora de inicio: {colorize_text(start_datetime.strftime('%H:%M:%S'), 'cyan')}")
    
    estimated_end = start_datetime + timedelta(seconds=estimated_duration)
    print(f"🎯 Duración estimada: {colorize_text(format_duration(estimated_duration), 'yellow')}")
    print(f"🏁 Finalización estimada: {colorize_text(estimated_end.strftime('%H:%M:%S'), 'green')}")
    print()
    
    # Resolver IPs primero (necesario para el reporte)
    print_status("Fase 1/2: Resolviendo IPs...", "info")
    domain_ips = resolve_domain_ips(domains)
    
    print_status("Fase 2/2: Verificando estado de dominios...", "info")
    # Mostrar estado de dominios
    domain_status = show_domain_status_summary(domains, domain_ips)
    
    # Tiempo total de la operación
    end_time = time.time()
    total_duration = end_time - start_time
    end_datetime = datetime.now()
    
    print()
    print(f"🎉 {colorize_text('VERIFICACIÓN COMPLETA FINALIZADA:', 'green')}")
    print(f"   🕐 Inicio: {start_datetime.strftime('%H:%M:%S')}")
    print(f"   🏁 Finalización: {end_datetime.strftime('%H:%M:%S')}")
    print(f"   ⏱️  Duración total: {colorize_text(format_duration(total_duration), 'yellow')}")
    print(f"   📊 Dominios procesados: {total_domains}")
    print()
    
    return domain_status

def quick_domain_status_check(domains: List[str]):
    """Verificación rápida de estado de dominios después de módulos individuales"""
    print()
    print_status("Verificando estado de dominios...", "info")
    
    # Importar requests solo si está disponible
    try:
        import requests
    except ImportError:
        print_status("Módulo requests no disponible - solo verificación de IP", "warning")
        requests = None
    
    # Resolver IPs rápidamente
    domain_ips = resolve_domain_ips(domains)
    
    # Mostrar resumen rápido
    alive_count = 0
    results = []
    
    for domain in domains:
        clean_domain, _ = to_domain_and_url(domain)
        ip = domain_ips.get(clean_domain, "Sin IP")
        
        # Verificación básica: si tiene IP, probablemente está vivo
        if ip != "Sin IP":
            is_alive = True
            status_code = "N/A"
            alive_count += 1
            
            # Si requests está disponible, hacer verificación HTTP
            if requests:
                try:
                    url = f"http://{clean_domain}"
                    response = requests.get(url, timeout=3, allow_redirects=True, 
                                          headers={'User-Agent': 'Mozilla/5.0'})
                    status_code = response.status_code
                except:
                    # Si HTTP falla, intentar HTTPS
                    try:
                        url = f"https://{clean_domain}"
                        response = requests.get(url, timeout=3, allow_redirects=True,
                                              headers={'User-Agent': 'Mozilla/5.0'})
                        status_code = response.status_code
                    except:
                        # Si ambos fallan, mantener como vivo pero sin servicio web
                        status_code = "No web"
        else:
            is_alive = False
            status_code = "N/A"
        
        results.append({
            'domain': clean_domain,
            'ip': ip,
            'alive': is_alive,
            'status': status_code
        })
    
    # Mostrar resultados en formato compacto
    print()
    print(f"{colorize_text('📋 RESUMEN RÁPIDO:', 'cyan')}")
    print("="*60)
    
    for result in results:
        status_icon = "✅" if result['alive'] else "❌"
        status_text = "Vivo" if result['alive'] else "Muerto"
        ip_text = result['ip'] if result['ip'] != "Sin IP" else "Sin IP"
        
        print(f"{status_icon} {colorize_text(result['domain'], 'white')} | {colorize_text(ip_text, 'cyan')} | {colorize_text(status_text, 'green' if result['alive'] else 'red')}")
    
    print("="*60)
    print(f"📊 {colorize_text(f'Total: {len(domains)} dominios, {alive_count} vivos', 'yellow')}")
    print()
    
    # Guardar información en el archivo de salida
    lines = [
        "",
        "================================================================================",
        "RESUMEN DE ESTADO DE DOMINIOS",
        "================================================================================",
        f"Verificación realizada: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        ""
    ]
    
    for result in results:
        status_text = "VIVO" if result['alive'] else "MUERTO"
        lines.append(f"{result['domain']} | {result['ip']} | {status_text}")
    
    lines.extend(["", f"Total: {len(domains)} dominios, {alive_count} vivos", "", ""])
    
    # Escribir directamente al archivo en lugar de usar append_to_unified_output
    output_file = Config.get_output_filepath()
    with open(output_file, 'a', encoding='utf-8') as f:
        f.write('\n'.join(lines))

def run_module_with_time_tracking(module_function, domains: List[str], delay: float, module_name: str):
    """Ejecuta un módulo de escaneo con seguimiento completo de tiempo"""
    total_domains = len(domains)
    start_time = time.time()
    start_datetime = datetime.now()
    
    # Estimaciones de tiempo por módulo (en segundos por dominio)
    time_estimates = {
        'DNS': 2,
        'ASN': 3,
        'HTTP': 5,
        'TLS': 4,
        'Headers': 3,
        'Puertos': 8,
        'WHOIS': 4,
        'Subdominios': 15,
        'Tecnologías': 6,
        'Geolocalización': 3,
        'Reputación IP': 4,
        'VirusTotal': 2,
        'Favicon': 3,
        'Shodan': 5
    }
    
    estimated_seconds_per_domain = time_estimates.get(module_name, 4)
    estimated_duration = total_domains * estimated_seconds_per_domain
    estimated_end = start_datetime + timedelta(seconds=estimated_duration)
    
    print()
    print(f"🚀 {colorize_text(f'INICIANDO MÓDULO: {module_name.upper()}', 'cyan')}")
    print(f"🕐 Hora de inicio: {colorize_text(start_datetime.strftime('%H:%M:%S'), 'cyan')}")
    print(f"📊 Dominios a procesar: {colorize_text(str(total_domains), 'yellow')}")
    print(f"🎯 Duración estimada: {colorize_text(format_duration(estimated_duration), 'yellow')}")
    print(f"🏁 Finalización estimada: {colorize_text(estimated_end.strftime('%H:%M:%S'), 'green')}")
    print("=" * 70)
    print()
    
    # Ejecutar el módulo
    try:
        module_function(domains, delay)
        
        # Calcular tiempo final
        end_time = time.time()
        total_duration = end_time - start_time
        end_datetime = datetime.now()
        
        print()
        print("=" * 70)
        print(f"✅ {colorize_text(f'MÓDULO {module_name.upper()} COMPLETADO:', 'green')}")
        print(f"   🕐 Inicio: {start_datetime.strftime('%H:%M:%S')}")
        print(f"   🏁 Finalización: {end_datetime.strftime('%H:%M:%S')}")
        print(f"   ⏱️  Duración real: {colorize_text(format_duration(total_duration), 'yellow')}")
        print(f"   📊 Dominios procesados: {total_domains}")
        print(f"   ⚡ Promedio: {colorize_text(f'{total_duration/total_domains:.1f}s', 'cyan')} por dominio")
        
        # Comparar con estimación
        if total_duration < estimated_duration:
            saved_time = estimated_duration - total_duration
            print(f"   🎉 Completado {colorize_text(format_duration(saved_time), 'green')} antes de lo estimado!")
        elif total_duration > estimated_duration:
            extra_time = total_duration - estimated_duration
            print(f"   ⏰ Tomó {colorize_text(format_duration(extra_time), 'yellow')} extra de lo estimado")
        
        print()
        
    except KeyboardInterrupt:
        end_time = time.time()
        total_duration = end_time - start_time
        print()
        print(f"⚠️  {colorize_text(f'MÓDULO {module_name.upper()} INTERRUMPIDO:', 'yellow')}")
        print(f"   ⏱️  Tiempo transcurrido: {colorize_text(format_duration(total_duration), 'yellow')}")
        print()
        raise
    except Exception as e:
        end_time = time.time()
        total_duration = end_time - start_time
        print()
        print(f"❌ {colorize_text(f'ERROR EN MÓDULO {module_name.upper()}:', 'red')}")
        print(f"   ⏱️  Tiempo transcurrido: {colorize_text(format_duration(total_duration), 'yellow')}")
        print(f"   🚨 Error: {str(e)}")
        print()
        raise

def run_virustotal_with_time_tracking(domains: List[str]):
    """Ejecuta VirusTotal con seguimiento de tiempo"""
    try:
        from core.virustotal_scanner import scan_virustotal_module
    except ImportError:
        print_status("Módulo VirusTotal no disponible", "warning")
        return
    
    total_domains = len(domains)
    start_time = time.time()
    start_datetime = datetime.now()
    
    # VirusTotal es más rápido, aprox 2 segundos por dominio
    estimated_duration = total_domains * 2
    estimated_end = start_datetime + timedelta(seconds=estimated_duration)
    
    print()
    print(f"🚀 {colorize_text('INICIANDO MÓDULO: VIRUSTOTAL', 'cyan')}")
    print(f"🕐 Hora de inicio: {colorize_text(start_datetime.strftime('%H:%M:%S'), 'cyan')}")
    print(f"📊 Dominios a procesar: {colorize_text(str(total_domains), 'yellow')}")
    print(f"🎯 Duración estimada: {colorize_text(format_duration(estimated_duration), 'yellow')}")
    print(f"🏁 Finalización estimada: {colorize_text(estimated_end.strftime('%H:%M:%S'), 'green')}")
    print("=" * 70)
    print()
    
    try:
        for i, domain in enumerate(domains, 1):
            # Mostrar progreso
            percentage = (i / total_domains) * 100
            bar_length = 25
            filled_length = int(bar_length * i // total_domains)
            bar = '█' * filled_length + '░' * (bar_length - filled_length)
            
            progress_text = f"[{bar}] {percentage:.1f}% ({i}/{total_domains})"
            domain_text = colorize_text(domain[:40] + "..." if len(domain) > 40 else domain, "yellow")
            print(f"\r{progress_text} {domain_text}", end='', flush=True)
            
            lines = scan_virustotal_module(domain)
            append_to_unified_output(domain, "VIRUSTOTAL", lines)
        
        print()  # Nueva línea
        
        # Calcular tiempo final
        end_time = time.time()
        total_duration = end_time - start_time
        end_datetime = datetime.now()
        
        print()
        print("=" * 70)
        print(f"✅ {colorize_text('MÓDULO VIRUSTOTAL COMPLETADO:', 'green')}")
        print(f"   🕐 Inicio: {start_datetime.strftime('%H:%M:%S')}")
        print(f"   🏁 Finalización: {end_datetime.strftime('%H:%M:%S')}")
        print(f"   ⏱️  Duración real: {colorize_text(format_duration(total_duration), 'yellow')}")
        print(f"   📊 Dominios procesados: {total_domains}")
        print(f"   ⚡ Promedio: {colorize_text(f'{total_duration/total_domains:.1f}s', 'cyan')} por dominio")
        print()
        
    except KeyboardInterrupt:
        end_time = time.time()
        total_duration = end_time - start_time
        print()
        print(f"⚠️  {colorize_text('MÓDULO VIRUSTOTAL INTERRUMPIDO:', 'yellow')}")
        print(f"   ⏱️  Tiempo transcurrido: {colorize_text(format_duration(total_duration), 'yellow')}")
        print()
        raise
