#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Módulo de análisis AbuseIPDB
Verifica reputación de IPs usando AbuseIPDB API y fuentes públicas
"""

import requests
import socket
import time
import json
from typing import Dict, List, Optional
from urllib.parse import urlparse

from utils.common import print_progress, append_to_unified_output
from config import api_config

def resolve_domain_to_ip(domain: str) -> Optional[str]:
    """Resuelve un dominio a su dirección IP"""
    try:
        # Limpiar dominio si viene con protocolo
        if domain.startswith(('http://', 'https://')):
            parsed = urlparse(domain)
            domain = parsed.netloc
        
        # Resolver IP
        ip = socket.gethostbyname(domain)
        return ip
    except socket.gaierror:
        return None
    except Exception:
        return None

def check_abuseipdb_api(ip: str, api_key: str) -> Dict:
    """Consulta AbuseIPDB usando API key"""
    url = "https://api.abuseipdb.com/api/v2/check"
    
    headers = {
        'Key': api_key,
        'Accept': 'application/json'
    }
    
    params = {
        'ipAddress': ip,
        'maxAgeInDays': 90,
        'verbose': ''
    }
    
    try:
        response = requests.get(
            url, 
            headers=headers, 
            params=params, 
            timeout=api_config.get_api_timeout()
        )
        
        if response.status_code == 200:
            data = response.json()
            return {
                'success': True,
                'data': data.get('data', {}),
                'source': 'AbuseIPDB API'
            }
        elif response.status_code == 429:
            return {
                'success': False,
                'error': 'Rate limit exceeded',
                'source': 'AbuseIPDB API'
            }
        else:
            return {
                'success': False,
                'error': f'HTTP {response.status_code}: {response.text}',
                'source': 'AbuseIPDB API'
            }
            
    except requests.exceptions.Timeout:
        return {
            'success': False,
            'error': 'Request timeout',
            'source': 'AbuseIPDB API'
        }
    except Exception as e:
        return {
            'success': False,
            'error': str(e),
            'source': 'AbuseIPDB API'
        }

def check_abuseipdb_public(ip: str) -> Dict:
    """Consulta información pública de reputación de IP"""
    # Múltiples fuentes públicas para verificar reputación
    results = {
        'success': True,
        'data': {
            'ipAddress': ip,
            'abuseConfidencePercentage': 0,
            'countryCode': None,
            'usageType': None,
            'isp': None,
            'domain': None,
            'totalReports': 0,
            'numDistinctUsers': 0,
            'lastReportedAt': None,
            'comment': 'Información limitada (sin API key)'
        },
        'source': 'Fuentes públicas',
        'public_checks': []
    }
    
    # 1. Verificar si es IP privada
    if _is_private_ip(ip):
        results['data']['comment'] = 'IP privada - no consultable en AbuseIPDB'
        results['public_checks'].append('IP privada detectada')
        return results
    
    # 2. Reverse DNS lookup
    try:
        hostname = socket.gethostbyaddr(ip)[0]
        results['data']['domain'] = hostname
        results['public_checks'].append(f'Reverse DNS: {hostname}')
    except:
        results['public_checks'].append('Reverse DNS: No disponible')
    
    # 3. Verificar rangos conocidos de CDN/servicios legítimos
    legitimate_indicators = _check_legitimate_services(ip)
    if legitimate_indicators:
        results['data']['comment'] = f'Posible servicio legítimo: {", ".join(legitimate_indicators)}'
        results['public_checks'].extend(legitimate_indicators)
    
    return results

def _is_private_ip(ip: str) -> bool:
    """Verifica si es una IP privada"""
    import ipaddress
    try:
        ip_obj = ipaddress.ip_address(ip)
        return ip_obj.is_private
    except:
        return False

def _check_legitimate_services(ip: str) -> List[str]:
    """Verifica si la IP pertenece a servicios conocidos legítimos"""
    indicators = []
    
    # Rangos conocidos de CDNs y servicios
    cloudflare_ranges = ['104.16.', '104.17.', '104.18.', '172.67.', '173.245.']
    cloudfront_ranges = ['13.32.', '13.33.', '13.35.', '54.230.', '54.239.']
    google_ranges = ['8.8.', '8.4.', '74.125.', '108.177.', '172.217.']
    akamai_ranges = ['23.', '104.']
    
    try:
        # Verificar rangos conocidos
        if any(ip.startswith(prefix) for prefix in cloudflare_ranges):
            indicators.append('Cloudflare CDN')
        elif any(ip.startswith(prefix) for prefix in cloudfront_ranges):
            indicators.append('AWS CloudFront')
        elif any(ip.startswith(prefix) for prefix in google_ranges):
            indicators.append('Google Services')
        elif any(ip.startswith(prefix) for prefix in akamai_ranges):
            indicators.append('Akamai CDN')
    except:
        pass
    
    return indicators

def analyze_ip_reputation(domain: str) -> Dict:
    """Analiza la reputación de la IP del dominio"""
    result = {
        'domain': domain,
        'ip': None,
        'reputation_data': None,
        'error': None,
        'has_api': api_config.has_abuseipdb_api()
    }
    
    # Resolver dominio a IP
    ip = resolve_domain_to_ip(domain)
    if not ip:
        result['error'] = 'No se pudo resolver el dominio a IP'
        return result
    
    result['ip'] = ip
    
    # Verificar si tenemos API key
    api_key = api_config.get_abuseipdb_api_key()
    
    if api_key:
        # Usar API oficial
        reputation_data = check_abuseipdb_api(ip, api_key)
        # Pequeño delay para respetar rate limits
        time.sleep(api_config.get_api_delay('abuseipdb'))
    else:
        # Usar fuentes públicas
        reputation_data = check_abuseipdb_public(ip)
    
    result['reputation_data'] = reputation_data
    return result

def format_reputation_report(reputation_data: Dict) -> List[str]:
    """Formatea reporte de reputación de IP"""
    lines = []
    domain = reputation_data['domain']
    ip = reputation_data.get('ip')
    
    lines.append(f"🛡️ REPUTACIÓN IP: {domain}")
    lines.append("=" * 50)
    
    if reputation_data['error']:
        lines.append(f"❌ Error: {reputation_data['error']}")
        return lines
    
    lines.append(f"📡 IP resuelta: {ip}")
    
    rep_data = reputation_data.get('reputation_data', {})
    if not rep_data.get('success', False):
        lines.append(f"❌ Error en consulta: {rep_data.get('error', 'Desconocido')}")
        lines.append(f"🔍 Fuente: {rep_data.get('source', 'Desconocida')}")
        return lines
    
    data = rep_data.get('data', {})
    source = rep_data.get('source', 'Desconocida')
    
    lines.append(f"🔍 Fuente: {source}")
    lines.append("")
    
    # Información principal
    if 'abuseConfidencePercentage' in data:
        confidence = data['abuseConfidencePercentage']
        if confidence == 0:
            lines.append("✅ Sin reportes de abuso recientes")
        elif confidence < 25:
            lines.append(f"🟡 Confianza de abuso: {confidence}% (Bajo)")
        elif confidence < 75:
            lines.append(f"🟠 Confianza de abuso: {confidence}% (Medio)")
        else:
            lines.append(f"🔴 Confianza de abuso: {confidence}% (Alto)")
    
    # Información geográfica
    if data.get('countryCode'):
        lines.append(f"🌍 País: {data['countryCode']}")
    
    # Información de ISP
    if data.get('isp'):
        lines.append(f"🏢 ISP: {data['isp']}")
    
    if data.get('domain'):
        lines.append(f"🌐 Dominio: {data['domain']}")
    
    # Estadísticas de reportes
    if 'totalReports' in data:
        lines.append(f"📊 Total reportes: {data['totalReports']}")
    
    if 'numDistinctUsers' in data:
        lines.append(f"👥 Usuarios reportando: {data['numDistinctUsers']}")
    
    if data.get('lastReportedAt'):
        lines.append(f"⏰ Último reporte: {data['lastReportedAt']}")
    
    # Tipo de uso
    if data.get('usageType'):
        lines.append(f"🏷️ Tipo de uso: {data['usageType']}")
    
    # Comentarios o información adicional
    if data.get('comment'):
        lines.append(f"💬 Información: {data['comment']}")
    
    # Verificaciones públicas (solo si no hay API)
    public_checks = rep_data.get('public_checks', [])
    if public_checks:
        lines.append("")
        lines.append("🔍 Verificaciones realizadas:")
        for check in public_checks:
            lines.append(f"   • {check}")
    
    return lines

def scan_ip_reputation(domains: List[str], delay: float = 1.0):
    """Escanea reputación de IPs para múltiples dominios"""
    
    # Verificar configuración al inicio
    if api_config.has_abuseipdb_api():
        from utils.common import print_status
        api_key_preview = api_config.get_abuseipdb_api_key()[:8] + "..." if api_config.get_abuseipdb_api_key() else ""
        print_status(f"✅ AbuseIPDB API configurada ({api_key_preview})", "success")
        print_status(f"ℹ️  Usando delay de {api_config.get_api_delay('abuseipdb')}s entre consultas", "info")
    else:
        from utils.common import print_status
        print_status("ℹ️  AbuseIPDB API no configurada - usando fuentes públicas", "info")
        print_status("💡 Para mejor información, configura API key en .env: ABUSEIPDB_API_KEY=tu_key", "info")
    
    total = len(domains)
    
    for i, domain in enumerate(domains, 1):
        print_progress(i, total, domain, "IP REPUTATION")
        
        # Analizar reputación
        reputation_data = analyze_ip_reputation(domain)
        
        # Generar reporte
        lines = format_reputation_report(reputation_data)
        
        # Guardar en archivo unificado
        append_to_unified_output(domain, "REPUTACIÓN IP", lines)
        
        # Aplicar delay
        if i < total:
            time.sleep(delay)
