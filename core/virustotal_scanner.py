#!/usr/bin/env python3
"""
Scanner de VirusTotal para análisis de reputación de dominios, IPs y URLs.
Soporta tanto API oficial como fuentes públicas alternativas.
"""

import time
import requests
import json
import socket
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse
from config import api_config

def check_virustotal_domain(domain: str) -> Dict:
    """
    Analiza un dominio usando VirusTotal API o fuentes públicas.
    
    Args:
        domain (str): Dominio a analizar
        
    Returns:
        Dict: Información de reputación del dominio
    """
    results = {
        'domain': domain,
        'source': 'unknown',
        'detections': 0,
        'total_engines': 0,
        'malicious': False,
        'categories': [],
        'last_analysis': None,
        'reputation': 'unknown',
        'details': {},
        'error': None
    }
    
    # Intentar con API si está disponible
    if api_config.has_virustotal_api():
        print(f"🔍 Consultando VirusTotal API para {domain}...")
        api_result = _check_virustotal_api_domain(domain)
        if api_result and not api_result.get('error'):
            return api_result
        else:
            print(f"⚠️  API falló, usando fuentes públicas...")
    else:
        print(f"🌐 VirusTotal API no configurada - usando fuentes públicas")
    
    # Fallback a fuentes públicas
    public_result = _check_virustotal_public(domain)
    return public_result

def check_virustotal_ip(ip_address: str) -> Dict:
    """
    Analiza una IP usando VirusTotal API o fuentes públicas.
    
    Args:
        ip_address (str): IP a analizar
        
    Returns:
        Dict: Información de reputación de la IP
    """
    results = {
        'ip': ip_address,
        'source': 'unknown',
        'detections': 0,
        'total_engines': 0,
        'malicious': False,
        'categories': [],
        'last_analysis': None,
        'reputation': 'unknown',
        'details': {},
        'error': None
    }
    
    # Verificar si es IP privada
    if _is_private_ip(ip_address):
        results.update({
            'source': 'local_analysis',
            'reputation': 'private',
            'details': {'note': 'IP privada - no analizable públicamente'}
        })
        return results
    
    # Intentar con API si está disponible
    if api_config.has_virustotal_api():
        print(f"🔍 Consultando VirusTotal API para IP {ip_address}...")
        api_result = _check_virustotal_api_ip(ip_address)
        if api_result and not api_result.get('error'):
            return api_result
        else:
            print(f"⚠️  API falló, usando fuentes públicas...")
    else:
        print(f"🌐 VirusTotal API no configurada - usando fuentes públicas")
    
    # Fallback a fuentes públicas
    public_result = _check_virustotal_public_ip(ip_address)
    return public_result

def _check_virustotal_api_domain(domain: str) -> Dict:
    """Consulta VirusTotal API para un dominio."""
    api_key = api_config.get_virustotal_api_key()
    if not api_key:
        return {'error': 'No API key available'}
    
    try:
        # URL de la API v3 de VirusTotal
        url = f"https://www.virustotal.com/vtapi/v2/domain/report"
        
        params = {
            'apikey': api_key,
            'domain': domain
        }
        
        headers = {
            'User-Agent': 'Superficie-Tool/2.0'
        }
        
        response = requests.get(url, params=params, headers=headers, timeout=15)
        
        if response.status_code == 204:
            # Rate limit exceeded
            return {
                'error': 'Rate limit exceeded',
                'domain': domain,
                'source': 'virustotal_api',
                'details': {'note': 'Rate limit exceeded. Esperando...'}
            }
        
        if response.status_code != 200:
            return {
                'error': f'API error: {response.status_code}',
                'domain': domain,
                'source': 'virustotal_api'
            }
        
        data = response.json()
        
        # Procesar respuesta
        return _parse_virustotal_domain_response(data, domain)
        
    except requests.exceptions.Timeout:
        return {
            'error': 'Timeout',
            'domain': domain,
            'source': 'virustotal_api'
        }
    except Exception as e:
        return {
            'error': f'Exception: {str(e)}',
            'domain': domain,
            'source': 'virustotal_api'
        }

def _check_virustotal_api_ip(ip_address: str) -> Dict:
    """Consulta VirusTotal API para una IP."""
    api_key = api_config.get_virustotal_api_key()
    if not api_key:
        return {'error': 'No API key available'}
    
    try:
        # URL de la API v3 de VirusTotal para IPs
        url = f"https://www.virustotal.com/vtapi/v2/ip-address/report"
        
        params = {
            'apikey': api_key,
            'ip': ip_address
        }
        
        headers = {
            'User-Agent': 'Superficie-Tool/2.0'
        }
        
        response = requests.get(url, params=params, headers=headers, timeout=15)
        
        if response.status_code == 204:
            # Rate limit exceeded
            return {
                'error': 'Rate limit exceeded',
                'ip': ip_address,
                'source': 'virustotal_api',
                'details': {'note': 'Rate limit exceeded. Esperando...'}
            }
        
        if response.status_code != 200:
            return {
                'error': f'API error: {response.status_code}',
                'ip': ip_address,
                'source': 'virustotal_api'
            }
        
        data = response.json()
        
        # Procesar respuesta
        return _parse_virustotal_ip_response(data, ip_address)
        
    except requests.exceptions.Timeout:
        return {
            'error': 'Timeout',
            'ip': ip_address,
            'source': 'virustotal_api'
        }
    except Exception as e:
        return {
            'error': f'Exception: {str(e)}',
            'ip': ip_address,
            'source': 'virustotal_api'
        }

def _check_virustotal_public(domain: str) -> Dict:
    """
    Análisis usando fuentes públicas alternativas cuando no hay API.
    """
    results = {
        'domain': domain,
        'source': 'public_sources',
        'detections': 0,
        'total_engines': 0,
        'malicious': False,
        'categories': [],
        'last_analysis': None,
        'reputation': 'unknown',
        'details': {},
        'error': None
    }
    
    try:
        # Verificaciones básicas usando DNS y otros métodos
        checks = []
        
        # 1. Verificar si el dominio resuelve
        try:
            socket.gethostbyname(domain)
            checks.append("✅ Dominio resuelve correctamente")
        except:
            checks.append("⚠️ Dominio no resuelve")
            results['reputation'] = 'suspicious'
        
        # 2. Análisis de patrones sospechosos en el dominio
        suspicious_patterns = [
            'paypal', 'amazon', 'google', 'microsoft', 'apple',
            'login', 'secure', 'bank', 'update', 'verify'
        ]
        
        domain_lower = domain.lower()
        suspicious_found = []
        
        for pattern in suspicious_patterns:
            if pattern in domain_lower and not domain_lower.endswith(f'{pattern}.com'):
                suspicious_found.append(pattern)
        
        if suspicious_found:
            checks.append(f"⚠️ Patrones sospechosos encontrados: {', '.join(suspicious_found)}")
            results['reputation'] = 'suspicious'
        else:
            checks.append("✅ No se detectaron patrones sospechosos comunes")
        
        # 3. Verificar longitud del dominio
        if len(domain) > 50:
            checks.append("⚠️ Dominio excesivamente largo")
            results['reputation'] = 'suspicious'
        elif len(domain) < 4:
            checks.append("⚠️ Dominio excesivamente corto")
            results['reputation'] = 'suspicious'
        else:
            checks.append("✅ Longitud de dominio normal")
        
        # 4. Análisis de caracteres especiales
        special_chars = ['-', '_', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9']
        special_count = sum(1 for char in domain if char in special_chars)
        
        if special_count > len(domain) * 0.3:  # Más del 30% son caracteres especiales
            checks.append("⚠️ Uso excesivo de números/guiones")
            results['reputation'] = 'suspicious'
        else:
            checks.append("✅ Uso normal de caracteres especiales")
        
        if results['reputation'] == 'unknown':
            results['reputation'] = 'clean'
        
        results['details'] = {
            'checks_performed': checks,
            'analysis_method': 'Pattern-based analysis (no API)',
            'note': 'Análisis básico. Para análisis completo configure VirusTotal API.'
        }
        
        return results
        
    except Exception as e:
        results['error'] = f'Error en análisis público: {str(e)}'
        return results

def _check_virustotal_public_ip(ip_address: str) -> Dict:
    """
    Análisis de IP usando fuentes públicas cuando no hay API.
    """
    results = {
        'ip': ip_address,
        'source': 'public_sources',
        'detections': 0,
        'total_engines': 0,
        'malicious': False,
        'categories': [],
        'last_analysis': None,
        'reputation': 'unknown',
        'details': {},
        'error': None
    }
    
    try:
        checks = []
        
        # 1. Verificar si es IP privada/reservada
        if _is_private_ip(ip_address):
            results['reputation'] = 'private'
            checks.append("✅ IP privada - no analizable públicamente")
        else:
            # 2. Análisis básico de rangos conocidos
            ip_parts = ip_address.split('.')
            first_octet = int(ip_parts[0])
            
            # Rangos comúnmente asociados con servicios legítimos
            legitimate_ranges = {
                (8, 8): "Google DNS",
                (1, 1): "Cloudflare DNS", 
                (208, 67): "OpenDNS",
                (4, 4): "Level3 DNS"
            }
            
            first_two = (int(ip_parts[0]), int(ip_parts[1]))
            if first_two in legitimate_ranges:
                checks.append(f"✅ IP de servicio conocido: {legitimate_ranges[first_two]}")
                results['reputation'] = 'clean'
            else:
                checks.append("🔍 IP en rango estándar")
                results['reputation'] = 'unknown'
        
        results['details'] = {
            'checks_performed': checks,
            'analysis_method': 'Range-based analysis (no API)',
            'note': 'Análisis básico. Para análisis completo configure VirusTotal API.'
        }
        
        return results
        
    except Exception as e:
        results['error'] = f'Error en análisis público de IP: {str(e)}'
        return results

def _parse_virustotal_domain_response(data: Dict, domain: str) -> Dict:
    """Parsea la respuesta de la API de VirusTotal para dominios."""
    results = {
        'domain': domain,
        'source': 'virustotal_api',
        'detections': 0,
        'total_engines': 0,
        'malicious': False,
        'categories': [],
        'last_analysis': None,
        'reputation': 'unknown',
        'details': {},
        'error': None
    }
    
    try:
        if data.get('response_code') == 1:
            # Dominio encontrado en VirusTotal
            
            # Contadores de detecciones
            positives = data.get('positives', 0)
            total = data.get('total', 0)
            
            results.update({
                'detections': positives,
                'total_engines': total,
                'malicious': positives > 0,
                'last_analysis': data.get('scan_date', 'Unknown')
            })
            
            # Determinar reputación
            if positives == 0:
                results['reputation'] = 'clean'
            elif positives <= 2:
                results['reputation'] = 'suspicious'
            else:
                results['reputation'] = 'malicious'
            
            # Extraer categorías si están disponibles
            if 'categories' in data:
                results['categories'] = data['categories']
            
            # Detalles adicionales
            results['details'] = {
                'scan_date': data.get('scan_date'),
                'permalink': data.get('permalink'),
                'verbose_msg': data.get('verbose_msg', '')
            }
            
        else:
            # Dominio no encontrado
            results.update({
                'reputation': 'unknown',
                'details': {'note': 'Dominio no encontrado en VirusTotal database'}
            })
        
        return results
        
    except Exception as e:
        results['error'] = f'Error parseando respuesta: {str(e)}'
        return results

def _parse_virustotal_ip_response(data: Dict, ip_address: str) -> Dict:
    """Parsea la respuesta de la API de VirusTotal para IPs."""
    results = {
        'ip': ip_address,
        'source': 'virustotal_api',
        'detections': 0,
        'total_engines': 0,
        'malicious': False,
        'categories': [],
        'last_analysis': None,
        'reputation': 'unknown',
        'details': {},
        'error': None
    }
    
    try:
        if data.get('response_code') == 1:
            # IP encontrada en VirusTotal
            
            # Contadores de detecciones
            positives = data.get('positives', 0)
            total = data.get('total', 0)
            
            results.update({
                'detections': positives,
                'total_engines': total,
                'malicious': positives > 0,
                'last_analysis': data.get('scan_date', 'Unknown')
            })
            
            # Determinar reputación
            if positives == 0:
                results['reputation'] = 'clean'
            elif positives <= 2:
                results['reputation'] = 'suspicious'
            else:
                results['reputation'] = 'malicious'
            
            # Información adicional de la IP
            results['details'] = {
                'country': data.get('country'),
                'as_owner': data.get('as_owner'),
                'asn': data.get('asn'),
                'scan_date': data.get('scan_date'),
                'permalink': data.get('permalink')
            }
            
        else:
            # IP no encontrada
            results.update({
                'reputation': 'unknown',
                'details': {'note': 'IP no encontrada en VirusTotal database'}
            })
        
        return results
        
    except Exception as e:
        results['error'] = f'Error parseando respuesta de IP: {str(e)}'
        return results

def _is_private_ip(ip_address: str) -> bool:
    """
    Verifica si una IP es privada/reservada.
    """
    try:
        parts = [int(x) for x in ip_address.split('.')]
        
        # Rangos privados RFC 1918
        if parts[0] == 10:
            return True
        if parts[0] == 172 and 16 <= parts[1] <= 31:
            return True
        if parts[0] == 192 and parts[1] == 168:
            return True
        
        # Localhost
        if parts[0] == 127:
            return True
        
        # Link-local
        if parts[0] == 169 and parts[1] == 254:
            return True
        
        return False
        
    except:
        return False

def format_virustotal_results(results: Dict) -> List[str]:
    """
    Formatea los resultados de VirusTotal para mostrar.
    
    Args:
        results (Dict): Resultados del análisis
        
    Returns:
        List[str]: Líneas formateadas para mostrar
    """
    lines = []
    
    if results.get('error'):
        lines.append(f"❌ Error: {results['error']}")
        return lines
    
    # Header
    target = results.get('domain') or results.get('ip', 'Unknown')
    lines.append(f"🦠 VirusTotal Analysis: {target}")
    lines.append(f"📊 Fuente: {results.get('source', 'unknown')}")
    
    # Reputación
    reputation = results.get('reputation', 'unknown')
    reputation_icons = {
        'clean': '✅',
        'suspicious': '⚠️',
        'malicious': '🚨',
        'private': '🏠',
        'unknown': '❓'
    }
    
    icon = reputation_icons.get(reputation, '❓')
    lines.append(f"{icon} Reputación: {reputation.upper()}")
    
    # Detecciones (si están disponibles)
    if results.get('total_engines', 0) > 0:
        detections = results.get('detections', 0)
        total = results.get('total_engines', 0)
        lines.append(f"🔍 Detecciones: {detections}/{total} engines")
    
    # Fecha de análisis
    if results.get('last_analysis'):
        lines.append(f"📅 Último análisis: {results['last_analysis']}")
    
    # Categorías
    if results.get('categories'):
        categories_str = ', '.join(results['categories'])
        lines.append(f"🏷️  Categorías: {categories_str}")
    
    # Detalles adicionales
    details = results.get('details', {})
    if details:
        lines.append("📝 Detalles:")
        for key, value in details.items():
            if key == 'checks_performed' and isinstance(value, list):
                for check in value:
                    lines.append(f"   {check}")
            elif key != 'checks_performed':
                lines.append(f"   • {key}: {value}")
    
    return lines

def apply_virustotal_delay():
    """
    Aplica el delay recomendado para VirusTotal API.
    """
    delay = api_config.get_virustotal_delay()
    if api_config.has_virustotal_api():
        print(f"⏱️  Aplicando delay de VirusTotal ({delay}s para cumplir rate limit)...")
        time.sleep(delay)
