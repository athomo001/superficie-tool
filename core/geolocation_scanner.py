#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Módulo de geolocalización IP
Obtiene información geográfica de IPs usando fuentes públicas
"""

import requests
import socket
from typing import Dict, List, Optional
import time
import json

from utils.common import print_progress, append_to_unified_output

def get_ip_from_domain(domain: str) -> Optional[str]:
    """Resuelve dominio a IP"""
    try:
        ip = socket.gethostbyname(domain)
        return ip
    except socket.gaierror:
        return None

def get_geolocation_ipapi(ip: str) -> Dict:
    """Obtiene geolocalización desde ip-api.com (gratis, sin API key)"""
    result = {
        "source": "ip-api.com",
        "ip": ip,
        "country": "",
        "country_code": "",
        "region": "",
        "city": "",
        "zip": "",
        "lat": None,
        "lon": None,
        "timezone": "",
        "isp": "",
        "org": "",
        "as": "",
        "error": ""
    }
    
    try:
        # ip-api.com tiene límite de 45 requests por minuto para uso gratuito
        url = f"http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,query"
        
        response = requests.get(url, timeout=10)
        
        if response.status_code == 200:
            data = response.json()
            
            if data.get("status") == "success":
                result.update({
                    "country": data.get("country", ""),
                    "country_code": data.get("countryCode", ""),
                    "region": data.get("regionName", ""),
                    "city": data.get("city", ""),
                    "zip": data.get("zip", ""),
                    "lat": data.get("lat"),
                    "lon": data.get("lon"),
                    "timezone": data.get("timezone", ""),
                    "isp": data.get("isp", ""),
                    "org": data.get("org", ""),
                    "as": data.get("as", "")
                })
            else:
                result["error"] = data.get("message", "Error desconocido")
        else:
            result["error"] = f"HTTP {response.status_code}"
    
    except Exception as e:
        result["error"] = str(e)
    
    return result

def get_geolocation_ipinfo(ip: str) -> Dict:
    """Obtiene geolocalización desde ipinfo.io (gratis limitado, sin API key)"""
    result = {
        "source": "ipinfo.io",
        "ip": ip,
        "country": "",
        "country_code": "",
        "region": "",
        "city": "",
        "zip": "",
        "lat": None,
        "lon": None,
        "timezone": "",
        "isp": "",
        "org": "",
        "as": "",
        "error": ""
    }
    
    try:
        url = f"https://ipinfo.io/{ip}/json"
        
        response = requests.get(url, timeout=10)
        
        if response.status_code == 200:
            data = response.json()
            
            # ipinfo.io estructura
            loc = data.get("loc", "").split(",")
            lat = float(loc[0]) if len(loc) > 0 and loc[0] else None
            lon = float(loc[1]) if len(loc) > 1 and loc[1] else None
            
            result.update({
                "country": data.get("country", ""),
                "country_code": data.get("country", ""),
                "region": data.get("region", ""),
                "city": data.get("city", ""),
                "zip": data.get("postal", ""),
                "lat": lat,
                "lon": lon,
                "timezone": data.get("timezone", ""),
                "isp": data.get("org", ""),
                "org": data.get("org", ""),
                "as": data.get("org", "")
            })
        else:
            result["error"] = f"HTTP {response.status_code}"
    
    except Exception as e:
        result["error"] = str(e)
    
    return result

def get_reverse_dns(ip: str) -> List[str]:
    """Obtiene reverse DNS de una IP"""
    try:
        hostname = socket.gethostbyaddr(ip)[0]
        return [hostname]
    except:
        return []

def analyze_ip_geolocation(domain: str) -> Dict:
    """Análisis completo de geolocalización de un dominio"""
    result = {
        "domain": domain,
        "ip": None,
        "reverse_dns": [],
        "geolocation": {},
        "error": ""
    }
    
    # Resolver IP
    ip = get_ip_from_domain(domain)
    if not ip:
        result["error"] = "No se pudo resolver el dominio a IP"
        return result
    
    result["ip"] = ip
    
    # Reverse DNS
    result["reverse_dns"] = get_reverse_dns(ip)
    
    # Intentar múltiples fuentes de geolocalización
    # Preferir ip-api.com por ser más completo
    geo_data = get_geolocation_ipapi(ip)
    
    # Si falla, intentar ipinfo.io como backup
    if geo_data["error"]:
        geo_data = get_geolocation_ipinfo(ip)
    
    result["geolocation"] = geo_data
    
    return result

def format_geolocation_report(geo_data: Dict) -> List[str]:
    """Formatea reporte de geolocalización"""
    lines = []
    domain = geo_data["domain"]
    
    lines.append(f"🌍 GEOLOCALIZACIÓN: {domain}")
    lines.append("=" * 50)
    
    if geo_data["error"]:
        lines.append(f"❌ Error: {geo_data['error']}")
        return lines
    
    ip = geo_data["ip"]
    lines.append(f"📡 IP: {ip}")
    
    # Reverse DNS
    reverse_dns = geo_data["reverse_dns"]
    if reverse_dns:
        lines.append(f"🔄 Reverse DNS: {', '.join(reverse_dns)}")
    
    # Geolocalización
    geo = geo_data["geolocation"]
    if geo and not geo["error"]:
        lines.append(f"\n🗺️  Información geográfica ({geo['source']}):")
        
        if geo["country"]:
            flag_emoji = "🏁"  # Podrías mapear códigos de país a emojis de banderas
            lines.append(f"   {flag_emoji} País: {geo['country']} ({geo['country_code']})")
        
        if geo["region"]:
            lines.append(f"   🏘️  Región: {geo['region']}")
        
        if geo["city"]:
            lines.append(f"   🏙️  Ciudad: {geo['city']}")
        
        if geo["zip"]:
            lines.append(f"   📮 Código postal: {geo['zip']}")
        
        if geo["lat"] and geo["lon"]:
            lines.append(f"   📍 Coordenadas: {geo['lat']}, {geo['lon']}")
            # Google Maps link
            maps_url = f"https://maps.google.com/?q={geo['lat']},{geo['lon']}"
            lines.append(f"   🗺️  Google Maps: {maps_url}")
        
        if geo["timezone"]:
            lines.append(f"   🕐 Zona horaria: {geo['timezone']}")
        
        # Información de red
        lines.append(f"\n🌐 Información de red:")
        
        if geo["isp"]:
            lines.append(f"   🏢 ISP: {geo['isp']}")
        
        if geo["org"]:
            lines.append(f"   🏛️  Organización: {geo['org']}")
        
        if geo["as"]:
            lines.append(f"   🔢 AS: {geo['as']}")
    
    else:
        lines.append(f"❌ Error geolocalización: {geo.get('error', 'Desconocido')}")
    
    return lines

def scan_geolocation(domains: List[str], delay: float = 1.5):
    """Escanea geolocalización para múltiples dominios"""
    total = len(domains)
    
    for i, domain in enumerate(domains, 1):
        print_progress(i, total, domain, "GEOLOCATION")
        
        # Análisis de geolocalización
        geo_data = analyze_ip_geolocation(domain)
        
        # Generar reporte
        lines = format_geolocation_report(geo_data)
        
        # Guardar en archivo unificado
        append_to_unified_output(domain, "GEOLOCALIZACIÓN", lines)
        
        # Delay entre dominios (respetar rate limits)
        if delay > 0 and i < total:
            time.sleep(delay)
