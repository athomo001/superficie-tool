#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import time
import os
import re
from typing import List, Optional, Dict, Any
from config import Config
from utils.dependencies import dep_manager
from utils.common import append_to_unified_output, print_progress, to_domain_and_url, print_status

def get_favicon_hash(url_base: str) -> Optional[int]:
    """Obtiene hash mmh3 del favicon"""
    if not dep_manager.is_available('mmh3') or not dep_manager.is_available('requests'):
        return None
    
    try:
        import requests
        import mmh3
        import base64
        
        favicon_url = url_base.rstrip("/") + "/favicon.ico"
        
        response = requests.get(
            favicon_url, 
            timeout=Config.HTTP_TIMEOUT,
            verify=False,
            headers={'User-Agent': 'SuperficieTool/1.0'}
        )
        
        if response.status_code != 200:
            return None
        
        # Calcular hash mmh3
        b64_content = base64.b64encode(response.content)
        hash_value = mmh3.hash(b64_content)
        
        return hash_value
        
    except Exception:
        return None

def search_shodan_public(query: str) -> Dict[str, Any]:
    """Búsqueda en Shodan usando fuentes públicas (sin API)"""
    result = {
        "query": query,
        "method": "public_sources",
        "results": [],
        "total": 0,
        "sources": [],
        "error": ""
    }
    
    try:
        import requests
        
        # Método 1: Buscar en Onyphe.io (fuente pública limitada)
        try:
            onyphe_url = f"https://www.onyphe.io/search/?q={query}"
            response = requests.get(onyphe_url, timeout=15, headers={
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            })
            
            if response.status_code == 200:
                # Buscar patrones en el HTML de respuesta
                content = response.text
                
                # Buscar IPs en el contenido
                ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
                ips_found = re.findall(ip_pattern, content)
                
                if ips_found:
                    result["sources"].append("onyphe.io")
                    for ip in set(ips_found[:10]):  # Máximo 10 IPs únicas
                        result["results"].append({
                            "ip": ip,
                            "source": "onyphe.io",
                            "data": f"IP encontrada en búsqueda pública"
                        })
        
        except Exception as e:
            pass
        
        # Método 2: Buscar en FOFA usando acceso público limitado
        try:
            # FOFA permite algunas búsquedas sin API
            fofa_url = f"https://fofa.info/result?qbase64={query}"
            # Nota: FOFA requiere base64, pero mantenemos simple para demo
            
            response = requests.get(f"https://fofa.info/search?q={query}", timeout=15, headers={
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            })
            
            if response.status_code == 200:
                result["sources"].append("fofa.info")
                # En implementación real, parsearías el HTML aquí
        
        except Exception as e:
            pass
        
        # Método 3: Usar Google Dorks para encontrar información similar
        try:
            google_query = f"site:shodan.io {query}"
            google_url = f"https://www.google.com/search?q={google_query}"
            
            response = requests.get(google_url, timeout=15, headers={
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            })
            
            if response.status_code == 200:
                result["sources"].append("google_dorks")
                # En implementación real, parsearías resultados de Google
        
        except Exception as e:
            pass
        
        result["total"] = len(result["results"])
        
        if not result["sources"]:
            result["error"] = "No se pudieron consultar fuentes públicas"
    
    except Exception as e:
        result["error"] = str(e)
    
    return result

def search_shodan_api(query: str, api_key: str, limit: int = 10) -> Optional[Dict[str, Any]]:
    """Realiza búsqueda en Shodan usando la API"""
    if not dep_manager.is_available('requests'):
        return None
    
    try:
        import requests
        
        url = "https://api.shodan.io/shodan/host/search"
        params = {
            'key': api_key,
            'query': query,
            'limit': limit
        }
        
        response = requests.get(url, params=params, timeout=10)
        
        if response.status_code == 200:
            return response.json()
        elif response.status_code == 401:
            return {"error": "API key inválida"}
        elif response.status_code == 402:
            return {"error": "Límite de consultas excedido"}
        else:
            return {"error": f"Error HTTP {response.status_code}"}
            
    except Exception as e:
        return {"error": str(e)}

def get_shodan_api_key() -> Optional[str]:
    """Obtiene la API key de Shodan desde .env o archivo shodan_api.txt"""
    # Primero intentar con la configuración centralizada
    try:
        from config import api_config
        if api_config.has_shodan_api():
            return api_config.shodan_api_key
    except Exception:
        pass
    
    # Fallback al archivo shodan_api.txt para compatibilidad
    key_file = 'shodan_api.txt'
    if os.path.isfile(key_file):
        try:
            with open(key_file, 'r', encoding='utf-8') as f:
                api_key = f.read().strip()
                if api_key:
                    return api_key
        except Exception:
            pass
    return None

def format_shodan_results(results: Dict[str, Any]) -> List[str]:
    """Formatea los resultados de Shodan para mostrar"""
    lines = []
    
    if "error" in results:
        lines.extend([
            "❌ Error en búsqueda Shodan:",
            f"   {results['error']}",
            ""
        ])
        return lines
    
    total = results.get('total', 0)
    matches = results.get('matches', [])
    
    lines.extend([
        f"📊 Resultados de Shodan: {len(matches)} de {total} total",
        ""
    ])
    
    if not matches:
        lines.append("No se encontraron resultados")
        return lines
    
    for i, match in enumerate(matches, 1):
        ip = match.get('ip_str', 'N/A')
        port = match.get('port', 'N/A')
        org = match.get('org', 'N/A')
        location = f"{match.get('location', {}).get('city', 'N/A')}, {match.get('location', {}).get('country_name', 'N/A')}"
        hostnames = ', '.join(match.get('hostnames', [])) or 'N/A'
        
        lines.extend([
            f"[{i}] {ip}:{port}",
            f"    Organización: {org}",
            f"    Ubicación: {location}",
            f"    Hostnames: {hostnames}",
            ""
        ])
    
    return lines

def get_favicon_info(domain: str, use_api: bool = False) -> Dict[str, Any]:
    """Obtiene información completa del favicon y opcionalmente busca en Shodan"""
    _, url_base = to_domain_and_url(domain)
    
    info = {
        "domain": domain,
        "favicon_url": url_base.rstrip("/") + "/favicon.ico",
        "hash": None,
        "shodan_query": None,
        "shodan_results": None,
        "error": None,
        "available": False
    }
    
    # Verificar dependencias para hash
    missing_deps = []
    if not dep_manager.is_available('mmh3'):
        missing_deps.append('mmh3')
    if not dep_manager.is_available('requests'):
        missing_deps.append('requests')
    
    if missing_deps:
        info["error"] = f"Dependencias faltantes: {', '.join(missing_deps)}"
        return info
    
    # Calcular hash del favicon
    hash_value = get_favicon_hash(url_base)
    
    if hash_value is not None:
        info["hash"] = hash_value
        info["shodan_query"] = f"http.favicon.hash:{hash_value}"
        info["available"] = True
        
        # Si se solicita usar API, hacer búsqueda en Shodan
        if use_api:
            api_key = get_shodan_api_key()
            if api_key:
                print_status(f"Buscando en Shodan para hash {hash_value}...", "info")
                info["shodan_results"] = search_shodan_api(info["shodan_query"], api_key)
            else:
                info["shodan_results"] = {"error": "API key no configurada"}
    else:
        info["error"] = "No se pudo obtener hash del favicon"
    
    return info

def scan_favicon(domains: List[str], delay: float, use_api: bool = False) -> None:
    """Escanea favicons de múltiples dominios con opción de búsqueda en Shodan"""
    # Verificar API si se solicita
    api_key = get_shodan_api_key() if use_api else None
    
    total = len(domains)
    for i, domain in enumerate(domains, 1):
        print_progress(i, total, domain, "FAVICON+SHODAN" if use_api else "FAVICON")
        
        favicon_info = get_favicon_info(domain, use_api and api_key is not None)
        lines = [
            "# Información del favicon",
            f"Dominio: {favicon_info['domain']}",
            f"URL del favicon: {favicon_info['favicon_url']}",
            ""
        ]
        
        if favicon_info["error"]:
            lines.extend([
                f"⚠️  Error: {favicon_info['error']}",
                "",
                "Posibles soluciones:",
                "- Instalar dependencias: pip install mmh3 requests",
                "- Verificar que el sitio tenga favicon.ico",
                "- Comprobar conectividad"
            ])
        elif favicon_info["hash"] is not None:
            lines.extend([
                f"✅ Hash mmh3: {favicon_info['hash']}",
                "",
                "# Query para Shodan (búsqueda manual)",
                f"{favicon_info['shodan_query']}",
                "",
                "# Uso manual en Shodan:",
                "1. Ve a https://www.shodan.io",
                "2. Pega la query de arriba en el buscador",
                "3. Encontrarás otros sitios con el mismo favicon",
                ""
            ])
            
            # Resultados automáticos de Shodan si están disponibles
            if favicon_info.get("shodan_results"):
                lines.extend([
                    "# Resultados automáticos de Shodan",
                    ""
                ])
                lines.extend(format_shodan_results(favicon_info["shodan_results"]))
            elif use_api and not api_key:
                lines.extend([
                    "# API de Shodan",
                    "⚠️  Para búsqueda automática crea archivo: shodan_api.txt",
                    "   con tu API key de Shodan (gratis en shodan.io)",
                    "   Mientras tanto usa la query manual arriba"
                ])
        
        # Escribir al archivo unificado
        append_to_unified_output(domain, "SHODAN" if use_api else "FAVICON", lines)
        
        if i < total:
            time.sleep(delay)
    
    print()

def setup_shodan_api_key():
    """Crea archivo shodan_api.txt con la API key"""
    print("🔑 Configurador de API Key de Shodan")
    print("=" * 40)
    print()
    
    # Verificar si ya existe
    if os.path.isfile('shodan_api.txt'):
        print_status("✅ Ya existe archivo shodan_api.txt", "success")
        response = input("¿Quieres cambiar la API key? (s/N): ").strip().lower()
        if response not in ['s', 'si', 'sí', 'y', 'yes']:
            return
    
    print()
    print("Para obtener una API key de Shodan:")
    print("1. Ve a https://www.shodan.io")
    print("2. Crea una cuenta gratuita")
    print("3. Ve a https://account.shodan.io")
    print("4. Copia tu API key")
    print()
    
    api_key = input("Ingresa tu API key de Shodan: ").strip()
    
    if not api_key:
        print_status("Operación cancelada", "warning")
        return
    
    try:
        with open('shodan_api.txt', 'w', encoding='utf-8') as f:
            f.write(api_key)
        print_status("✅ API key guardada en shodan_api.txt", "success")
        print_status("Ahora puedes usar las opciones de Shodan automática", "info")
    except Exception as e:
        print_status(f"❌ Error guardando archivo: {e}", "error")

if __name__ == "__main__":
    # Modo de prueba
    setup_shodan_api_key()
