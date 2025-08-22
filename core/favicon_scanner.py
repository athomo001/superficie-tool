#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import time
import warnings
from typing import List, Optional
from config import Config
from utils.dependencies import dep_manager
from utils.common import append_to_unified_output, print_progress, to_domain_and_url

# Suprimir warnings SSL para reconocimiento de favicons
warnings.filterwarnings('ignore', message='Unverified HTTPS request')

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
            verify=False,  # Algunos sitios tienen problemas con SSL
            allow_redirects=True,  # Seguir redirecciones
            headers={'User-Agent': 'SuperficieTool/1.0'}
        )
        
        # Verificar que la respuesta sea exitosa
        if response.status_code != 200:
            return None
        
        # Calcular hash mmh3
        b64_content = base64.b64encode(response.content)
        hash_value = mmh3.hash(b64_content)
        
        return hash_value
        
    except Exception:
        return None

def get_favicon_info(domain: str) -> dict:
    """Obtiene información completa del favicon"""
    _, url_base = to_domain_and_url(domain)
    
    info = {
        "domain": domain,
        "favicon_url": url_base.rstrip("/") + "/favicon.ico",
        "hash": None,
        "shodan_query": None,
        "error": None,
        "available": False
    }
    
    if not dep_manager.is_available('mmh3'):
        info["error"] = "mmh3 no está instalado"
        return info
    
    if not dep_manager.is_available('requests'):
        info["error"] = "requests no está disponible"
        return info
    
    try:
        import requests
        
        # Verificar si el favicon existe (permitir redirecciones)
        response = requests.head(
            info["favicon_url"],
            timeout=Config.HTTP_TIMEOUT,
            verify=False,
            allow_redirects=True,  # Permitir redirecciones
            headers={'User-Agent': 'SuperficieTool/1.0'}
        )
        
        # Considerar códigos 2xx como exitosos
        if 200 <= response.status_code < 300:
            info["available"] = True
            hash_value = get_favicon_hash(url_base)
            
            if hash_value is not None:
                info["hash"] = hash_value
                info["shodan_query"] = f"http.favicon.hash:{hash_value}"
            else:
                info["error"] = "No se pudo calcular hash"
        else:
            info["error"] = f"Favicon no accesible (HTTP {response.status_code})"
            
    except Exception as e:
        info["error"] = str(e)
    
    return info

def scan_favicon(domains: List[str], delay: float) -> None:
    """Escanea favicons de múltiples dominios"""
    # Verificar dependencias
    missing_deps = []
    if not dep_manager.is_available('mmh3'):
        missing_deps.append('mmh3')
    if not dep_manager.is_available('requests'):
        missing_deps.append('requests')
    
    total = len(domains)
    for i, domain in enumerate(domains, 1):
        print_progress(i, total, domain, "FAVICON")
        
        if missing_deps:
            lines = [
                "# Error: Dependencias faltantes",
                f"Para usar esta funcionalidad instala: {', '.join(missing_deps)}",
                "",
                "Comandos de instalación:",
                "pip install mmh3",
                "pip install requests"
            ]
        else:
            favicon_info = get_favicon_info(domain)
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
                    "Posibles causas:",
                    "- El sitio no tiene favicon.ico",
                    "- El archivo no es accesible públicamente",
                    "- Problemas de conectividad",
                    "- Dependencias faltantes"
                ])
            elif favicon_info["hash"] is not None:
                lines.extend([
                    f"✅ Hash mmh3: {favicon_info['hash']}",
                    "",
                    "# Query para Shodan",
                    f"{favicon_info['shodan_query']}",
                    "",
                    "# Uso en Shodan",
                    "1. Ve a https://www.shodan.io",
                    "2. Usa la query de arriba para buscar",
                    "3. Encontrarás otros sitios con el mismo favicon"
                ])
            else:
                lines.extend([
                    "⚠️  Favicon encontrado pero no se pudo calcular hash",
                    "",
                    "Esto puede deberse a:",
                    "- Formato de archivo no soportado",
                    "- Archivo corrupto",
                    "- Problemas con mmh3"
                ])
        
        # Escribir al archivo unificado
        append_to_unified_output(domain, "FAVICON", lines)
        
        if i < total:
            time.sleep(delay)
    
    print()
