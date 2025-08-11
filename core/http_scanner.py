#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import time
from typing import List, Tuple, Dict
from config import Config
from utils.dependencies import dep_manager
from utils.common import append_to_unified_output, print_progress, to_domain_and_url

def get_http_chain(url: str, timeout: int = None) -> Tuple[List[Tuple[int, str]], Dict[str, str]]:
    """Obtiene cadena de redirecciones HTTP y headers finales"""
    if timeout is None:
        timeout = Config.HTTP_TIMEOUT
    
    chain = []
    headers = {}
    
    if not dep_manager.is_available('requests'):
        return [(0, f"{url} :: requests no disponible")], {}
    
    try:
        import requests
        response = requests.get(
            url, 
            allow_redirects=True, 
            timeout=timeout, 
            verify=True,
            headers={'User-Agent': 'SuperficieTool/1.0'}
        )
        
        # Construir cadena de redirecciones
        for hist_response in response.history:
            chain.append((hist_response.status_code, hist_response.url))
        
        # Agregar respuesta final
        chain.append((response.status_code, response.url))
        headers = dict(response.headers)
        
    except Exception as e:
        chain = [(0, f"{url} :: {e.__class__.__name__}: {str(e)}")]
    
    return chain, headers

def scan_http(domains: List[str], delay: float) -> None:
    """Escanea HTTP de múltiples dominios"""
    total = len(domains)
    for i, domain in enumerate(domains, 1):
        print_progress(i, total, domain, "HTTP")
        
        _, url = to_domain_and_url(domain)
        chain, headers = get_http_chain(url)
        
        lines = ["# Cadena de redirecciones"]
        for code, redirect_url in chain:
            if code == 0:
                lines.append(f"ERROR -> {redirect_url}")
            else:
                lines.append(f"{code} -> {redirect_url}")
        
        lines.append("")
        lines.append("# Headers finales")
        
        if headers:
            for key, value in sorted(headers.items()):
                # Truncar headers muy largos
                if len(value) > 200:
                    value = value[:200] + "..."
                lines.append(f"{key}: {value}")
        else:
            lines.append("# No se obtuvieron headers")
        
        # Escribir al archivo unificado
        append_to_unified_output(domain, "HTTP", lines)
        
        if i < total:
            time.sleep(delay)
    
    print()

def scan_security_headers(domains: List[str], delay: float) -> None:
    """Escanea headers de seguridad específicos"""
    total = len(domains)
    for i, domain in enumerate(domains, 1):
        print_progress(i, total, domain, "HEADERS")
        
        _, url = to_domain_and_url(domain)
        _, headers = get_http_chain(url)
        
        # Convertir headers a lowercase para búsqueda case-insensitive
        headers_lower = {k.lower(): v for k, v in headers.items()}
        
        lines = ["# Headers de seguridad"]
        for header in Config.SECURITY_HEADERS:
            value = headers_lower.get(header, "<no presente>")
            lines.append(f"{header}: {value}")
        
        # Agregar análisis básico
        lines.append("")
        lines.append("# Análisis básico")
        
        security_score = 0
        total_checks = len(Config.SECURITY_HEADERS)
        
        for header in Config.SECURITY_HEADERS:
            if headers_lower.get(header, "") != "<no presente>":
                security_score += 1
        
        lines.append(f"Headers de seguridad presentes: {security_score}/{total_checks}")
        
        if security_score < total_checks // 2:
            lines.append("⚠️  Faltan headers de seguridad importantes")
        elif security_score == total_checks:
            lines.append("✅ Todos los headers de seguridad están presentes")
        
        # Escribir al archivo unificado
        append_to_unified_output(domain, "HEADERS", lines)
        
        if i < total:
            time.sleep(delay)
    
    print()
