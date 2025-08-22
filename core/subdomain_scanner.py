#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Módulo de análisis de certificados SSL y subdominios
Obtiene información histórica de certificados via crt.sh y otras fuentes públicas
"""

import requests
import json
import re
from typing import Dict, List, Set, Optional
import time
from urllib.parse import quote
import ssl
import socket

from utils.common import print_progress, append_to_unified_output

def get_crtsh_subdomains(domain: str) -> Set[str]:
    """Obtiene subdominios desde crt.sh (fuente pública)"""
    subdomains = set()
    
    try:
        # Consulta a crt.sh con timeout reducido
        url = f"https://crt.sh/?q={quote(domain)}&output=json"
        
        # Timeout reducido para evitar esperas largas
        response = requests.get(url, timeout=15, headers={
            'User-Agent': 'SubdomainScanner/1.0'
        })
        
        if response.status_code == 200:
            certificates = response.json()
            
            for cert in certificates:
                # Extraer subdominios del campo name_value
                name_value = cert.get('name_value', '')
                
                # Separar por líneas (pueden tener múltiples dominios)
                domains_in_cert = name_value.split('\n')
                
                for cert_domain in domains_in_cert:
                    cert_domain = cert_domain.strip().lower()
                    
                    # Filtrar wildcards y dominios inválidos
                    if cert_domain and not cert_domain.startswith('*'):
                        # Verificar que termine con el dominio base
                        if cert_domain.endswith(domain.lower()):
                            subdomains.add(cert_domain)
                        # O que sea exactamente el dominio
                        elif cert_domain == domain.lower():
                            subdomains.add(cert_domain)
        elif response.status_code == 429:
            # Rate limit - esperar un poco
            time.sleep(2)
            
    except requests.exceptions.Timeout:
        raise Exception("crt.sh timeout (15s)")
    except requests.exceptions.ConnectionError as e:
        raise Exception(f"crt.sh conexión: {str(e)[:50]}...")
    except Exception as e:
        raise Exception(f"crt.sh error: {str(e)[:50]}...")
    except Exception as e:
        # Error ya manejado en la función, solo re-lanzar
        raise e
    
    return subdomains

def get_certspotter_subdomains(domain: str) -> Set[str]:
    """Obtiene subdominios desde certspotter (fuente pública)"""
    subdomains = set()
    
    try:
        # Consulta a CertSpotter API pública
        url = f"https://api.certspotter.com/v1/issuances?domain={quote(domain)}&include_subdomains=true&expand=dns_names"
        
        response = requests.get(url, timeout=30)
        if response.status_code == 200:
            certificates = response.json()
            
            for cert in certificates:
                dns_names = cert.get('dns_names', [])
                for dns_name in dns_names:
                    dns_name = dns_name.strip().lower()
                    
                    # Filtrar wildcards
                    if not dns_name.startswith('*'):
                        if dns_name.endswith(domain.lower()) or dns_name == domain.lower():
                            subdomains.add(dns_name)
    
    except Exception as e:
        print(f"Error consultando CertSpotter: {e}")
    
    return subdomains

def get_historical_dns_info(domain: str) -> Dict:
    """Obtiene información histórica de DNS y certificados"""
    result = {
        "domain": domain,
        "subdomains_found": set(),
        "certificate_authorities": set(),
        "total_certificates": 0,
        "earliest_cert": None,
        "latest_cert": None,
        "sources": [],
        "errors": []
    }
    
    # Fuente 1: crt.sh (con manejo de errores)
    try:
        crtsh_subs = get_crtsh_subdomains(domain)
        result["subdomains_found"].update(crtsh_subs)
        if crtsh_subs:
            result["sources"].append("crt.sh")
    except Exception as e:
        result["errors"].append(f"crt.sh: {str(e)}")
        # Si crt.sh falla, intentar una fuente alternativa más rápida
        pass
    
    # Fuente 2: CertSpotter (solo si crt.sh falló o encontró pocos resultados)
    if len(result["subdomains_found"]) < 5:
        try:
            certspotter_subs = get_certspotter_subdomains(domain)
            result["subdomains_found"].update(certspotter_subs)
            if certspotter_subs:
                result["sources"].append("certspotter")
        except Exception as e:
            result["errors"].append(f"certspotter: {str(e)}")
    
    # Obtener información detallada de certificados desde crt.sh (solo si no hubo errores críticos)
    if not result["errors"] or any("timeout" not in error.lower() for error in result["errors"]):
        try:
            url = f"https://crt.sh/?q={quote(domain)}&output=json"
            response = requests.get(url, timeout=10)  # Timeout más corto para detalles
            
            if response.status_code == 200:
                certificates = response.json()
                result["total_certificates"] = len(certificates)
                
                # Procesar información de certificados
                for cert in certificates:
                    # CAs emisoras
                    issuer = cert.get('issuer_name', '')
                    if issuer:
                        result["certificate_authorities"].add(issuer)
                    
                    # Fechas
                    not_before = cert.get('not_before')
                    not_after = cert.get('not_after')
                    
                    if not_before:
                        if not result["earliest_cert"] or not_before < result["earliest_cert"]:
                            result["earliest_cert"] = not_before
                    
                    if not_after:
                        if not result["latest_cert"] or not_after > result["latest_cert"]:
                            result["latest_cert"] = not_after
        
        except Exception as e:
            result["errors"].append(f"cert details: {str(e)}")
    
    # Si tenemos errores pero ningún subdominio, lanzar excepción
    if result["errors"] and not result["subdomains_found"]:
        error_summary = "; ".join(result["errors"])
        raise Exception(error_summary)
    
    return result

def format_subdomain_report(dns_info: Dict) -> List[str]:
    """Formatea reporte de subdominios y DNS histórico"""
    lines = []
    domain = dns_info["domain"]
    
    lines.append(f"🔍 SUBDOMINIOS Y DNS HISTÓRICO: {domain}")
    lines.append("=" * 50)
    
    # Fuentes consultadas
    if dns_info["sources"]:
        lines.append(f"📡 Fuentes consultadas: {', '.join(dns_info['sources'])}")
    else:
        lines.append("❌ No se pudieron consultar fuentes públicas")
        return lines
    
    # Subdominios encontrados
    subdomains = sorted(dns_info["subdomains_found"])
    lines.append(f"\n🌐 Subdominios encontrados: {len(subdomains)}")
    
    if subdomains:
        lines.append("📋 Lista de subdominios:")
        for subdomain in subdomains:
            if subdomain == domain:
                lines.append(f"   • {subdomain} (dominio principal)")
            else:
                lines.append(f"   • {subdomain}")
    else:
        lines.append("   ℹ️  No se encontraron subdominios adicionales")
    
    # Información de certificados
    lines.append(f"\n📜 Total certificados históricos: {dns_info['total_certificates']}")
    
    if dns_info["earliest_cert"]:
        lines.append(f"📅 Primer certificado: {dns_info['earliest_cert']}")
    
    if dns_info["latest_cert"]:
        lines.append(f"📅 Último certificado: {dns_info['latest_cert']}")
    
    # Autoridades certificadoras
    cas = dns_info["certificate_authorities"]
    if cas:
        lines.append(f"\n🏢 Autoridades Certificadoras ({len(cas)}):")
        for ca in sorted(cas):
            lines.append(f"   • {ca}")
    
    return lines

def scan_subdomains(domains: List[str], delay: float = 2.0):
    """Escanea subdominios para múltiples dominios"""
    import time
    from utils.common import print_enhanced_progress
    
    total = len(domains)
    start_time = time.time()
    
    for i, domain in enumerate(domains, 1):
        error_msg = None
        
        try:
            # Mostrar progreso
            print_enhanced_progress(start_time, i-1, total, domain, "SUBDOMINIOS")
            
            # Obtener información histórica
            dns_info = get_historical_dns_info(domain)
            
            # Generar reporte
            lines = format_subdomain_report(dns_info)
            
            # Guardar en archivo unificado
            append_to_unified_output(domain, "SUBDOMINIOS", lines)
            
            # Progreso exitoso
            print_enhanced_progress(start_time, i, total, domain, "SUBDOMINIOS ✅")
            
        except Exception as e:
            error_msg = str(e)
            # Mostrar progreso con error
            print_enhanced_progress(start_time, i, total, domain, "SUBDOMINIOS", error_msg)
            
            # Guardar error en el reporte
            error_lines = [
                f"❌ Error obteniendo subdominios para {domain}",
                f"   🚨 Detalles: {error_msg}",
                "",
                "ℹ️  Este error puede deberse a:",
                "   • Timeout de crt.sh (servicio lento)",
                "   • Rate limiting de APIs públicas",
                "   • Problemas de conectividad",
                "",
                "💡 Solución: Reintentar más tarde o usar otros métodos"
            ]
            append_to_unified_output(domain, "SUBDOMINIOS", error_lines)
        
        # Delay entre dominios (más largo para no sobrecargar APIs públicas)
        if delay > 0 and i < total:
            time.sleep(delay)
