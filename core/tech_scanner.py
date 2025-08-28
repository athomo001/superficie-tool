#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Módulo de detección de tecnologías web
Identifica tecnologías, frameworks y librerías usando headers y contenido
"""

import requests
import re
from typing import Dict, List, Set
import time
from urllib.parse import urljoin
import hashlib

from utils.common import print_progress, append_to_unified_output

# Firmas de tecnologías comunes
TECH_SIGNATURES = {
    # Frameworks JavaScript
    "React": [
        r'react\.js',
        r'data-reactroot',
        r'__REACT_DEVTOOLS_GLOBAL_HOOK__'
    ],
    "Vue.js": [
        r'vue\.js',
        r'data-v-[a-f0-9]+',
        r'__VUE__'
    ],
    "Angular": [
        r'angular\.js',
        r'ng-[a-z-]+',
        r'data-ng-'
    ],
    "jQuery": [
        r'jquery\.js',
        r'jQuery v[\d.]+',
        r'\$\.fn\.jquery'
    ],
    
    # CMS
    "WordPress": [
        r'wp-content/',
        r'wp-includes/',
        r'<meta name="generator" content="WordPress',
        r'/wp-json/'
    ],
    "Drupal": [
        r'Drupal\.settings',
        r'sites/default/files',
        r'<meta name="generator" content="Drupal'
    ],
    "Joomla": [
        r'/media/system/js/',
        r'<meta name="generator" content="Joomla',
        r'index\.php\?option=com_'
    ],
    
    # Servidores web
    "Apache": [
        r'Server: Apache',
        r'X-Powered-By.*Apache'
    ],
    "Nginx": [
        r'Server: nginx',
        r'X-Powered-By.*nginx'
    ],
    "IIS": [
        r'Server:.*IIS',
        r'X-Powered-By.*ASP\.NET'
    ],
    
    # Lenguajes de programación
    "PHP": [
        r'X-Powered-By.*PHP',
        r'\.php',
        r'PHPSESSID'
    ],
    "Python": [
        r'X-Powered-By.*Python',
        r'Django',
        r'Flask'
    ],
    "Node.js": [
        r'X-Powered-By.*Express',
        r'X-Powered-By.*Node\.js'
    ],
    "ASP.NET": [
        r'X-Powered-By.*ASP\.NET',
        r'__VIEWSTATE',
        r'\.aspx'
    ],
    
    # Librerías CSS
    "Bootstrap": [
        r'bootstrap\.css',
        r'class="[^"]*\bbootstrap\b',
        r'data-bs-'
    ],
    "Tailwind CSS": [
        r'tailwindcss',
        r'class="[^"]*\b(bg-|text-|p-|m-|w-|h-)'
    ],
    
    # CDNs y servicios
    "Cloudflare": [
        r'CF-RAY:',
        r'__cfduid',
        r'cloudflare'
    ],
    "Google Analytics": [
        r'google-analytics\.com',
        r'gtag\(',
        r'UA-\d+-\d+'
    ],
    "Font Awesome": [
        r'font-awesome',
        r'fa-[a-z-]+'
    ],
    
    # E-commerce
    "Shopify": [
        r'cdn\.shopify\.com',
        r'Shopify\.theme',
        r'myshopify\.com'
    ],
    "WooCommerce": [
        r'woocommerce',
        r'wc-ajax'
    ],
    
    # Analytics y tracking
    "Google Tag Manager": [
        r'googletagmanager\.com',
        r'GTM-[A-Z0-9]+'
    ],
    "Facebook Pixel": [
        r'fbevents\.js',
        r'facebook\.net/tr'
    ]
}

def detect_technologies(url: str) -> Dict:
    """Detecta tecnologías web de una URL"""
    result = {
        "url": url,
        "technologies": {},
        "headers": {},
        "status_code": None,
        "error": None
    }
    
    try:
        # Hacer request con headers típicos de navegador
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        }
        
        response = requests.get(url, headers=headers, timeout=30, allow_redirects=True)
        result["status_code"] = response.status_code
        result["headers"] = dict(response.headers)
        
        if response.status_code == 200:
            content = response.text.lower()
            headers_text = str(response.headers).lower()
            
            # Buscar firmas de tecnologías
            for tech_name, signatures in TECH_SIGNATURES.items():
                confidence = 0
                found_signatures = []
                
                for signature in signatures:
                    # Buscar en contenido
                    if re.search(signature, content, re.IGNORECASE):
                        confidence += 1
                        found_signatures.append(f"content: {signature}")
                    
                    # Buscar en headers
                    if re.search(signature, headers_text, re.IGNORECASE):
                        confidence += 2  # Headers tienen más peso
                        found_signatures.append(f"header: {signature}")
                
                if confidence > 0:
                    result["technologies"][tech_name] = {
                        "confidence": confidence,
                        "signatures": found_signatures
                    }
    
    except Exception as e:
        result["error"] = str(e)
    
    return result

def get_common_paths(url: str) -> Dict:
    """Verifica paths comunes para detectar tecnologías"""
    common_paths = {
        "WordPress": [
            "/wp-admin/",
            "/wp-content/",
            "/wp-includes/",
            "/wp-login.php",
            "/wp-json/",
            "/wp-json/wp/v2/users",
            "/wp-json/wp/v2/posts"
        ],
        "Drupal": [
            "/user/login",
            "/admin",
            "/sites/default/"
        ],
        "Admin panels": [
            "/admin",
            "/administrator",
            "/wp-admin",
            "/cpanel",
            "/phpmyadmin"
        ],
        "API endpoints": [
            "/api",
            "/api/v1",
            "/rest",
            "/graphql",
            "/wp-json/",
            "/wp-json/wp/v2/",
            "/api/v2"
        ],
        "Backup/Config files": [
            "/backup/",
            "/backups/",
            "/old/",
            "/test/",
            "/dev/",
            "/config/",
            "/phpinfo.php",
            "/server-status",
            "/server-info",
            "/.env",
            "/config.php",
            "/database.yml"
        ]
    }
    
    result = {}
    
    for category, paths in common_paths.items():
        found_paths = []
        
        for path in paths:
            try:
                test_url = urljoin(url, path)
                response = requests.head(test_url, timeout=10, allow_redirects=False)
                
                if response.status_code in [200, 301, 302, 403]:  # 403 también indica existencia
                    found_paths.append({
                        "path": path,
                        "status": response.status_code
                    })
            
            except:
                continue
        
        if found_paths:
            result[category] = found_paths
    
    return result

def format_tech_report(tech_data: Dict, paths_data: Dict) -> List[str]:
    """Formatea reporte de tecnologías detectadas"""
    lines = []
    url = tech_data["url"]
    
    lines.append(f"🔧 TECNOLOGÍAS DETECTADAS: {url}")
    lines.append("=" * 50)
    
    if tech_data["error"]:
        lines.append(f"❌ Error: {tech_data['error']}")
        return lines
    
    if tech_data["status_code"]:
        lines.append(f"📡 Status: {tech_data['status_code']}")
    
    # Tecnologías detectadas
    technologies = tech_data["technologies"]
    if technologies:
        lines.append(f"\n🛠️  Tecnologías identificadas ({len(technologies)}):")
        
        # Ordenar por confianza
        sorted_tech = sorted(technologies.items(), key=lambda x: x[1]["confidence"], reverse=True)
        
        for tech_name, tech_info in sorted_tech:
            confidence = tech_info["confidence"]
            confidence_bar = "🟢" if confidence >= 3 else "🟡" if confidence >= 2 else "🔴"
            
            lines.append(f"   {confidence_bar} {tech_name} (confianza: {confidence})")
            
            # Mostrar algunas firmas encontradas
            signatures = tech_info["signatures"][:3]  # Solo las primeras 3
            for sig in signatures:
                lines.append(f"      └─ {sig}")
    else:
        lines.append("\n❓ No se detectaron tecnologías conocidas")
    
    # Headers importantes
    headers = tech_data["headers"]
    important_headers = [
        "server", "x-powered-by", "x-generator", "x-frame-options",
        "content-security-policy", "x-content-type-options"
    ]
    
    found_headers = {k: v for k, v in headers.items() if k.lower() in important_headers}
    if found_headers:
        lines.append(f"\n📋 Headers relevantes:")
        for header, value in found_headers.items():
            lines.append(f"   • {header}: {value}")
    
    # Paths encontrados
    if paths_data:
        lines.append(f"\n📁 Paths interesantes encontrados:")
        for category, paths in paths_data.items():
            lines.append(f"   📂 {category}:")
            for path_info in paths:
                path = path_info["path"]
                status = path_info["status"]
                status_emoji = "✅" if status == 200 else "🔄" if status in [301, 302] else "🔒"
                lines.append(f"      {status_emoji} {path} ({status})")
    
    return lines

def scan_technologies(domains: List[str], delay: float = 2.0):
    """Escanea tecnologías para múltiples dominios"""
    total = len(domains)
    
    for i, domain in enumerate(domains, 1):
        print_progress(i, total, domain, "TECH STACK")
        
        # Construir URL
        url = f"https://{domain}"
        
        # Detectar tecnologías
        tech_data = detect_technologies(url)
        
        # Verificar paths comunes
        paths_data = get_common_paths(url)
        
        # Generar reporte
        lines = format_tech_report(tech_data, paths_data)
        
        # Guardar en archivo unificado
        append_to_unified_output(domain, "TECNOLOGÍAS", lines)
        
        # Delay entre dominios
        if delay > 0 and i < total:
            time.sleep(delay)
