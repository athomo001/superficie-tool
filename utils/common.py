#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import re
import sys
from urllib.parse import urlparse
from typing import List, Tuple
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
