#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
from datetime import datetime
from typing import Dict, Any

class Config:
    """Configuración global de la aplicación"""
    
    # Directorios
    OUTPUT_DIR = "salida"
    
    # Archivo de salida único
    _output_filename = None
    
    # Timeouts y delays
    DEFAULT_DELAY = 1.0
    DNS_TIMEOUT = 4.0
    HTTP_TIMEOUT = 10.0
    TLS_TIMEOUT = 6.0
    WHOIS_TIMEOUT = 5.0
    
    # Headers de seguridad a verificar
    SECURITY_HEADERS = [
        "strict-transport-security",
        "content-security-policy", 
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "server",
        "x-powered-by"
    ]
    
    # Tipos de registros DNS a consultar
    DNS_RECORD_TYPES = ["A", "AAAA", "CNAME", "NS", "MX", "TXT"]
    
    @staticmethod
    def get_output_filename() -> str:
        """Obtiene el nombre del archivo de salida único con fecha y hora"""
        if Config._output_filename is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            Config._output_filename = f"superficie_scan_{timestamp}.txt"
        return Config._output_filename
    
    @staticmethod
    def get_output_filepath() -> str:
        """Obtiene la ruta completa del archivo de salida"""
        return os.path.join(Config.OUTPUT_DIR, Config.get_output_filename())
    
    @staticmethod
    def get_output_dir(module_name: str) -> str:
        """Obtiene el directorio de salida para un módulo específico"""
        return os.path.join(Config.OUTPUT_DIR, module_name)
