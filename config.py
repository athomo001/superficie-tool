#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Configuración centralizada para Superficie Tool
Maneja APIs, configuraciones y variables de entorno
"""

import os
import sys
from pathlib import Path
from typing import Optional, Dict, Any
from datetime import datetime

# Configuración base
BASE_DIR = Path(__file__).parent
DEFAULT_OUTPUT_DIR = BASE_DIR / "salida"
DEFAULT_TARGETS_FILE = BASE_DIR / "targets.txt"

class APIConfig:
    """Gestión centralizada de configuración de APIs"""
    
    def __init__(self):
        self.config = {}
        self._load_env_file()
        self._load_environment()
    
    def _load_env_file(self):
        """Carga configuración desde archivo .env"""
        env_file = BASE_DIR / ".env"
        if not env_file.exists():
            return
        
        try:
            with open(env_file, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#') and '=' in line:
                        key, value = line.split('=', 1)
                        key = key.strip()
                        value = value.strip().strip('"\'')
                        if value:  # Solo agregar si tiene valor
                            self.config[key] = value
        except Exception as e:
            print(f"⚠️ Error leyendo .env: {e}")
    
    def _load_environment(self):
        """Carga configuración desde variables de entorno del sistema"""
        env_vars = [
            'SHODAN_API_KEY',
            'ABUSEIPDB_API_KEY', 
            'VIRUSTOTAL_API_KEY',
            'CENSYS_API_ID',
            'CENSYS_API_SECRET'
        ]
        
        for var in env_vars:
            value = os.getenv(var)
            if value:
                self.config[var] = value
    
    def get_shodan_api_key(self) -> Optional[str]:
        """Obtiene API key de Shodan"""
        # Prioridad: .env > variable entorno > archivo legacy
        api_key = self.config.get('SHODAN_API_KEY')
        if api_key:
            return api_key
        
        # Compatibilidad con archivo legacy
        legacy_file = BASE_DIR / "shodan_api.txt"
        if legacy_file.exists():
            try:
                with open(legacy_file, 'r') as f:
                    key = f.read().strip()
                    if key:
                        return key
            except:
                pass
        
        return None
    
    def get_abuseipdb_api_key(self) -> Optional[str]:
        """Obtiene API key de AbuseIPDB"""
        return self.config.get('ABUSEIPDB_API_KEY')
    
    def has_shodan_api(self) -> bool:
        """Verifica si Shodan API está configurada"""
        return bool(self.get_shodan_api_key())
    
    def get_virustotal_api_key(self) -> Optional[str]:
        """Obtiene API key de VirusTotal"""
        return self.config.get('VIRUSTOTAL_API_KEY')
    
    def has_virustotal_api(self) -> bool:
        """Verifica si hay API key de VirusTotal configurada"""
        return bool(self.get_virustotal_api_key())
    
    def get_virustotal_delay(self) -> float:
        """
        Retorna el delay recomendado para VirusTotal según el plan.
        Plan gratuito: 15 segundos (4 queries/min)
        """
        return 15.0  # Delay conservador para plan gratuito
    
    def has_abuseipdb_api(self) -> bool:
        """Verifica si AbuseIPDB API está configurada"""
        return bool(self.get_abuseipdb_api_key())
    
    def get_api_delay(self, service: str) -> float:
        """Obtiene delay configurado para un servicio"""
        delays = {
            'shodan': float(self.config.get('SHODAN_API_DELAY', 1.0)),
            'abuseipdb': float(self.config.get('ABUSEIPDB_API_DELAY', 0.5)),
            'default': float(self.config.get('DEFAULT_API_DELAY', 1.0))
        }
        return delays.get(service, delays['default'])

# Instancia global de configuración
api_config = APIConfig()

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

# Funciones de compatibilidad para mantener código existente
def get_shodan_api_key() -> Optional[str]:
    """Función de compatibilidad para obtener API key de Shodan"""
    return api_config.get_shodan_api_key()

def has_shodan_api() -> bool:
    """Función de compatibilidad para verificar Shodan API"""
    return api_config.has_shodan_api()
