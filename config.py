"""
Configuración de la herramienta Superficie Tool
"""
import os
from pathlib import Path
from dotenv import load_dotenv

# Cargar variables de entorno desde .env
load_dotenv()

# Variable global para el archivo de salida (se establece una vez por ejecución)
_output_filename = None

class APIConfig:
    """Configuración centralizada de APIs"""
    
    def __init__(self):
        # Configuración de VirusTotal
        self.virustotal_api_key = os.getenv('VIRUSTOTAL_API_KEY')
        
        # Configuración de AbuseIPDB
        self.abuseipdb_api_key = os.getenv('ABUSEIPDB_API_KEY')
        
        # Configuración de Shodan - Prioridad: .env luego shodan_api.txt
        self.shodan_api_key = os.getenv('SHODAN_API_KEY')
        if not self.shodan_api_key:
            shodan_file = Path(__file__).parent / 'shodan_api.txt'
            if shodan_file.exists():
                try:
                    with open(shodan_file, 'r') as f:
                        self.shodan_api_key = f.read().strip()
                except Exception:
                    pass
        
        # Configuración de timeouts
        self.request_timeout = 10
        self.api_timeout = 30
    
    def has_virustotal_api(self):
        """Verifica si hay API key de VirusTotal configurada"""
        return bool(self.virustotal_api_key and self.virustotal_api_key.strip())
    
    def has_shodan_api(self):
        """Verifica si hay API key de Shodan configurada"""
        return bool(self.shodan_api_key and self.shodan_api_key.strip())
    
    def has_abuseipdb_api(self):
        """Verifica si hay API key de AbuseIPDB configurada"""
        return bool(self.abuseipdb_api_key and self.abuseipdb_api_key.strip())
    
    def get_abuseipdb_api_key(self):
        """Obtiene la API key de AbuseIPDB"""
        return self.abuseipdb_api_key
    
    def get_api_delay(self, api_name='default'):
        """Obtiene el delay estándar para APIs (1 segundo)"""
        return 1.0
    
    def get_api_timeout(self):
        """Obtiene el timeout para APIs"""
        return self.api_timeout
    
    def get_virustotal_delay(self):
        """Obtiene el delay para VirusTotal (15 segundos para API pública)"""
        return 15
    
    def get_virustotal_api_key(self):
        """Obtiene la API key de VirusTotal"""
        return self.virustotal_api_key

class Config:
    """Configuración principal de la aplicación"""
    
    # Headers HTTP estándar
    DEFAULT_HEADERS = {
        'User-Agent': 'Superficie-Tool/2.0 (Security Scanner)',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.5',
        'Accept-Encoding': 'gzip, deflate',
        'Connection': 'keep-alive',
        'Upgrade-Insecure-Requests': '1'
    }
    
    # Configuración de análisis
    DANGEROUS_PORTS = {
        22: {
            'service': 'SSH',
            'risk': 'ALTO',
            'description': 'Acceso SSH directo - objetivo común de ataques de fuerza bruta',
            'mitigation': 'Usar puerto no estándar, autenticación por clave, fail2ban',
            'alternatives': '2222, 2022, 22022'
        },
        21: {
            'service': 'FTP',
            'risk': 'ALTO', 
            'description': 'Transferencia de archivos sin cifrado',
            'mitigation': 'Usar SFTP (puerto 22) o FTPS (puerto 990)',
            'alternatives': 'SFTP, FTPS'
        },
        23: {
            'service': 'Telnet',
            'risk': 'CRÍTICO',
            'description': 'Protocolo sin cifrado - credenciales en texto plano',
            'mitigation': 'Reemplazar con SSH (puerto 22)',
            'alternatives': 'SSH'
        },
        3306: {
            'service': 'MySQL',
            'risk': 'ALTO',
            'description': 'Base de datos MySQL expuesta públicamente',
            'mitigation': 'Restringir acceso por IP, usar túnel SSH',
            'alternatives': 'Túnel SSH, VPN'
        },
        5432: {
            'service': 'PostgreSQL',
            'risk': 'ALTO',
            'description': 'Base de datos PostgreSQL expuesta públicamente',
            'mitigation': 'Restringir acceso por IP, usar túnel SSH',
            'alternatives': 'Túnel SSH, VPN'
        },
        3389: {
            'service': 'RDP',
            'risk': 'ALTO',
            'description': 'Escritorio remoto Windows - ataques de fuerza bruta comunes',
            'mitigation': 'Usar puerto no estándar, autenticación de dos factores',
            'alternatives': '3390, 3391, VPN'
        },
        6379: {
            'service': 'Redis',
            'risk': 'CRÍTICO',
            'description': 'Base de datos Redis sin autenticación por defecto',
            'mitigation': 'Configurar autenticación, binding a localhost',
            'alternatives': 'Túnel SSH, autenticación'
        },
        2375: {
            'service': 'Docker API',
            'risk': 'CRÍTICO',
            'description': 'Docker API sin TLS - control total de contenedores',
            'mitigation': 'Usar puerto 2376 con TLS, restringir acceso',
            'alternatives': '2376 (TLS), socket Unix'
        },
        6443: {
            'service': 'Kubernetes API',
            'risk': 'CRÍTICO',
            'description': 'API de Kubernetes - control total del cluster',
            'mitigation': 'Autenticación RBAC, certificados cliente',
            'alternatives': 'kubectl proxy, VPN'
        }
    }
    
    # Configuración de timeouts
    DEFAULT_TIMEOUT = 10
    EXTENDED_TIMEOUT = 30
    DEFAULT_DELAY = 0.5
    
    # Configuración de directorios
    OUTPUT_DIR = 'salida'
    
    @classmethod
    def get_output_filename(cls):
        """Genera nombre de archivo de salida con timestamp (una sola vez por ejecución)"""
        global _output_filename
        if _output_filename is None:
            from datetime import datetime
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            _output_filename = f"superficie_scan_{timestamp}.txt"
        return _output_filename
    
    @classmethod 
    def get_output_filepath(cls, output_dir=None):
        """Genera ruta completa del archivo de salida"""
        from pathlib import Path
        if output_dir is None:
            output_dir = cls.OUTPUT_DIR
        return Path(output_dir) / cls.get_output_filename()
    
    @classmethod
    def reset_output_filename(cls):
        """Reinicia el archivo de salida (para nuevas ejecuciones)"""
        global _output_filename
        _output_filename = None
    
    # Configuración de subdominios
    COMMON_SUBDOMAINS = [
        'www', 'mail', 'ftp', 'localhost', 'webmail', 'smtp', 'pop', 'ns1', 'webdisk',
        'ns2', 'cpanel', 'whm', 'autodiscover', 'autoconfig', 'test', 'dev', 'api',
        'admin', 'blog', 'shop', 'app', 'mobile', 'support', 'vpn', 'secure',
        'portal', 'intranet', 'extranet', 'file', 'cloud', 'cdn', 'media',
        'static', 'assets', 'images', 'video', 'docs', 'help', 'status'
    ]
    
    # Configuración de DNS
    DNS_RECORD_TYPES = ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA']
    DNS_TIMEOUT = 5
    
    # Configuración de HTTP
    HTTP_TIMEOUT = 10
    HTTP_MAX_REDIRECTS = 10
    
    # Configuración de TLS
    TLS_TIMEOUT = 10
    
    # Configuración de WHOIS/ASN
    WHOIS_TIMEOUT = 10
    
    # Configuración de Headers de Seguridad
    SECURITY_HEADERS = {
        'Strict-Transport-Security': {
            'name': 'HSTS (HTTP Strict Transport Security)',
            'description': 'Fuerza conexiones HTTPS',
            'risk_if_missing': 'MEDIO',
            'recommendation': 'Configurar HSTS con max-age apropiado'
        },
        'Content-Security-Policy': {
            'name': 'CSP (Content Security Policy)', 
            'description': 'Previene ataques XSS',
            'risk_if_missing': 'ALTO',
            'recommendation': 'Implementar CSP restrictiva'
        },
        'X-Frame-Options': {
            'name': 'X-Frame-Options',
            'description': 'Previene clickjacking',
            'risk_if_missing': 'MEDIO',
            'recommendation': 'Configurar DENY o SAMEORIGIN'
        },
        'X-Content-Type-Options': {
            'name': 'X-Content-Type-Options',
            'description': 'Previene MIME sniffing',
            'risk_if_missing': 'BAJO',
            'recommendation': 'Configurar nosniff'
        },
        'Referrer-Policy': {
            'name': 'Referrer Policy',
            'description': 'Controla información de referrer',
            'risk_if_missing': 'BAJO',
            'recommendation': 'Configurar strict-origin-when-cross-origin'
        },
        'Permissions-Policy': {
            'name': 'Permissions Policy',
            'description': 'Controla APIs del navegador',
            'risk_if_missing': 'BAJO',
            'recommendation': 'Deshabilitar APIs no necesarias'
        }
    }

# Instancia global de configuración de APIs
api_config = APIConfig()
