# Superficie Tool v2.0

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.7+](https://img.shields.io/badge/python-3.7+-blue.svg)](https://www.python.org/downloads/)
[![GitHub release](https://img.shields.io/github/release/cdc-netics/superficie-tool.svg)](https://github.com/cdc-netics/superficie-tool/releases)

Una herramienta modular y robusta para reconocimiento de superficie de ataque que recopila información de dominios y URLs.
<a href="https://www.buymeacoffee.com/athomo"><img src="https://img.buymeacoffee.com/button-api/?text=Comprame%20un%20cafecito&emoji=&slug=athomo&button_colour=FFDD00&font_colour=000000&font_family=Cookie&outline_colour=000000&coffee_colour=ffffff" /></a>

## 🚀 Características

### Módulos de Escaneo
- **DNS**: Registros A, AAAA, CNAME, NS, MX, TXT
- **ASN**: Información de Sistema Autónomo vía Team Cymru
- **HTTP**: Cadena de redirecciones y headers
- **TLS**: Análisis de certificados SSL/TLS
- **Headers de Seguridad**: HSTS, CSP, X-Frame-Options, etc.
- **Puertos Peligrosos**: Detección de servicios expuestos (SSH, FTP, DB, etc.)
- **WHOIS**: Información de registro de dominios
- **Subdominios**: Descubrimiento vía logs de certificados (crt.sh)
- **Tecnologías Web**: Detección de stack tecnológico
- **Geolocalización IP**: Ubicación geográfica y información de red
- **Reputación IP**: Análisis con AbuseIPDB y fuentes públicas
- **VirusTotal**: Análisis de reputación de dominios/IPs con delay automático
- **Favicon**: Hash mmh3 para búsquedas en Shodan
- **Shodan**: Búsquedas automáticas en Shodan (requiere API key)

### Mejoras v2.0
- ✅ **Arquitectura modular** para fácil mantenimiento
- ✅ **Instalación automática de dependencias**
- ✅ **Sistema de ayuda completo** con argparse
- ✅ **Modo batch y modo interactivo**
- ✅ **Menú organizado** con módulos básicos y especiales
- ✅ **Detección automática de API Shodan** configurada
- ✅ **Salida unificada** con timestamp y organización por módulos
- ✅ **Manejo robusto de errores**
- ✅ **Progreso visual con barras y colores**
- ✅ **Validación de dominios**
- ✅ **Agrupación por dominio padre** para mejor organización de informes
- ✅ **Detección de puertos peligrosos** con recomendaciones de seguridad
- ✅ **Módulo ASN completamente funcional** con información detallada de Team Cymru
- ✅ **Generador de reportes multi-formato** (HTML, Markdown, TXT mejorado)
- ✅ **Reportes HTML responsivos** con modo claro/oscuro
- ✅ **Análisis automático de criticidad** con KPIs y métricas
- ✅ **Guardado organizado** en carpeta `salida/`

## 📦 Instalación

### 📋 Requisitos del Sistema
- **Python 3.7+** (requerido)
- **Comando whois** (opcional, para módulo WHOIS)
  - Windows: [Microsoft Sysinternals WHOIS](https://docs.microsoft.com/en-us/sysinternals/downloads/whois), `winget install Microsoft.Sysinternals.Whois`, o `choco install whois`
  - Linux: `sudo apt-get install whois`
  - macOS: `brew install whois`

> ✅ **Nota**: Si tienes `whois` instalado, la herramienta lo detectará automáticamente en ubicaciones comunes de Windows, incluyendo WinGet. Si no está instalado, funcionará normalmente pero omitirá el análisis WHOIS con un mensaje informativo.

### 🔑 Configuración de APIs (Opcional)
Para funcionalidades avanzadas, puedes configurar APIs opcionales:

```bash
# Copia el archivo de ejemplo
cp .env.example .env

# Edita .env y agrega tus API keys:
# SHODAN_API_KEY=tu_shodan_api_key_aqui
# ABUSEIPDB_API_KEY=tu_abuseipdb_api_key_aqui
# VIRUSTOTAL_API_KEY=tu_virustotal_api_key_aqui
```

**APIs soportadas:**
- **Shodan**: Búsquedas automatizadas de dispositivos (Plan gratuito: 100 queries/mes)
- **AbuseIPDB**: Análisis de reputación de IPs (Plan gratuito: 1000 queries/día)
- **VirusTotal**: Análisis de reputación de dominios/IPs (Plan gratuito: 4 queries/min, 500/día)

> 💡 **Sin APIs**: La herramienta funciona completamente sin API keys usando fuentes públicas  
> ✅ **API Detection**: La herramienta detecta automáticamente APIs configuradas en `.env` o archivos legacy (`shodan_api.txt`)

### Opción 1: Instalación automática (recomendada)
```bash
python superficie.py targets.txt --install-deps
```

### Opción 2: Instalación manual
```bash
# Dependencias mínimas requeridas
pip install requests

# Dependencias opcionales (recomendadas)
pip install dnspython mmh3 colorama
```

### Opción 3: Usar requirements.txt
```bash
pip install -r requirements.txt
```

## 🎯 Uso

### Modo Interactivo (Recomendado para principiantes)

El modo interactivo presenta un menú organizado con:

#### Opciones Básicas (1-6):
- **[1]** DNS básico (A/AAAA/CNAME/NS/MX/TXT)
- **[2]** ASN y prefijo (Team Cymru) por IP resuelta  
- **[3]** HTTP: cadena de redirecciones + headers finales
- **[4]** TLS: resumen de certificado (emisor/validez)
- **[5]** Headers de seguridad (HSTS, CSP, XFO, etc.)
- **[6]** Puertos peligrosos (SSH, FTP, DB, etc.)

#### Reconocimiento Pasivo (7-12):
- **[7]** WHOIS detallado (registrar, fechas, contactos)
- **[8]** Subdominios via crt.sh y CertSpotter
- **[9]** Tecnologías web (frameworks, CMS, librerías)
- **[10]** Geolocalización IP (país, ciudad, ISP)
- **[11]** Reputación IP (AbuseIPDB + fuentes públicas)
- **[12]** Análisis VirusTotal (dominio/IP + delay automático)
- **[13]** Ejecutar TODO Básico + Pasivo (1→12)

#### Opciones Especiales (14-15):
- **[14]** Favicon hash (mmh3) + query de Shodan
- **[15]** Favicon + búsqueda automática en Shodan (requiere API)
- **[A]** Ejecutar TODO COMPLETO (incluye Shodan si hay API)

#### Análisis:
- **[G]** Mostrar agrupación por dominio padre
- **[C]** Configurar API key de Shodan
- **[0]** Salir

```bash
# Básico
python superficie.py targets.txt

# Con delay personalizado
python superficie.py targets.txt --delay 2.0
```

### Modo Batch (Para automatización)
```bash
# Escaneo completo
python superficie.py targets.txt --batch --modules all

# Módulos específicos
python superficie.py targets.txt --batch --modules dns http tls

# Solo DNS y headers de seguridad
python superficie.py targets.txt --batch --modules dns headers
```

### Opciones Avanzadas
```bash
# Directorio de salida personalizado
python superficie.py targets.txt --output resultados

# Usar API de Shodan para búsquedas automáticas
python superficie.py targets.txt --batch --modules shodan --shodan-api

# Configurar API key de Shodan
python superficie.py --setup-shodan

# Generar reportes en HTML responsivo
python superficie.py targets.txt --batch --out html

# Generar reportes en Markdown
python superficie.py targets.txt --batch --out md

# Generar reportes en HTML + Markdown
python superficie.py targets.txt --batch --out both

# Generar reporte con nombre personalizado
python superficie.py targets.txt --batch --out html --name mi_reporte_ejecutivo

# Ver ayuda completa
python superficie.py --help

# Ver versión
python superficie.py --version
```

## 📁 Formato del archivo de targets

Crea un archivo `targets.txt` con un dominio por línea:

```bash
# Copia el archivo de ejemplo
cp targets.txt.example targets.txt

# Edita targets.txt con tus dominios objetivo
```

**Ejemplo de contenido:**
```
# Comentarios empiezan con #
example.com
httpbin.org
https://www.example.org
```

> ⚠️ **IMPORTANTE**: El archivo `targets.txt` está excluido del repositorio por seguridad. NO subas dominios privados o confidenciales al control de versiones.

## 📊 Resultados

### Sistema de Salida Unificada v2.0

Los resultados se guardan en un **archivo único** con timestamp en el directorio `salida/`:

```
salida/
└── superficie_scan_20240810_143022.txt    # Archivo unificado con timestamp
```

> ✅ **Corrección v2.0.1**: El archivo de salida ahora se genera una sola vez por ejecución, garantizando que todos los módulos se guarden en el mismo archivo unificado.

## 📄 Formatos de Reportes

### 🆕 Generador Multi-Formato v2.1

Superficie Tool ahora puede generar reportes profesionales en múltiples formatos además del TXT clásico:

#### 🌐 Reporte HTML Responsivo
- **Diseño responsive** (máximo 1100px de ancho)
- **Modo claro/oscuro** con toggle automático
- **KPIs en cards** con métricas clave del análisis
- **Navegación por anclas** y secciones colapsables
- **Filtros dinámicos** (búsqueda por dominio, solo hallazgos)
- **Tablas zebra** con badges de estado coloreados
- **Botones de acción** (copiar sección, descargar HTML)
- **Indicador de criticidad** automático en header

#### 📝 Reporte Markdown
- **Hallazgos clave** categorizados con emojis 🔴🟠🟡🟢
- **Tablas estructuradas** para DNS, TLS, Headers, Puertos
- **Checklist de mitigaciones** por nivel de criticidad
- **Compatible** con GitHub, GitLab, y editores Markdown

#### 📋 Reporte TXT Mejorado
- **Formato legado mejorado** con estructura clara
- **Hallazgos principales** al inicio del reporte
- **Recomendaciones de mitigación** categorizadas
- **Compatible** con el formato original para scripts

### 🚨 Análisis Automático de Criticidad

El sistema calcula automáticamente el nivel de criticidad basado en hallazgos:

| Nivel | Criterios | Color |
|-------|-----------|-------|
| **CRÍTICO** 🔴 | Puertos peligrosos abiertos, TLS expira <30 días | Rojo |
| **ALTO** 🟠 | TLS expira 30-60 días, servicios sensibles | Naranja |
| **MEDIO** 🟡 | Headers de seguridad faltantes, configuraciones | Amarillo |
| **BAJO** 🟢 | Sin hallazgos críticos, monitoreo preventivo | Verde |

### 📊 KPIs Incluidos

- **Dominios totales/vivos** - Estado general de la superficie
- **IPs únicas** - Consolidación de infraestructura  
- **Puertos peligrosos** - Servicios expuestos críticos
- **Certificados por vencer** - Gestión de renovaciones
- **Redirecciones** - Complejidad de routing

### 💾 Uso de Formatos

```bash
# Solo escaneo (TXT legado por defecto)
python superficie.py targets.txt --batch

# Generar HTML profesional
python superficie.py targets.txt --batch --out html

# Generar Markdown para documentación
python superficie.py targets.txt --batch --out md

# Generar ambos formatos
python superficie.py targets.txt --batch --out both

# Con nombre personalizado
python superficie.py targets.txt --batch --out html --name auditoria_q4_2024

# Solo generar reportes desde archivo existente
python core/report_generator.py salida/superficie_scan_20240810_143022.txt --out both --name reporte_final
```

### 📁 Estructura de Salidas

Todos los archivos se guardan organizadamente en `salida/`:

```
salida/
├── superficie_scan_20240810_143022.txt     # Reporte TXT original
├── auditoria_q4_2024.html                 # Reporte HTML responsivo
├── auditoria_q4_2024.md                   # Reporte Markdown
└── dns/                                    # Archivos específicos por módulo
    ├── example.com.txt
    └── ...
```

#### Formato del archivo de salida:
```
=== SUPERFICIE SCAN RESULTS ===
Fecha: 10/08/2024 14:30:22
Targets: 3 dominios
Archivo de targets: targets.txt

========================================
DOMAIN: example.com
========================================

=== DNS SCAN ===
A: 93.184.216.34
AAAA: 2606:2800:220:1:248:1893:25c8:1946
NS: a.iana-servers.net, b.iana-servers.net
MX: mail.example.com

=== ASN SCAN ===
ASN: AS15133
Prefix: 93.184.216.0/24
Country: US
Registry: ARIN

=== HTTP SCAN ===
Final URL: https://www.example.com/
Status: 200 OK
Content-Type: text/html
...

========================================
DOMAIN: another.com
========================================
...
```

### Sistema Anterior (v1.0)
En versiones anteriores se creaban múltiples archivos:

```
salida/
├── dns/           # Registros DNS
│   ├── google.com.txt
│   └── github.com.txt
├── asn/           # Información ASN
├── http/          # Análisis HTTP
├── tls/           # Certificados TLS
├── headers/       # Headers de seguridad
└── favicon/       # Hashes de favicon
```

## 🔐 Escaneo de Puertos Peligrosos

### Detección Automática
El módulo de puertos escanea automáticamente servicios comúnmente expuestos que pueden representar riesgos de seguridad:

#### Puertos Críticos:
- **Puerto 23 (Telnet)** - Protocolo sin cifrado
- **Puerto 6379 (Redis)** - Base de datos sin autenticación por defecto
- **Puerto 2375 (Docker API)** - Control de contenedores sin TLS
- **Puerto 6443 (Kubernetes API)** - Control total del cluster K8s

#### Puertos de Alto Riesgo:
- **Puerto 22 (SSH)** - Acceso directo al sistema
- **Puerto 21 (FTP)** - Transferencia sin cifrado
- **Puerto 3306 (MySQL)** - Base de datos expuesta
- **Puerto 5432 (PostgreSQL)** - Base de datos expuesta
- **Puerto 3389 (RDP)** - Escritorio remoto Windows

#### Información Proporcionada:
- 🚨 **Nivel de riesgo** (Crítico/Alto/Medio)
- 📝 **Descripción del peligro**
- 🔧 **Recomendaciones de mitigación**
- 🔄 **Puertos alternativos** (ej: SSH en 2222 en lugar de 22)

### Ejemplo de Salida:
```
🚨 PUERTO 22 - SSH [ALTO]
   📝 Descripción: Acceso SSH directo - objetivo común de ataques de fuerza bruta
   🔧 Mitigación: Usar puerto no estándar, autenticación por clave, fail2ban
   🔄 Puertos alternativos: 2222, 2022, 22022
```

## 🦠 Análisis VirusTotal

### Características del Módulo
El módulo VirusTotal proporciona análisis de reputación de dominios e IPs con:

#### Funcionalidades:
- ✅ **API oficial**: Soporte completo para VirusTotal API v2
- ✅ **Análisis público**: Fallback a análisis basado en patrones sin API
- ✅ **Delay automático**: Respeta los límites de rate (15 segundos para plan gratuito)
- ✅ **Detección inteligente**: Identifica patrones sospechosos en dominios
- ✅ **IPs privadas**: Manejo correcto de rangos privados/reservados

#### Límites de API Gratuita:
- **Rate limit**: 4 consultas por minuto
- **Quota diaria**: 500 consultas por día  
- **Quota mensual**: 15.5K consultas por mes
- **Delay requerido**: 15 segundos entre consultas

#### Análisis sin API:
Cuando no hay API configurada, el módulo realiza:
- 🔍 **Resolución DNS**: Verifica si el dominio resuelve
- 🔍 **Patrones sospechosos**: Detecta imitaciones de marcas conocidas
- 🔍 **Análisis estructural**: Longitud del dominio, caracteres especiales
- 🔍 **Rangos de IP**: Identifica servicios legítimos conocidos

### Ejemplo de Salida:
```
🦠 VirusTotal Analysis: example.com
📊 Fuente: virustotal_api
✅ Reputación: CLEAN
🔍 Detecciones: 0/87 engines
📅 Último análisis: 2024-08-13 12:30:45
📝 Detalles:
   • scan_date: 2024-08-13 12:30:45
   • permalink: https://virustotal.com/url/analysis/...
```

## 📊 Agrupación por Dominio Padre

### Organización Inteligente
La herramienta agrupa automáticamente los dominios por su dominio padre para mejor organización:

#### Ejemplo de Agrupación:
```
🏢 DOMINIO PADRE: unab.cl
   📈 Total subdominios: 4
   📋 Lista:
      • unab.cl (dominio principal)
      • biblioteca.unab.cl
      • portal.unab.cl
      • alumniunab.cl

🏢 DOMINIO PADRE: google.com  
   📈 Total subdominios: 3
   📋 Lista:
      • google.com (dominio principal)
      • mail.google.com
      • drive.google.com
```

#### Ventajas:
- 📋 **Informes organizados** por entidad/empresa
- 🎯 **Análisis focalizado** por dominio principal
- 📈 **Visión de superficie de ataque** por organización
- 🔍 **Identificación de subdominios** relacionados

## 🔧 Módulos Disponibles

| Módulo | Descripción | Dependencias |
|--------|-------------|--------------|
| `dns` | Registros DNS básicos | `dnspython` (opcional) |
| `asn` | Info ASN vía Team Cymru | Ninguna extra |
| `http` | Redirecciones y headers | `requests` |
| `tls` | Certificados SSL/TLS | Ninguna extra |
| `headers` | Headers de seguridad | `requests` |
| `ports` | Puertos peligrosos | Ninguna extra |
| `whois` | Información de registro | **comando `whois` del sistema** ⚠️ |
| `subdomains` | Subdominios via crt.sh | `requests` |
| `tech` | Stack tecnológico | `requests` |
| `geolocation` | Geolocalización IP | `requests` |
| `abuseipdb` | Reputación IP | `requests`, **API key opcional** 🔑 |
| `virustotal` | Análisis de reputación (dominio/IP) | `requests`, **API key opcional** 🔑 |
| `favicon` | Hash mmh3 para Shodan | `mmh3`, `requests` |
| `shodan` | Búsquedas automáticas en Shodan | `shodan`, **API key requerida** 🔑 |

> ⚠️ **WHOIS requiere instalación adicional**: Ver [SYSTEM_REQUIREMENTS.md](SYSTEM_REQUIREMENTS.md) para instrucciones detalladas.  
> 🔑 **APIs opcionales**: Los módulos funcionan sin API keys usando fuentes públicas.

## 🛠️ Estructura del Proyecto

```
superficie_tool/
├── superficie.py          # Archivo principal
├── config.py             # Configuración
├── requirements.txt      # Dependencias
├── targets.txt          # Ejemplo de targets
├── core/                # Módulos principales
│   ├── dns_scanner.py
│   ├── asn_scanner.py
│   ├── http_scanner.py
│   ├── tls_scanner.py
│   └── favicon_scanner.py
└── utils/               # Utilidades
    ├── dependencies.py  # Gestor de dependencias
    └── common.py       # Funciones comunes
```

## 🔍 Ejemplos de Uso

### Reconocimiento básico
```bash
# Crear archivo de targets
echo "example.com" > targets.txt
echo "google.com" >> targets.txt

# Ejecutar escaneo interactivo
python superficie.py targets.txt
```

### Escaneo automatizado para CI/CD
```bash
# Escaneo completo en modo batch
python superficie.py targets.txt \
  --batch \
  --modules all \
  --output results \
  --delay 1.5
```

### Configurar APIs (opcional)
```bash
# Opción 1: Usar archivo .env (recomendado)
cp .env.example .env
# Editar .env y agregar tus API keys

# Opción 2: Variables de entorno
export SHODAN_API_KEY="tu_api_key"
export ABUSEIPDB_API_KEY="tu_api_key"

# Opción 3: Configurar Shodan interactivamente
python superficie.py --setup-shodan
```

### Solo información DNS y TLS
```bash
python superficie.py targets.txt \
  --batch \
  --modules dns tls \
  --delay 0.5
```

### Escaneo de puertos peligrosos solamente
```bash
python superficie.py targets.txt \
  --batch \
  --modules ports \
  --delay 0.2
```

### Análisis completo con puertos
```bash
python superficie.py targets.txt \
  --batch \
  --modules dns asn http tls headers ports \
  --delay 1.0
```

### Reconocimiento OSINT completo (incluye WHOIS)
```bash
python superficie.py targets.txt \
  --batch \
  --modules dns whois subdomains tech geolocation abuseipdb \
  --delay 1.0
```

### Análisis básico con información de registro
```bash
python superficie.py targets.txt \
  --batch \
  --modules dns whois http tls \
  --delay 1.5
```

### Análisis de reputación y seguridad
```bash
python superficie.py targets.txt \
  --batch \
  --modules ports abuseipdb virustotal \
  --delay 5.0
```

### Solo VirusTotal con delay apropiado
```bash
python superficie.py targets.txt \
  --batch \
  --modules virustotal \
  --delay 15.0
```

### Análisis completo con reputación y seguridad
```bash
python superficie.py targets.txt \
  --batch \
  --modules dns http tls virustotal \
  --delay 2.0
```

### Análisis completo incluyendo WHOIS y VirusTotal
```bash
python superficie.py targets.txt \
  --batch \
  --modules dns whois http tls headers ports virustotal \
  --delay 3.0
```

### Escaneo completo con todos los módulos
```bash
python superficie.py targets.txt \
  --batch \
  --modules all \
  --delay 2.0
```

## � Consideraciones de Seguridad

### 🚨 Archivos Sensibles
Los siguientes archivos NO se suben al repositorio por seguridad:

- **`targets.txt`** - Lista de dominios objetivo (puede revelar investigación privada)
- **`.env`** - API keys y configuración sensible
- **`salida/`** - Resultados de escaneos con información recopilada

### 📋 Mejores Prácticas
- ✅ Usar `targets.txt.example` como plantilla
- ✅ Crear tu propio `targets.txt` localmente
- ✅ NO hacer commit de dominios privados/confidenciales
- ✅ Verificar que `.gitignore` excluye archivos sensibles

### 🔍 Verificación antes de commit:
```bash
# Verificar qué archivos se van a subir
git status

# Ver contenido que se va a hacer commit
git diff --cached
```

## �🐛 Solución de Problemas

### Error: "Import could not be resolved"
Esto es normal en VS Code antes de instalar las dependencias. Ejecuta:
```bash
python superficie.py targets.txt --install-deps
```

### Error: "No module named 'requests'"
Instala las dependencias:
```bash
pip install requests
```

### Error: "Archivo no encontrado"
Asegúrate de que el archivo de targets existe:
```bash
ls targets.txt
```

### Problemas con certificados SSL
Algunos sitios pueden tener problemas de SSL. Esto es normal y se reportará en los resultados.

### Warnings SSL en reconocimiento
Los warnings de `InsecureRequestWarning` durante el análisis de favicons son normales en herramientas de reconocimiento, ya que deben poder analizar sitios con certificados problemáticos. Estos warnings no afectan el funcionamiento de la herramienta.

## 📈 Mejoras vs Versión Original

| Aspecto | v1.0 (Original) | v2.0 (Mejorada) |
|---------|----------------|-----------------|
| Estructura | Monolítica | Modular |
| Dependencias | Manual | Automática |
| Ayuda | Básica | Completa con argparse |
| Modo de uso | Solo interactivo | Interactivo + Batch |
| Manejo errores | Básico | Robusto |
| Progreso | Texto simple | Barras de progreso |
| Validación | Mínima | Completa |
| Configuración | Hardcoded | Centralizada |

## 🤝 Contribuciones

Para contribuir:
1. Haz fork del proyecto
2. Crea una rama para tu feature
3. Commit tus cambios
4. Push a la rama
5. Abre un Pull Request

## 📄 Licencia

Este proyecto está bajo la **Licencia MIT**. 

### ¿Qué significa esto?
- ✅ **Uso libre** para cualquier propósito (personal, comercial, educativo)
- ✅ **Modificación permitida** - Puedes adaptar el código a tus necesidades
- ✅ **Distribución libre** - Comparte y redistribuye como quieras
- ✅ **Uso privado** - No necesitas hacer público tu uso
- ✅ **Sin restricciones de patentes** - Libertad completa de uso

### Única condición:
- 📋 **Incluir aviso de copyright** - Mantén la atribución original

Ver el archivo [LICENSE](LICENSE) para el texto completo de la licencia.

## 🔗 Enlaces Útiles

- [Documentación de dnspython](https://dnspython.readthedocs.io/)
- [API de Team Cymru](https://www.team-cymru.org/ip-asn-mapping)
- [Shodan Search Engine](https://www.shodan.io/)
- [OWASP Security Headers](https://owasp.org/www-project-secure-headers/)

---

**Desarrollado con ❤️ para la comunidad de seguridad**
