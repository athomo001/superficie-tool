# Superficie Tool v2.0

Una herramienta modular y robusta para reconocimiento de superficie de ataque que recopila información de dominios y URLs.

## 🚀 Características

### Módulos de Escaneo
- **DNS**: Registros A, AAAA, CNAME, NS, MX, TXT
- **ASN**: Información de Sistema Autónomo vía Team Cymru
- **HTTP**: Cadena de redirecciones y headers
- **TLS**: Análisis de certificados SSL/TLS
- **Headers de Seguridad**: HSTS, CSP, X-Frame-Options, etc.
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
- ✅ **Configuración centralizada**

## 📦 Instalación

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

#### Opciones Básicas (1-5):
- **[1]** DNS básico (A/AAAA/CNAME/NS/MX/TXT)
- **[2]** ASN y prefijo (Team Cymru) por IP resuelta  
- **[3]** HTTP: cadena de redirecciones + headers finales
- **[4]** TLS: resumen de certificado (emisor/validez)
- **[5]** Headers de seguridad (HSTS, CSP, XFO, etc.)
- **[6]** Ejecutar TODO (módulos básicos 1→5)

#### Opciones Especiales (7-9):
- **[7]** Favicon hash (mmh3) + query de Shodan
- **[8]** Favicon + búsqueda automática en Shodan (requiere API)
- **[9]** Ejecutar TODO + Especiales (omite Shodan si no hay API)

#### Configuración:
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

# Ver ayuda completa
python superficie.py --help

# Ver versión
python superficie.py --version
```

## 📁 Formato del archivo de targets

Crea un archivo `targets.txt` con un dominio por línea:

```
# Comentarios empiezan con #
google.com
github.com
https://example.com
stackoverflow.com
```

## 📊 Resultados

### Sistema de Salida Unificada v2.0

Los resultados se guardan en un **archivo único** con timestamp en el directorio `salida/`:

```
salida/
└── superficie_scan_20240810_143022.txt    # Archivo unificado con timestamp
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

## 🔧 Módulos Disponibles

| Módulo | Descripción | Dependencias |
|--------|-------------|--------------|
| `dns` | Registros DNS básicos | `dnspython` (opcional) |
| `asn` | Info ASN vía Team Cymru | Ninguna extra |
| `http` | Redirecciones y headers | `requests` |
| `tls` | Certificados SSL/TLS | Ninguna extra |
| `headers` | Headers de seguridad | `requests` |
| `favicon` | Hash mmh3 para Shodan | `mmh3`, `requests` |
| `shodan` | Búsquedas automáticas en Shodan | `shodan`, API key |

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

### Configurar Shodan (opcional)
```bash
# Opción 1: Configurar automáticamente
python superficie.py --setup-shodan

# Opción 2: Crear archivo manualmente
echo "tu_api_key_aqui" > shodan_api.txt
```

### Solo información DNS y TLS
```bash
python superficie.py targets.txt \
  --batch \
  --modules dns tls \
  --delay 0.5
```

## 🐛 Solución de Problemas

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

Este proyecto está bajo licencia MIT. Ver archivo LICENSE para detalles.

## 🔗 Enlaces Útiles

- [Documentación de dnspython](https://dnspython.readthedocs.io/)
- [API de Team Cymru](https://www.team-cymru.org/ip-asn-mapping)
- [Shodan Search Engine](https://www.shodan.io/)
- [OWASP Security Headers](https://owasp.org/www-project-secure-headers/)

---

**Desarrollado con ❤️ para la comunidad de seguridad**
